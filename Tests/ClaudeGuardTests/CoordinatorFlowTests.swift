import Foundation
import Testing
@testable import ClaudeGuard

@MainActor
private final class FlowFixture {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    var store: ConfigStore { ConfigStore(directoryURL: directory) }
    var cliFile: URL { directory.appendingPathComponent("cli/settings.json") }
    var confirmations = 0
    var confirm = true
    var desktop = false
    var cli = false
    var sleepDuringLaunch = false
    var wakeBeforeLaunchReturns = false
    var failSync = false
    var launchPort: Int?
    var checkedPorts: [Int?] = []
    var pass = true
    var checks: [Int] = []
    var editsAllowed: [Bool] = []
    var syncs: [Int] = []
    weak var coordinator: GuardCoordinator?

    init(changeRegion: Bool = false) throws {
        var config = AppConfig.defaultConfig
        config.killDonutOnSleep = false
        config.killDesktopOnSleep = false
        config.freezeDesktopOnSleep = true
        config.useLocalSentinelProxy = false
        config.auditDerivedChildProcesses = false
        if changeRegion { config.activeDesktopPresetId = config.presets[1].id }
        try store.save(config)
        try ClaudeCliGuard.syncSettingsProxy(for: config.presets[0], settingsURL: cliFile)
    }

    func clean() { try? FileManager.default.removeItem(at: directory) }

    func makeCoordinator() -> GuardCoordinator {
        var runtime = GuardRuntime()
        runtime.monitorSystem = false
        runtime.confirmRegion = { [self] _, _ in
            confirmations += 1
            return confirm
        }
        runtime.syncCLI = { [self] preset in
            if failSync { throw CocoaError(.fileWriteNoPermission) }
            try ClaudeCliGuard.syncSettingsProxy(for: preset, settingsURL: cliFile)
            syncs.append(preset.proxyPort)
        }
        runtime.waitForNetwork = {}
        runtime.check = { [self] config, port in
            checkedPorts.append(port)
            checks.append(config.activePreset.proxyPort)
            editsAllowed.append(coordinator?.canEditConfig ?? true)
            var report = PreFlightReport.initial(presetId: config.activePreset.id)
            for i in report.items.indices { report.items[i].status = pass ? .passed : .failed }
            report.completedAt = Date()
            return (report, [])
        }
        runtime.launch = { [self] _, port, _ in
            launchPort = port
            desktop = true
            if sleepDuringLaunch { coordinator?.watchdog.onWillSleepAction?() }
            if wakeBeforeLaunchReturns, let coordinator { await wake(coordinator) }
            return 1
        }
        runtime.hasDesktop = { [self] _ in desktop }
        runtime.cliCount = { [self] _ in cli ? 1 : 0 }
        runtime.killDesktop = { [self] _, _ in desktop = false; return [] }
        runtime.killCLI = { [self] _ in cli = false; return [] }
        runtime.freeze = { [self] _, _ in desktop ? [101] : [] }
        runtime.resume = { [self] pids, _ in desktop ? pids : [] }
        let guardApp = GuardCoordinator(configStore: store,
            eventLogger: EventLogger(logFileURL: directory.appendingPathComponent("events.log")), runtime: runtime)
        coordinator = guardApp
        return guardApp
    }

    func stagePort(_ app: GuardCoordinator) throws -> ProxyPreset {
        var next = app.config
        next.presets[0].proxyPort = 35001
        try #require(app.applyUpdatedConfig(next))
        try #require(app.hasPendingConfig)
        #expect(app.config.activePreset != next.activePreset)
        #expect(syncs.isEmpty)
        return next.activePreset
    }

    func wake(_ app: GuardCoordinator) async {
        app.watchdog.onDidWakeAction?()
        await app.wakeRecoveryTask?.value
    }
}

@Suite("协调器完整流程")
@MainActor
struct CoordinatorFlowTests {
    @Test("守护中保存端口、立即熔断并退出、系统再次回调、重启后 CLI 配置一致")
    func quitAndRestart() async throws {
        let f = try FlowFixture()
        defer { f.clean() }
        let app = f.makeCoordinator()
        app.phase = .readySafe
        await app.requestSafeLaunch()?.value
        try #require(app.phase.isGuarding)
        f.syncs.removeAll()
        let next = try f.stagePort(app)
        app.cleanupBeforeTermination(killRunningClaude: true)
        app.cleanupBeforeTermination(killRunningClaude: false)
        #expect(!f.desktop)
        let restarted = f.makeCoordinator()
        #expect(restarted.config.activePreset == next)
        #expect(ClaudeCliGuard.inspectSettingsProxy(for: next, settingsURL: f.cliFile).isSynced)
        #expect(f.syncs == [next.proxyPort])
    }

    @Test("仅 CLI 守护、保存配置、合盖关闭 CLI、唤醒按新配置体检")
    func cliSleep() async throws {
        let f = try FlowFixture()
        defer { f.clean() }
        let app = f.makeCoordinator()
        f.cli = true
        app.phase = .guarding(startedAt: Date(), presetId: app.config.activePreset.id,
            controlledPidCount: 0, cliPidCount: 1, ring2ChildCount: 0, sentinelPort: nil, lastIpVerifiedAt: nil)
        let next = try f.stagePort(app)
        app.watchdog.onWillSleepAction?()
        try #require(!f.cli)
        await f.wake(app)
        #expect(app.phase == .readySafe)
        #expect(f.checks == [next.proxyPort])
        #expect(f.editsAllowed == [false])
        #expect(!app.hasPendingConfig)
        #expect(app.config.activePreset == next)
        #expect(f.syncs == [next.proxyPort])
    }

    @Test("切换预设后启动复核时合盖，复检失败后重试，恢复仅提交一次")
    func freezeDuringLaunch() async throws {
        let f = try FlowFixture(changeRegion: true)
        defer { f.clean() }
        let app = f.makeCoordinator()
        let target = app.config.activePreset
        f.sleepDuringLaunch = true
        app.phase = .readySafe
        await app.requestSafeLaunch()?.value
        #expect(f.confirmations == 1)
        try #require(app.phase.isFrozen)
        f.pass = false
        await f.wake(app)
        try #require(app.phase.isFrozen)
        #expect(f.syncs.isEmpty)
        #expect(f.store.load().lastLaunchedDesktopPresetId != target.id)
        f.pass = true
        app.retryUnfreezeFrozenClaude()
        await app.wakeRecoveryTask?.value
        try #require(app.phase.isGuarding)
        #expect(f.store.load().lastLaunchedDesktopPresetId == target.id)
        #expect(ClaudeCliGuard.inspectSettingsProxy(for: target, settingsURL: f.cliFile).isSynced)
        app.watchdog.onWillSleepAction?()
        await f.wake(app)
        #expect(app.phase.isGuarding)
        #expect(f.syncs == [target.proxyPort])
    }

    @Test("跨区确认取消后不开启进程、不改写历史或 CLI")
    func cancelledLaunch() throws {
        let f = try FlowFixture(changeRegion: true)
        defer { f.clean() }
        f.confirm = false
        let app = f.makeCoordinator()
        app.phase = .readySafe
        let task = app.requestSafeLaunch()
        #expect(task == nil)
        #expect(f.confirmations == 1)
        #expect(!app.isBusyLaunching)
        #expect(!f.desktop)
        #expect(f.syncs.isEmpty)
        #expect(f.store.load().lastLaunchedDesktopPresetId != app.config.activePreset.id)
    }

    @Test("守护中保存后重复合盖，活动会话仍使用旧预设，退出再同步新端口")
    func sleepingActiveSession() async throws {
        let f = try FlowFixture()
        defer { f.clean() }
        let app = f.makeCoordinator()
        let old = app.config.activePreset
        app.phase = .readySafe
        await app.requestSafeLaunch()?.value
        try #require(f.syncs == [old.proxyPort])
        f.syncs.removeAll()
        let next = try f.stagePort(app)
        app.watchdog.onWillSleepAction?()
        app.watchdog.onWillSleepAction?()
        await f.wake(app)
        #expect(app.phase.isGuarding)
        #expect(app.hasPendingConfig)
        #expect(app.config.activePreset == old)
        #expect(f.checks == [old.proxyPort, old.proxyPort])
        #expect(f.syncs.isEmpty)
        app.cleanupBeforeTermination(killRunningClaude: true)
        #expect(f.syncs == [next.proxyPort])
    }

    @Test("手动重载、禁用自动同步和未确认跨区均不自动改写 CLI", arguments: ["reload", "disabled", "region"])
    func syncExceptions(mode: String) async throws {
        let f = try FlowFixture()
        defer { f.clean() }
        let app = f.makeCoordinator()
        app.phase = .readySafe
        await app.requestSafeLaunch()?.value
        let old = app.config.activePreset
        var next = app.config
        next.presets[0].proxyPort = 35002
        f.syncs.removeAll()
        if mode == "reload" {
            try f.store.save(next)
            try #require(app.reloadConfigFromDisk())
        } else {
            if mode == "disabled" { next.syncClaudeCliProxy = false }
            if mode == "region" { next.activeDesktopPresetId = next.presets[1].id }
            try #require(app.applyUpdatedConfig(next))
        }
        app.cleanupBeforeTermination(killRunningClaude: true)
        #expect(f.syncs.isEmpty)
        #expect(ClaudeCliGuard.inspectSettingsProxy(for: old, settingsURL: f.cliFile).isSynced)
    }

    @Test("唤醒时同步写入失败不能被紧接着的体检清除")
    func syncFailure() async throws {
        let f = try FlowFixture()
        defer { f.clean() }
        let app = f.makeCoordinator()
        f.cli = true
        app.phase = .guarding(startedAt: Date(), presetId: app.config.activePreset.id,
            controlledPidCount: 0, cliPidCount: 1, ring2ChildCount: 0, sentinelPort: nil, lastIpVerifiedAt: nil)
        let next = try f.stagePort(app)
        f.failSync = true
        app.watchdog.onWillSleepAction?()
        await f.wake(app)
        #expect(f.checks == [next.proxyPort])
        #expect(app.statusErrorBanner?.contains("同步 CLI 代理锁失败") == true)
    }

    @Test("休眠关闭 Desktop 但保留 CLI 时不提前切换配置")
    func preserveLiveCLI() async throws {
        let f = try FlowFixture()
        defer { f.clean() }
        var config = f.store.load()
        config.killDesktopOnSleep = true
        config.killCliOnSleep = false
        try f.store.save(config)
        let app = f.makeCoordinator()
        f.cli = true
        app.phase = .readySafe
        await app.requestSafeLaunch()?.value
        f.syncs.removeAll()
        _ = try f.stagePort(app)
        app.watchdog.onWillSleepAction?()
        await f.wake(app)
        #expect(!f.desktop && f.cli)
        #expect(app.config.activePreset == config.activePreset)
        #expect(app.hasPendingConfig)
        #expect(f.syncs.isEmpty)
    }

    @Test("真实回环哨兵端口在启动途中冻结后保持一致", arguments: [true, false])
    func sentinelDuringLaunch(earlyWake: Bool) async throws {
        let f = try FlowFixture(changeRegion: true)
        defer { f.clean() }
        var config = f.store.load()
        config.useLocalSentinelProxy = true
        try f.store.save(config)
        let app = f.makeCoordinator()
        defer { app.sentinelProxy.shutGateImmediately() }
        f.sleepDuringLaunch = true
        f.wakeBeforeLaunchReturns = earlyWake
        app.phase = .readySafe
        await app.requestSafeLaunch()?.value
        if !earlyWake { await f.wake(app) }
        let port = try #require(app.sentinelProxy.listeningPort)
        #expect(f.launchPort == port)
        #expect(f.checkedPorts == [nil, port])
        #expect(app.phase.isGuarding)
        #expect(f.syncs == [config.activePreset.proxyPort])
        #expect(f.store.load().lastLaunchedDesktopPresetId == config.activePreset.id)
    }

    @Test("晚返回的启动体检不能覆盖熔断锁或已接管的会话")
    func staleStartupReport() throws {
        let f = try FlowFixture()
        defer { f.clean() }
        let app = f.makeCoordinator()
        var passed = app.report
        for i in passed.items.indices { passed.items[i].status = .passed }
        passed.completedAt = Date()
        try #require(passed.canPassGate)
        let lock = GuardPhase.killSwitchLocked(reason: "接管期间熔断", detail: "", triggeredAt: Date())
        app.phase = lock
        app.applyStartupReport(passed, currentConfig: app.config, desktopCount: 0, cliCount: 1)
        #expect(app.phase == lock)
        #expect(!app.report.canPassGate)
        app.phase = .checking
        app.applyStartupReport(passed, currentConfig: app.config, desktopCount: 0, cliCount: 1)
        let active = app.phase
        #expect(active.isGuarding)
        app.applyStartupReport(passed, currentConfig: app.config, desktopCount: 2, cliCount: 0)
        #expect(app.phase == active)
    }

    @Test("锁定后再次启动 CLI 仍被拦截，保留首次原因，手动复检后恢复")
    func lockedRetry() async throws {
        let f = try FlowFixture()
        defer { f.clean() }
        let app = f.makeCoordinator()
        let initial = GuardPhase.killSwitchLocked(reason: "首次本机端口拦截", detail: "旧连接", triggeredAt: Date())
        app.phase = initial
        f.cli = true
        let cli = ClaudeCliProcessInfo(pid: 932, executablePath: "/example/claude", arguments: ["secret"],
            environment: ["TOKEN": "secret"], isNodeHosted: false, startTimeSec: 1)
        app.watchdog.onClaudeCliDetected?([cli])
        #expect(!f.cli)
        #expect(app.phase == initial)
        let logs = app.eventLogger.readRecentLogs()
        #expect(logs.contains("启动策略拦截"))
        #expect(logs.contains("首次本机端口拦截"))
        #expect(!logs.contains("secret"))
        await app.runPreFlightCheck(manualUnlock: true)
        #expect(app.phase == .readySafe)
    }
}
