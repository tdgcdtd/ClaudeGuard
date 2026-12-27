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
    var pathChangedDuringCheck = false
    var wakeBeforeLaunchReturns = false
    var launchPort: Int?
    var checkedPorts: [Int?] = []
    var pass = true
    var checks: [Int] = []
    var editsAllowed: [Bool] = []
    let original = Data(#"{"other":"untouched","env":{"HTTP_PROXY":"http://127.0.0.1:7897"}}"#.utf8)
    var settingsPreserved: Bool { (try? Data(contentsOf: cliFile)) == original }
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
        try FileManager.default.createDirectory(at: cliFile.deletingLastPathComponent(), withIntermediateDirectories: true)
        try original.write(to: cliFile)
    }

    func clean() { try? FileManager.default.removeItem(at: directory) }

    func makeCoordinator() -> GuardCoordinator {
        var runtime = GuardRuntime()
        runtime.monitorSystem = false
        runtime.confirmRegion = { [self] _, _ in
            confirmations += 1
            return confirm
        }
        runtime.waitForNetwork = {}
        runtime.check = { [self] config, port in
            if pathChangedDuringCheck { coordinator?.sentinelProxy.hold() }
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

        runtime.killDesktop = { [self] _, _ in desktop = false; return [] }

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
        #expect(settingsPreserved)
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

        let next = try f.stagePort(app)
        app.cleanupBeforeTermination(killRunningClaude: true)
        app.cleanupBeforeTermination(killRunningClaude: false)
        #expect(!f.desktop)
        let restarted = f.makeCoordinator()
        #expect(restarted.config.activePreset == next)
        #expect(f.settingsPreserved)
    }

    @Test("旧版 CLI 会话、保存配置、合盖不关闭外部 CLI、唤醒按新配置体检")
    func cliSleep() async throws {
        let f = try FlowFixture()
        defer { f.clean() }
        let app = f.makeCoordinator()
        f.cli = true
        app.phase = .guarding(startedAt: Date(), presetId: app.config.activePreset.id,
            controlledPidCount: 0, cliPidCount: 1, ring2ChildCount: 0, sentinelPort: nil, lastIpVerifiedAt: nil)
        let next = try f.stagePort(app)
        app.watchdog.onWillSleepAction?()
        try #require(f.cli)
        await f.wake(app)
        #expect(app.phase == .readySafe)
        #expect(f.checks == [next.proxyPort])
        #expect(f.editsAllowed == [false])
        #expect(!app.hasPendingConfig)
        #expect(app.config.activePreset == next)
        #expect(f.settingsPreserved)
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
        #expect(f.settingsPreserved)
        #expect(f.store.load().lastLaunchedDesktopPresetId != target.id)
        f.pass = true
        app.retryUnfreezeFrozenClaude()
        await app.wakeRecoveryTask?.value
        try #require(app.phase.isGuarding)
        #expect(f.store.load().lastLaunchedDesktopPresetId == target.id)
        #expect(f.settingsPreserved)
        app.watchdog.onWillSleepAction?()
        await f.wake(app)
        #expect(app.phase.isGuarding)
        #expect(f.settingsPreserved)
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
        #expect(f.settingsPreserved)
        #expect(f.store.load().lastLaunchedDesktopPresetId != app.config.activePreset.id)
    }

    @Test("守护中保存后重复合盖，活动会话仍使用旧预设，退出激活新端口")
    func sleepingActiveSession() async throws {
        let f = try FlowFixture()
        defer { f.clean() }
        let app = f.makeCoordinator()
        let old = app.config.activePreset
        app.phase = .readySafe
        await app.requestSafeLaunch()?.value
        try #require(f.settingsPreserved)

        _ = try f.stagePort(app)
        app.watchdog.onWillSleepAction?()
        app.watchdog.onWillSleepAction?()
        await f.wake(app)
        #expect(app.phase.isGuarding)
        #expect(app.hasPendingConfig)
        #expect(app.config.activePreset == old)
        #expect(f.checks == [old.proxyPort, old.proxyPort])
        #expect(f.settingsPreserved)
        app.cleanupBeforeTermination(killRunningClaude: true)
        #expect(f.settingsPreserved)
    }

    @Test("手动重载、禁用自动同步和未确认跨区均不自动改写 CLI", arguments: ["reload", "disabled", "region"])
    func syncExceptions(mode: String) async throws {
        let f = try FlowFixture()
        defer { f.clean() }
        let app = f.makeCoordinator()
        app.phase = .readySafe
        await app.requestSafeLaunch()?.value
        var next = app.config
        next.presets[0].proxyPort = 35002

        if mode == "reload" {
            try f.store.save(next)
            try #require(app.reloadConfigFromDisk())
        } else {
            if mode == "disabled" { next.syncClaudeCliProxy = false }
            if mode == "region" { next.activeDesktopPresetId = next.presets[1].id }
            try #require(app.applyUpdatedConfig(next))
        }
        app.cleanupBeforeTermination(killRunningClaude: true)
        #expect(f.settingsPreserved)
    }

    @Test("退出并唤醒时保留既有 CLI 设置")
    func noSyncRequired() async throws {
        let f = try FlowFixture()
        defer { f.clean() }
        let app = f.makeCoordinator()
        let before = try Data(contentsOf: f.cliFile)
        f.cli = true
        app.watchdog.onWillSleepAction?()
        await f.wake(app)
        #expect(try Data(contentsOf: f.cliFile) == before)
        #expect(f.cli && app.statusErrorBanner == nil)
    }

    @Test("休眠关闭 Desktop 后切换配置且保留外部 CLI")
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

        _ = try f.stagePort(app)
        app.watchdog.onWillSleepAction?()
        await f.wake(app)
        #expect(!f.desktop && f.cli)
        #expect(app.config.activePreset.proxyPort == 35001)
        #expect(!app.hasPendingConfig)
        #expect(f.settingsPreserved)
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
        #expect(f.settingsPreserved)
        #expect(f.store.load().lastLaunchedDesktopPresetId == config.activePreset.id)
    }
}

extension CoordinatorFlowTests {
    @Test("启动、修改预设、熔断均保留调用前的用户配置")
    func userSettingsPreserved() async throws {
        let f = try FlowFixture()
        defer { f.clean() }
        let app = f.makeCoordinator()
        let original = try Data(contentsOf: f.cliFile)
        app.phase = .readySafe
        await app.requestSafeLaunch()?.value
        try #require(app.phase.isGuarding)
        #expect(f.settingsPreserved)

        _ = try f.stagePort(app)
        app.cleanupBeforeTermination(killRunningClaude: true)
        #expect(f.settingsPreserved)
        #expect(try Data(contentsOf:f.cliFile) == original)
    }
}

extension CoordinatorFlowTests {
    @Test("启动前复核时切网不能启动")
    func startupPathChange() async throws {
        let f = try FlowFixture()
        defer { f.clean() }
        let app = f.makeCoordinator()
        app.phase = .readySafe
        f.pathChangedDuringCheck = true
        await app.requestSafeLaunch()?.value
        #expect(!f.desktop)
        #expect(!app.sentinelProxy.isAuthorized)
        #expect(app.sentinelProxy.listeningPort == nil)
    }

    @Test("唤醒复核途中再次切网，须保留冻结并重新体检")
    func staleWake() async throws {
        let f = try FlowFixture()
        defer { f.clean() }
        let app = f.makeCoordinator()
        defer { app.cleanupBeforeTermination(killRunningClaude: true) }
        app.phase = .readySafe
        await app.requestSafeLaunch()?.value
        try #require(app.phase.isGuarding)
        app.watchdog.onWillSleepAction?()
        try #require(app.phase.isFrozen)
        f.pathChangedDuringCheck = true
        await f.wake(app)
        #expect(app.phase.isFrozen)
        #expect(!app.sentinelProxy.isAuthorized)
        f.pathChangedDuringCheck = false
        app.retryUnfreezeFrozenClaude()
        await app.wakeRecoveryTask?.value
        #expect(app.phase.isGuarding)
        #expect(app.sentinelProxy.isAuthorized)
    }
}
