import Foundation
import AppKit

@MainActor
final class GuardCoordinator: ObservableObject {
    @Published private var settings: SessionConfiguration
    var config: AppConfig { settings.active }
    var savedConfig: AppConfig { settings.saved }
    var hasPendingConfig: Bool { settings.pending != nil }
    var canEditConfig: Bool { !isBusyLaunching && !isBusyStopping && phase != .wakingUp }
    @Published var phase: GuardPhase = .checking
    @Published var report: PreFlightReport
    @Published var portHealthList: [PresetPortHealth] = []
    @Published var isBusyLaunching: Bool = false
    @Published var isBusyStopping: Bool = false
    @Published var isCheckingPorts: Bool = false
    @Published var loginItemEnabled: Bool = false
    @Published var statusErrorBanner: String?
    @Published var statusNoticeBanner: String?
    @Published var recentLogsText: String = ""

    private let runtime: GuardRuntime
    let configStore: ConfigStore
    let eventLogger: EventLogger
    let watchdog: WatchdogService
    let sentinelProxy: LocalSentinelProxy
    let clashWatcher: ClashControllerWatcher

    private var preFlightTask: Task<Void, Never>?
    private(set) var wakeRecoveryTask: Task<Void, Never>?
    private var activeSentinelPort: Int?
    private var activeSessionNonce: String?
    private var launchAwaitingResume: String?
    private var frozenChildren: [SessionChild] = []
    private var frozenPids: [pid_t] = []
    private var frozenSessionPids: [pid_t] { frozenPids + frozenChildren.map(\.pid) }
    private let pendingMessage = "已保存新配置，本次守护结束后生效"
    private var hasCorruptConfigOnDisk: Bool = false

    init(
        configStore: ConfigStore = ConfigStore(),
        eventLogger: EventLogger = EventLogger(),
        watchdog: WatchdogService? = nil,
        sentinelProxy: LocalSentinelProxy? = nil,
        clashWatcher: ClashControllerWatcher? = nil,
        runtime: GuardRuntime = GuardRuntime()
    ) {
        self.runtime = runtime
        self.configStore = configStore
        self.eventLogger = eventLogger
        let resolvedWatchdog = watchdog ?? WatchdogService()
        self.watchdog = resolvedWatchdog
        self.sentinelProxy = sentinelProxy ?? LocalSentinelProxy()
        self.clashWatcher = clashWatcher ?? ClashControllerWatcher()

        let loadResult = configStore.loadWithDiagnostics()
        self.settings = SessionConfiguration(active: loadResult.config)
        if let loadErr = loadResult.errorMessage {
            self.hasCorruptConfigOnDisk = true
            self.statusErrorBanner = loadErr
        }
        self.report = PreFlightReport.initial(presetId: loadResult.config.activePreset.id)
        self.loginItemEnabled = runtime.monitorSystem && LoginItemService.isEnabled
        self.recentLogsText = eventLogger.readRecentLogs()

        bindCallbacks()
        guard runtime.monitorSystem else { return }
        resolvedWatchdog.installSystemListeners(initialConfig: loadResult.config)
        eventLogger.requestNotificationPermissionIfPossible()
    }

    func bootstrap() {
        Task {
            await refreshAllPorts()
            await evaluateInitialState()
        }
    }

    private func evaluateInitialState() async {
        let currentConfig = config
        let activePreset = currentConfig.activePreset
        let bundleSnapshot = ProcessManager.snapshotRunningBundleIds()
        let runningPair = await Task.detached(priority: .utility) { () -> ([ClaudeProcessInfo], [ClaudeCliProcessInfo]) in
            let desktop = ProcessManager.findClaudeProcesses(claudeAppPath: currentConfig.claudeAppPath, bundleMap: bundleSnapshot)
            let cli = currentConfig.guardClaudeCli ? ProcessManager.findClaudeCliProcesses(claudeAppPath: currentConfig.claudeAppPath) : []
            return (desktop, cli)
        }.value
        let running = runningPair.0
        let runningCli = runningPair.1

        let mainProcs = running.filter(\.isMainProcess)
        let allMainsValid = !mainProcs.isEmpty && mainProcs.allSatisfy { proc in
            ProcessManager.hasExpectedProxyArgument(
                commandLine: proc.commandLine,
                arguments: proc.arguments,
                proxyHost: activePreset.proxyHost,
                proxyPort: activePreset.proxyPort,
                allowHttpScheme: true
            )
        }

        if allMainsValid || (running.isEmpty && !runningCli.isEmpty) {
            let allowedPorts = Set([activePreset.proxyPort] + currentConfig.allowedLocalIpcPorts)
            let allPids = running.map(\.pid) + runningCli.map(\.pid)
            let socketCheck = await Task.detached(priority: .utility) {
                SocketAuditor.auditWithCLI(pids: allPids, cliPids: Set(runningCli.map(\.pid)),
                                           allowed: allowedPorts, config: currentConfig, bundles: bundleSnapshot)
            }.value
            if let leak = socketCheck.leaks.first {
                triggerEmergencyKillSwitch(
                    reason: "启动接管时检测到\(leak.auditReason)",
                    detail: "启动接管 | \(leak.auditDetail)"
                )
                return
            }

            logVerifiedHooks(socketCheck.verifiedHooks, stage: "启动接管")
            let checkReport = await PreFlightChecker.runFullCheck(
                preset: activePreset,
                config: currentConfig,
                activeSentinelPort: nil,
                bundleMap: bundleSnapshot
            )
            applyStartupReport(checkReport, currentConfig: currentConfig,
                               desktopCount: running.count, cliCount: runningCli.count)
            return
        }

        await runPreFlightCheck(manualUnlock: false, preserveErrorBanner: hasCorruptConfigOnDisk)
    }

    // 异步体检期间可能已熔断、休眠或由其他路径接管。旧结果不能覆盖新状态。
    func applyStartupReport(_ checkReport: PreFlightReport, currentConfig: AppConfig,
                            desktopCount: Int, cliCount: Int) {
        guard !phase.isLocked, !phase.isGuarding, !phase.isFrozen, phase != .wakingUp,
              !isBusyStopping else { return }
        let activePreset = currentConfig.activePreset
        self.report = checkReport
        if checkReport.canPassGate {
            enterGuardingState(
                preset: activePreset,
                config: currentConfig,
                effectiveHost: activePreset.proxyHost,
                effectivePort: activePreset.proxyPort,
                sentinelPort: nil,
                sessionNonce: nil,
                controlledPidCount: desktopCount,
                cliPidCount: cliCount
            )
            self.eventLogger.log(
                level: .info,
                presetName: activePreset.name,
                reason: desktopCount == 0 ? "接管运行中的 Claude Code CLI 进程" : "接管运行中的受控 Claude 进程",
                detail: "Desktop 进程 \(desktopCount)，CLI 进程 \(cliCount)"
            )
        } else {
            triggerEmergencyKillSwitch(
                reason: "启动接管时发现代理环境异常",
                detail: checkReport.firstFailureSummary ?? "环境体检未通过"
            )
        }
    }

    private func enterGuardingState(
        preset: ProxyPreset,
        config: AppConfig,
        effectiveHost: String,
        effectivePort: Int,
        sentinelPort: Int?,
        sessionNonce: String?,
        controlledPidCount: Int,
        cliPidCount: Int = 0
    ) {
        let now = Date()
        self.activeSentinelPort = sentinelPort
        self.activeSessionNonce = sessionNonce
        self.frozenPids = []
        self.watchdog.isKillSwitchLocked = false
        self.phase = .guarding(
            startedAt: now,
            presetId: preset.id,
            controlledPidCount: controlledPidCount,
            cliPidCount: cliPidCount,
            ring2ChildCount: 0,
            sentinelPort: sentinelPort,
            lastIpVerifiedAt: now
        )
        guard runtime.monitorSystem else { return }
        self.watchdog.startGuarding(
            preset: preset,
            config: config,
            effectiveProxyHost: effectiveHost,
            effectiveProxyPort: effectivePort,
            sessionNonce: sessionNonce
        )
        if !config.clashControllerUrl.isEmpty {
            self.clashWatcher.start(
                controllerUrl: config.clashControllerUrl,
                secret: config.clashControllerSecret,
                intervalSec: 3
            )
        }
    }

    private func stopAllActiveGuards() {
        watchdog.stopGuarding()
        clashWatcher.stop()
        sentinelProxy.shutGateImmediately()
        activeSentinelPort = nil
        activeSessionNonce = nil
        launchAwaitingResume = nil
    }

    // 只合并重复日志，连接证据每轮重新核实。
    private var hookLogTimes: [String: Date] = [:]

    private func logVerifiedHooks(_ records: [SocketConnectionRecord], stage: String) {
        guard !records.isEmpty else { return }
        let now = Date()
        hookLogTimes = hookLogTimes.filter { now.timeIntervalSince($0.value) < 60 }
        for record in records {
            let key = "\(record.pid)/\(record.remoteDisplay)/\(record.auditNote ?? "")"
            guard hookLogTimes[key] == nil else { continue }
            hookLogTimes[key] = now
            eventLogger.log(level: .info, presetName: config.activePreset.name,
                            reason: "已核验 Claude CLI 与 Orca Hook 本机连接",
                            detail: "\(stage) | CLI \(record.auditDetail)")
        }
    }

    private func bindCallbacks() {
        watchdog.onVerifiedHooks = { [weak self] records in
            self?.logVerifiedHooks(records, stage: "运行巡检")
        }

        watchdog.onTriggerKillSwitch = { [weak self] reason, detail in
            self?.triggerEmergencyKillSwitch(reason: reason, detail: detail)
        }

        watchdog.onProcessExitedNormally = { [weak self] in
            guard let self else { return }
            guard !self.phase.isLocked && !self.phase.isFrozen, !self.watchdog.isControlledLaunchInProgress else { return }
            let finishedPresetName = self.config.activePreset.name
            self.stopAllActiveGuards()
            self.activateSavedConfig()
            self.phase = .checking
            self.eventLogger.log(
                level: .info,
                presetName: finishedPresetName,
                reason: "受控 Claude 进程（Desktop / CLI）已全部退出，关闭哨兵代理并停止高频巡检"
            )
            self.refreshRecentLogs()
            Task {
                await self.runPreFlightCheck(manualUnlock: false)
            }
        }

        watchdog.onProcessCountUpdated = { [weak self] ring1Count, cliCount, ring2Count in
            guard let self else { return }
            if case .guarding(let startedAt, let presetId, _, _, _, let sentinelPort, let lastVerified) = self.phase {
                self.phase = .guarding(
                    startedAt: startedAt,
                    presetId: presetId,
                    controlledPidCount: ring1Count,
                    cliPidCount: cliCount,
                    ring2ChildCount: ring2Count,
                    sentinelPort: sentinelPort,
                    lastIpVerifiedAt: lastVerified
                )
            }
        }

        watchdog.onIpVerifiedUpdated = { [weak self] verifiedDate in
            guard let self else { return }
            if case .guarding(let startedAt, let presetId, let pidCount, let cliCount, let childCount, let sentinelPort, _) = self.phase {
                self.phase = .guarding(
                    startedAt: startedAt,
                    presetId: presetId,
                    controlledPidCount: pidCount,
                    cliPidCount: cliCount,
                    ring2ChildCount: childCount,
                    sentinelPort: sentinelPort,
                    lastIpVerifiedAt: verifiedDate
                )
            }
        }

        watchdog.onClaudeCliDetected = { [weak self] cliProcs in
            self?.handleClaudeCliDetected(cliProcs)
        }

        watchdog.onDerivedChildLeakHandled = { [weak self] child, leak in
            guard let self else { return }
            let procName = URL(fileURLWithPath: child.executablePath).lastPathComponent
            let reason = SocketAuditor.isLoopbackHost(leak.remoteHost ?? "")
                ? "未授权的本机端口连接" : "外网直连"
            let msg = "检测到\(reason)，已请求终止子进程 PID \(child.pid) (\(procName)) -> \(leak.remoteDisplay)"
            self.statusErrorBanner = msg
            self.eventLogger.log(
                level: .warning,
                presetName: self.config.activePreset.name,
                reason: "Ring 2 派生子进程检测到\(reason)",
                detail: "PID \(child.pid) (\(procName), stamp=\(child.matchedBySessionStamp), desktopCode=\(child.isStampedDesktopCode)) \(leak.proto) \(leak.rawName)"
            )
            self.eventLogger.sendNotification(
                title: "⚠️ ClaudeGuard 子进程连接告警",
                body: msg,
                playSound: true
            )
            self.refreshRecentLogs()
        }

        watchdog.onHoldSentinelRequested = { [weak self] hold in
            self?.sentinelProxy.setHoldMode(hold)
        }

        watchdog.onSecurityWarning = { [weak self] title, detail in
            guard let self else { return }
            self.statusErrorBanner = "\(title)：\(detail)"
            self.eventLogger.log(
                level: .warning,
                presetName: self.config.activePreset.name,
                reason: title,
                detail: detail
            )
            self.eventLogger.sendNotification(title: "⚠️ \(title)", body: detail, playSound: true)
            self.refreshRecentLogs()
        }

        watchdog.onWillSleepAction = { [weak self] in
            self?.handleSystemWillSleep()
        }

        watchdog.onDidWakeAction = { [weak self] in
            self?.handleSystemDidWake()
        }

        sentinelProxy.onSecurityEvent = { [weak self] event in
            Task { @MainActor [weak self] in
                guard let self, self.phase.isGuarding else { return }
                switch event {
                case .blockedIpv6Target(let host, let port):
                    self.eventLogger.log(
                        level: .sentinel,
                        presetName: self.config.activePreset.name,
                        reason: "哨兵代理拦截 IPv6 目标连接",
                        detail: "[\(host)]:\(port)"
                    )
                    self.refreshRecentLogs()
                case .rawIpv4TargetDetected(let host, let port):
                    self.eventLogger.log(
                        level: .sentinel,
                        presetName: self.config.activePreset.name,
                        reason: "哨兵代理观测到裸 IPv4 直指目标（可能存在本地 DNS 解析）",
                        detail: "\(host):\(port)"
                    )
                case .upstreamAnomaly(let detail):
                    self.eventLogger.log(
                        level: .sentinel,
                        presetName: self.config.activePreset.name,
                        reason: "哨兵代理检测到上游异常，触发即时出口复验",
                        detail: detail
                    )
                    self.watchdog.triggerUrgentUpstreamVerify(reason: "哨兵上游异常(\(detail))")
                }
            }
        }

        clashWatcher.onTopologyChanged = { [weak self] changes in
            Task { @MainActor [weak self] in
                guard let self, self.phase.isGuarding else { return }
                let summary = changes.map { "\($0.groupName): \($0.previousNode) → \($0.currentNode)" }.joined(separator: "; ")
                self.eventLogger.log(
                    level: .info,
                    presetName: self.config.activePreset.name,
                    reason: "Clash 控制面检测到代理组节点切换，立即复验出口 IP",
                    detail: summary
                )
                self.watchdog.triggerUrgentUpstreamVerify(reason: "Clash 节点切换(\(summary))")
            }
        }
    }

    // MARK: - 用户操作

    func selectPreset(_ presetId: String) {
        guard !phase.isGuarding && !phase.isFrozen && canEditConfig else {
            statusErrorBanner = "守护/启动/退出/冻结期间不可切换预设，请先完成当前操作"
            return
        }
        guard config.presets.contains(where: { $0.id == presetId }) else { return }
        statusNoticeBanner = nil
        settings.active.activeDesktopPresetId = presetId
        saveConfigSilently()

        if phase.isLocked {
            // 修复：熔断锁定时切预设同步重置旧体检明细，防止张冠李戴
            report = PreFlightReport.initial(presetId: presetId)
        } else {
            Task {
                await runPreFlightCheck(manualUnlock: false)
            }
        }
    }

    func runPreFlightCheck(
        manualUnlock: Bool,
        preserveErrorBanner: Bool = false,
        fromWakeRecovery: Bool = false,
        keepGuardingPhase: Bool = false
    ) async {
        guard fromWakeRecovery || phase != .wakingUp else { return }
        preFlightTask?.cancel()
        if !fromWakeRecovery {
            wakeRecoveryTask?.cancel()
        }

        if phase.isLocked && !manualUnlock {
            return
        }

        let currentConfig = config
        let preset = currentConfig.activePreset
        if !preserveErrorBanner {
            statusErrorBanner = nil
        }
        if manualUnlock {
            watchdog.isKillSwitchLocked = false
        }

        let keepActiveUI = phase.isFrozen || (keepGuardingPhase && phase.isGuarding)
        if !keepActiveUI && !fromWakeRecovery {
            phase = .checking
        }
        report = PreFlightReport.checking(presetId: preset.id)

        let sentinelPortSnapshot = activeSentinelPort
        let task = Task {
            let (finalReport, ports) = await self.runtime.check(currentConfig, sentinelPortSnapshot)
            guard !Task.isCancelled else { return }
            self.report = finalReport
            self.portHealthList = ports

            if (keepGuardingPhase && self.phase.isGuarding) || (self.phase.isLocked && !manualUnlock) || keepActiveUI {
                return
            }

            // 修复：若检测到已有存活受控 Claude 进程（如关闭休眠强杀后唤醒），绝不停留在无守护的 .readySafe
            if finalReport.hasAliveControlledClaude {
                if finalReport.canPassGate {
                    let liveBundle = ProcessManager.snapshotRunningBundleIds()
                    let liveProcs = await Task.detached(priority: .utility) {
                        ProcessManager.findClaudeProcesses(claudeAppPath: currentConfig.claudeAppPath, bundleMap: liveBundle)
                    }.value
                    guard !Task.isCancelled, !self.phase.isFrozen, !self.phase.isLocked else { return }
                    let effHost = sentinelPortSnapshot != nil ? "127.0.0.1" : preset.proxyHost
                    let effPort = sentinelPortSnapshot ?? preset.proxyPort
                    self.enterGuardingState(
                        preset: preset,
                        config: currentConfig,
                        effectiveHost: effHost,
                        effectivePort: effPort,
                        sentinelPort: sentinelPortSnapshot,
                        sessionNonce: self.activeSessionNonce,
                        controlledPidCount: max(1, liveProcs.count)
                    )
                } else {
                    self.triggerEmergencyKillSwitch(
                        reason: "检测到存活 Claude 进程但代理环境不安全",
                        detail: finalReport.firstFailureSummary ?? "体检未通过"
                    )
                }
                return
            }

            if finalReport.canPassGate {
                if let warn = finalReport.firstWarningSummary {
                    self.phase = .readyWithWarning(warn)
                } else {
                    self.phase = .readySafe
                }
            } else {
                self.phase = .blockedPreFlight(finalReport.firstFailureSummary ?? "存在未通过的体检项目")
            }
        }

        preFlightTask = task
        await task.value
    }

    func refreshAllPorts() async {
        guard !isCheckingPorts else { return }
        isCheckingPorts = true
        defer { isCheckingPorts = false }
        let health = await PreFlightChecker.probeAllPresetPorts(presets: config.presets)
        portHealthList = health
    }

    /// 一键无损同步 ~/.claude/settings.json 代理锁至当前活跃预设
    func syncClaudeCliProxyNow() {
        let preset = config.activePreset
        do {
            try runtime.syncCLI(preset)
            let url = ClaudeCliGuard.expectedHttpProxyUrl(for: preset)
            statusErrorBanner = nil
            statusNoticeBanner = "已同步 Claude Code CLI 代理锁至 \(preset.name) (\(url))"
            eventLogger.log(
                level: .info,
                presetName: preset.name,
                reason: "已同步 ~/.claude/settings.json 代理锁",
                detail: "HTTP/HTTPS 代理锁定为 \(url)"
            )
            refreshRecentLogs()
            if !phase.isGuarding && !phase.isLocked && !phase.isFrozen {
                Task { await runPreFlightCheck(manualUnlock: false) }
            }
        } catch {
            statusErrorBanner = "同步 ~/.claude/settings.json 失败：\(error.localizedDescription)"
        }
    }

    /// 检测到终端或 Orca 启动了 Claude Code CLI：校验代理锁与网络环境，安全则自动接管守护，异常则秒级拦截强杀
    private func handleClaudeCliDetected(_ cliProcs: [ClaudeCliProcessInfo]) {
        guard !isBusyStopping, !isBusyLaunching else { return }
        guard config.guardClaudeCli, !cliProcs.isEmpty else { return }
        guard !phase.isGuarding else { return }

        let currentConfig = config
        let preset = currentConfig.activePreset

        if case .killSwitchLocked(let reason, _, let since) = phase {
            let pids = cliProcs.map { String($0.pid) }.joined(separator: ", ")
            triggerEmergencyKillSwitch(
                reason: "锁定期间拒绝新 CLI 启动",
                detail: "CLI PID \(pids) | 启动策略拦截，未判定新连接 | 首次锁定 \(since.formatted())（\(reason)），请先点击「重新体检」解锁"
            )
            return
        }

        // 检查进程环境变量是否存在冲突代理
        for cli in cliProcs {
            if let conflict = ProcessManager.conflictingCliProxyEnvironment(
                environment: cli.environment,
                expectedHost: preset.proxyHost,
                expectedPort: preset.proxyPort
            ) {
                triggerEmergencyKillSwitch(
                    reason: "拦截到代理冲突的 Claude Code CLI",
                    detail: "CLI PID \(cli.pid) \(conflict)"
                )
                return
            }
        }

        // 检查 ~/.claude/settings.json 是否已锁死（若进程 envp 本身未显式指定正确代理且 settings.json 未同步，零容忍拦截）
        let settingsStatus = ClaudeCliGuard.inspectSettingsProxy(for: preset)
        if !settingsStatus.isSynced {
            let expectedUrl = ClaudeCliGuard.expectedHttpProxyUrl(for: preset)
            let allHaveExplicitMatchingEnv = cliProcs.allSatisfy { cli in
                let raw = cli.environment["https_proxy"] ?? cli.environment["HTTPS_PROXY"] ?? ""
                return raw.trimmingCharacters(in: .whitespacesAndNewlines) == expectedUrl
            }
            if !allHaveExplicitMatchingEnv {
                triggerEmergencyKillSwitch(
                    reason: "拦截到未锁定静态代理的 Claude Code CLI",
                    detail: "~/.claude/settings.json 未同步至 \(expectedUrl)，请先在 ClaudeGuard 点击「同步 CLI 代理」"
                )
                return
            }
        }

        Task { [weak self] in
            guard let self, !self.isBusyStopping, !self.phase.isGuarding, !self.phase.isLocked else { return }

            let allowedPorts = Set([preset.proxyPort] + currentConfig.allowedLocalIpcPorts)
            let bundles = ProcessManager.snapshotRunningBundleIds()
            let socketAudit = await Task.detached(priority: .userInitiated) {
                SocketAuditor.auditWithCLI(pids: cliProcs.map(\.pid), cliPids: Set(cliProcs.map(\.pid)),
                                           allowed: allowedPorts, config: currentConfig, bundles: bundles)
            }.value
            if let leak = socketAudit.leaks.first {
                self.triggerEmergencyKillSwitch(
                    reason: "接管 Claude Code CLI 时检测到\(leak.auditReason)",
                    detail: "空闲接管 | CLI \(leak.auditDetail)"
                )
                return
            }

            self.logVerifiedHooks(socketAudit.verifiedHooks, stage: "空闲接管")
            let portProbe = await PreFlightChecker.probeLocalPort(host: preset.proxyHost, port: preset.proxyPort, timeoutSec: 1.5)
            guard portProbe.alive else {
                self.triggerEmergencyKillSwitch(
                    reason: "Claude Code CLI 启动时本地代理 \(preset.proxyPort) 不可达",
                    detail: portProbe.error ?? "Clash Verge 代理监听未开启"
                )
                return
            }

            let exitCheck = await PreFlightChecker.verifyUpstreamExit(
                preset: preset,
                blockedCountries: currentConfig.blockedCountries
            )
            switch exitCheck {
            case .matched:
                guard !self.phase.isLocked, !self.phase.isGuarding, !self.isBusyStopping else { return }
                // 再次确认 CLI 仍存活（过滤 claude --version 等瞬时退出命令，避免无谓闪进守护态）
                let stillAliveCli = await Task.detached(priority: .utility) {
                    ProcessManager.findClaudeCliProcesses(claudeAppPath: currentConfig.claudeAppPath)
                }.value
                guard !stillAliveCli.isEmpty, !self.phase.isFrozen, self.phase != .wakingUp, !self.phase.isLocked, !self.phase.isGuarding, !self.isBusyStopping else {
                    return
                }
                self.enterGuardingState(
                    preset: preset,
                    config: currentConfig,
                    effectiveHost: preset.proxyHost,
                    effectivePort: preset.proxyPort,
                    sentinelPort: nil,
                    sessionNonce: nil,
                    controlledPidCount: 0,
                    cliPidCount: stillAliveCli.count
                )
                self.eventLogger.log(
                    level: .launch,
                    presetName: preset.name,
                    reason: "检测到 Claude Code CLI 启动，已自动接管实时守护",
                    detail: "CLI PID: \(stillAliveCli.map { String($0.pid) }.joined(separator: ", ")) | 代理 \(preset.socks5Endpoint)"
                )
                self.eventLogger.sendNotification(
                    title: "🛡️ ClaudeGuard 已自动守护 Claude Code CLI",
                    body: "已锁定出口 \(preset.name) (:\(preset.proxyPort))，实时审计直连与出口漂移",
                    playSound: false
                )
                self.refreshRecentLogs()
            case .drifted(let reason, let detail):
                self.triggerEmergencyKillSwitch(reason: "拦截 Claude Code CLI：\(reason)", detail: detail)
            case .transientError(let err):
                self.triggerEmergencyKillSwitch(reason: "拦截 Claude Code CLI：上游出口校验失败", detail: err)
            }
        }
    }

    func cleanResidualProcesses() {
        Task {
            let appPath = config.claudeAppPath
            let killed = await Task.detached(priority: .userInitiated) {
                ProcessManager.killAllClaudeImmediately(claudeAppPath: appPath)
            }.value
            if !killed.isEmpty {
                eventLogger.log(
                    level: .info,
                    presetName: config.activePreset.name,
                    reason: "用户手动清理残留 Claude Desktop 进程",
                    detail: "PID: \(killed.map(String.init).joined(separator: ", "))"
                )
            }
            await runPreFlightCheck(manualUnlock: false)
        }
    }

    @discardableResult
    func requestSafeLaunch() -> Task<Void, Never>? {
        guard phase.canLaunch, !isBusyLaunching, !isBusyStopping else { return nil }

        // P1 修复：同步加锁，封堵 alert.runModal() 嵌套 RunLoop 期间切换预设或双击重入竞态
        statusNoticeBanner = nil
        isBusyLaunching = true
        let targetPreset = config.activePreset

        if config.requiresCrossRegionConfirmation(for: targetPreset.id) {
            let lastName = config.preset(for: config.lastLaunchedDesktopPresetId)?.name
                ?? config.lastLaunchedDesktopPresetId
            guard runtime.confirmRegion(lastName, targetPreset.name) else {
                isBusyLaunching = false
                return nil
            }
            // P0 修复：alert.runModal() 期间如果后台触发了熔断锁，绝不放行
            guard !phase.isLocked else {
                isBusyLaunching = false
                return nil
            }
        }

        return Task {
            await performSafeLaunchSequence(expectedPresetId: targetPreset.id)
        }
    }

    private func performSafeLaunchSequence(expectedPresetId: String) async {
        statusErrorBanner = nil
        defer { isBusyLaunching = false }

        // 启动前自动复检（若当前处于单 CLI 守护态则保留守护 UI 直到 Desktop 启动完成）
        await runPreFlightCheck(manualUnlock: false, keepGuardingPhase: phase.isGuarding)

        // P0 修复：严格断言未处于熔断锁、预设未漂移且体检全通过
        guard !phase.isLocked else {
            statusErrorBanner = "当前处于熔断锁定态，请手动点击「重新体检」解锁后再启动"
            return
        }
        guard config.activePreset.id == expectedPresetId,
              report.presetId == expectedPresetId,
              report.canPassGate else {
            statusErrorBanner = report.firstFailureSummary ?? "启动前复检未通过或目标预设已变更，已拦截启动"
            return
        }

        let currentConfig = config
        let preset = currentConfig.activePreset
        let sessionNonce = UUID().uuidString.lowercased()

        var startedSentinelPort: Int?
        if currentConfig.useLocalSentinelProxy {
            do {
                let boundPort = try await sentinelProxy.start(
                    upstreamHost: preset.proxyHost,
                    upstreamPort: preset.proxyPort,
                    blockIpv6Targets: currentConfig.blockOnIpv6Leak
                )
                startedSentinelPort = boundPort
            } catch {
                statusErrorBanner = "启动内置本地哨兵代理失败：\(error.localizedDescription)"
                return
            }
        }

        // 启动复核期间也可能触发紧急退出。
        activeSessionNonce = sessionNonce
        activeSentinelPort = startedSentinelPort
        watchdog.isControlledLaunchInProgress = true
        defer { watchdog.isControlledLaunchInProgress = false }

        do {
            let launchedCount = try await runtime.launch(currentConfig, startedSentinelPort, sessionNonce)

            // 再次确认启动过程中未发生外部熔断
            guard !phase.isLocked else {
                sentinelProxy.shutGateImmediately()
                _ = runtime.killDesktop(currentConfig.claudeAppPath, nil)
                terminateSessionChildren(sessionNonce)
                return
            }
            guard activeSessionNonce == sessionNonce else { return }
            if phase.isFrozen {
                // 复核成功，但尚未恢复运行。失败重试期间不写入新预设。
                launchAwaitingResume = sessionNonce
                return
            }
            recordSuccessfulLaunch(preset)

            let effHost = startedSentinelPort != nil ? "127.0.0.1" : preset.proxyHost
            let effPort = startedSentinelPort ?? preset.proxyPort
            let currentCliCount = currentConfig.guardClaudeCli
                ? runtime.cliCount(currentConfig.claudeAppPath)
                : 0

            enterGuardingState(
                preset: preset,
                config: currentConfig,
                effectiveHost: effHost,
                effectivePort: effPort,
                sentinelPort: startedSentinelPort,
                sessionNonce: sessionNonce,
                controlledPidCount: launchedCount,
                cliPidCount: currentCliCount
            )

            let modeDesc = startedSentinelPort.map { "哨兵 :\($0) → 上游 \(preset.socks5Endpoint)" } ?? "直连 \(preset.socks5Endpoint)"
            eventLogger.log(
                level: .launch,
                presetName: preset.name,
                reason: "安全启动 Claude Desktop 成功",
                detail: "\(modeDesc) | 出口 \(preset.expectedExitIp) | 进程数 \(launchedCount)"
            )
            refreshRecentLogs()
        } catch {
            sentinelProxy.shutGateImmediately()
            let msg = error.localizedDescription
            triggerEmergencyKillSwitch(
                reason: "启动后安全复核未通过",
                detail: msg
            )
        }
    }

    private func recordSuccessfulLaunch(_ preset: ProxyPreset) {
        settings.updateBoth { $0.lastLaunchedDesktopPresetId = preset.id }
        saveConfigSilently()
        if config.syncClaudeCliProxy {
            do {
                try runtime.syncCLI(preset)
            } catch {
                statusErrorBanner = "同步 CLI 代理锁失败：\(error.localizedDescription)"
            }
        }
    }

    /// 安全退出 Claude Desktop：
    /// 1. 退出期间保持内置哨兵代理畅通（防收尾请求直连）；
    /// 2. 先发标准优雅退出信号让 Electron 正常落盘会话与草稿；
    /// 3. 最多等待 3 秒，若有残留 Helper/主进程则先 0ms 断闸再 SIGKILL 彻底清零；
    /// 4. 清理本次会话派生的 Ring 2 子进程，最后复核确认 0 残留并回到正常待机态（不触发熔断锁定）。
    func requestSafeQuitClaude() {
        guard !isBusyStopping, !isBusyLaunching else { return }
        guard phase.isGuarding else { return }

        isBusyStopping = true
        statusErrorBanner = nil
        statusNoticeBanner = nil
        preFlightTask?.cancel()
        wakeRecoveryTask?.cancel()

        let currentConfig = config
        let preset = currentConfig.activePreset
        let sessionNonce = activeSessionNonce

        // 先停止高频巡检与 Clash 监听，避免正常退出触发「进程异常消失」误报；此时保留哨兵代理畅通
        watchdog.stopGuarding()
        clashWatcher.stop()

        let initialRing1Pids = ProcessManager.requestGracefulTerminationForClaude(
            claudeAppPath: currentConfig.claudeAppPath
        )
        let initialCliPids = currentConfig.guardClaudeCli
            ? ProcessManager.requestGracefulTerminationForClaudeCli(claudeAppPath: currentConfig.claudeAppPath)
            : []

        Task { [weak self] in
            guard let self else { return }
            defer { self.isBusyStopping = false }

            let quitReport = await self.waitAndCleanupForSafeQuit(
                claudeAppPath: currentConfig.claudeAppPath,
                initialRing1Pids: initialRing1Pids,
                initialCliPids: initialCliPids,
                guardCli: currentConfig.guardClaudeCli,
                sessionNonce: sessionNonce,
                auditDerivedChildren: currentConfig.auditDerivedChildProcesses
            )

            // 若退出期间用户主动触发了紧急熔断，保持熔断锁定态不覆盖
            guard !self.phase.isLocked else { return }

            self.stopAllActiveGuards()
            self.activateSavedConfig()
            self.phase = .checking

            let reason: String
            let detailParts: [String] = [
                "Desktop 初始 \(quitReport.initialRing1Pids.count)",
                quitReport.initialCliPids.isEmpty ? nil : "CLI 初始 \(quitReport.initialCliPids.count)",
                "优雅退出 \(quitReport.gracefullyExitedCount)",
                quitReport.forceKilledRing1Pids.isEmpty ? nil : "强清 Desktop 残留 \(quitReport.forceKilledRing1Pids.count)",
                quitReport.forceKilledCliPids.isEmpty ? nil : "强清 CLI 残留 \(quitReport.forceKilledCliPids.count)",
                quitReport.cleanedRing2Pids.isEmpty ? nil : "清理衍生子进程 \(quitReport.cleanedRing2Pids.count)",
                "剩余 \(quitReport.remainingRing1Pids.count + quitReport.remainingCliPids.count)"
            ].compactMap { $0 }

            let targetLabel = (!quitReport.initialRing1Pids.isEmpty && !quitReport.initialCliPids.isEmpty)
                ? "Claude Desktop 与 CLI"
                : (!quitReport.initialCliPids.isEmpty ? "Claude Code CLI" : "Claude Desktop")

            if quitReport.isCompletelyClean {
                if quitReport.forceKilledRing1Pids.isEmpty && quitReport.forceKilledCliPids.isEmpty && quitReport.cleanedRing2Pids.isEmpty {
                    reason = "安全退出 \(targetLabel) 完成（全部优雅退出，0 进程残留）"
                } else {
                    reason = "安全退出 \(targetLabel) 完成（已自动清零残留进程）"
                }
            } else {
                reason = "安全退出后仍检测到残留 Claude 进程"
            }

            self.eventLogger.log(
                level: quitReport.isCompletelyClean ? .info : .warning,
                presetName: preset.name,
                reason: reason,
                detail: detailParts.joined(separator: " | ")
            )
            self.refreshRecentLogs()

            await self.runPreFlightCheck(manualUnlock: false)

            if quitReport.isCompletelyClean {
                var summary = "已安全退出 \(targetLabel)，确认 0 进程残留"
                let forceCount = quitReport.forceKilledRing1Pids.count + quitReport.forceKilledCliPids.count
                if forceCount > 0 || !quitReport.cleanedRing2Pids.isEmpty {
                    var extras: [String] = []
                    if forceCount > 0 {
                        extras.append("自动清理 \(forceCount) 个残留进程")
                    }
                    if !quitReport.cleanedRing2Pids.isEmpty {
                        extras.append("清理 \(quitReport.cleanedRing2Pids.count) 个衍生子进程")
                    }
                    summary = "已安全退出 \(targetLabel)（\(extras.joined(separator: "，"))），确认 0 残留"
                }
                self.statusNoticeBanner = summary
            } else {
                let remPids = (quitReport.remainingRing1Pids + quitReport.remainingCliPids).map(String.init).joined(separator: ", ")
                self.statusErrorBanner = "仍有残留进程未能退出（PID: \(remPids)），请点击一键清理"
            }
        }
    }

    private func waitAndCleanupForSafeQuit(
        claudeAppPath: String,
        initialRing1Pids: [pid_t],
        initialCliPids: [pid_t],
        guardCli: Bool,
        sessionNonce: String?,
        auditDerivedChildren: Bool
    ) async -> SafeQuitReport {
        // 阶段 1：最多优雅等待 3.0 秒（每 150ms 核查一次 Desktop 与 CLI 进程）
        let deadline = Date().addingTimeInterval(3.0)
        var stubbornDesktop: [ClaudeProcessInfo] = []
        var stubbornCli: [ClaudeCliProcessInfo] = []
        while Date() < deadline {
            if phase.isLocked { break }
            let bundleSnapshot = ProcessManager.snapshotRunningBundleIds()
            let pair = await Task.detached(priority: .userInitiated) { () -> ([ClaudeProcessInfo], [ClaudeCliProcessInfo]) in
                let d = ProcessManager.findClaudeProcesses(claudeAppPath: claudeAppPath, bundleMap: bundleSnapshot)
                let c = guardCli ? ProcessManager.findClaudeCliProcesses(claudeAppPath: claudeAppPath) : []
                return (d, c)
            }.value
            stubbornDesktop = pair.0
            stubbornCli = pair.1
            if stubbornDesktop.isEmpty && stubbornCli.isEmpty {
                break
            }
            try? await Task.sleep(nanoseconds: 150_000_000)
        }

        // 阶段 2：若 3 秒后仍有顽固残留，先 0ms 物理断哨兵闸门，再强制清零所有残留进程
        var forceKilledRing1: [pid_t] = []
        var forceKilledCli: [pid_t] = []
        if (!stubbornDesktop.isEmpty || !stubbornCli.isEmpty) && !phase.isLocked {
            sentinelProxy.shutGateImmediately()
            let bundleSnapshot = ProcessManager.snapshotRunningBundleIds()
            let killPair = await Task.detached(priority: .userInitiated) { () -> ([pid_t], [pid_t]) in
                let d = stubbornDesktop.isEmpty ? [] : ProcessManager.killAllClaudeImmediately(claudeAppPath: claudeAppPath, bundleMap: bundleSnapshot)
                let c = stubbornCli.isEmpty ? [] : ProcessManager.killAllClaudeCliImmediately(claudeAppPath: claudeAppPath)
                return (d, c)
            }.value
            forceKilledRing1 = killPair.0
            forceKilledCli = killPair.1
        }

        // 阶段 3：清理带有本次 CLAUDEGUARD_SESSION 印记的 Ring 2 衍生子进程（如 MCP / Node）
        let cleanedRing2: [pid_t]
        if auditDerivedChildren, let nonce = sessionNonce, !nonce.isEmpty {
            cleanedRing2 = await Task.detached(priority: .userInitiated) {
                ProcessManager.cleanupDerivedSessionChildren(sessionNonce: nonce, graceMs: 500)
            }.value
        } else {
            cleanedRing2 = []
        }

        // 阶段 4：最终复核确认 0 残留
        let finalBundle = ProcessManager.snapshotRunningBundleIds()
        let finalPair = await Task.detached(priority: .userInitiated) { () -> ([ClaudeProcessInfo], [ClaudeCliProcessInfo]) in
            let d = ProcessManager.findClaudeProcesses(claudeAppPath: claudeAppPath, bundleMap: finalBundle)
            let c = guardCli ? ProcessManager.findClaudeCliProcesses(claudeAppPath: claudeAppPath) : []
            return (d, c)
        }.value

        let forceSet = Set(forceKilledRing1 + forceKilledCli)
        let remSet = Set(finalPair.0.map(\.pid) + finalPair.1.map(\.pid))
        let gracefullyExited = (initialRing1Pids + initialCliPids).filter { !forceSet.contains($0) && !remSet.contains($0) }.count

        return SafeQuitReport(
            initialRing1Pids: initialRing1Pids,
            initialCliPids: initialCliPids,
            gracefullyExitedCount: gracefullyExited,
            forceKilledRing1Pids: forceKilledRing1,
            forceKilledCliPids: forceKilledCli,
            cleanedRing2Pids: cleanedRing2,
            remainingRing1Pids: finalPair.0.map(\.pid).sorted(),
            remainingCliPids: finalPair.1.map(\.pid).sorted()
        )
    }

    func dismissNoticeBanner() {
        statusNoticeBanner = nil
    }

    @discardableResult
    private func terminateSessionChildren(_ nonce: String?) -> [pid_t] {
        guard config.auditDerivedChildProcesses || !frozenChildren.isEmpty else { return [] }
        let killed = SessionChild.terminate(session: nonce, frozen: frozenChildren)
        frozenChildren.removeAll()
        return killed
    }

    func triggerEmergencyKillSwitch(reason: String, detail: String) {
        statusNoticeBanner = nil
        preFlightTask?.cancel()
        wakeRecoveryTask?.cancel()

        let nonce = activeSessionNonce
        // 0ms 物理断闸优先于进程信号：先向所有活跃连接发 TCP RST
        stopAllActiveGuards()
        watchdog.isKillSwitchLocked = true

        let appPath = config.claudeAppPath
        let presetName = config.activePreset.name
        let bundleSnapshot = runtime.monitorSystem ? ProcessManager.snapshotRunningBundleIds() : [:]

        // 重新枚举 Desktop，避免按休眠前缓存的裸 PID 终止已复用的进程。
        frozenPids = []
        let killedDesktop = runtime.killDesktop(appPath, bundleSnapshot)
        let killedCli = config.guardClaudeCli ? runtime.killCLI(appPath) : []
        let killedChildren = terminateSessionChildren(nonce)
        var pidParts: [String] = []
        if !killedChildren.isEmpty {
            pidParts.append("派生 PID: \(killedChildren.map(String.init).joined(separator: ", "))")
        }
        if !killedDesktop.isEmpty {
            pidParts.append("Desktop PID: \(killedDesktop.map(String.init).joined(separator: ", "))")
        }
        if !killedCli.isEmpty {
            pidParts.append("CLI PID: \(killedCli.map(String.init).joined(separator: ", "))")
        }
        let pidSummary = pidParts.isEmpty ? "无存活进程" : "已强杀 \(pidParts.joined(separator: " & "))"
        let fullDetail = detail.isEmpty ? pidSummary : "\(detail) | \(pidSummary)"

        activateSavedConfig()
        // P0 修复：同步重置旧体检报告，杜绝旧 canPassGate 残留绕过熔断锁
        report = PreFlightReport.initial(presetId: config.activePreset.id)
        // 锁定期间再次拦截仍执行原清理，保留首次熔断的诊断和时间。
        if !phase.isLocked {
            phase = .killSwitchLocked(reason: reason, detail: fullDetail, triggeredAt: Date())
        }
        statusErrorBanner = "\(reason)：\(fullDetail)"

        eventLogger.log(
            level: .killSwitch,
            presetName: presetName,
            reason: reason,
            detail: fullDetail
        )
        if runtime.monitorSystem { eventLogger.triggerKillSwitchAlert(reason: reason, detail: detail) }
        refreshRecentLogs()
    }

    // MARK: - 休眠冻结 / 强杀与唤醒恢复保护

    private func handleSystemWillSleep() {
        wakeRecoveryTask?.cancel()
        if phase.isFrozen { preFlightTask?.cancel() }
        let currentConfig = config
        let wasGuarding = phase.isGuarding
        let bundleSnapshot = runtime.monitorSystem ? ProcessManager.snapshotRunningBundleIds() : [:]

        if currentConfig.killDesktopOnSleep {
            let nonce = activeSessionNonce
            // 先 0ms 断哨兵闸门，再直接 SIGKILL 切断（零 300ms 临终发包窗口）
            stopAllActiveGuards()
            let killed = runtime.killDesktop(currentConfig.claudeAppPath, bundleSnapshot)
            terminateSessionChildren(nonce)
            frozenPids = []
            // CLI 可能继续运行，等唤醒确认旧会话已结束再切换配置。
            if !killed.isEmpty || wasGuarding {
                eventLogger.log(
                    level: .sleepGuard,
                    presetName: currentConfig.activePreset.name,
                    reason: "系统即将休眠，已 0ms 断闸并切断 Claude Desktop",
                    detail: killed.isEmpty ? "无残留进程" : "终止 PID: \(killed.map(String.init).joined(separator: ", "))"
                )
                refreshRecentLogs()
            }
        } else if !phase.isFrozen && currentConfig.freezeDesktopOnSleep && (wasGuarding || runtime.hasDesktop(currentConfig.claudeAppPath)) {
            // TRIZ 破局：休眠保活冻结闸门（挂起哨兵代理 + 内核级 SIGSTOP 冻结进程，保留窗口草稿且唤醒瞬间零发包）
            sentinelProxy.setHoldMode(true)
            watchdog.stopGuarding()
            clashWatcher.stop()
            let frozen = runtime.freeze(currentConfig.claudeAppPath, bundleSnapshot)
            if !frozen.isEmpty {
                frozenPids = frozen
                if currentConfig.auditDerivedChildProcesses {
                    frozenChildren = SessionChild.freeze(session: activeSessionNonce, excluding: Set(frozen))
                }
                phase = .frozenOnWake(
                    presetId: currentConfig.activePreset.id,
                    frozenPids: frozenSessionPids,
                    reason: "系统休眠前已安全冻结（SIGSTOP），唤醒体检通过后将自动解冻"
                )
                eventLogger.log(
                    level: .sleepGuard,
                    presetName: currentConfig.activePreset.name,
                    reason: "系统即将休眠，已 SIGSTOP 冻结 Claude Desktop 保活防泄露",
                    detail: "派生进程 \(frozenChildren.count) 个，冻结 Desktop PID: \(frozen.map(String.init).joined(separator: ", "))"
                )
                refreshRecentLogs()
            }
        }

        if currentConfig.guardClaudeCli && currentConfig.killCliOnSleep {
            let cliKilled = runtime.killCLI(currentConfig.claudeAppPath)
            if !cliKilled.isEmpty {
                eventLogger.log(
                    level: .sleepGuard,
                    presetName: currentConfig.activePreset.name,
                    reason: "系统即将休眠，已切断 Claude Code CLI 进程",
                    detail: "CLI PID: \(cliKilled.map(String.init).joined(separator: ", "))"
                )
                refreshRecentLogs()
            }
        }

        if currentConfig.killDonutOnSleep {
            let donutKilled = ProcessManager.terminateDonutOnSleep(graceMs: 300)
            if !donutKilled.isEmpty {
                eventLogger.log(
                    level: .sleepGuard,
                    presetName: nil,
                    reason: "系统即将休眠，已关闭 Donut Browser",
                    detail: "PID: \(donutKilled.map(String.init).joined(separator: ", "))"
                )
                refreshRecentLogs()
            }
        }
    }

    private func handleSystemDidWake() {
        guard !phase.isLocked else { return }
        preFlightTask?.cancel()
        wakeRecoveryTask?.cancel()

        let hadFrozen = !frozenPids.isEmpty
        if !hadFrozen {
            // 若用户既关了休眠强杀又关了休眠冻结，唤醒前先挂起哨兵，防止 3 秒等待期间直连
            sentinelProxy.setHoldMode(true)
            watchdog.stopGuarding()
            clashWatcher.stop()
            phase = .wakingUp
        }
        report = PreFlightReport.checking(presetId: config.activePreset.id)

        let waitForNetwork = runtime.waitForNetwork
        wakeRecoveryTask = Task { [weak self] in
            // 唤醒后等待 3 秒让 Wi-Fi 与 Clash Verge 恢复（期间若已冻结则零发包）
            await waitForNetwork()
            guard !Task.isCancelled, let self else { return }
            guard !self.phase.isLocked else { return }

            // 合盖可能结束旧会话。必须在体检取配置快照前提交。
            var syncFailed = false
            if self.phase == .wakingUp, self.hasPendingConfig, !self.isBusyLaunching,
               !self.isBusyStopping, !self.hasRunningSession {
                self.stopAllActiveGuards()
                syncFailed = !self.activateSavedConfig()
            }
            await self.runPreFlightCheck(manualUnlock: false, preserveErrorBanner: syncFailed, fromWakeRecovery: true)
            guard !Task.isCancelled, !self.phase.isLocked else { return }

            if !self.frozenPids.isEmpty {
                if self.report.canPassGate {
                    self.resumeFrozenClaudeAndGuard()
                } else {
                    self.phase = .frozenOnWake(
                        presetId: self.config.activePreset.id,
                        frozenPids: self.frozenSessionPids,
                        reason: "唤醒复检未通过（\(self.report.firstFailureSummary ?? "代理未就绪")），进程仍保持安全冻结"
                    )
                }
            } else if self.report.canPassGate {
                self.sentinelProxy.setHoldMode(false)
                self.eventLogger.sendNotification(
                    title: "✅ ClaudeGuard 唤醒复检通过",
                    body: "代理通道 \(self.config.activePreset.name) 已恢复安全绿灯",
                    playSound: false
                )
            }
        }
    }

    func retryUnfreezeFrozenClaude() {
        guard !frozenPids.isEmpty, phase.isFrozen else { return }
        wakeRecoveryTask?.cancel()
        wakeRecoveryTask = Task {
            await runPreFlightCheck(manualUnlock: false, fromWakeRecovery: true)
            guard !Task.isCancelled, phase.isFrozen, !frozenPids.isEmpty else { return }
            if report.canPassGate {
                resumeFrozenClaudeAndGuard()
            } else {
                phase = .frozenOnWake(
                    presetId: config.activePreset.id,
                    frozenPids: frozenSessionPids,
                    reason: "复检仍未通过（\(report.firstFailureSummary ?? "代理异常")），继续保持冻结"
                )
            }
        }
    }

    private func resumeFrozenClaudeAndGuard() {
        let pidsToResume = frozenPids
        let currentConfig = config
        let preset = currentConfig.activePreset

        let resumed = runtime.resume(pidsToResume, currentConfig.claudeAppPath)
        frozenPids = []

        if resumed.isEmpty {
            terminateSessionChildren(activeSessionNonce)
            stopAllActiveGuards()
            activateSavedConfig()
            phase = .checking
            Task { await runPreFlightCheck(manualUnlock: false) }
            return
        }

        if let nonce = launchAwaitingResume, nonce == activeSessionNonce {
            launchAwaitingResume = nil
            recordSuccessfulLaunch(preset)
        }
        let effHost = activeSentinelPort != nil ? "127.0.0.1" : preset.proxyHost
        let effPort = activeSentinelPort ?? preset.proxyPort
        enterGuardingState(
            preset: preset,
            config: currentConfig,
            effectiveHost: effHost,
            effectivePort: effPort,
            sentinelPort: activeSentinelPort,
            sessionNonce: activeSessionNonce,
            controlledPidCount: resumed.count
        )
        sentinelProxy.setHoldMode(false)
        let resumedChildren = frozenChildren.filter { $0.resume() }
        frozenChildren.removeAll()
        eventLogger.log(
            level: .sleepGuard,
            presetName: preset.name,
            reason: "唤醒复检通过，已 SIGCONT 解冻恢复守护",
            detail: "派生进程 \(resumedChildren.count) 个，恢复 Desktop PID: \(resumed.map(String.init).joined(separator: ", "))"
        )
        eventLogger.sendNotification(
            title: "✅ ClaudeGuard 已自动解冻恢复守护",
            body: "代理通道 \(preset.name) 验证安全，Claude Desktop 已无缝恢复",
            playSound: false
        )
        refreshRecentLogs()
    }

    func cleanupBeforeTermination(killRunningClaude: Bool) {
        preFlightTask?.cancel()
        wakeRecoveryTask?.cancel()
        let nonce = activeSessionNonce
        stopAllActiveGuards()

        if killRunningClaude {
            let killedDesktop = runtime.killDesktop(config.claudeAppPath, nil)
            let killedCli = config.guardClaudeCli ? runtime.killCLI(config.claudeAppPath) : []
            frozenPids = []
            let allKilled = killedDesktop + killedCli + terminateSessionChildren(nonce)
            eventLogger.log(
                level: .killSwitch,
                presetName: config.activePreset.name,
                reason: "用户选择「立即熔断并退出」",
                detail: allKilled.isEmpty ? "无存活进程" : "已强杀 PID: \(allKilled.map(String.init).joined(separator: ", "))"
            )
        } else if !frozenPids.isEmpty {
            // 退出守护但不强杀时必须解冻 SIGSTOP 进程，避免留下永久假死僵尸窗口
            _ = runtime.resume(frozenPids, config.claudeAppPath)
            for child in frozenChildren { child.resume() }
            frozenChildren.removeAll()
            frozenPids = []
        }

        // 强制退出后框架还会再次回调。仅消费一次，退出期间不重启监听器。
        if hasPendingConfig && !hasRunningSession {
            activateSavedConfig(terminating: true)
        }
    }

    private var hasRunningSession: Bool {
        runtime.hasDesktop(config.claudeAppPath)
            || (config.guardClaudeCli && runtime.cliCount(config.claudeAppPath) > 0)
    }

    // MARK: - 配置与开关

    func updateToggle(
        killDesktopOnSleep: Bool? = nil,
        killDonutOnSleep: Bool? = nil,
        guardRogueLaunch: Bool? = nil,
        freezeDesktopOnSleep: Bool? = nil,
        guardClaudeCli: Bool? = nil
    ) {
        settings.updateBoth { config in
            if let v = killDesktopOnSleep { config.killDesktopOnSleep = v }
            if let v = killDonutOnSleep { config.killDonutOnSleep = v }
            if let v = guardRogueLaunch { config.guardRogueLaunch = v }
            if let v = freezeDesktopOnSleep { config.freezeDesktopOnSleep = v }
            if let v = guardClaudeCli { config.guardClaudeCli = v }
        }
        saveConfigSilently()
        if guardClaudeCli != nil && !phase.isGuarding && !phase.isLocked && !phase.isFrozen {
            Task { await runPreFlightCheck(manualUnlock: false) }
        }
    }

    func setLoginItem(_ enabled: Bool) {
        do {
            try LoginItemService.setEnabled(enabled)
            loginItemEnabled = LoginItemService.isEnabled
        } catch {
            loginItemEnabled = LoginItemService.isEnabled
            statusErrorBanner = "设置开机自启失败（建议将 ClaudeGuard.app 放入 /Applications）：\(error.localizedDescription)"
        }
    }

    @discardableResult
    private func activateSavedConfig(terminating: Bool = false) -> Bool {
        let shouldSync = settings.shouldSyncPending
        guard settings.activatePending() else { return true }
        if runtime.monitorSystem && !terminating { watchdog.updateConfigSnapshot(config) }
        let preset = config.activePreset
        if statusNoticeBanner == pendingMessage { statusNoticeBanner = nil }
        if shouldSync && config.syncClaudeCliProxy && !config.requiresCrossRegionConfirmation(for: preset.id) {
            do {
                try runtime.syncCLI(preset)
            } catch {
                statusErrorBanner = "同步 CLI 代理锁失败：\(error.localizedDescription)"
                eventLogger.log(level: .warning, presetName: preset.name, reason: "同步 CLI 代理锁失败", detail: error.localizedDescription)
                return false
            }
        }
        return true
    }

    private func acceptSavedConfig(_ updated: AppConfig, syncOnActivation: Bool) {
        settings.stage(updated, syncOnActivation: syncOnActivation)
        hasCorruptConfigOnDisk = false
        if phase.isGuarding || phase.isFrozen {
            statusNoticeBanner = pendingMessage
            return
        }
        let syncFailed = !activateSavedConfig()
        if phase.isLocked {
            report = .initial(presetId: config.activePreset.id)
            Task { await refreshAllPorts() }
        } else {
            Task { await runPreFlightCheck(manualUnlock: false, preserveErrorBanner: syncFailed) }
        }
    }

    func applyUpdatedConfig(_ newConfig: AppConfig) -> Bool {
        guard canEditConfig else { return false }
        var updated = newConfig.sanitized()
        updated.lastLaunchedDesktopPresetId = config.lastLaunchedDesktopPresetId
        do {
            try configStore.save(updated)
        } catch {
            statusErrorBanner = "保存配置文件失败：\(error.localizedDescription)"
            return false
        }
        acceptSavedConfig(updated, syncOnActivation: true)
        return true
    }

    func reloadConfigFromDisk() -> Bool {
        guard canEditConfig else { return false }
        let result = configStore.loadWithDiagnostics()
        if let error = result.errorMessage {
            hasCorruptConfigOnDisk = true
            statusErrorBanner = error
            return false
        }
        acceptSavedConfig(result.config, syncOnActivation: false)
        return true
    }

    func refreshRecentLogs() {
        recentLogsText = eventLogger.readRecentLogs()
    }

    func clearLogs() {
        eventLogger.clearLogs()
        refreshRecentLogs()
    }

    private func saveConfigSilently() {
        // 磁盘上原配置损坏时，防止点一个快捷开关直接覆盖原 config.json
        if hasCorruptConfigOnDisk {
            if runtime.monitorSystem { watchdog.updateConfigSnapshot(config) }
            return
        }
        do {
            try configStore.save(savedConfig)
            if runtime.monitorSystem { watchdog.updateConfigSnapshot(config) }
        } catch {
            statusErrorBanner = "保存配置文件失败：\(error.localizedDescription)"
        }
    }
}
