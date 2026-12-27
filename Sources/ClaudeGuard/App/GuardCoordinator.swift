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
        resolvedWatchdog.installSystemListeners(initialConfig: loadResult.config, sentinel: self.sentinelProxy)
        eventLogger.requestNotificationPermissionIfPossible()
    }

    func bootstrap() {
        Task {
            await refreshAllPorts()
            await evaluateInitialState()
        }
    }

    private func evaluateInitialState() async {
        await runPreFlightCheck(manualUnlock: false)
    }

    private func enterGuardingState(
        preset: ProxyPreset,
        config: AppConfig,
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
        self.watchdog.startGuarding(config: config, process: SafeLauncher.desktop)
        guard phase.isGuarding else { return }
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

    private func bindCallbacks() {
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
                reason: "受控 Claude 进程（Desktop）已全部退出，关闭哨兵代理并停止高频巡检"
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

        watchdog.onSecurityWarning = { [weak self] title, detail in
            guard let self else { return }
            self.statusErrorBanner = EventLogger.redact("\(title)：\(detail)")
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

        sentinelProxy.onSecurityEvent = { [weak self, weak sentinelProxy] event in
            if case .upstreamAnomaly = event { sentinelProxy?.hold() }
            Task { @MainActor [weak self] in
                guard let self, self.phase.isGuarding else { return }
                switch event {
                case .blockedIpv6Target:
                    self.eventLogger.log(
                        level: .sentinel,
                        presetName: self.config.activePreset.name,
                        reason: "哨兵代理拦截 IPv6 目标连接"
                    )
                    self.refreshRecentLogs()
                case .rawIpv4TargetDetected:
                    self.eventLogger.log(
                        level: .sentinel,
                        presetName: self.config.activePreset.name,
                        reason: "哨兵代理观测到裸 IPv4 直指目标（可能存在本地 DNS 解析）"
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

        clashWatcher.onTopologyChanged = { [weak self, weak sentinelProxy] changes in
            sentinelProxy?.hold()
            Task { @MainActor [weak self] in
                guard let self, self.phase.isGuarding else { return }
                let summary = "变更组数 \(changes.count)"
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
        if phase.isGuarding {
            watchdog.triggerUrgentUpstreamVerify(reason: "用户请求复核")
            return
        }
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

        guard !hasCorruptConfigOnDisk, !phase.isGuarding, !phase.isLocked else {
            statusErrorBanner = "配置损坏或会话仍在运行，拒绝启动"
            return
        }
        let currentConfig = config
        let preset = currentConfig.activePreset
        let sessionNonce = UUID().uuidString.lowercased()
        let startedSentinelPort: Int
        do {
            startedSentinelPort = try await sentinelProxy.start(upstreamHost: preset.proxyHost, upstreamPort: preset.proxyPort)
        } catch {
            statusErrorBanner = "无法启动本地哨兵，已阻止启动"
            return
        }
        let revision = sentinelProxy.verificationID
        await runPreFlightCheck(manualUnlock: false)
        guard !Task.isCancelled, phase.canLaunch, config == currentConfig,
              config.activePreset.id == expectedPresetId, report.presetId == expectedPresetId,
              report.canPassGate, !report.hasAliveControlledClaude, sentinelProxy.authorize(after: revision) else {
            sentinelProxy.shutGateImmediately()
            statusErrorBanner = report.firstFailureSummary ?? "启动前复检未通过或网络状态已变更"
            return
        }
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
            guard activeSessionNonce == sessionNonce else {
                _ = runtime.killDesktop(currentConfig.claudeAppPath, nil)
                terminateSessionChildren(sessionNonce)
                return
            }
            if phase.isFrozen {
                // 复核成功，但尚未恢复运行。失败重试期间不写入新预设。
                launchAwaitingResume = sessionNonce
                return
            }
            guard sentinelProxy.isAuthorized else {
                triggerEmergencyKillSwitch(reason: "启动期间网络状态变化", detail: "需要重新验证")
                return
            }
            recordSuccessfulLaunch(preset)

            enterGuardingState(
                preset: preset, config: currentConfig,
                sentinelPort: startedSentinelPort, sessionNonce: sessionNonce, controlledPidCount: launchedCount
            )
            let modeDesc = "哨兵 :\(startedSentinelPort)"
            eventLogger.log(
                level: .launch,
                presetName: preset.name,
                reason: "安全启动 Claude Desktop 成功",
                detail: "\(modeDesc) | 进程数 \(launchedCount)"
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
    }

    func requestSafeQuitClaude() {
        guard !isBusyStopping, !isBusyLaunching, phase.isGuarding || phase.isFrozen else { return }
        isBusyStopping = true
        preFlightTask?.cancel()
        wakeRecoveryTask?.cancel()
        let session = activeSessionNonce
        stopAllActiveGuards()
        _ = runtime.killDesktop(config.claudeAppPath, nil)
        terminateSessionChildren(session)
        frozenPids.removeAll()
        activateSavedConfig()
        phase = .checking
        Task {
            defer { isBusyStopping = false }
            for _ in 0..<20 where runtime.hasDesktop(config.claudeAppPath) {
                try? await Task.sleep(nanoseconds: 100_000_000)
            }
            guard !phase.isLocked else { return }
            await runPreFlightCheck(manualUnlock: false)
            if runtime.hasDesktop(config.claudeAppPath) {
                statusErrorBanner = "转发已停止，桌面程序尚未退出，请保存工作后退出。"
            }
        }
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
        let reason = EventLogger.redact(reason)
        let detail = EventLogger.redact(detail)
        statusNoticeBanner = nil
        preFlightTask?.cancel()
        wakeRecoveryTask?.cancel()

        let nonce = activeSessionNonce
        stopAllActiveGuards()
        watchdog.isKillSwitchLocked = true

        let appPath = config.claudeAppPath
        let presetName = config.activePreset.name
        let bundleSnapshot = runtime.monitorSystem ? ProcessManager.snapshotRunningBundleIds() : [:]

        // 重新枚举 Desktop，避免按休眠前缓存的裸 PID 终止已复用的进程。
        frozenPids = []
        let killedDesktop = runtime.killDesktop(appPath, bundleSnapshot)

        let killedChildren = terminateSessionChildren(nonce)
        var pidParts: [String] = []
        if !killedChildren.isEmpty {
            pidParts.append("派生 PID: \(killedChildren.map(String.init).joined(separator: ", "))")
        }
        if !killedDesktop.isEmpty {
            pidParts.append("Desktop PID: \(killedDesktop.map(String.init).joined(separator: ", "))")
        }
        let pidSummary = pidParts.isEmpty ? "转发已停止" : "已请求退出 \(pidParts.joined(separator: " & "))"
        let fullDetail = detail.isEmpty ? pidSummary : "\(detail) | \(pidSummary)"

        activateSavedConfig()
        // P0 修复：同步重置旧体检报告，杜绝旧 canPassGate 残留绕过熔断锁
        report = PreFlightReport.initial(presetId: config.activePreset.id)
        phase = .killSwitchLocked(reason: reason, detail: fullDetail, triggeredAt: Date())
        statusErrorBanner = "\(reason)：\(fullDetail)"

        eventLogger.log(
            level: .killSwitch,
            presetName: presetName,
            reason: reason,
            detail: fullDetail
        )
        eventLogger.triggerKillSwitchAlert(reason: reason, detail: detail)
        refreshRecentLogs()
    }


    private func handleSystemWillSleep() {
        sentinelProxy.hold()
        preFlightTask?.cancel()
        wakeRecoveryTask?.cancel()
        if phase.isFrozen { return }
        let currentConfig = config
        let wasGuarding = phase.isGuarding
        let bundleSnapshot = runtime.monitorSystem ? ProcessManager.snapshotRunningBundleIds() : [:]

        if currentConfig.killDesktopOnSleep {
            let nonce = activeSessionNonce
            stopAllActiveGuards()
            let killed = runtime.killDesktop(currentConfig.claudeAppPath, bundleSnapshot)
            terminateSessionChildren(nonce)
            frozenPids = []
            if !killed.isEmpty || wasGuarding {
                eventLogger.log(
                    level: .sleepGuard,
                    presetName: currentConfig.activePreset.name,
                    reason: "系统即将休眠，已停止转发，并请求本次桌面会话退出",
                    detail: killed.isEmpty ? "无残留进程" : "终止 PID: \(killed.map(String.init).joined(separator: ", "))"
                )
                refreshRecentLogs()
            }
        } else if activeSessionNonce != nil && currentConfig.freezeDesktopOnSleep && (wasGuarding || runtime.hasDesktop(currentConfig.claudeAppPath)) {
            sentinelProxy.hold()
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
            } else {
                triggerEmergencyKillSwitch(reason: "无法冻结桌面进程", detail: "已停止转发")
            }
        }

    }

    private func handleSystemDidWake() {
        guard !phase.isLocked else { return }
        preFlightTask?.cancel()
        wakeRecoveryTask?.cancel()

        let hadFrozen = !frozenPids.isEmpty
        if !hadFrozen {
            sentinelProxy.hold()
            watchdog.stopGuarding()
            clashWatcher.stop()
            phase = .wakingUp
        }
        report = PreFlightReport.checking(presetId: config.activePreset.id)

        let waitForNetwork = runtime.waitForNetwork
        wakeRecoveryTask = Task { [weak self] in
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
            let revision = self.sentinelProxy.verificationID
            await self.runPreFlightCheck(manualUnlock: false, preserveErrorBanner: syncFailed, fromWakeRecovery: true)
            guard !Task.isCancelled, !self.phase.isLocked else { return }

            if !self.frozenPids.isEmpty {
                if self.report.canPassGate, self.sentinelProxy.authorize(after: revision) {
                    self.resumeFrozenClaudeAndGuard()
                } else {
                    self.phase = .frozenOnWake(
                        presetId: self.config.activePreset.id,
                        frozenPids: self.frozenSessionPids,
                        reason: "唤醒复检未通过（\(self.report.firstFailureSummary ?? "代理未就绪")），进程仍保持安全冻结"
                    )
                }
            }
        }
    }

    func retryUnfreezeFrozenClaude() {
        guard !frozenPids.isEmpty, phase.isFrozen else { return }
        wakeRecoveryTask?.cancel()
        wakeRecoveryTask = Task {
            let revision = sentinelProxy.verificationID
            await runPreFlightCheck(manualUnlock: false, fromWakeRecovery: true)
            guard !Task.isCancelled, phase.isFrozen, !frozenPids.isEmpty else { return }
            if report.canPassGate, sentinelProxy.authorize(after: revision) {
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
        guard let port = activeSentinelPort else {
            triggerEmergencyKillSwitch(reason: "丢失受管端口", detail: "已停止唤醒恢复")
            return
        }
        enterGuardingState(
            preset: preset,
            config: currentConfig,
            sentinelPort: port,
            sessionNonce: activeSessionNonce,
            controlledPidCount: resumed.count
        )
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
            body: "代理通道 \(preset.name) 复验通过，已恢复桌面会话",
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

            frozenPids = []
            let allKilled = killedDesktop + terminateSessionChildren(nonce)
            eventLogger.log(
                level: .killSwitch,
                presetName: config.activePreset.name,
                reason: "用户选择「立即熔断并退出」",
                detail: allKilled.isEmpty ? "无存活进程" : "已请求退出 PID: \(allKilled.map(String.init).joined(separator: ", "))"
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
    }

    // MARK: - 配置与开关

    func updateToggle(killDesktopOnSleep: Bool? = nil, guardRogueLaunch: Bool? = nil) {
        settings.updateBoth { config in
            if let enabled = killDesktopOnSleep {
                config.killDesktopOnSleep = enabled
                config.freezeDesktopOnSleep = !enabled
            }
            if let enabled = guardRogueLaunch { config.guardRogueLaunch = enabled }
        }
        saveConfigSilently()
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
        guard settings.activatePending() else { return true }
        if runtime.monitorSystem && !terminating { watchdog.updateConfigSnapshot(config) }
        if statusNoticeBanner == pendingMessage { statusNoticeBanner = nil }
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
        do { try LocalEndpoints.validate(newConfig) } catch {
            statusErrorBanner = error.localizedDescription
            return false
        }
        var updated = newConfig.sanitized()
        if updated.clashControllerUrl != savedConfig.clashControllerUrl &&
            updated.clashControllerSecret == savedConfig.clashControllerSecret {
            updated.clashControllerSecret = ""
        }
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
