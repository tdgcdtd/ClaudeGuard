import Foundation
import AppKit

@MainActor
final class GuardCoordinator: ObservableObject {
    @Published var config: AppConfig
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

    let configStore: ConfigStore
    let eventLogger: EventLogger
    let watchdog: WatchdogService
    let sentinelProxy: LocalSentinelProxy
    let clashWatcher: ClashControllerWatcher

    private var preFlightTask: Task<Void, Never>?
    private var wakeRecoveryTask: Task<Void, Never>?
    private var activeSentinelPort: Int?
    private var activeSessionNonce: String?
    private var frozenPids: [pid_t] = []
    private var hasCorruptConfigOnDisk: Bool = false

    init(
        configStore: ConfigStore = ConfigStore(),
        eventLogger: EventLogger = EventLogger(),
        watchdog: WatchdogService? = nil,
        sentinelProxy: LocalSentinelProxy? = nil,
        clashWatcher: ClashControllerWatcher? = nil
    ) {
        self.configStore = configStore
        self.eventLogger = eventLogger
        let resolvedWatchdog = watchdog ?? WatchdogService()
        self.watchdog = resolvedWatchdog
        self.sentinelProxy = sentinelProxy ?? LocalSentinelProxy()
        self.clashWatcher = clashWatcher ?? ClashControllerWatcher()

        let loadResult = configStore.loadWithDiagnostics()
        self.config = loadResult.config
        if let loadErr = loadResult.errorMessage {
            self.hasCorruptConfigOnDisk = true
            self.statusErrorBanner = loadErr
        }
        self.report = PreFlightReport.initial(presetId: loadResult.config.activePreset.id)
        self.loginItemEnabled = LoginItemService.isEnabled
        self.recentLogsText = eventLogger.readRecentLogs()

        bindCallbacks()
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
        let running = await Task.detached(priority: .utility) {
            ProcessManager.findClaudeProcesses(claudeAppPath: currentConfig.claudeAppPath, bundleMap: bundleSnapshot)
        }.value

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

        if allMainsValid {
            let allowedPorts = Set([activePreset.proxyPort] + currentConfig.allowedLocalIpcPorts)
            let socketCheck = await Task.detached(priority: .utility) {
                SocketAuditor.auditProcessesWithStatus(pids: running.map(\.pid), allowedLoopbackPorts: allowedPorts)
            }.value
            if let leak = socketCheck.leaks.first {
                triggerEmergencyKillSwitch(
                    reason: "接管启动时发现直连外网 Socket",
                    detail: "PID \(leak.pid) \(leak.proto) -> \(leak.remoteDisplay)"
                )
                return
            }

            let checkReport = await PreFlightChecker.runFullCheck(
                preset: activePreset,
                config: currentConfig,
                activeSentinelPort: nil,
                bundleMap: bundleSnapshot
            )
            self.report = checkReport
            if checkReport.canPassGate {
                enterGuardingState(
                    preset: activePreset,
                    config: currentConfig,
                    effectiveHost: activePreset.proxyHost,
                    effectivePort: activePreset.proxyPort,
                    sentinelPort: nil,
                    sessionNonce: nil,
                    controlledPidCount: running.count
                )
                self.eventLogger.log(
                    level: .info,
                    presetName: activePreset.name,
                    reason: "接管运行中的受控 Claude Desktop 进程",
                    detail: "主进程数 \(mainProcs.count)，总进程 \(running.count)"
                )
            } else {
                triggerEmergencyKillSwitch(
                    reason: "启动接管时发现代理环境异常",
                    detail: checkReport.firstFailureSummary ?? "环境体检未通过"
                )
            }
            return
        }

        await runPreFlightCheck(manualUnlock: false, preserveErrorBanner: hasCorruptConfigOnDisk)
    }

    private func enterGuardingState(
        preset: ProxyPreset,
        config: AppConfig,
        effectiveHost: String,
        effectivePort: Int,
        sentinelPort: Int?,
        sessionNonce: String?,
        controlledPidCount: Int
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
            ring2ChildCount: 0,
            sentinelPort: sentinelPort,
            lastIpVerifiedAt: now
        )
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
    }

    private func bindCallbacks() {
        watchdog.onTriggerKillSwitch = { [weak self] reason, detail in
            self?.triggerEmergencyKillSwitch(reason: reason, detail: detail)
        }

        watchdog.onProcessExitedNormally = { [weak self] in
            guard let self else { return }
            guard !self.phase.isLocked && !self.phase.isFrozen else { return }
            self.stopAllActiveGuards()
            self.eventLogger.log(
                level: .info,
                presetName: self.config.activePreset.name,
                reason: "Claude Desktop 已正常退出，关闭哨兵代理并停止高频巡检"
            )
            Task {
                await self.runPreFlightCheck(manualUnlock: false)
            }
        }

        watchdog.onProcessCountUpdated = { [weak self] ring1Count, ring2Count in
            guard let self else { return }
            if case .guarding(let startedAt, let presetId, _, _, let sentinelPort, let lastVerified) = self.phase {
                self.phase = .guarding(
                    startedAt: startedAt,
                    presetId: presetId,
                    controlledPidCount: ring1Count,
                    ring2ChildCount: ring2Count,
                    sentinelPort: sentinelPort,
                    lastIpVerifiedAt: lastVerified
                )
            }
        }

        watchdog.onIpVerifiedUpdated = { [weak self] verifiedDate in
            guard let self else { return }
            if case .guarding(let startedAt, let presetId, let pidCount, let childCount, let sentinelPort, _) = self.phase {
                self.phase = .guarding(
                    startedAt: startedAt,
                    presetId: presetId,
                    controlledPidCount: pidCount,
                    ring2ChildCount: childCount,
                    sentinelPort: sentinelPort,
                    lastIpVerifiedAt: verifiedDate
                )
            }
        }

        watchdog.onDerivedChildLeakHandled = { [weak self] child, leak in
            guard let self else { return }
            let procName = URL(fileURLWithPath: child.executablePath).lastPathComponent
            let msg = "已精准强杀直连子进程 PID \(child.pid) (\(procName)) -> \(leak.remoteDisplay)"
            self.statusErrorBanner = msg
            self.eventLogger.log(
                level: .warning,
                presetName: self.config.activePreset.name,
                reason: "Ring 2 派生子进程直连外网已被精准截断",
                detail: "PID \(child.pid) (\(procName), stamp=\(child.matchedBySessionStamp)) \(leak.proto) -> \(leak.remoteDisplay)"
            )
            self.eventLogger.sendNotification(
                title: "⚠️ ClaudeGuard 截断直连子进程",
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
                    self.watchdog.triggerUrgentUpstreamVerify(reason: "哨兵上游异常(\(detail))", holdSentinel: true)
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
                self.watchdog.triggerUrgentUpstreamVerify(reason: "Clash 节点切换(\(summary))", holdSentinel: true)
            }
        }
    }

    // MARK: - 用户操作

    func selectPreset(_ presetId: String) {
        guard !phase.isGuarding && !phase.isFrozen && !isBusyLaunching && !isBusyStopping else {
            statusErrorBanner = "守护/启动/退出/冻结期间不可切换预设，请先完成当前操作"
            return
        }
        guard config.presets.contains(where: { $0.id == presetId }) else { return }
        statusNoticeBanner = nil
        config.activeDesktopPresetId = presetId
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
        fromWakeRecovery: Bool = false
    ) async {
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

        let keepFrozenUI = phase.isFrozen
        if !keepFrozenUI {
            phase = .checking
        }
        report = PreFlightReport.checking(presetId: preset.id)

        let sentinelPortSnapshot = activeSentinelPort
        let bundleSnapshot = ProcessManager.snapshotRunningBundleIds()

        let task = Task {
            async let fullReportTask = PreFlightChecker.runFullCheck(
                preset: preset,
                config: currentConfig,
                activeSentinelPort: sentinelPortSnapshot,
                bundleMap: bundleSnapshot
            )
            async let portsTask = PreFlightChecker.probeAllPresetPorts(presets: currentConfig.presets)

            let finalReport = await fullReportTask
            let ports = await portsTask

            guard !Task.isCancelled else { return }
            self.report = finalReport
            self.portHealthList = ports

            if self.phase.isGuarding || (self.phase.isLocked && !manualUnlock) || keepFrozenUI {
                return
            }

            // 修复：若检测到已有存活受控 Claude 进程（如关闭休眠强杀后唤醒），绝不停留在无守护的 .readySafe
            if finalReport.hasAliveControlledClaude {
                if finalReport.canPassGate {
                    let liveBundle = ProcessManager.snapshotRunningBundleIds()
                    let liveProcs = await Task.detached(priority: .utility) {
                        ProcessManager.findClaudeProcesses(claudeAppPath: currentConfig.claudeAppPath, bundleMap: liveBundle)
                    }.value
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

    func requestSafeLaunch() {
        guard phase.canLaunch, !isBusyLaunching, !isBusyStopping else { return }

        // P1 修复：同步加锁，封堵 alert.runModal() 嵌套 RunLoop 期间切换预设或双击重入竞态
        statusNoticeBanner = nil
        isBusyLaunching = true
        let targetPreset = config.activePreset

        if config.requiresCrossRegionConfirmation(for: targetPreset.id) {
            let lastName = config.preset(for: config.lastLaunchedDesktopPresetId)?.name
                ?? config.lastLaunchedDesktopPresetId
            let alert = NSAlert()
            alert.alertStyle = .critical
            alert.messageText = "跨区启动风险警告"
            alert.informativeText = "上次桌面端使用「\(lastName)」启动，当前目标为「\(targetPreset.name)」。跨区切换存在账号关联风控风险（Claude Desktop 共用本地登录态目录），是否确认切换？"
            alert.addButton(withTitle: "确认跨区启动")
            alert.addButton(withTitle: "取消")
            if #available(macOS 14.0, *) {
                NSApp.activate()
            } else {
                NSApp.activate(ignoringOtherApps: true)
            }
            let response = alert.runModal()
            guard response == .alertFirstButtonReturn else {
                isBusyLaunching = false
                return
            }
            // P0 修复：alert.runModal() 期间如果后台触发了熔断锁，绝不放行
            guard !phase.isLocked else {
                isBusyLaunching = false
                return
            }
        }

        Task {
            await performSafeLaunchSequence(expectedPresetId: targetPreset.id)
        }
    }

    private func performSafeLaunchSequence(expectedPresetId: String) async {
        statusErrorBanner = nil
        defer { isBusyLaunching = false }

        // 启动前自动复检
        await runPreFlightCheck(manualUnlock: false)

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

        watchdog.isControlledLaunchInProgress = true
        defer { watchdog.isControlledLaunchInProgress = false }

        do {
            let launchedProcs = try await SafeLauncher.launch(
                preset: preset,
                config: currentConfig,
                sentinelPort: startedSentinelPort,
                sessionNonce: sessionNonce
            )

            // 再次确认启动过程中未发生外部熔断
            guard !phase.isLocked else {
                sentinelProxy.shutGateImmediately()
                ProcessManager.killAllClaudeImmediately(claudeAppPath: currentConfig.claudeAppPath)
                return
            }

            config.lastLaunchedDesktopPresetId = preset.id
            saveConfigSilently()

            let effHost = startedSentinelPort != nil ? "127.0.0.1" : preset.proxyHost
            let effPort = startedSentinelPort ?? preset.proxyPort

            enterGuardingState(
                preset: preset,
                config: currentConfig,
                effectiveHost: effHost,
                effectivePort: effPort,
                sentinelPort: startedSentinelPort,
                sessionNonce: sessionNonce,
                controlledPidCount: launchedProcs.count
            )

            let modeDesc = startedSentinelPort.map { "哨兵 :\($0) → 上游 \(preset.socks5Endpoint)" } ?? "直连 \(preset.socks5Endpoint)"
            eventLogger.log(
                level: .launch,
                presetName: preset.name,
                reason: "安全启动 Claude Desktop 成功",
                detail: "\(modeDesc) | 出口 \(preset.expectedExitIp) | 进程数 \(launchedProcs.count)"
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

        Task { [weak self] in
            guard let self else { return }
            defer { self.isBusyStopping = false }

            let quitReport = await self.waitAndCleanupForSafeQuit(
                claudeAppPath: currentConfig.claudeAppPath,
                initialRing1Pids: initialRing1Pids,
                sessionNonce: sessionNonce,
                auditDerivedChildren: currentConfig.auditDerivedChildProcesses
            )

            // 若退出期间用户主动触发了紧急熔断，保持熔断锁定态不覆盖
            guard !self.phase.isLocked else { return }

            self.stopAllActiveGuards()

            let reason: String
            let detailParts: [String] = [
                "初始进程 \(quitReport.initialRing1Pids.count)",
                "优雅退出 \(quitReport.gracefullyExitedCount)",
                quitReport.forceKilledRing1Pids.isEmpty ? nil : "强制清理残留 \(quitReport.forceKilledRing1Pids.count) (\(quitReport.forceKilledRing1Pids.map(String.init).joined(separator: ",")))",
                quitReport.cleanedRing2Pids.isEmpty ? nil : "清理衍生子进程 \(quitReport.cleanedRing2Pids.count) (\(quitReport.cleanedRing2Pids.map(String.init).joined(separator: ",")))",
                "剩余 \(quitReport.remainingRing1Pids.count)"
            ].compactMap { $0 }

            if quitReport.isCompletelyClean {
                if quitReport.forceKilledRing1Pids.isEmpty && quitReport.cleanedRing2Pids.isEmpty {
                    reason = "安全退出 Claude Desktop 完成（全部优雅退出，0 进程残留）"
                } else {
                    reason = "安全退出 Claude Desktop 完成（已自动清零残留进程）"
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
                var summary = "已安全退出 Claude Desktop，确认 0 进程残留"
                if !quitReport.forceKilledRing1Pids.isEmpty || !quitReport.cleanedRing2Pids.isEmpty {
                    var extras: [String] = []
                    if !quitReport.forceKilledRing1Pids.isEmpty {
                        extras.append("自动清理 \(quitReport.forceKilledRing1Pids.count) 个残留进程")
                    }
                    if !quitReport.cleanedRing2Pids.isEmpty {
                        extras.append("清理 \(quitReport.cleanedRing2Pids.count) 个衍生子进程")
                    }
                    summary = "已安全退出 Claude Desktop（\(extras.joined(separator: "，"))），确认 0 残留"
                }
                self.statusNoticeBanner = summary
            } else {
                self.statusErrorBanner = "仍有 \(quitReport.remainingRing1Pids.count) 个残留进程未能退出（PID: \(quitReport.remainingRing1Pids.map(String.init).joined(separator: ", "))），请点击一键清理"
            }
        }
    }

    private func waitAndCleanupForSafeQuit(
        claudeAppPath: String,
        initialRing1Pids: [pid_t],
        sessionNonce: String?,
        auditDerivedChildren: Bool
    ) async -> SafeQuitReport {
        // 阶段 1：最多优雅等待 3.0 秒（每 150ms 核查一次 Ring 1 进程）
        let deadline = Date().addingTimeInterval(3.0)
        var stubborn: [ClaudeProcessInfo] = []
        while Date() < deadline {
            if phase.isLocked { break }
            let bundleSnapshot = ProcessManager.snapshotRunningBundleIds()
            let remaining = await Task.detached(priority: .userInitiated) {
                ProcessManager.findClaudeProcesses(claudeAppPath: claudeAppPath, bundleMap: bundleSnapshot)
            }.value
            stubborn = remaining
            if remaining.isEmpty {
                break
            }
            try? await Task.sleep(nanoseconds: 150_000_000)
        }

        // 阶段 2：若 3 秒后仍有顽固残留，先 0ms 物理断哨兵闸门，再强制清零所有 Ring 1 进程
        var forceKilledRing1: [pid_t] = []
        if !stubborn.isEmpty && !phase.isLocked {
            sentinelProxy.shutGateImmediately()
            let bundleSnapshot = ProcessManager.snapshotRunningBundleIds()
            forceKilledRing1 = await Task.detached(priority: .userInitiated) {
                ProcessManager.killAllClaudeImmediately(claudeAppPath: claudeAppPath, bundleMap: bundleSnapshot)
            }.value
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
        let finalRemaining = await Task.detached(priority: .userInitiated) {
            ProcessManager.findClaudeProcesses(claudeAppPath: claudeAppPath, bundleMap: finalBundle)
        }.value

        let forceKilledSet = Set(forceKilledRing1)
        let remainingSet = Set(finalRemaining.map(\.pid))
        let gracefullyExited = initialRing1Pids.filter { !forceKilledSet.contains($0) && !remainingSet.contains($0) }.count

        return SafeQuitReport(
            initialRing1Pids: initialRing1Pids,
            gracefullyExitedCount: gracefullyExited,
            forceKilledRing1Pids: forceKilledRing1,
            cleanedRing2Pids: cleanedRing2,
            remainingRing1Pids: finalRemaining.map(\.pid).sorted()
        )
    }

    func dismissNoticeBanner() {
        statusNoticeBanner = nil
    }

    func triggerEmergencyKillSwitch(reason: String, detail: String) {
        statusNoticeBanner = nil
        preFlightTask?.cancel()
        wakeRecoveryTask?.cancel()

        // 0ms 物理断闸优先于进程信号：先向所有活跃连接发 TCP RST
        stopAllActiveGuards()
        watchdog.isKillSwitchLocked = true

        let appPath = config.claudeAppPath
        let presetName = config.activePreset.name
        let bundleSnapshot = ProcessManager.snapshotRunningBundleIds()

        // 若有冻结中的进程先一并强杀
        if !frozenPids.isEmpty {
            for pid in frozenPids {
                _ = Darwin.kill(pid, SIGKILL)
            }
            frozenPids = []
        }

        let killed = ProcessManager.killAllClaudeImmediately(claudeAppPath: appPath, bundleMap: bundleSnapshot)
        let pidSummary = killed.isEmpty ? "无存活进程" : "已强杀 PID: \(killed.map(String.init).joined(separator: ", "))"
        let fullDetail = detail.isEmpty ? pidSummary : "\(detail) | \(pidSummary)"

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

    // MARK: - 休眠冻结 / 强杀与唤醒恢复保护

    private func handleSystemWillSleep() {
        let currentConfig = config
        let wasGuarding = phase.isGuarding
        let bundleSnapshot = ProcessManager.snapshotRunningBundleIds()

        if currentConfig.killDesktopOnSleep {
            // 先 0ms 断哨兵闸门，再直接 SIGKILL 切断（零 300ms 临终发包窗口）
            stopAllActiveGuards()
            let killed = ProcessManager.killAllClaudeImmediately(
                claudeAppPath: currentConfig.claudeAppPath,
                bundleMap: bundleSnapshot
            )
            if !killed.isEmpty || wasGuarding {
                eventLogger.log(
                    level: .sleepGuard,
                    presetName: currentConfig.activePreset.name,
                    reason: "系统即将休眠，已 0ms 断闸并切断 Claude Desktop",
                    detail: killed.isEmpty ? "无残留进程" : "终止 PID: \(killed.map(String.init).joined(separator: ", "))"
                )
                refreshRecentLogs()
            }
        } else if currentConfig.freezeDesktopOnSleep && (wasGuarding || !ProcessManager.findClaudeProcesses(claudeAppPath: currentConfig.claudeAppPath, bundleMap: bundleSnapshot).isEmpty) {
            // TRIZ 破局：休眠保活冻结闸门（挂起哨兵代理 + 内核级 SIGSTOP 冻结进程，保留窗口草稿且唤醒瞬间零发包）
            sentinelProxy.setHoldMode(true)
            watchdog.stopGuarding()
            clashWatcher.stop()
            let frozen = ProcessManager.freezeClaudeProcesses(
                claudeAppPath: currentConfig.claudeAppPath,
                bundleMap: bundleSnapshot
            )
            if !frozen.isEmpty {
                frozenPids = frozen
                phase = .frozenOnWake(
                    presetId: currentConfig.activePreset.id,
                    frozenPids: frozen,
                    reason: "系统休眠前已安全冻结（SIGSTOP），唤醒体检通过后将自动解冻"
                )
                eventLogger.log(
                    level: .sleepGuard,
                    presetName: currentConfig.activePreset.name,
                    reason: "系统即将休眠，已 SIGSTOP 冻结 Claude Desktop 保活防泄露",
                    detail: "冻结 PID: \(frozen.map(String.init).joined(separator: ", "))"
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

        wakeRecoveryTask = Task { [weak self] in
            // 唤醒后等待 3 秒让 Wi-Fi 与 Clash Verge 恢复（期间若已冻结则零发包）
            try? await Task.sleep(nanoseconds: 3_000_000_000)
            guard !Task.isCancelled, let self else { return }
            guard !self.phase.isLocked else { return }

            await self.runPreFlightCheck(manualUnlock: false, fromWakeRecovery: true)
            guard !Task.isCancelled, !self.phase.isLocked else { return }

            if !self.frozenPids.isEmpty {
                if self.report.canPassGate {
                    self.resumeFrozenClaudeAndGuard()
                } else {
                    self.phase = .frozenOnWake(
                        presetId: self.config.activePreset.id,
                        frozenPids: self.frozenPids,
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
        guard !frozenPids.isEmpty else { return }
        Task {
            await runPreFlightCheck(manualUnlock: false, fromWakeRecovery: true)
            if report.canPassGate {
                resumeFrozenClaudeAndGuard()
            } else {
                phase = .frozenOnWake(
                    presetId: config.activePreset.id,
                    frozenPids: frozenPids,
                    reason: "复检仍未通过（\(report.firstFailureSummary ?? "代理异常")），继续保持冻结"
                )
            }
        }
    }

    private func resumeFrozenClaudeAndGuard() {
        let pidsToResume = frozenPids
        let currentConfig = config
        let preset = currentConfig.activePreset

        sentinelProxy.setHoldMode(false)
        let resumed = ProcessManager.unfreezeClaudeProcesses(pidsToResume, claudeAppPath: currentConfig.claudeAppPath)
        frozenPids = []

        if resumed.isEmpty {
            stopAllActiveGuards()
            phase = .readySafe
            return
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
        eventLogger.log(
            level: .sleepGuard,
            presetName: preset.name,
            reason: "唤醒复检通过，已 SIGCONT 解冻恢复守护",
            detail: "恢复 PID: \(resumed.map(String.init).joined(separator: ", "))"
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
        stopAllActiveGuards()

        if killRunningClaude {
            let killed = ProcessManager.killAllClaudeImmediately(claudeAppPath: config.claudeAppPath)
            frozenPids = []
            eventLogger.log(
                level: .killSwitch,
                presetName: config.activePreset.name,
                reason: "用户选择「立即熔断并退出」",
                detail: killed.isEmpty ? "无存活进程" : "已强杀 PID: \(killed.map(String.init).joined(separator: ", "))"
            )
        } else if !frozenPids.isEmpty {
            // 退出守护但不强杀时必须解冻 SIGSTOP 进程，避免留下永久假死僵尸窗口
            _ = ProcessManager.unfreezeClaudeProcesses(frozenPids, claudeAppPath: config.claudeAppPath)
            frozenPids = []
        }
    }

    // MARK: - 配置与开关

    func updateToggle(
        killDesktopOnSleep: Bool? = nil,
        killDonutOnSleep: Bool? = nil,
        guardRogueLaunch: Bool? = nil,
        freezeDesktopOnSleep: Bool? = nil
    ) {
        if let v = killDesktopOnSleep { config.killDesktopOnSleep = v }
        if let v = killDonutOnSleep { config.killDonutOnSleep = v }
        if let v = guardRogueLaunch { config.guardRogueLaunch = v }
        if let v = freezeDesktopOnSleep { config.freezeDesktopOnSleep = v }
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

    func applyUpdatedConfig(_ newConfig: AppConfig) {
        let sanitized = newConfig.sanitized()
        let wasGuarding = phase.isGuarding
        let oldPreset = config.activePreset
        config = sanitized
        hasCorruptConfigOnDisk = false
        saveConfigSilently(forceSave: true)

        if wasGuarding {
            let newPreset = sanitized.activePreset
            if oldPreset.proxyHost != newPreset.proxyHost || oldPreset.proxyPort != newPreset.proxyPort
                || oldPreset.expectedExitIp != newPreset.expectedExitIp {
                statusErrorBanner = "配置已保存；当前守护会话继续沿用启动时的预设参数，重启 Claude Desktop 后生效"
            }
            Task { await refreshAllPorts() }
        } else if !phase.isLocked && !phase.isFrozen {
            Task { await runPreFlightCheck(manualUnlock: false) }
        } else {
            Task { await refreshAllPorts() }
        }
    }

    func reloadConfigFromDisk() {
        let result = configStore.loadWithDiagnostics()
        config = result.config
        hasCorruptConfigOnDisk = (result.errorMessage != nil)
        statusErrorBanner = result.errorMessage
        watchdog.updateConfigSnapshot(result.config)
        Task {
            await refreshAllPorts()
            if !phase.isGuarding && !phase.isLocked && !phase.isFrozen {
                await runPreFlightCheck(manualUnlock: false, preserveErrorBanner: hasCorruptConfigOnDisk)
            }
        }
    }

    func refreshRecentLogs() {
        recentLogsText = eventLogger.readRecentLogs()
    }

    func clearLogs() {
        eventLogger.clearLogs()
        refreshRecentLogs()
    }

    private func saveConfigSilently(forceSave: Bool = false) {
        // 磁盘上原配置损坏时，防止点一个快捷开关直接覆盖原 config.json
        if hasCorruptConfigOnDisk && !forceSave {
            watchdog.updateConfigSnapshot(config)
            return
        }
        do {
            try configStore.save(config)
            watchdog.updateConfigSnapshot(config)
        } catch {
            statusErrorBanner = "保存配置文件失败：\(error.localizedDescription)"
        }
    }
}
