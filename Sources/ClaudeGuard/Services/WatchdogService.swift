import Foundation
import AppKit
import Network

/// 每个来源只承认最近一次检查。旧任务取消或迟到时不能解除新任务的挂起。
struct VerificationHolds {
    enum Source { case path, urgent }
    private var pending: [Source: UUID] = [:]

    mutating func begin(_ source: Source) -> UUID {
        let token = UUID()
        pending[source] = token
        return token
    }

    mutating func finish(_ source: Source, token: UUID) -> Bool {
        guard pending[source] == token else { return false }
        pending[source] = nil
        return pending.isEmpty
    }
}

@MainActor
final class WatchdogService {
    private var holds = VerificationHolds()
    private var pathMonitor: NWPathMonitor?
    private let pathQueue = DispatchQueue(label: "com.claudeguard.nwpath", qos: .utility)
    private var lastPathStatus: NWPath.Status?
    private var lastInterfaceSignature: String = ""

    private var workspaceObservers: [NSObjectProtocol] = []
    private var probeTask: Task<Void, Never>?
    private var auditTask: Task<Void, Never>?
    private var exitIpTask: Task<Void, Never>?
    private var pathVerifyTask: Task<Void, Never>?
    private var urgentVerifyTask: Task<Void, Never>?
    private var cliDiscoveryTask: Task<Void, Never>?
    private var configLibraryWatcher: DispatchSourceFileSystemObject?
    private var configLibraryFd: Int32 = -1
    private var cliSettingsWatcher: DispatchSourceFileSystemObject?
    private var cliSettingsFd: Int32 = -1

    private var activeConfig: AppConfig?
    private var activePreset: ProxyPreset?
    private var activeEffectiveHost: String = "127.0.0.1"
    private var activeEffectivePort: Int = 17892
    private var activeSessionNonce: String?
    private var isGuardingActive = false
    private var guardGeneration: UInt64 = 0
    private var lastUrgentVerifyAt: Date = .distantPast
    private var consecutiveEmptyProcessTicks = 0
    private var consecutiveAuditFailureTicks = 0

    var isControlledLaunchInProgress = false
    var isKillSwitchLocked = false

    var onTriggerKillSwitch: ((_ reason: String, _ detail: String) -> Void)?
    var onProcessExitedNormally: (() -> Void)?
    var onProcessCountUpdated: ((_ ring1Count: Int, _ cliCount: Int, _ ring2Count: Int) -> Void)?
    var onIpVerifiedUpdated: ((_ date: Date) -> Void)?
    var onDerivedChildLeakHandled: ((_ child: DerivedChildProcessInfo, _ leak: SocketConnectionRecord) -> Void)?
    var onVerifiedHooks: (([SocketConnectionRecord]) -> Void)?
    var onClaudeCliDetected: ((_ cliProcesses: [ClaudeCliProcessInfo]) -> Void)?
    var onHoldSentinelRequested: ((_ hold: Bool) -> Void)?
    var onWillSleepAction: (() -> Void)?
    var onDidWakeAction: (() -> Void)?
    var onSecurityWarning: ((_ title: String, _ detail: String) -> Void)?

    func installSystemListeners(initialConfig: AppConfig) {
        self.activeConfig = initialConfig
        installWorkspaceObservers()
        installPathMonitor()
        syncCliDiscoveryMonitorState()
    }

    func updateConfigSnapshot(_ config: AppConfig) {
        // 仅在非守护期间自由切换 activePreset，守护期间冻结已生效 preset 防各巡检层撕裂
        self.activeConfig = config
        if !isGuardingActive {
            self.activePreset = config.activePreset
        }
        syncCliDiscoveryMonitorState()
    }

    /// 空闲态极轻量 CLI 发现巡检（每 3 秒纯 C 遍历，仅在启用 guardClaudeCli 且非守护态时运行）
    private func syncCliDiscoveryMonitorState() {
        let shouldMonitor = (activeConfig?.guardClaudeCli ?? false) && !isGuardingActive
        if shouldMonitor {
            guard cliDiscoveryTask == nil else { return }
            cliDiscoveryTask = Task { [weak self] in
                while !Task.isCancelled {
                    try? await Task.sleep(nanoseconds: 3_000_000_000)
                    guard !Task.isCancelled, let self, !self.isGuardingActive else { break }
                    guard let cfg = self.activeConfig, cfg.guardClaudeCli else { break }
                    let appPath = cfg.claudeAppPath
                    let foundCli = await Task.detached(priority: .utility) {
                        ProcessManager.findClaudeCliProcesses(claudeAppPath: appPath)
                    }.value
                    guard !Task.isCancelled, !self.isGuardingActive else { break }
                    if !foundCli.isEmpty {
                        self.onClaudeCliDetected?(foundCli)
                    }
                }
            }
        } else {
            cliDiscoveryTask?.cancel()
            cliDiscoveryTask = nil
        }
    }

    func startGuarding(
        preset: ProxyPreset,
        config: AppConfig,
        effectiveProxyHost: String,
        effectiveProxyPort: Int,
        sessionNonce: String?
    ) {
        stopGuarding()
        guardGeneration &+= 1
        let gen = guardGeneration

        self.activePreset = preset
        self.activeConfig = config
        self.activeEffectiveHost = effectiveProxyHost
        self.activeEffectivePort = effectiveProxyPort
        self.activeSessionNonce = sessionNonce
        self.isGuardingActive = true
        self.consecutiveEmptyProcessTicks = 0
        self.consecutiveAuditFailureTicks = 0
        syncCliDiscoveryMonitorState()

        let fastInterval = UInt64(max(1, config.fastProbeIntervalSec)) * 1_000_000_000
        let auditInterval = UInt64(max(1, config.socketAuditIntervalSec)) * 1_000_000_000
        let exitInterval = UInt64(max(5, config.exitIpVerifyIntervalSec)) * 1_000_000_000
        let frozenAppPath = config.claudeAppPath
        let desktopAllowedPorts = Set([effectiveProxyPort] + config.allowedLocalIpcPorts)
        let cliAllowedPorts = Set([preset.proxyPort] + config.allowedLocalIpcPorts)
        let combinedChildAllowedPorts = desktopAllowedPorts.union(cliAllowedPorts)

        startConfigLibraryWatcher(expectedHost: effectiveProxyHost, expectedPort: effectiveProxyPort, generation: gen)
        if config.guardClaudeCli {
            startCliSettingsWatcher(expectedPreset: preset, generation: gen)
        }

        // Loop A：首轮零延迟 + 每 fastProbeIntervalSec 秒本地上游代理端口心跳
        probeTask = Task { [weak self] in
            var firstTick = true
            while !Task.isCancelled {
                if !firstTick {
                    try? await Task.sleep(nanoseconds: fastInterval)
                }
                firstTick = false
                guard !Task.isCancelled, let self, self.isGuardingActive, self.guardGeneration == gen else { break }

                let probe = await PreFlightChecker.probeLocalPort(
                    host: preset.proxyHost,
                    port: preset.proxyPort,
                    timeoutSec: 1.2
                )
                guard !Task.isCancelled, self.isGuardingActive, self.guardGeneration == gen else { break }
                if !probe.alive {
                    self.onTriggerKillSwitch?(
                        "本地代理端口 \(preset.proxyPort) 断连",
                        probe.error ?? "Clash Verge 代理监听已停止"
                    )
                    break
                }
            }
        }

        // Loop B：首轮零延迟 + 前 3 秒 500ms 脉冲审计 + 常规每 socketAuditIntervalSec 秒 Ring 1 & Ring 2 审计
        auditTask = Task { [weak self] in
            var tickIndex = 0
            while !Task.isCancelled {
                if tickIndex > 0 {
                    let sleepNs: UInt64 = tickIndex <= 6 ? 500_000_000 : auditInterval
                    try? await Task.sleep(nanoseconds: sleepNs)
                }
                tickIndex += 1
                guard !Task.isCancelled, let self, self.isGuardingActive, self.guardGeneration == gen else { break }
                let snapshotConfig = self.activeConfig ?? config
                let bundleSnapshot = ProcessManager.snapshotRunningBundleIds()

                let auditResult = await Task.detached(priority: .utility) { () -> (
                    processes: [ClaudeProcessInfo],
                    cliProcesses: [ClaudeCliProcessInfo],
                    derivedChildren: [DerivedChildProcessInfo],
                    rogueFound: ClaudeProcessInfo?,
                    cliProxyConflict: (ClaudeCliProcessInfo, String)?,
                    ring1Audit: SocketAuditOutcome,
                    cliAudit: SocketAuditOutcome,
                    ring2Leak: (DerivedChildProcessInfo, SocketConnectionRecord)?
                ) in
                    let procs = ProcessManager.findClaudeProcesses(
                        claudeAppPath: frozenAppPath,
                        bundleMap: bundleSnapshot
                    )
                    let cliProcs = snapshotConfig.guardClaudeCli
                        ? ProcessManager.findClaudeCliProcesses(claudeAppPath: frozenAppPath)
                        : []

                    let emptyAudit = SocketAuditOutcome(leaks: [], auditFailedPids: [], totalSocketsInspected: 0)
                    guard !procs.isEmpty || !cliProcs.isEmpty else {
                        return ([], [], [], nil, nil, emptyAudit, emptyAudit, nil)
                    }

                    let rogue: ClaudeProcessInfo?
                    if snapshotConfig.guardRogueLaunch && !procs.isEmpty {
                        rogue = procs.first { proc in
                            proc.isMainProcess && !ProcessManager.hasExpectedProxyArgument(
                                commandLine: proc.commandLine,
                                arguments: proc.arguments,
                                proxyHost: effectiveProxyHost,
                                proxyPort: effectiveProxyPort,
                                allowHttpScheme: true
                            )
                        }
                    } else {
                        rogue = nil
                    }

                    var cliConflict: (ClaudeCliProcessInfo, String)?
                    for cli in cliProcs {
                        if let conflict = ProcessManager.conflictingCliProxyEnvironment(
                            environment: cli.environment,
                            expectedHost: preset.proxyHost,
                            expectedPort: preset.proxyPort
                        ) {
                            cliConflict = (cli, conflict)
                            break
                        }
                    }

                    var ring1Audit = procs.isEmpty
                        ? emptyAudit
                        : SocketAuditor.auditProcessesWithStatus(
                            pids: procs.map(\.pid),
                            allowedLoopbackPorts: desktopAllowedPorts
                        )

                    var cliAudit = cliProcs.isEmpty
                        ? emptyAudit
                        : SocketAuditor.auditWithCLI(
                            pids: cliProcs.map(\.pid), cliPids: Set(cliProcs.map(\.pid)),
                            allowed: cliAllowedPorts, config: snapshotConfig,
                            bundles: bundleSnapshot, sentinel: effectiveProxyPort
                        )

                    var derived: [DerivedChildProcessInfo] = []
                    var childListenPorts: Set<Int> = []
                    var foundRing2Leak: (DerivedChildProcessInfo, SocketConnectionRecord)?
                    if snapshotConfig.auditDerivedChildProcesses {
                        derived = ProcessManager.findDerivedChildProcesses(
                            ring1Processes: procs,
                            cliProcesses: cliProcs,
                            sessionNonce: sessionNonce
                        )
                        if !derived.isEmpty {
                            // 将 Ring 1 Desktop 与 CLI 已建立的回环 LISTEN 端口加入 Ring 2 白名单，
                            // 防止 Claude Desktop Code 模式派生子进程连接宿主本地 IPC 桥接端口被误杀
                            let peerIpcPorts = ring1Audit.loopbackListenPorts.union(cliAudit.loopbackListenPorts)
                            let childAllowedPorts = combinedChildAllowedPorts.union(peerIpcPorts)
                            let childAudit = SocketAuditor.auditProcessesWithStatus(
                                pids: derived.map(\.pid),
                                allowedLoopbackPorts: childAllowedPorts
                            )
                            childListenPorts = childAudit.loopbackListenPorts
                            cliAudit.describeUnverifiedPeers(childAudit.loopbackConnections, source: "派生进程")
                            let codePids = Set(derived.filter(\.isStampedDesktopCode).map(\.pid))
                            var childLeaks = childAudit.leaks
                            if !codePids.isEmpty && !procs.isEmpty &&
                                (!childLeaks.isEmpty || !ring1Audit.leaks.isEmpty) {
                                let desktopPids = Set(procs.map(\.pid))
                                let peers = ring1Audit.loopbackConnections + childAudit.loopbackConnections
                                let reserved = Set(snapshotConfig.presets.map(\.proxyPort))
                                    .union([7890, 7897, effectiveProxyPort, preset.proxyPort])
                                func verified(_ socket: SocketConnectionRecord) -> Bool {
                                    SocketAuditor.isDesktopCodeIPC(
                                        socket, peers: peers, desktop: desktopPids,
                                        code: codePids, reserved: reserved
                                    )
                                }
                                childLeaks.removeAll(where: verified)
                                ring1Audit.leaks.removeAll(where: verified)
                            }
                            if let leak = childLeaks.first,
                               let culprit = derived.first(where: { $0.pid == leak.pid }) {
                                foundRing2Leak = (culprit, leak)
                            }
                        }
                    }

                    // 同步允许 Ring 1 / CLI 连接 Ring 2 派生子进程自身的回环 LISTEN 端口（双向 IPC）
                    let effectiveRing1Audit: SocketAuditOutcome
                    let effectiveCliAudit: SocketAuditOutcome
                    if !childListenPorts.isEmpty {
                        let ring1AllowedWithChildren = desktopAllowedPorts
                            .union(ring1Audit.loopbackListenPorts)
                            .union(childListenPorts)
                        effectiveRing1Audit = SocketAuditOutcome(
                            leaks: ring1Audit.leaks.filter {
                                SocketAuditor.isExternalLeak($0, allowedLoopbackPorts: ring1AllowedWithChildren)
                            },
                            auditFailedPids: ring1Audit.auditFailedPids,
                            totalSocketsInspected: ring1Audit.totalSocketsInspected,
                            loopbackListenPorts: ring1Audit.loopbackListenPorts
                        )

                        let cliAllowedWithChildren = cliAllowedPorts
                            .union(cliAudit.loopbackListenPorts)
                            .union(childListenPorts)
                        effectiveCliAudit = SocketAuditOutcome(
                            leaks: cliAudit.leaks.filter {
                                SocketAuditor.isExternalLeak($0, allowedLoopbackPorts: cliAllowedWithChildren)
                            },
                            auditFailedPids: cliAudit.auditFailedPids,
                            totalSocketsInspected: cliAudit.totalSocketsInspected,
                            loopbackListenPorts: cliAudit.loopbackListenPorts,
                            verifiedHooks: cliAudit.verifiedHooks
                        )
                    } else {
                        effectiveRing1Audit = ring1Audit
                        effectiveCliAudit = cliAudit
                    }

                    return (procs, cliProcs, derived, rogue, cliConflict, effectiveRing1Audit, effectiveCliAudit, foundRing2Leak)
                }.value

                guard !Task.isCancelled, self.isGuardingActive, self.guardGeneration == gen else { break }

                // 连续 2 次桌面端与 CLI 枚举均为空才撤防
                if auditResult.processes.isEmpty && auditResult.cliProcesses.isEmpty {
                    self.consecutiveEmptyProcessTicks += 1
                    if self.consecutiveEmptyProcessTicks >= 2 {
                        self.stopGuarding()
                        self.onProcessExitedNormally?()
                        break
                    }
                    continue
                }
                self.consecutiveEmptyProcessTicks = 0

                self.onProcessCountUpdated?(
                    auditResult.processes.count,
                    auditResult.cliProcesses.count,
                    auditResult.derivedChildren.count
                )

                if let firstLeak = auditResult.ring1Audit.leaks.first {
                    self.onTriggerKillSwitch?(
                        "Claude Desktop 检测到\(firstLeak.auditReason)",
                        "运行巡检 | \(firstLeak.auditDetail)"
                    )
                    break
                }

                if let cliLeak = auditResult.cliAudit.leaks.first {
                    self.onTriggerKillSwitch?(
                        "Claude Code CLI 检测到\(cliLeak.auditReason)",
                        "运行巡检 | CLI \(cliLeak.auditDetail)"
                    )
                    break
                }

                if let (cliProc, conflictDesc) = auditResult.cliProxyConflict {
                    self.onTriggerKillSwitch?(
                        "检测到 Claude Code CLI 代理环境变量冲突",
                        "CLI PID \(cliProc.pid) \(conflictDesc)"
                    )
                    break
                }

                // 若 libproc 与 lsof 双重审计连续 2 轮失败，fail-closed 熔断，防止静默失明
                let failedPids = auditResult.ring1Audit.auditFailedPids + auditResult.cliAudit.auditFailedPids
                if !failedPids.isEmpty {
                    self.consecutiveAuditFailureTicks += 1
                    if self.consecutiveAuditFailureTicks >= 2 {
                        let pidsStr = failedPids.map(String.init).joined(separator: ",")
                        self.onTriggerKillSwitch?(
                            "Socket 审计连续失败（Fail-Closed 保护）",
                            "无法读取存活 Claude 进程 (PID \(pidsStr)) 的网络连接状态"
                        )
                        break
                    }
                } else {
                    self.consecutiveAuditFailureTicks = 0
                }

                if let rogue = auditResult.rogueFound {
                    self.onTriggerKillSwitch?(
                        "检测到未走受控代理的 Claude 进程",
                        "PID \(rogue.pid) 未携带目标代理参数，请通过 ClaudeGuard 启动"
                    )
                    break
                }

                if !auditResult.cliAudit.verifiedHooks.isEmpty && auditResult.ring2Leak == nil {
                    self.onVerifiedHooks?(auditResult.cliAudit.verifiedHooks)
                }

                // Ring 2 派生子进程（MCP/Cowork/工具）泄露分级处置
                if let (culprit, leak) = auditResult.ring2Leak {
                    if snapshotConfig.killClaudeOnChildLeak {
                        _ = ProcessManager.killDerivedChildSafely(culprit)
                        self.onTriggerKillSwitch?(
                            "检测到 Claude 派生子进程存在未授权连接",
                            "子进程 PID \(culprit.pid) (\(URL(fileURLWithPath: culprit.executablePath).lastPathComponent)) \(leak.proto) \(leak.rawName)"
                        )
                        break
                    } else {
                        _ = ProcessManager.killDerivedChildSafely(culprit)
                        self.onDerivedChildLeakHandled?(culprit, leak)
                    }
                }
            }
        }

        // Loop C：每 exitIpVerifyIntervalSec 秒上游出口 IP 复验
        exitIpTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: exitInterval)
                guard !Task.isCancelled, let self, self.isGuardingActive, self.guardGeneration == gen else { break }
                let stillGuarding = await self.runUpstreamVerificationWithRetry(
                    preset: preset,
                    blockedCountries: (self.activeConfig ?? config).blockedCountries,
                    generation: gen,
                    triggerContext: nil
                )
                if !stillGuarding {
                    break
                }
            }
        }
    }

    /// 收到哨兵代理异常信号或 Clash 拓扑切换事件时，立即触发带防抖的上游出口复验（期间挂起新连接）
    func triggerUrgentUpstreamVerify(reason: String) {
        guard isGuardingActive, let preset = activePreset, let config = activeConfig else { return }
        let now = Date()
        if now.timeIntervalSince(lastUrgentVerifyAt) < 2.0 {
            return
        }
        lastUrgentVerifyAt = now

        let gen = guardGeneration
        let token = holds.begin(.urgent)
        onHoldSentinelRequested?(true)
        urgentVerifyTask?.cancel()
        urgentVerifyTask = Task { [weak self] in
            guard let self else { return }
            let passed = await self.runUpstreamVerificationWithRetry(
                preset: preset,
                blockedCountries: config.blockedCountries,
                generation: gen,
                triggerContext: reason
            )
            if passed && self.holds.finish(.urgent, token: token) {
                self.onHoldSentinelRequested?(false)
            }
        }
    }

    private func runUpstreamVerificationWithRetry(
        preset: ProxyPreset,
        blockedCountries: [String],
        generation: UInt64,
        triggerContext: String?
    ) async -> Bool {
        guard !Task.isCancelled, isGuardingActive, guardGeneration == generation else { return false }
        let firstAttempt = await PreFlightChecker.verifyUpstreamExit(
            preset: preset,
            blockedCountries: blockedCountries
        )
        guard !Task.isCancelled, isGuardingActive, guardGeneration == generation else { return false }

        switch firstAttempt {
        case .matched:
            onIpVerifiedUpdated?(Date())
            return true
        case .drifted(let reason, let detail):
            let fullDetail = triggerContext.map { "\($0) -> \(detail)" } ?? detail
            onTriggerKillSwitch?(reason, fullDetail)
            return false
        case .transientError(let firstErr):
            try? await Task.sleep(nanoseconds: 1_500_000_000)
            guard !Task.isCancelled, isGuardingActive, guardGeneration == generation else { return false }

            let secondAttempt = await PreFlightChecker.verifyUpstreamExit(
                preset: preset,
                blockedCountries: blockedCountries
            )
            guard !Task.isCancelled, isGuardingActive, guardGeneration == generation else { return false }

            switch secondAttempt {
            case .matched:
                onIpVerifiedUpdated?(Date())
                return true
            case .drifted(let reason, let detail):
                let fullDetail = triggerContext.map { "\($0) -> \(detail)" } ?? detail
                onTriggerKillSwitch?(reason, fullDetail)
                return false
            case .transientError(let secondErr):
                let prefix = triggerContext.map { "\($0): " } ?? ""
                onTriggerKillSwitch?(
                    "上游出口连续 2 次复验失败",
                    "\(prefix)\(firstErr) -> 重试失败: \(secondErr)"
                )
                return false
            }
        }
    }

    func stopGuarding() {
        isGuardingActive = false
        holds = VerificationHolds()
        lastUrgentVerifyAt = .distantPast
        guardGeneration &+= 1
        probeTask?.cancel()
        probeTask = nil
        auditTask?.cancel()
        auditTask = nil
        exitIpTask?.cancel()
        exitIpTask = nil
        pathVerifyTask?.cancel()
        pathVerifyTask = nil
        urgentVerifyTask?.cancel()
        urgentVerifyTask = nil
        stopConfigLibraryWatcher()
        stopCliSettingsWatcher()
        syncCliDiscoveryMonitorState()
    }

    // MARK: - Claude-3p/configLibrary 策略目录内核事件守卫（0% CPU）

    private func startConfigLibraryWatcher(expectedHost: String, expectedPort: Int, generation: UInt64) {
        stopConfigLibraryWatcher()
        let dir = SafeLauncher.defaultClaudeConfigLibraryDir()
        let fd = open(dir.path, O_EVTONLY)
        guard fd >= 0 else { return }
        configLibraryFd = fd

        let source = DispatchSource.makeFileSystemObjectSource(
            fileDescriptor: fd,
            eventMask: [.write, .rename, .delete, .extend],
            queue: DispatchQueue.global(qos: .utility)
        )
        source.setEventHandler { [weak self] in
            let intact = SafeLauncher.verifyClaudeLocalConfigLibraryIntegrity(
                expectedProxyHost: expectedHost,
                expectedProxyPort: expectedPort
            )
            if !intact {
                Task { @MainActor [weak self] in
                    guard let self, self.isGuardingActive, self.guardGeneration == generation else { return }
                    self.onSecurityWarning?(
                        "检测到 Claude 本地策略目录被修改",
                        "~/Library/Application Support/Claude-3p/configLibrary 中的 disableAutoUpdates 或 egressProxyUrl 已被外部篡改，请留意异常直连"
                    )
                }
            }
        }
        source.setCancelHandler {
            close(fd)
        }
        configLibraryWatcher = source
        source.resume()
    }

    private func stopConfigLibraryWatcher() {
        if let watcher = configLibraryWatcher {
            watcher.cancel()
            configLibraryWatcher = nil
            configLibraryFd = -1
        }
    }

    // MARK: - ~/.claude 代理锁目录内核事件守卫（0% CPU）

    private func startCliSettingsWatcher(expectedPreset: ProxyPreset, generation: UInt64) {
        stopCliSettingsWatcher()
        let dir = ClaudeCliGuard.defaultSettingsURL().deletingLastPathComponent()
        let fd = open(dir.path, O_EVTONLY)
        guard fd >= 0 else { return }
        cliSettingsFd = fd

        let source = DispatchSource.makeFileSystemObjectSource(
            fileDescriptor: fd,
            eventMask: [.write, .rename, .delete, .extend],
            queue: DispatchQueue.global(qos: .utility)
        )
        source.setEventHandler { [weak self] in
            let status = ClaudeCliGuard.inspectSettingsProxy(for: expectedPreset)
            if !status.isSynced {
                Task { @MainActor [weak self] in
                    guard let self, self.isGuardingActive, self.guardGeneration == generation else { return }
                    self.onSecurityWarning?(
                        "检测到 ~/.claude/settings.json 代理锁变更",
                        "Claude Code CLI 代理配置已不再匹配 \(ClaudeCliGuard.expectedHttpProxyUrl(for: expectedPreset))，请在 ClaudeGuard 中重新同步"
                    )
                }
            }
        }
        source.setCancelHandler {
            close(fd)
        }
        cliSettingsWatcher = source
        source.resume()
    }

    private func stopCliSettingsWatcher() {
        if let watcher = cliSettingsWatcher {
            watcher.cancel()
            cliSettingsWatcher = nil
            cliSettingsFd = -1
        }
    }

    // MARK: - 系统事件监听器

    private func installWorkspaceObservers() {
        let nc = NSWorkspace.shared.notificationCenter

        let sleepObserver = nc.addObserver(
            forName: NSWorkspace.willSleepNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.onWillSleepAction?()
            }
        }

        let wakeObserver = nc.addObserver(
            forName: NSWorkspace.didWakeNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.onDidWakeAction?()
            }
        }

        let willLaunchObserver = nc.addObserver(
            forName: NSWorkspace.willLaunchApplicationNotification,
            object: nil,
            queue: .main
        ) { [weak self] notification in
            guard let app = notification.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication,
                  app.bundleIdentifier == ProcessManager.claudeBundleId else {
                return
            }
            let pid = app.processIdentifier
            Task { @MainActor [weak self] in
                self?.handleClaudeAppLaunchedEvent(pid: pid)
            }
        }

        let didLaunchObserver = nc.addObserver(
            forName: NSWorkspace.didLaunchApplicationNotification,
            object: nil,
            queue: .main
        ) { [weak self] notification in
            guard let app = notification.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication,
                  app.bundleIdentifier == ProcessManager.claudeBundleId else {
                return
            }
            let pid = app.processIdentifier
            Task { @MainActor [weak self] in
                self?.handleClaudeAppLaunchedEvent(pid: pid)
            }
        }

        let terminateObserver = nc.addObserver(
            forName: NSWorkspace.didTerminateApplicationNotification,
            object: nil,
            queue: .main
        ) { [weak self] notification in
            guard let app = notification.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication,
                  app.bundleIdentifier == ProcessManager.claudeBundleId else {
                return
            }
            Task { @MainActor [weak self] in
                guard let self, self.isGuardingActive else { return }
                let gen = self.guardGeneration
                // 延迟 1s 复核防止 Electron app.relaunch() 间隙误撤防
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                guard self.isGuardingActive, self.guardGeneration == gen else { return }
                let bundleSnapshot = ProcessManager.snapshotRunningBundleIds()
                let appPath = self.activeConfig?.claudeAppPath ?? "/Applications/Claude.app"
                let guardCli = self.activeConfig?.guardClaudeCli ?? false
                let remainingTuple = await Task.detached(priority: .utility) { () -> (Int, Int) in
                    let desktop = ProcessManager.findClaudeProcesses(claudeAppPath: appPath, bundleMap: bundleSnapshot)
                    let cli = guardCli ? ProcessManager.findClaudeCliProcesses(claudeAppPath: appPath) : []
                    return (desktop.count, cli.count)
                }.value
                guard self.isGuardingActive, self.guardGeneration == gen else { return }
                if remainingTuple.0 == 0 && remainingTuple.1 == 0 {
                    self.stopGuarding()
                    self.onProcessExitedNormally?()
                }
            }
        }

        workspaceObservers = [sleepObserver, wakeObserver, willLaunchObserver, didLaunchObserver, terminateObserver]
    }

    private func handleClaudeAppLaunchedEvent(pid: pid_t) {
        if isControlledLaunchInProgress { return }

        // P1 修复：熔断锁定态优先级高于 guardRogueLaunch 开关，绝不可绕过红灯锁
        if isKillSwitchLocked {
            onTriggerKillSwitch?(
                "熔断锁定期间拦截到启动 Claude",
                "PID \(pid) 尝试绕过锁定启动，请先在 ClaudeGuard 中点击「重新体检」解锁"
            )
            return
        }

        guard let config = activeConfig, config.guardRogueLaunch else { return }

        let targetHost = isGuardingActive ? activeEffectiveHost : config.activePreset.proxyHost
        let targetPort = isGuardingActive ? activeEffectivePort : config.activePreset.proxyPort

        // 主线程禁止同步 fork /bin/ps，先纯内核读取 KERN_PROCARGS2
        let args = ProcessManager.arguments(for: pid, allowPsFallback: false)
        let cmd = args.joined(separator: " ")
        let hasProxy = ProcessManager.hasExpectedProxyArgument(
            commandLine: cmd,
            arguments: args,
            proxyHost: targetHost,
            proxyPort: targetPort,
            allowHttpScheme: true
        )

        if !hasProxy {
            onTriggerKillSwitch?(
                "Desktop 启动时未核实目标代理参数",
                "PID \(pid) \(args.isEmpty ? "未读到启动参数" : "代理参数缺失或不匹配")（\(targetHost):\(targetPort)），请通过 ClaudeGuard 启动"
            )
        } else if !isGuardingActive {
            // 非守护状态下手动带参启动亦不可放任无监管运行
            onTriggerKillSwitch?(
                "检测到脱离守护态的手动启动",
                "PID \(pid) 未经 ClaudeGuard 体检门禁启动，请点击「重新体检」并由 ClaudeGuard 启动"
            )
        }
    }

    private func installPathMonitor() {
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            // 过滤掉 AirDrop/接力等非路由虚接口（awdl/llw/anpi/bridge/lo），防止频繁误触发复验风暴
            let routingIfaces = path.availableInterfaces
                .filter { iface in
                    let n = iface.name.lowercased()
                    return !n.hasPrefix("awdl") && !n.hasPrefix("llw") && !n.hasPrefix("anpi")
                        && !n.hasPrefix("bridge") && !n.hasPrefix("lo")
                }
                .map { "\($0.name):\($0.type)" }
                .sorted()
                .joined(separator: ",")
            let status = path.status
            Task { @MainActor [weak self] in
                self?.handleNetworkPathChange(status: status, interfaceSignature: routingIfaces)
            }
        }
        monitor.start(queue: pathQueue)
        self.pathMonitor = monitor
    }

    private func handleNetworkPathChange(status: NWPath.Status, interfaceSignature: String) {
        defer {
            lastPathStatus = status
            lastInterfaceSignature = interfaceSignature
        }

        guard isGuardingActive else { return }

        if status != .satisfied {
            onTriggerKillSwitch?(
                "系统网络连接断开",
                "NWPathMonitor 检测到网络变为不可用状态，已立即熔断"
            )
            return
        }

        if let prevStatus = lastPathStatus, prevStatus == .satisfied,
           !lastInterfaceSignature.isEmpty, lastInterfaceSignature != interfaceSignature,
           let preset = activePreset, let config = activeConfig {
            let gen = guardGeneration
            let token = holds.begin(.path)
            onHoldSentinelRequested?(true)
            pathVerifyTask?.cancel()
            pathVerifyTask = Task { [weak self] in
                guard let self, !Task.isCancelled, self.guardGeneration == gen else { return }
                let probe = await PreFlightChecker.probeLocalPort(host: preset.proxyHost, port: preset.proxyPort, timeoutSec: 1.5)
                guard !Task.isCancelled, self.isGuardingActive, self.guardGeneration == gen else { return }
                if !probe.alive {
                    self.onTriggerKillSwitch?(
                        "网络切换后本地代理端口断连",
                        "接口变更为 \(interfaceSignature)，端口 \(preset.proxyPort) 不可达"
                    )
                    return
                }
                let passed = await self.runUpstreamVerificationWithRetry(
                    preset: preset,
                    blockedCountries: config.blockedCountries,
                    generation: gen,
                    triggerContext: "网络接口切换(\(interfaceSignature))"
                )
                if passed && self.holds.finish(.path, token: token) {
                    self.onHoldSentinelRequested?(false)
                }
            }
        }
    }

    deinit {
        pathMonitor?.cancel()
        for obs in workspaceObservers {
            NSWorkspace.shared.notificationCenter.removeObserver(obs)
        }
    }
}
