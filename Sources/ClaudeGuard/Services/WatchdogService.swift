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
    private weak var gate: LocalSentinelProxy?
    private let pathMonitor = NWPathMonitor()
    private var observers: [NSObjectProtocol] = []
    private var activeConfig: AppConfig?
    private var owned: ManagedProcess?
    private var verification: Task<Void, Never>?
    private var audit: Task<Void, Never>?
    private var generation = UUID()
    private var pending = VerificationHolds()
    private var warningOnExternalLaunch = true
    var isControlledLaunchInProgress = false
    var isKillSwitchLocked = false
    var onTriggerKillSwitch: ((String, String) -> Void)?
    var onProcessExitedNormally: (() -> Void)?
    var onProcessCountUpdated: ((Int, Int, Int) -> Void)?
    var onIpVerifiedUpdated: ((Date) -> Void)?
    var onWillSleepAction: (() -> Void)?
    var onDidWakeAction: (() -> Void)?
    var onSecurityWarning: ((String, String) -> Void)?

    func installSystemListeners(initialConfig: AppConfig, sentinel: LocalSentinelProxy) {
        gate = sentinel
        updateConfigSnapshot(initialConfig)
        let center = NSWorkspace.shared.notificationCenter
        observers.append(center.addObserver(forName: NSWorkspace.willSleepNotification, object: nil, queue: .main) { [weak self, weak sentinel] _ in
            sentinel?.hold()
            MainActor.assumeIsolated { self?.onWillSleepAction?() }
        })
        observers.append(center.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: .main) { [weak self, weak sentinel] _ in
            sentinel?.hold()
            MainActor.assumeIsolated { self?.onDidWakeAction?() }
        })
        observers.append(center.addObserver(forName: NSWorkspace.didLaunchApplicationNotification, object: nil, queue: .main) { [weak self] note in
            guard let app = note.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication,
                  app.bundleIdentifier == ProcessManager.claudeBundleId else { return }
            MainActor.assumeIsolated {
                guard let self, self.warningOnExternalLaunch, app.processIdentifier != SafeLauncher.desktop?.pid else { return }
                self.onSecurityWarning?("发现外部 Claude 会话", "外部启动的进程未受保护，请保存工作后自行退出。")
            }
        })
        let initial = FirstPath()
        pathMonitor.pathUpdateHandler = { [weak self, weak sentinel] path in
            if initial.take() && path.status == .satisfied { return }
            sentinel?.hold()
            Task { @MainActor [weak self] in self?.restartVerification(.path) }
        }
        pathMonitor.start(queue: DispatchQueue(label: "com.claudeguard.path"))
    }

    private final class FirstPath: @unchecked Sendable {
        private var first = true // 仅由 NWPathMonitor 的串行回调队列访问
        func take() -> Bool { defer { first = false }; return first }
    }

    func updateConfigSnapshot(_ config: AppConfig) {
        warningOnExternalLaunch = config.guardRogueLaunch
    }

    func startGuarding(config: AppConfig, process: ManagedProcess?) {
        stopGuarding()
        guard let process, process.isCurrent, let port = gate?.listeningPort else {
            fail("缺少已验证会话或哨兵端口")
            return
        }
        owned = process
        activeConfig = config
        let session = generation
        audit = Task { [weak self] in
            while !Task.isCancelled {
                guard process.process.isRunning else {
                    if let self, session == self.generation {
                        self.gate?.hold()
                        self.onProcessExitedNormally?()
                    }
                    return
                }
                let outcome = await Task.detached(priority: .userInitiated) { () -> (Int, String?) in
                    guard process.isCurrent, let children = ProcessManager.descendants(of: process.pid) else {
                        return (0, "无法核对受管进程树")
                    }
                    let result = SocketAuditor.auditProcessesWithStatus(pids: [process.pid] + children, allowedLoopbackPorts: [port])
                    if !result.auditFailedPids.isEmpty { return (children.count, "主进程或子进程连接审计失败") }
                    if !result.leaks.isEmpty { return (children.count, "发现未授权连接") }
                    return (children.count, nil)
                }.value
                guard !Task.isCancelled, let self, self.generation == session else { return }
                if let issue = outcome.1 { self.fail(issue); return }
                self.onProcessCountUpdated?(1, 0, outcome.0)
                let probe = await PreFlightChecker.probeLocalPort(host: config.activePreset.proxyHost,
                                                                  port: config.activePreset.proxyPort, timeoutSec: 1)
                guard !Task.isCancelled, self.generation == session else { return }
                if !probe.alive { self.fail("上游端口未响应"); return }
                try? await Task.sleep(nanoseconds: 1_000_000_000)
            }
        }
        scheduleVerification(immediate: false)
    }

    func triggerUrgentUpstreamVerify(reason: String) {
        gate?.hold()
        restartVerification(.urgent)
    }

    private func restartVerification(_ source: VerificationHolds.Source) {
        guard activeConfig != nil else { return }
        // 合并所有来源为一次全量复查；新一轮必须在最后一次断流之后才开始。
        pending = VerificationHolds()
        let token = pending.begin(source)
        scheduleVerification(immediate: true, source: source, token: token)
    }

    private func scheduleVerification(immediate: Bool, source: VerificationHolds.Source = .urgent, token: UUID? = nil) {
        verification?.cancel()
        guard let config = activeConfig, let gate else { return }
        let session = generation
        verification = Task { [weak self] in
            var urgent = immediate
            while !Task.isCancelled {
                if !urgent {
                    try? await Task.sleep(nanoseconds: UInt64(config.exitIpVerifyIntervalSec) * 1_000_000_000)
                }
                guard !Task.isCancelled else { return }
                let revision = gate.verificationID
                let result = await PreFlightChecker.verifyUpstreamExit(preset: config.activePreset,
                                                                        blockedCountries: config.blockedCountries)
                guard let self, !Task.isCancelled, self.generation == session else { return }
                guard case .matched = result else {
                    self.fail("出口、地区或双栈站点复验未通过")
                    return
                }
                if urgent, let token, !self.pending.finish(source, token: token) { return }
                guard gate.authorize(after: revision) else {
                    self.fail("网络状态已变化，前一次检查结果失效")
                    return
                }
                self.onIpVerifiedUpdated?(Date())
                urgent = false
            }
        }
    }

    private func fail(_ reason: String) {
        gate?.hold()
        stopGuarding()
        onTriggerKillSwitch?(reason, "已停止代理转发")
    }

    func stopGuarding() {
        generation = UUID()
        verification?.cancel()
        audit?.cancel()
        verification = nil
        audit = nil
        activeConfig = nil
        owned = nil
        pending = VerificationHolds()
    }

    deinit {
        pathMonitor.cancel()
        verification?.cancel()
        audit?.cancel()
        for observer in observers { NSWorkspace.shared.notificationCenter.removeObserver(observer) }
    }
}
