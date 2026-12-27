import AppKit
import Darwin
import Foundation

/// CLI 主动加入本次会话。普通 claude 命令及 Orca 等第三方进程不在保护范围内。
@MainActor
final class ClaudeCliGuard {
    private let gate = LocalSentinelProxy()
    private let monitor = WatchdogService()
    private let watcher = ClashControllerWatcher()
    private var child: ManagedProcess?
    private var interrupted = false

    static func resolveCLI() throws -> URL {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let candidates = [home + "/.local/bin/claude", "/opt/homebrew/bin/claude", "/usr/local/bin/claude"]
        guard let path = candidates.first(where: { FileManager.default.isExecutableFile(atPath: $0) }) else {
            throw LaunchFailure("未找到 claude，请检查 ~/.local/bin、/opt/homebrew/bin 或 /usr/local/bin")
        }
        return URL(fileURLWithPath: path).resolvingSymlinksInPath()
    }

    private func abort(_ message: String) {
        guard !interrupted else { return }
        interrupted = true
        gate.shutGateImmediately()
        monitor.stopGuarding()
        watcher.stop()
        child?.signal(SIGTERM)
        FileHandle.standardError.write(Data(("ClaudeGuard · " + EventLogger.redact(message) + "\n").utf8))
    }

    func run(arguments: [String]) async -> Int32 {
        defer {
            gate.shutGateImmediately()
            monitor.stopGuarding()
            watcher.stop()
        }
        do {
            let executable = try Self.resolveCLI()
            let loaded = ConfigStore().loadWithDiagnostics()
            guard loaded.errorMessage == nil else { throw LaunchFailure("配置不可用，拒绝启动") }
            let config = loaded.config
            let preset = config.activePreset
            guard !config.requiresCrossRegionConfirmation(for: preset.id) else {
                throw LaunchFailure("地区已变更，请先在桌面端确认新预设")
            }
            if preset.strictTimezoneCheck, !preset.expectedTimezone.isEmpty,
               TimeZone.autoupdatingCurrent.identifier != preset.expectedTimezone {
                throw LaunchFailure("时区不符合预设")
            }
            monitor.installSystemListeners(initialConfig: config, sentinel: gate)
            monitor.onWillSleepAction = { [weak self] in self?.abort("进入休眠，已停止 CLI 转发") }
            monitor.onDidWakeAction = { [weak self] in self?.abort("唤醒后请重新启动受管 CLI") }
            monitor.onTriggerKillSwitch = { [weak self] reason, _ in self?.abort(reason) }
            gate.onSecurityEvent = { [weak self, weak gate] event in
                if case .upstreamAnomaly = event {
                    gate?.hold()
                    Task { @MainActor in self?.monitor.triggerUrgentUpstreamVerify(reason: "上游连接异常") }
                }
            }
            let port = try await gate.start(upstreamHost: preset.proxyHost, upstreamPort: preset.proxyPort)
            let id = gate.verificationID
            let verified = await PreFlightChecker.verifyUpstreamExit(preset: preset, blockedCountries: config.blockedCountries)
            guard case .matched = verified, !interrupted, gate.authorize(after: id) else {
                throw LaunchFailure("出口验证失败或网络已变化，未运行 claude")
            }
            let launched = try SafeLauncher.spawn(executable: executable, arguments: arguments, port: port,
                                                   nonce: UUID().uuidString.lowercased())
            child = launched
            monitor.startGuarding(config: config, process: launched)
            watcher.onTopologyChanged = { [weak self, weak gate] _ in
                gate?.hold()
                Task { @MainActor in self?.monitor.triggerUrgentUpstreamVerify(reason: "代理组变化") }
            }
            if !config.clashControllerUrl.isEmpty {
                watcher.start(controllerUrl: config.clashControllerUrl, secret: "")
            }
            // Foundation.Process 为子进程分配进程组，交还控制终端以支持交互输入和 Ctrl-C。
            let parentGroup = getpgrp()
            let foreground = tcgetpgrp(STDIN_FILENO) == parentGroup && getpgid(launched.pid) == launched.pid
            if foreground {
                signal(SIGTTOU, SIG_IGN)
                if tcsetpgrp(STDIN_FILENO, launched.pid) == 0 { launched.signal(SIGCONT) }
            }
            defer {
                if foreground { _ = tcsetpgrp(STDIN_FILENO, parentGroup); signal(SIGTTOU, SIG_DFL) }
            }
            while launched.process.isRunning {
                try await Task.sleep(nanoseconds: 100_000_000)
            }
            return interrupted ? 1 : launched.process.terminationStatus
        } catch {
            abort(error.localizedDescription)
            return 1
        }
    }
}
