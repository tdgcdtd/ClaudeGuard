import Foundation
import Darwin
import Security

struct LaunchFailure: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

/// 持有本次启动的 Process 和完整出生时间，绝不按应用名或端口向进程发送信号。
final class ManagedProcess: @unchecked Sendable {
    let process: Process
    let pid: pid_t
    private let birth: ProcessManager.BsdProcessMeta

    init(_ process: Process) throws {
        self.process = process
        pid = process.processIdentifier
        guard process.isRunning, pid > 1, let info = ProcessManager.bsdMeta(for: pid),
              info.ppid == getpid(), info.uid == getuid(), info.startTimeSec > 0 else {
            if process.isRunning { process.terminate() }
            throw LaunchFailure("无法确认受管进程身份，启动已中止")
        }
        birth = info
    }

    var isCurrent: Bool {
        guard process.isRunning, let info = ProcessManager.bsdMeta(for: pid) else { return false }
        return info.ppid == getpid() && info.uid == birth.uid && info.startTimeSec == birth.startTimeSec
            && info.startMicroseconds == birth.startMicroseconds
    }

    @discardableResult
    func signal(_ number: Int32) -> [pid_t] {
        guard isCurrent else { return [] }
        if number == SIGTERM, ProcessManager.bsdMeta(for: pid)?.isStopped == true { _ = kill(pid, SIGCONT) }
        guard isCurrent, kill(pid, number) == 0 else { return [] }
        return [pid]
    }
}

enum SafeLauncher {
    @MainActor static private(set) var desktop: ManagedProcess?

    /// macOS 兼容性限制见 README。系统不支持该策略时不得降级为普通启动。
    static func profile(port: Int) throws -> String {
        guard (1...65535).contains(port) else { throw LaunchFailure("无有效哨兵端口") }
        return """
        (version 1)
        (allow default)
        (deny network-outbound)
        (allow network-outbound (remote unix-socket))
        (deny network-outbound (remote unix-socket (path "/private/var/run/mDNSResponder")))
        (allow network-outbound (remote tcp "localhost:\(port)"))
        """
    }

    static func environment(port: Int, nonce: String,
                            inheriting source: [String:String] = ProcessInfo.processInfo.environment) throws -> [String:String] {
        guard (1...65535).contains(port), UUID(uuidString: nonce) != nil else {
            throw LaunchFailure("无有效的受管会话")
        }
        var env = source.filter {
            let key = $0.key.uppercased()
            return !key.hasSuffix("_PROXY") && !key.hasPrefix("DYLD_") &&
                !["PROXY", "NODE_OPTIONS", "ELECTRON_RUN_AS_NODE", "BASH_ENV", "ENV"].contains(key)
        }
        let http = "http://127.0.0.1:\(port)"
        for key in ["http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"] { env[key] = http }
        for key in ["all_proxy", "ALL_PROXY"] { env[key] = "socks5h://127.0.0.1:\(port)" }
        for key in ["no_proxy", "NO_PROXY"] { env[key] = "127.0.0.1,localhost,::1" }
        env[ProcessManager.sessionEnvKey] = nonce
        return env
    }

    static func spawn(executable: URL, arguments: [String], port: Int, nonce: String) throws -> ManagedProcess {
        try IsolationCheck.run()
        let sandbox = "/usr/bin/sandbox-exec"
        guard FileManager.default.isExecutableFile(atPath: sandbox),
              FileManager.default.isExecutableFile(atPath: executable.path) else {
            throw LaunchFailure("缺少受限启动工具或目标程序，拒绝无保护启动")
        }
        let child = Process()
        child.executableURL = URL(fileURLWithPath: sandbox)
        child.arguments = ["-p", try profile(port: port), executable.path] + arguments
        child.environment = try environment(port: port, nonce: nonce)
        try child.run()
        return try ManagedProcess(child)
    }

    @MainActor static func launch(config: AppConfig, sentinelPort: Int?, sessionNonce: String) async throws -> Int {
        guard let port = sentinelPort, port != config.activePreset.proxyPort, desktop?.isCurrent != true else {
            throw LaunchFailure("缺少独立哨兵，或已有受管会话")
        }
        let app = URL(fileURLWithPath: config.claudeAppPath).resolvingSymlinksInPath()
        guard let bundle = Bundle(url: app), bundle.bundleIdentifier == ProcessManager.claudeBundleId,
              let binary = bundle.executableURL?.resolvingSymlinksInPath(),
              binary.path.hasPrefix(app.path + "/Contents/MacOS/"),
              ProcessManager.findClaudeProcesses(claudeAppPath: app.path).isEmpty else {
            throw LaunchFailure("请核对 Claude.app 路径并退出已有的 Claude 桌面会话")
        }
        let valid = await Task.detached(priority: .userInitiated) {
            var code: SecStaticCode?
            var requirement: SecRequirement?
            let rule = "anchor apple generic and identifier \"" + ProcessManager.claudeBundleId + "\""
            return SecStaticCodeCreateWithPath(app as CFURL, [], &code) == errSecSuccess &&
                SecRequirementCreateWithString(rule as CFString, [], &requirement) == errSecSuccess &&
                code.map { SecStaticCodeCheckValidity($0, [], requirement) } == errSecSuccess
        }.value
        guard valid, !Task.isCancelled, ProcessManager.findClaudeProcesses(claudeAppPath: app.path).isEmpty else {
            throw LaunchFailure("应用签名或启动状态异常")
        }
        let args = ["--proxy-server=socks5://127.0.0.1:\(port)", "--disable-quic",
                    "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
                    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"]
        let owned = try spawn(executable: binary, arguments: args, port: port, nonce: sessionNonce)
        desktop = owned
        try await Task.sleep(nanoseconds: 400_000_000)
        guard owned.isCurrent, ProcessManager.executablePath(for: owned.pid) == binary.path else {
            owned.signal(SIGTERM)
            throw LaunchFailure("受限启动失败，未切换到普通启动")
        }
        return 1
    }
}
