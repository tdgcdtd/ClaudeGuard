import Foundation
import AppKit
import Darwin

struct ClaudeProcessInfo: Equatable, Sendable {
    var pid: pid_t
    var ppid: pid_t
    var startTimeSec: Int64
    var executablePath: String
    var arguments: [String]
    var commandLine: String
    var bundleIdentifier: String?
    var isMainProcess: Bool
}

struct DerivedChildProcessInfo: Equatable, Sendable {
    var pid: pid_t
    var ppid: pid_t
    var startTimeSec: Int64
    var executablePath: String
    var matchedBySessionStamp: Bool

    var isStampedDesktopCode: Bool {
        let root = NSHomeDirectory() + "/Library/Application Support/Claude/"
        guard matchedBySessionStamp, executablePath.hasPrefix(root),
              executablePath.hasSuffix("/claude.app/Contents/MacOS/claude"),
              (executablePath as NSString).standardizingPath == executablePath else { return false }
        return executablePath.hasPrefix(root + "claude-code-fixed/")
            || executablePath.hasPrefix(root + "claude-code/")
    }
}

struct ClaudeCliProcessInfo: Equatable, Sendable {
    var pid: pid_t
    var executablePath: String
    var arguments: [String]
    var environment: [String: String]
    var isNodeHosted: Bool
    var startTimeSec: Int64
}

struct SafeQuitReport: Equatable, Sendable {
    var initialRing1Pids: [pid_t]
    var initialCliPids: [pid_t] = []
    var gracefullyExitedCount: Int
    var forceKilledRing1Pids: [pid_t]
    var forceKilledCliPids: [pid_t] = []
    var cleanedRing2Pids: [pid_t]
    var remainingRing1Pids: [pid_t]
    var remainingCliPids: [pid_t] = []

    var isCompletelyClean: Bool { remainingRing1Pids.isEmpty && remainingCliPids.isEmpty }
    var totalAffectedCount: Int {
        Set(initialRing1Pids + initialCliPids + forceKilledRing1Pids + forceKilledCliPids + cleanedRing2Pids).count
    }
}

enum ProcessManager {
    static let claudeBundleId = "com.anthropic.claudefordesktop"
    static let claudeGuardBundleId = "com.claudeguard.app"
    static let sessionEnvKey = "CLAUDEGUARD_SESSION"

    // MARK: - 纯逻辑（供单元测试直接验证防误杀边界）

    static func normalizedAppPrefix(_ appPath: String) -> String? {
        var trimmed = appPath.trimmingCharacters(in: .whitespacesAndNewlines)
        while trimmed.count > 1 && trimmed.hasSuffix("/") {
            trimmed.removeLast()
        }
        guard !trimmed.isEmpty,
              trimmed != "/",
              trimmed.hasPrefix("/"),
              trimmed.hasSuffix(".app") else {
            return nil
        }
        return trimmed + "/"
    }

    static func normalizedAppPrefixes(_ appPath: String) -> [String] {
        guard let rawPrefix = normalizedAppPrefix(appPath) else { return [] }
        var prefixes: [String] = [rawPrefix]
        let resolvedPath = URL(fileURLWithPath: String(rawPrefix.dropLast())).resolvingSymlinksInPath().path
        if let resolvedPrefix = normalizedAppPrefix(resolvedPath), !prefixes.contains(resolvedPrefix) {
            prefixes.append(resolvedPrefix)
        }
        return prefixes
    }

    static func extractAppBundlePrefix(from executablePath: String) -> String? {
        guard let range = executablePath.range(of: ".app/Contents/") else { return nil }
        let appEnd = executablePath.index(range.lowerBound, offsetBy: 4)
        let bundleRoot = String(executablePath[..<appEnd])
        return normalizedAppPrefix(bundleRoot)
    }

    static func isTargetClaudeProcess(
        pid: pid_t,
        executablePath: String,
        bundleIdentifier: String?,
        claudeAppPath: String = "/Applications/Claude.app",
        extraAppPrefixes: [String] = [],
        selfPid: pid_t = ProcessInfo.processInfo.processIdentifier
    ) -> Bool {
        guard pid > 1, pid != selfPid else { return false }

        if bundleIdentifier == claudeGuardBundleId {
            return false
        }
        if executablePath.hasSuffix("/ClaudeGuard") || executablePath.contains("/ClaudeGuard.app/") {
            return false
        }

        if bundleIdentifier == claudeBundleId {
            return true
        }
        if let bid = bundleIdentifier, bid.hasPrefix("\(claudeBundleId).helper") {
            return true
        }
        for prefix in normalizedAppPrefixes(claudeAppPath) + extraAppPrefixes {
            if executablePath.hasPrefix(prefix) {
                return true
            }
        }
        return false
    }

    static func isMainClaudeExecutable(
        executablePath: String,
        bundleIdentifier: String?,
        claudeAppPath: String = "/Applications/Claude.app"
    ) -> Bool {
        for prefix in normalizedAppPrefixes(claudeAppPath) {
            if executablePath == "\(prefix)Contents/MacOS/Claude" {
                return true
            }
        }
        if bundleIdentifier == claudeBundleId && !executablePath.contains("/Frameworks/") {
            return true
        }
        return false
    }

    /// 严格代理参数校验（防 Chromium 尾部覆盖参数与 --no-proxy-server 绕过）
    static func hasExpectedProxyArgument(
        commandLine: String,
        arguments: [String],
        proxyHost: String,
        proxyPort: Int,
        allowHttpScheme: Bool = false
    ) -> Bool {
        let tokens: [String]
        if !arguments.isEmpty {
            tokens = arguments
        } else {
            tokens = commandLine.split(whereSeparator: { $0.isWhitespace }).map(String.init)
        }
        guard !tokens.isEmpty else { return false }

        // 禁止出现绕过开关
        for token in tokens {
            let lower = token.lowercased()
            if lower == "--no-proxy-server" || lower == "--proxy-bypass-list=*" || lower == "--proxy-bypass-list=<local>;*" {
                return false
            }
        }

        // Chromium 采用最后一个 --proxy-server= 参数，必须精确校验最后一个
        var lastProxyFlag: String?
        for idx in 0..<tokens.count {
            let tok = tokens[idx]
            if tok.hasPrefix("--proxy-server=") {
                lastProxyFlag = tok
            } else if tok == "--proxy-server", idx + 1 < tokens.count {
                lastProxyFlag = "--proxy-server=\(tokens[idx + 1])"
            }
        }

        guard let effectiveFlag = lastProxyFlag else { return false }
        let expectedSocks = "--proxy-server=socks5://\(proxyHost):\(proxyPort)"
        if effectiveFlag == expectedSocks {
            return true
        }
        if allowHttpScheme && effectiveFlag == "--proxy-server=http://\(proxyHost):\(proxyPort)" {
            return true
        }
        return false
    }

    /// 精准识别 Claude Code CLI 进程（严守防误杀红线：绝不匹配 zsh/grep/vim/ClaudeGuard/Claude.app 或无关 node 进程）
    static func isTargetClaudeCliProcess(
        pid: pid_t,
        executablePath: String,
        arguments: [String],
        claudeAppPath: String = "/Applications/Claude.app",
        selfPid: pid_t = ProcessInfo.processInfo.processIdentifier
    ) -> Bool {
        guard pid > 1, pid != selfPid else { return false }
        let trimmedPath = executablePath.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedPath.isEmpty else { return false }

        if trimmedPath.hasSuffix("/ClaudeGuard") || trimmedPath.contains("/ClaudeGuard.app/") {
            return false
        }
        if isTargetClaudeProcess(
            pid: pid,
            executablePath: trimmedPath,
            bundleIdentifier: nil,
            claudeAppPath: claudeAppPath,
            selfPid: selfPid
        ) {
            return false
        }

        let fileName = URL(fileURLWithPath: trimmedPath).lastPathComponent
        let resolvedPath = URL(fileURLWithPath: trimmedPath).resolvingSymlinksInPath().path

        // 形态 A：Anthropic 原生安装器（~/.local/share/claude/versions/<ver> 或 ~/.local/bin/claude）或 Homebrew Cask
        if trimmedPath.contains("/.local/share/claude/versions/")
            || resolvedPath.contains("/.local/share/claude/versions/")
            || trimmedPath.contains("/Caskroom/claude-code/")
            || resolvedPath.contains("/Caskroom/claude-code/") {
            return true
        }
        if fileName == "claude" {
            let allowedNativeRoots = [
                "/.local/bin/",
                "/.claude/local/",
                "/opt/homebrew/",
                "/usr/local/"
            ]
            if allowedNativeRoots.contains(where: { trimmedPath.contains($0) || resolvedPath.contains($0) }) {
                return true
            }
        }

        // 形态 B：npm / bun 全局安装的 @anthropic-ai/claude-code（必须精确命中脚本路径）
        if fileName == "node" || fileName == "bun" {
            let scriptCandidate = arguments.dropFirst().first { arg in
                !arg.isEmpty && !arg.hasPrefix("-")
            }
            if let script = scriptCandidate {
                let normalizedScript = script.trimmingCharacters(in: .whitespacesAndNewlines)
                let resolvedScript = URL(fileURLWithPath: normalizedScript).resolvingSymlinksInPath().path
                let exactSuffixes = [
                    "/bin/claude",
                    "/@anthropic-ai/claude-code/cli.js",
                    "/@anthropic-ai/claude-code/bin/claude",
                    "/.claude/local/node_modules/.bin/claude"
                ]
                if exactSuffixes.contains(where: { normalizedScript.hasSuffix($0) || resolvedScript.hasSuffix($0) }) {
                    return true
                }
            }
        }

        return false
    }

    /// 检查 CLI 进程环境变量是否显式指向了与当前活跃预设冲突的代理端口（如 Clash 7897 或跨区端口）
    static func conflictingCliProxyEnvironment(
        environment: [String: String],
        expectedHost: String,
        expectedPort: Int
    ) -> String? {
        let keys = ["https_proxy", "HTTPS_PROXY", "http_proxy", "HTTP_PROXY"]
        for key in keys {
            guard let raw = environment[key]?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !raw.isEmpty else {
                continue
            }
            guard let url = URL(string: raw),
                  let host = url.host?.lowercased(),
                  let port = url.port else {
                return "\(key) 已隐藏（格式异常）"
            }
            let normalizedExpectedHost = expectedHost.lowercased()
            let hostMatches = (host == normalizedExpectedHost)
                || (normalizedExpectedHost == "127.0.0.1" && (host == "localhost" || host == "::1"))
            if !hostMatches || port != expectedPort {
                return "\(key) 已隐藏（期望 \(expectedHost):\(expectedPort)）"
            }
        }
        return nil
    }

    static func parseKernProcArgs2(_ data: Data) -> [String] {
        parseKernProcArgs2WithEnv(data).arguments
    }

    /// 解析 Darwin KERN_PROCARGS2 缓冲区，同时提取完整 argv 与 envp（同 UID 非 root 完全可读）
    static func parseKernProcArgs2WithEnv(_ data: Data) -> (arguments: [String], environment: [String: String]) {
        guard data.count >= MemoryLayout<Int32>.size else { return ([], [:]) }
        let argc: Int32 = data.withUnsafeBytes { raw in
            raw.loadUnaligned(as: Int32.self)
        }
        guard argc > 0 && argc < 4096 else { return ([], [:]) }

        var index = MemoryLayout<Int32>.size
        let bytes = [UInt8](data)

        // 跳过可执行文件路径（到第一个 \0）
        while index < bytes.count && bytes[index] != 0 {
            index += 1
        }
        // 跳过路径后的所有填充 \0
        while index < bytes.count && bytes[index] == 0 {
            index += 1
        }

        var args: [String] = []
        args.reserveCapacity(Int(argc))
        while index < bytes.count && args.count < Int(argc) {
            let start = index
            while index < bytes.count && bytes[index] != 0 {
                index += 1
            }
            if index > start {
                let slice = bytes[start..<index]
                args.append(String(decoding: slice, as: UTF8.self))
            } else {
                args.append("")
            }
            index += 1
        }

        // argv 结束后可能存在对齐 \0，随后是连续 NUL 分隔的 envp (KEY=VALUE)
        while index < bytes.count && bytes[index] == 0 {
            index += 1
        }

        var env: [String: String] = [:]
        while index < bytes.count {
            let start = index
            while index < bytes.count && bytes[index] != 0 {
                index += 1
            }
            if index == start {
                break
            }
            let entry = String(decoding: bytes[start..<index], as: UTF8.self)
            if let eq = entry.firstIndex(of: "=") {
                let key = String(entry[..<eq])
                let val = String(entry[entry.index(after: eq)...])
                if !key.isEmpty {
                    env[key] = val
                }
            }
            index += 1
        }

        return (args, env)
    }

    // MARK: - 主线程安全快照 & Darwin libproc 系统级进程枚举

    @MainActor
    static func snapshotRunningBundleIds() -> [pid_t: String] {
        var map: [pid_t: String] = [:]
        for app in NSWorkspace.shared.runningApplications {
            if let bid = app.bundleIdentifier {
                map[app.processIdentifier] = bid
            }
        }
        return map
    }

    static func allProcessIds() -> [pid_t] {
        let estimated = proc_listallpids(nil, 0)
        guard estimated > 0 else { return [] }
        let capacity = Int(estimated) * 2 + 64
        var pids = [pid_t](repeating: 0, count: capacity)
        let bufferSize = Int32(capacity * MemoryLayout<pid_t>.stride)
        let actualCount = pids.withUnsafeMutableBufferPointer { buf in
            proc_listallpids(buf.baseAddress, bufferSize)
        }
        guard actualCount > 0 else { return [] }
        return Array(pids.prefix(Int(actualCount))).filter { $0 > 0 }
    }

    static func executablePath(for pid: pid_t) -> String? {
        var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        let length = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        guard length > 0 else { return nil }
        return String(cString: buffer)
    }

    struct BsdProcessMeta: Sendable {
        var ppid: pid_t
        var uid: uid_t
        var startTimeSec: Int64
        var startMicroseconds: UInt64
        var isStopped: Bool
    }

    static func bsdMeta(for pid: pid_t) -> BsdProcessMeta? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.stride)
        let result = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size)
        guard result == size else { return nil }
        return BsdProcessMeta(
            ppid: pid_t(info.pbi_ppid),
            uid: info.pbi_uid,
            startTimeSec: Int64(info.pbi_start_tvsec),
            startMicroseconds: UInt64(info.pbi_start_tvusec),
            isStopped: info.pbi_status == UInt32(SSTOP)
        )
    }

    static func parentPid(for pid: pid_t) -> pid_t {
        bsdMeta(for: pid)?.ppid ?? 0
    }

    static func procArgsAndEnv(for pid: pid_t) -> (arguments: [String], environment: [String: String])? {
        var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        var size: size_t = 0
        guard sysctl(&mib, UInt32(mib.count), nil, &size, nil, 0) == 0, size > 0 else {
            return nil
        }
        var data = Data(count: size)
        let status = data.withUnsafeMutableBytes { ptr -> Int32 in
            sysctl(&mib, UInt32(mib.count), ptr.baseAddress, &size, nil, 0)
        }
        guard status == 0 else { return nil }
        return parseKernProcArgs2WithEnv(data.prefix(size))
    }

    static func arguments(for pid: pid_t, allowPsFallback: Bool = true) -> [String] {
        if let parsed = procArgsAndEnv(for: pid), !parsed.arguments.isEmpty {
            if parsed.arguments.contains(where: { $0.hasPrefix("--") }) || !allowPsFallback {
                return parsed.arguments
            }
            let psArgs = fallbackPsCommandLine(for: pid)
            return psArgs.isEmpty ? parsed.arguments : psArgs
        }
        return allowPsFallback ? fallbackPsCommandLine(for: pid) : []
    }

    private static func fallbackPsCommandLine(for pid: pid_t) -> [String] {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/ps")
        process.arguments = ["-ww", "-p", "\(pid)", "-o", "command="]
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = FileHandle.nullDevice
        do {
            try process.run()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            guard process.terminationStatus == 0,
                  let text = String(data: data, encoding: .utf8)?
                    .trimmingCharacters(in: .whitespacesAndNewlines),
                  !text.isEmpty else {
                return []
            }
            return text.split(whereSeparator: { $0.isWhitespace }).map(String.init)
        } catch {
            return []
        }
    }

    /// 枚举 Ring 1 核心目标 Claude Desktop 进程（主进程 + 全部 Helper，支持符号链接与动态推导根路径）
    static func findClaudeProcesses(
        claudeAppPath: String = "/Applications/Claude.app",
        bundleMap: [pid_t: String]? = nil,
        includeHelperArguments: Bool = false
    ) -> [ClaudeProcessInfo] {
        let pids = allProcessIds()
        let resolvedBundleMap: [pid_t: String]
        if let bundleMap {
            resolvedBundleMap = bundleMap
        } else if Thread.isMainThread {
            resolvedBundleMap = MainActor.assumeIsolated { snapshotRunningBundleIds() }
        } else {
            resolvedBundleMap = [:]
        }
        let selfPid = ProcessInfo.processInfo.processIdentifier

        // 第一轮：收集可执行路径，若某主进程通过 bundleId 匹配，动态推导其真实 .app/ 前缀（解决非标准路径/符号链接漏掉 Helper）
        var pathCache: [pid_t: String] = [:]
        pathCache.reserveCapacity(pids.count)
        var dynamicPrefixes: [String] = []

        for pid in pids {
            guard pid > 1, pid != selfPid else { continue }
            let path = executablePath(for: pid) ?? ""
            pathCache[pid] = path
            if resolvedBundleMap[pid] == claudeBundleId,
               let rootPrefix = extractAppBundlePrefix(from: path),
               !dynamicPrefixes.contains(rootPrefix) {
                dynamicPrefixes.append(rootPrefix)
            }
        }

        var results: [ClaudeProcessInfo] = []
        for pid in pids {
            guard pid > 1, pid != selfPid else { continue }
            let path = pathCache[pid] ?? ""
            let bundleId = resolvedBundleMap[pid]
            guard isTargetClaudeProcess(
                pid: pid,
                executablePath: path,
                bundleIdentifier: bundleId,
                claudeAppPath: claudeAppPath,
                extraAppPrefixes: dynamicPrefixes,
                selfPid: selfPid
            ) else {
                continue
            }

            let meta = bsdMeta(for: pid)
            let isMain = isMainClaudeExecutable(
                executablePath: path,
                bundleIdentifier: bundleId,
                claudeAppPath: claudeAppPath
            ) || (bundleId == claudeBundleId && !path.contains("/Frameworks/"))

            // 仅主进程默认读取命令行参数，避免每 3 秒对所有 Helper 无谓调用 ps
            let args: [String]
            if (isMain || includeHelperArguments), meta?.ppid == getpid(), meta?.uid == getuid() {
                args = arguments(for: pid, allowPsFallback: !Thread.isMainThread)
            } else {
                args = []
            }
            let cmd = args.joined(separator: " ")

            results.append(
                ClaudeProcessInfo(
                    pid: pid,
                    ppid: meta?.ppid ?? 0,
                    startTimeSec: meta?.startTimeSec ?? 0,
                    executablePath: path,
                    arguments: args,
                    commandLine: cmd,
                    bundleIdentifier: bundleId,
                    isMainProcess: isMain
                )
            )
        }
        return results
    }

    /// 只从本次启动的父进程向下枚举，不读取其他应用、终端或 Node 进程的环境变量。
    static func descendants(of root: pid_t) -> [pid_t]? {
        guard root > 1 else { return nil }
        var visited: Set<pid_t> = [root]
        var queue = [root]
        var index = 0
        while index < queue.count {
            let parent = queue[index]
            index += 1
            let size = proc_listchildpids(parent, nil, 0)
            guard size >= 0 else {
                if errno == ESRCH && parent != root { continue }
                return nil
            }
            let stride = MemoryLayout<pid_t>.stride
            let capacity = max(32, Int(size) + 16)
            var children = [pid_t](repeating: 0, count: capacity)
            let count = children.withUnsafeMutableBufferPointer {
                proc_listchildpids(parent, $0.baseAddress, Int32(capacity * stride))
            }
            guard count >= 0, count < capacity else {
                if count < 0 && errno == ESRCH && parent != root { continue }
                return nil
            }
            for pid in children.prefix(Int(count)) where pid > 1 && !visited.contains(pid) {
                guard let meta = bsdMeta(for: pid) else {
                    if isPidAlive(pid) { return nil }
                    continue
                }
                guard meta.ppid == parent, meta.uid == getuid() else { continue }
                visited.insert(pid)
                queue.append(pid)
            }
        }
        return Array(queue.dropFirst())
    }

    static func isPidAlive(_ pid: pid_t) -> Bool {
        pid > 1 && (kill(pid, 0) == 0 || errno == EPERM)
    }
}
