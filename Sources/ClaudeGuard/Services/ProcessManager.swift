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
    static let donutBundleId = "com.donutbrowser"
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
                return "\(key)=\(raw)（格式异常）"
            }
            let normalizedExpectedHost = expectedHost.lowercased()
            let hostMatches = (host == normalizedExpectedHost)
                || (normalizedExpectedHost == "127.0.0.1" && (host == "localhost" || host == "::1"))
            if !hostMatches || port != expectedPort {
                return "\(key)=\(raw)（期望 \(expectedHost):\(expectedPort)）"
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
            if isMain || includeHelperArguments {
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

    /// 极轻量枚举运行中的 Claude Code CLI 进程（复写单块栈缓冲区 + 零堆分配路径剪枝，空闲巡检 CPU < 0.1%）
    static func findClaudeCliProcesses(
        claudeAppPath: String = "/Applications/Claude.app"
    ) -> [ClaudeCliProcessInfo] {
        let selfPid = ProcessInfo.processInfo.processIdentifier
        let myUid = getuid()
        var results: [ClaudeCliProcessInfo] = []
        var pathBuf = [CChar](repeating: 0, count: Int(MAXPATHLEN))
        let bufSize = UInt32(pathBuf.count)

        for pid in allProcessIds() where pid > 1 && pid != selfPid {
            let length = pathBuf.withUnsafeMutableBufferPointer { ptr -> Int32 in
                proc_pidpath(pid, ptr.baseAddress, bufSize)
            }
            guard length > 0 else { continue }

            // 零分配 C 层快速过滤：仅放行尾部为 /claude、/node、/bun 或包含官方 CLI 安装路径的进程
            let candidateMatch: (isCandidate: Bool, isNode: Bool) = pathBuf.withUnsafeBufferPointer { ptr in
                guard let base = ptr.baseAddress else { return (false, false) }
                let len = Int(length)
                let lastSlash = strrchr(base, Int32(UInt8(ascii: "/")))
                if let slash = lastSlash {
                    let namePtr = slash.advanced(by: 1)
                    if strcmp(namePtr, "claude") == 0 {
                        return (true, false)
                    }
                    if strcmp(namePtr, "node") == 0 || strcmp(namePtr, "bun") == 0 {
                        return (true, true)
                    }
                }
                if len > 20 && (strstr(base, "/.local/share/claude/versions/") != nil
                    || strstr(base, "/Caskroom/claude-code/") != nil) {
                    return (true, false)
                }
                return (false, false)
            }
            guard candidateMatch.isCandidate else { continue }

            guard let meta = bsdMeta(for: pid), meta.uid == myUid else { continue }

            let path = String(cString: pathBuf)
            let parsed = procArgsAndEnv(for: pid)
            let args = parsed?.arguments ?? []
            let env = parsed?.environment ?? [:]

            guard isTargetClaudeCliProcess(
                pid: pid,
                executablePath: path,
                arguments: args,
                claudeAppPath: claudeAppPath,
                selfPid: selfPid
            ) else {
                continue
            }

            results.append(
                ClaudeCliProcessInfo(
                    pid: pid,
                    executablePath: path,
                    arguments: args,
                    environment: env,
                    isNodeHosted: candidateMatch.isNode,
                    startTimeSec: meta.startTimeSec
                )
            )
        }

        return results.sorted { $0.pid < $1.pid }
    }

    /// 枚举 Ring 2 派生子进程（由 Claude Desktop 或 Claude Code CLI 派生的 MCP Server / Cowork / 工具进程）：
    /// 结合 (1) PPID 进程树 + 启动时间戳校验 与 (2) KERN_PROCARGS2 CLAUDEGUARD_SESSION 环境变量印记（防 double-fork 孤儿逃逸）
    static func findDerivedChildProcesses(
        ring1Processes: [ClaudeProcessInfo],
        cliProcesses: [ClaudeCliProcessInfo] = [],
        sessionNonce: String?
    ) -> [DerivedChildProcessInfo] {
        guard !ring1Processes.isEmpty || !cliProcesses.isEmpty else { return [] }
        let selfPid = ProcessInfo.processInfo.processIdentifier
        let currentUid = getuid()
        let rootPids = Set(ring1Processes.map(\.pid)).union(cliProcesses.map(\.pid))
        let allStarts = (ring1Processes.map(\.startTimeSec) + cliProcesses.map(\.startTimeSec)).filter { $0 > 0 }
        let minStartSec = allStarts.min() ?? 0

        let allPids = allProcessIds()
        var metaByPid: [pid_t: BsdProcessMeta] = [:]
        metaByPid.reserveCapacity(allPids.count)
        var childrenByParent: [pid_t: [pid_t]] = [:]

        for pid in allPids {
            guard pid > 1, pid != selfPid else { continue }
            guard let meta = bsdMeta(for: pid), meta.uid == currentUid else { continue }
            metaByPid[pid] = meta
            childrenByParent[meta.ppid, default: []].append(pid)
        }

        // 1. BFS 追溯所有直系与递归子孙进程（校验 child.startTimeSec >= parent.startTimeSec 防 PID 复用）
        var descendantPids: Set<pid_t> = []
        var queue: [(pid: pid_t, startSec: Int64)] = ring1Processes.map { ($0.pid, $0.startTimeSec) }
            + cliProcesses.map { ($0.pid, $0.startTimeSec) }
        var head = 0
        while head < queue.count {
            let current = queue[head]
            head += 1
            for childPid in childrenByParent[current.pid] ?? [] {
                guard !rootPids.contains(childPid), !descendantPids.contains(childPid) else { continue }
                guard let childMeta = metaByPid[childPid] else { continue }
                if current.startSec == 0 || childMeta.startTimeSec == 0 || childMeta.startTimeSec >= current.startSec - 1 {
                    descendantPids.insert(childPid)
                    queue.append((childPid, childMeta.startTimeSec))
                }
            }
        }

        // 2. 扫描同 UID 且启动时间 >= Claude 启动时间的候选进程，检测 KERN_PROCARGS2 里的 CLAUDEGUARD_SESSION 印记
        var stampedPids: Set<pid_t> = []
        if let nonce = sessionNonce, !nonce.isEmpty {
            for (pid, meta) in metaByPid {
                guard !rootPids.contains(pid) else { continue }
                if minStartSec > 0 && meta.startTimeSec > 0 && meta.startTimeSec < minStartSec - 2 {
                    continue
                }
                if let env = procArgsAndEnv(for: pid)?.environment, env[sessionEnvKey] == nonce {
                    stampedPids.insert(pid)
                }
            }
        }

        let merged = descendantPids.union(stampedPids)
        var results: [DerivedChildProcessInfo] = []
        results.reserveCapacity(merged.count)
        for pid in merged.sorted() {
            let path = executablePath(for: pid) ?? ""
            if path.hasSuffix("/ClaudeGuard") || path.contains("/ClaudeGuard.app/") {
                continue
            }
            let meta = metaByPid[pid]
            results.append(
                DerivedChildProcessInfo(
                    pid: pid,
                    ppid: meta?.ppid ?? 0,
                    startTimeSec: meta?.startTimeSec ?? 0,
                    executablePath: path,
                    matchedBySessionStamp: stampedPids.contains(pid)
                )
            )
        }
        return results
    }

    static func isPidAlive(_ pid: pid_t) -> Bool {
        guard pid > 1 else { return false }
        if Darwin.kill(pid, 0) == 0 {
            return true
        }
        return errno == EPERM
    }

    /// 优雅请求退出 Claude Desktop（主进程走 NSRunningApplication.terminate 触发正常保存落盘，兜底 SIGTERM）
    @MainActor
    static func requestGracefulTerminationForClaude(
        claudeAppPath: String = "/Applications/Claude.app"
    ) -> [pid_t] {
        let selfPid = ProcessInfo.processInfo.processIdentifier
        let bundleMap = snapshotRunningBundleIds()
        let initial = findClaudeProcesses(claudeAppPath: claudeAppPath, bundleMap: bundleMap)
        var signaledMainPids: Set<pid_t> = []

        for app in NSWorkspace.shared.runningApplications where app.bundleIdentifier == claudeBundleId {
            let pid = app.processIdentifier
            if pid > 1 && pid != selfPid {
                _ = app.terminate()
                signaledMainPids.insert(pid)
            }
        }

        // 若主进程未能通过 NSRunningApplication 匹配到（例如自定义路径安装），补发 SIGTERM
        for proc in initial where proc.isMainProcess && !signaledMainPids.contains(proc.pid) {
            _ = Darwin.kill(proc.pid, SIGTERM)
            signaledMainPids.insert(proc.pid)
        }

        // 若已无主进程存活但存在孤儿 Helper，直接向这些 Helper 发送 SIGTERM
        if signaledMainPids.isEmpty {
            for proc in initial {
                _ = Darwin.kill(proc.pid, SIGTERM)
            }
        }

        return initial.map(\.pid).sorted()
    }

    /// 清理带有本次 CLAUDEGUARD_SESSION 环境变量印记的 Ring 2 衍生子进程（严格防误杀无关进程）
    static func cleanupDerivedSessionChildren(
        sessionNonce: String?,
        graceMs: Int = 500
    ) -> [pid_t] {
        guard let nonce = sessionNonce?.trimmingCharacters(in: .whitespacesAndNewlines),
              !nonce.isEmpty else {
            return []
        }

        let selfPid = ProcessInfo.processInfo.processIdentifier
        let myUid = getuid()
        var stampedChildren: [(pid: pid_t, startTimeSec: Int64)] = []

        for pid in allProcessIds() where pid > 1 && pid != selfPid {
            guard let meta = bsdMeta(for: pid), meta.uid == myUid else { continue }
            guard let parsed = procArgsAndEnv(for: pid),
                  parsed.environment[sessionEnvKey] == nonce else {
                continue
            }
            let path = executablePath(for: pid) ?? ""
            if path.hasSuffix("/ClaudeGuard") || path.contains("/ClaudeGuard.app/") {
                continue
            }
            stampedChildren.append((pid: pid, startTimeSec: meta.startTimeSec))
        }

        guard !stampedChildren.isEmpty else { return [] }

        var affected: Set<pid_t> = []
        for child in stampedChildren {
            if Darwin.kill(child.pid, SIGTERM) == 0 {
                affected.insert(child.pid)
            }
        }

        if graceMs > 0 {
            let deadline = Date().addingTimeInterval(Double(graceMs) / 1000.0)
            while Date() < deadline {
                let anyAlive = stampedChildren.contains { isPidAlive($0.pid) }
                if !anyAlive {
                    return Array(affected).sorted()
                }
                usleep(40_000)
            }
        }

        for child in stampedChildren where isPidAlive(child.pid) {
            if let meta = bsdMeta(for: child.pid), child.startTimeSec > 0, meta.startTimeSec != child.startTimeSec {
                continue
            }
            let currentPath = executablePath(for: child.pid) ?? ""
            if currentPath.hasSuffix("/ClaudeGuard") || currentPath.contains("/ClaudeGuard.app/") {
                continue
            }
            if Darwin.kill(child.pid, SIGKILL) == 0 {
                affected.insert(child.pid)
            }
        }
        return Array(affected).sorted()
    }

    /// 熔断秒杀：先原子 SIGSTOP 全部受控进程阻止主进程继续派生新 Helper，再先主后子 SIGKILL
    @discardableResult
    static func killAllClaudeImmediately(
        claudeAppPath: String = "/Applications/Claude.app",
        bundleMap: [pid_t: String]? = nil
    ) -> [pid_t] {
        var killed: Set<pid_t> = []
        let firstPass = findClaudeProcesses(claudeAppPath: claudeAppPath, bundleMap: bundleMap)
        for proc in firstPass {
            _ = Darwin.kill(proc.pid, SIGSTOP)
        }
        let sortedFirst = firstPass.sorted { ($0.isMainProcess ? 0 : 1) < ($1.isMainProcess ? 0 : 1) }
        for proc in sortedFirst {
            _ = Darwin.kill(proc.pid, SIGKILL)
            killed.insert(proc.pid)
        }
        if !firstPass.isEmpty {
            usleep(40_000)
            let secondPass = findClaudeProcesses(claudeAppPath: claudeAppPath, bundleMap: bundleMap)
            for proc in secondPass {
                _ = Darwin.kill(proc.pid, SIGKILL)
                killed.insert(proc.pid)
            }
        }
        return Array(killed).sorted()
    }

    /// 熔断秒杀所有运行中的 Claude Code CLI 进程（严守防误杀红线，先 SIGSTOP 再 SIGKILL）
    @discardableResult
    static func killAllClaudeCliImmediately(
        claudeAppPath: String = "/Applications/Claude.app"
    ) -> [pid_t] {
        var killed: Set<pid_t> = []
        let firstPass = findClaudeCliProcesses(claudeAppPath: claudeAppPath)
        for proc in firstPass {
            _ = Darwin.kill(proc.pid, SIGSTOP)
        }
        for proc in firstPass {
            _ = Darwin.kill(proc.pid, SIGKILL)
            killed.insert(proc.pid)
        }
        if !firstPass.isEmpty {
            usleep(40_000)
            let secondPass = findClaudeCliProcesses(claudeAppPath: claudeAppPath)
            for proc in secondPass {
                _ = Darwin.kill(proc.pid, SIGKILL)
                killed.insert(proc.pid)
            }
        }
        return Array(killed).sorted()
    }

    /// 向运行中的 Claude Code CLI 进程发送优雅退出信号 (SIGTERM)
    @discardableResult
    static func requestGracefulTerminationForClaudeCli(
        claudeAppPath: String = "/Applications/Claude.app"
    ) -> [pid_t] {
        let procs = findClaudeCliProcesses(claudeAppPath: claudeAppPath)
        for proc in procs {
            _ = Darwin.kill(proc.pid, SIGTERM)
        }
        return procs.map(\.pid).sorted()
    }

    /// 精准强杀单个逃逸的 Ring 2 派生子进程（校验启动时间戳与非自杀防线，防 PID 复用误杀）
    @discardableResult
    static func killDerivedChildSafely(_ child: DerivedChildProcessInfo) -> Bool {
        let selfPid = ProcessInfo.processInfo.processIdentifier
        guard child.pid > 1, child.pid != selfPid else { return false }
        if let meta = bsdMeta(for: child.pid), child.startTimeSec > 0, meta.startTimeSec != child.startTimeSec {
            return false
        }
        let currentPath = executablePath(for: child.pid) ?? ""
        if currentPath.hasSuffix("/ClaudeGuard") || currentPath.contains("/ClaudeGuard.app/") {
            return false
        }
        return Darwin.kill(child.pid, SIGKILL) == 0
    }

    /// 休眠保活冻结闸门：对所有 Ring 1 Claude 进程发 SIGSTOP（0ms 冻结，100% 保留窗口与草稿，杜绝唤醒抖动发包）
    @discardableResult
    static func freezeClaudeProcesses(
        claudeAppPath: String = "/Applications/Claude.app",
        bundleMap: [pid_t: String]? = nil
    ) -> [pid_t] {
        let procs = findClaudeProcesses(claudeAppPath: claudeAppPath, bundleMap: bundleMap)
        var frozen: [pid_t] = []
        for proc in procs {
            if Darwin.kill(proc.pid, SIGSTOP) == 0 {
                frozen.append(proc.pid)
            }
        }
        return frozen.sorted()
    }

    /// 唤醒复检通过后解冻（复核进程仍属于 Claude 才发 SIGCONT）
    @discardableResult
    static func unfreezeClaudeProcesses(
        _ pids: [pid_t],
        claudeAppPath: String = "/Applications/Claude.app"
    ) -> [pid_t] {
        let selfPid = ProcessInfo.processInfo.processIdentifier
        var resumed: [pid_t] = []
        for pid in pids where pid > 1 && pid != selfPid {
            let path = executablePath(for: pid) ?? ""
            guard isTargetClaudeProcess(pid: pid, executablePath: path, bundleIdentifier: nil, claudeAppPath: claudeAppPath, selfPid: selfPid) else {
                continue
            }
            if Darwin.kill(pid, SIGCONT) == 0 {
                resumed.append(pid)
            }
        }
        return resumed
    }

    /// 清理残留或休眠切断：对残留进程先 SIGTERM 最多等 graceMs，超时 SIGKILL（graceMs == 0 时直接 SIGKILL）
    @discardableResult
    static func terminateClaudeGracefullyThenKill(
        claudeAppPath: String = "/Applications/Claude.app",
        graceMs: Int = 300
    ) -> [pid_t] {
        if graceMs <= 0 {
            return killAllClaudeImmediately(claudeAppPath: claudeAppPath)
        }
        let initial = findClaudeProcesses(claudeAppPath: claudeAppPath)
        guard !initial.isEmpty else { return [] }

        var affected: Set<pid_t> = []
        for proc in initial {
            _ = Darwin.kill(proc.pid, SIGTERM)
            affected.insert(proc.pid)
        }

        let deadline = Date().addingTimeInterval(Double(graceMs) / 1000.0)
        while Date() < deadline {
            let remaining = findClaudeProcesses(claudeAppPath: claudeAppPath)
            if remaining.isEmpty {
                return Array(affected).sorted()
            }
            usleep(30_000)
        }

        let stubborn = findClaudeProcesses(claudeAppPath: claudeAppPath)
        for proc in stubborn {
            _ = Darwin.kill(proc.pid, SIGKILL)
            affected.insert(proc.pid)
        }
        return Array(affected).sorted()
    }

    /// 合盖休眠时可选关闭 Donut Browser（强杀前复核可执行路径防 PID 复用误杀）
    @discardableResult
    static func terminateDonutOnSleep(graceMs: Int = 300) -> [pid_t] {
        let selfPid = ProcessInfo.processInfo.processIdentifier
        let bundleMap: [pid_t: String] = Thread.isMainThread
            ? MainActor.assumeIsolated { snapshotRunningBundleIds() }
            : [:]
        var targetPids: [pid_t] = []

        if Thread.isMainThread {
            for app in NSWorkspace.shared.runningApplications where app.bundleIdentifier == donutBundleId {
                if app.processIdentifier != selfPid {
                    _ = app.terminate()
                    targetPids.append(app.processIdentifier)
                }
            }
        }

        for pid in allProcessIds() where pid != selfPid {
            let path = executablePath(for: pid) ?? ""
            let bid = bundleMap[pid]
            if bid == donutBundleId || path.hasPrefix("/Applications/Donut.app/") {
                if !targetPids.contains(pid) {
                    targetPids.append(pid)
                }
                _ = Darwin.kill(pid, SIGTERM)
            }
        }

        guard !targetPids.isEmpty else { return [] }

        let deadline = Date().addingTimeInterval(Double(max(0, graceMs)) / 1000.0)
        while Date() < deadline {
            if targetPids.allSatisfy({ !isPidAlive($0) }) {
                return targetPids
            }
            usleep(30_000)
        }

        for pid in targetPids where isPidAlive(pid) {
            let currentPath = executablePath(for: pid) ?? ""
            if currentPath.hasPrefix("/Applications/Donut.app/") {
                _ = Darwin.kill(pid, SIGKILL)
            }
        }
        return targetPids
    }
}
