import Foundation
import AppKit

enum SafeLaunchError: LocalizedError {
    case appBundleMissing(String)
    case proxyModeUnsupported(String)
    case launchFailed(String)
    case verificationFailed(String)

    var errorDescription: String? {
        switch self {
        case .appBundleMissing(let path):
            return "未找到 Claude Desktop 应用或可执行文件：\(path)"
        case .proxyModeUnsupported(let msg):
            return "代理端口不满足安全锁定条件：\(msg)"
        case .launchFailed(let msg):
            return "启动 Claude Desktop 失败：\(msg)"
        case .verificationFailed(let msg):
            return "启动后安全复核未通过（已立即强杀防泄露）：\(msg)"
        }
    }
}

enum SafeLauncher {
    static func defaultClaudeConfigLibraryDir() -> URL {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Application Support", isDirectory: true)
        return appSupport
            .appendingPathComponent("Claude-3p", isDirectory: true)
            .appendingPathComponent("configLibrary", isDirectory: true)
    }

    /// 严格校验标准 36 位全小写 RFC 4122 UUID（符合 Claude Desktop /^[a-f0-9-]{36}$/）
    static func isValidLowercaseConfigId(_ id: String) -> Bool {
        id.count == 36 && id == id.lowercased() && UUID(uuidString: id) != nil
    }

    static func probeHttpConnectProxySupport(preset: ProxyPreset) async -> Bool {
        let resp = await PreFlightChecker.runCurl(arguments: [
            "-f", "-sS",
            "-x", "http://\(preset.proxyHost):\(preset.proxyPort)",
            "--connect-timeout", "3",
            "--max-time", "5",
            "https://claude.ai/cdn-cgi/trace"
        ])
        return resp.exitCode == 0 && resp.stdout.contains("ip=")
    }

    /// 同步官方本地策略库（~/Library/Application Support/Claude-3p/configLibrary）
    static func syncClaudeLocalConfigLibrary(
        preset: ProxyPreset,
        supportsHttpProxy: Bool,
        configLibraryDir: URL? = nil
    ) throws {
        try syncClaudeLocalConfigLibrary(
            effectiveProxyHost: preset.proxyHost,
            effectiveProxyPort: preset.proxyPort,
            supportsHttpProxy: supportsHttpProxy,
            configLibraryDir: configLibraryDir
        )
    }

    static func syncClaudeLocalConfigLibrary(
        effectiveProxyHost: String,
        effectiveProxyPort: Int,
        supportsHttpProxy: Bool,
        configLibraryDir: URL? = nil
    ) throws {
        let dir = configLibraryDir ?? defaultClaudeConfigLibraryDir()
        let fm = FileManager.default
        try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)

        let metaURL = dir.appendingPathComponent("_meta.json", isDirectory: false)
        var metaDict: [String: Any] = [:]
        if let metaData = try? Data(contentsOf: metaURL),
           let parsed = try? JSONSerialization.jsonObject(with: metaData) as? [String: Any] {
            metaDict = parsed
        }

        let appliedId: String
        if let existingId = metaDict["appliedId"] as? String, isValidLowercaseConfigId(existingId) {
            appliedId = existingId
        } else {
            appliedId = UUID().uuidString.lowercased()
            metaDict["appliedId"] = appliedId
        }

        var entries = (metaDict["entries"] as? [[String: Any]]) ?? []
        if !entries.contains(where: { ($0["id"] as? String) == appliedId }) {
            entries.append(["id": appliedId, "name": "ClaudeGuard"])
        }
        metaDict["entries"] = entries

        let metaOut = try JSONSerialization.data(withJSONObject: metaDict, options: [.prettyPrinted, .sortedKeys])
        try metaOut.write(to: metaURL, options: [.atomic])
        try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: metaURL.path)

        let configURL = dir.appendingPathComponent("\(appliedId).json", isDirectory: false)
        var configDict: [String: Any] = [:]
        if let cfgData = try? Data(contentsOf: configURL),
           let parsed = try? JSONSerialization.jsonObject(with: cfgData) as? [String: Any] {
            configDict = parsed
        }

        configDict["disableAutoUpdates"] = true
        if supportsHttpProxy {
            configDict["egressProxyUrl"] = "http://\(effectiveProxyHost):\(effectiveProxyPort)"
        } else {
            configDict.removeValue(forKey: "egressProxyUrl")
        }

        let cfgOut = try JSONSerialization.data(withJSONObject: configDict, options: [.prettyPrinted, .sortedKeys])
        try cfgOut.write(to: configURL, options: [.atomic])
        try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: configURL.path)
    }

    static func verifyClaudeLocalConfigLibraryIntegrity(
        expectedProxyHost: String,
        expectedProxyPort: Int,
        configLibraryDir: URL? = nil
    ) -> Bool {
        let dir = configLibraryDir ?? defaultClaudeConfigLibraryDir()
        let metaURL = dir.appendingPathComponent("_meta.json", isDirectory: false)
        guard let metaData = try? Data(contentsOf: metaURL),
              let meta = try? JSONSerialization.jsonObject(with: metaData) as? [String: Any],
              let appliedId = meta["appliedId"] as? String,
              isValidLowercaseConfigId(appliedId) else {
            return false
        }
        let cfgURL = dir.appendingPathComponent("\(appliedId).json", isDirectory: false)
        guard let cfgData = try? Data(contentsOf: cfgURL),
              let cfg = try? JSONSerialization.jsonObject(with: cfgData) as? [String: Any] else {
            return false
        }
        let autoUpdateOff = (cfg["disableAutoUpdates"] as? Bool) == true
        let expectedUrl = "http://\(expectedProxyHost):\(expectedProxyPort)"
        let proxyPinned = (cfg["egressProxyUrl"] as? String) == expectedUrl
        return autoUpdateOff && proxyPinned
    }

    private static func normalizedCleanAppPath(_ raw: String) -> String {
        var path = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        while path.count > 1 && path.hasSuffix("/") {
            path.removeLast()
        }
        return path
    }

    @MainActor
    static func launch(
        preset: ProxyPreset,
        config: AppConfig,
        sentinelPort: Int?,
        sessionNonce: String
    ) async throws -> [ClaudeProcessInfo] {
        let normalizedApp = normalizedCleanAppPath(config.claudeAppPath)
        let appURL = URL(fileURLWithPath: normalizedApp, isDirectory: true)
        let executablePath = "\(normalizedApp)/Contents/MacOS/Claude"

        guard FileManager.default.fileExists(atPath: appURL.path),
              FileManager.default.isExecutableFile(atPath: executablePath) else {
            throw SafeLaunchError.appBundleMissing(executablePath)
        }

        let effectiveHost: String
        let effectivePort: Int
        if let sentinelPort {
            // 本地哨兵代理天然双栈（HTTP CONNECT + SOCKS5），无需 5 秒探测且永不降级
            effectiveHost = "127.0.0.1"
            effectivePort = sentinelPort
            try syncClaudeLocalConfigLibrary(
                effectiveProxyHost: effectiveHost,
                effectiveProxyPort: effectivePort,
                supportsHttpProxy: true
            )
        } else {
            // 直连模式：绝不静默删除 egressProxyUrl，端口不支持 HTTP CONNECT 时明确报错阻断
            let httpSupported = await probeHttpConnectProxySupport(preset: preset)
            guard httpSupported else {
                throw SafeLaunchError.proxyModeUnsupported(
                    "直连模式下端口 \(preset.socks5Endpoint) 未响应 HTTP CONNECT，无法锁定 Claude Desktop 的 egressProxyUrl。建议在设置中开启「内置本地哨兵代理」以兼容纯 SOCKS5 端口。"
                )
            }
            effectiveHost = preset.proxyHost
            effectivePort = preset.proxyPort
            try syncClaudeLocalConfigLibrary(
                effectiveProxyHost: effectiveHost,
                effectiveProxyPort: effectivePort,
                supportsHttpProxy: true
            )
        }

        let proxyArg = "--proxy-server=socks5://\(effectiveHost):\(effectivePort)"
        let bypassArg = "--proxy-bypass-list=127.0.0.1;[::1];localhost"
        let webrtcArg = "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"

        let httpProxyUrl = "http://\(effectiveHost):\(effectivePort)"
        let socks5hUrl = "socks5h://\(effectiveHost):\(effectivePort)"

        let openConfig = NSWorkspace.OpenConfiguration()
        openConfig.activates = true
        openConfig.addsToRecentItems = false
        openConfig.createsNewApplicationInstance = false
        openConfig.arguments = [proxyArg, bypassArg, webrtcArg]
        // 全栈环境变量预注入 + CLAUDEGUARD_SESSION 派生进程印记（覆盖 MCP / Cowork / Node 子进程）
        openConfig.environment = [
            "HTTP_PROXY": httpProxyUrl,
            "http_proxy": httpProxyUrl,
            "HTTPS_PROXY": httpProxyUrl,
            "https_proxy": httpProxyUrl,
            "ALL_PROXY": socks5hUrl,
            "all_proxy": socks5hUrl,
            "NO_PROXY": "127.0.0.1,localhost,::1",
            "no_proxy": "127.0.0.1,localhost,::1",
            "NODE_USE_ENV_PROXY": "1",
            ProcessManager.sessionEnvKey: sessionNonce
        ]

        do {
            _ = try await NSWorkspace.shared.openApplication(at: appURL, configuration: openConfig)
        } catch {
            throw SafeLaunchError.launchFailed(error.localizedDescription)
        }

        // 消除 4.5s 启动盲区：启动后 1.5s 内每 250ms 执行脉冲审计（校验直连 Socket 与越权参数）
        let allowedPorts = Set([effectivePort] + config.allowedLocalIpcPorts)
        var latestRunning: [ClaudeProcessInfo] = []

        for _ in 0..<6 {
            try? await Task.sleep(nanoseconds: 250_000_000)
            let bundleSnapshot = ProcessManager.snapshotRunningBundleIds()
            let (procs, audit) = await Task.detached(priority: .userInitiated) {
                let p = ProcessManager.findClaudeProcesses(
                    claudeAppPath: config.claudeAppPath,
                    bundleMap: bundleSnapshot
                )
                let a = SocketAuditor.auditProcessesWithStatus(
                    pids: p.map(\.pid),
                    allowedLoopbackPorts: allowedPorts
                )
                return (p, a)
            }.value

            latestRunning = procs

            if let leak = audit.leaks.first {
                ProcessManager.killAllClaudeImmediately(claudeAppPath: config.claudeAppPath, bundleMap: bundleSnapshot)
                throw SafeLaunchError.verificationFailed("启动瞬间检测到直连外网/越权端口 Socket: PID \(leak.pid) \(leak.proto) -> \(leak.remoteDisplay)")
            }

            let rogueMains = procs.filter { proc in
                proc.isMainProcess && !ProcessManager.hasExpectedProxyArgument(
                    commandLine: proc.commandLine,
                    arguments: proc.arguments,
                    proxyHost: effectiveHost,
                    proxyPort: effectivePort,
                    allowHttpScheme: true
                )
            }
            if !rogueMains.isEmpty {
                ProcessManager.killAllClaudeImmediately(claudeAppPath: config.claudeAppPath, bundleMap: bundleSnapshot)
                throw SafeLaunchError.verificationFailed("检测到未携带 \(proxyArg) 的主进程（可能复用了未受控旧实例）")
            }
        }

        let validMain = latestRunning.first { proc in
            proc.isMainProcess && ProcessManager.hasExpectedProxyArgument(
                commandLine: proc.commandLine,
                arguments: proc.arguments,
                proxyHost: effectiveHost,
                proxyPort: effectivePort,
                allowHttpScheme: true
            )
        }

        if validMain == nil {
            let bundleSnapshot = ProcessManager.snapshotRunningBundleIds()
            ProcessManager.killAllClaudeImmediately(claudeAppPath: config.claudeAppPath, bundleMap: bundleSnapshot)
            if latestRunning.isEmpty {
                throw SafeLaunchError.verificationFailed("1.5 秒后未检测到存活的 Claude 主进程")
            } else {
                throw SafeLaunchError.verificationFailed("主进程未携带 \(proxyArg)")
            }
        }

        return latestRunning
    }
}
