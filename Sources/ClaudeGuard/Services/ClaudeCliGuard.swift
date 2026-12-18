import Foundation

enum ClaudeCliProxyStatus: Equatable, Sendable {
    case synced(proxyUrl: String)
    case mismatched(actual: String?, expected: String)
    case missingFile(expected: String)
    case unreadable(String)

    var isSynced: Bool {
        if case .synced = self { return true }
        return false
    }
}

enum ClaudeCliGuard {
    static func defaultSettingsURL() -> URL {
        URL(fileURLWithPath: NSHomeDirectory(), isDirectory: true)
            .appendingPathComponent(".claude", isDirectory: true)
            .appendingPathComponent("settings.json", isDirectory: false)
    }

    static func expectedHttpProxyUrl(for preset: ProxyPreset) -> String {
        "http://\(preset.proxyHost):\(preset.proxyPort)"
    }

    /// 检查 ~/.claude/settings.json 中的代理配置是否与目标预设 100% 一致
    static func inspectSettingsProxy(
        for preset: ProxyPreset,
        settingsURL: URL? = nil
    ) -> ClaudeCliProxyStatus {
        let url = settingsURL ?? defaultSettingsURL()
        let expected = expectedHttpProxyUrl(for: preset)

        guard FileManager.default.fileExists(atPath: url.path) else {
            return .missingFile(expected: expected)
        }

        do {
            let data = try Data(contentsOf: url)
            guard let root = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                return .unreadable("JSON 根节点不是对象")
            }
            guard let env = root["env"] as? [String: Any] else {
                return .mismatched(actual: nil, expected: expected)
            }

            let httpsLower = (env["https_proxy"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
            let httpsUpper = (env["HTTPS_PROXY"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
            let httpLower = (env["http_proxy"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
            let httpUpper = (env["HTTP_PROXY"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)

            if httpsLower == expected,
               httpsUpper == expected,
               httpLower == expected,
               httpUpper == expected {
                return .synced(proxyUrl: expected)
            }

            let actual = httpsLower ?? httpsUpper ?? httpLower ?? httpUpper
            return .mismatched(actual: actual, expected: expected)
        } catch {
            return .unreadable(error.localizedDescription)
        }
    }

    /// 无损同步 ~/.claude/settings.json 的代理锁（完整保留 hooks、permissions 等已有配置）
    static func syncSettingsProxy(
        for preset: ProxyPreset,
        settingsURL: URL? = nil
    ) throws {
        let url = settingsURL ?? defaultSettingsURL()
        let dir = url.deletingLastPathComponent()
        let fm = FileManager.default

        try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)

        var root: [String: Any] = [:]
        if fm.fileExists(atPath: url.path) {
            let data = try Data(contentsOf: url)
            if let existing = try JSONSerialization.jsonObject(with: data) as? [String: Any] {
                root = existing
            }
        }

        var env = (root["env"] as? [String: Any]) ?? [:]
        let proxyUrl = expectedHttpProxyUrl(for: preset)
        env["https_proxy"] = proxyUrl
        env["HTTPS_PROXY"] = proxyUrl
        env["http_proxy"] = proxyUrl
        env["HTTP_PROXY"] = proxyUrl
        env["no_proxy"] = "localhost,127.0.0.1,[::1]"
        env["NO_PROXY"] = "localhost,127.0.0.1,[::1]"
        env["NODE_USE_ENV_PROXY"] = "1"
        root["env"] = env

        let out = try JSONSerialization.data(withJSONObject: root, options: [.prettyPrinted, .sortedKeys])
        var finalData = out
        finalData.append(0x0A)
        try finalData.write(to: url, options: [.atomic])
        try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }

    /// 检测本机是否安装了 Orca 且其后台 Claude 用量轮询（claudeOAuthUsageEnabled）仍处于开启状态
    static func detectOrcaUnsafePollingFile(searchDirectories: [URL]? = nil) -> String? {
        let fm = FileManager.default
        let dirs: [URL]
        if let searchDirectories {
            dirs = searchDirectories
        } else {
            let home = URL(fileURLWithPath: NSHomeDirectory(), isDirectory: true)
            let appSupport = home.appendingPathComponent("Library/Application Support", isDirectory: true)
            dirs = [
                appSupport.appendingPathComponent("orca", isDirectory: true),
                appSupport.appendingPathComponent("Orca", isDirectory: true),
                home.appendingPathComponent(".orca", isDirectory: true)
            ]
        }

        for dir in dirs where fm.fileExists(atPath: dir.path) {
            guard let items = try? fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil) else {
                continue
            }
            for file in items where file.pathExtension.lowercased() == "json" {
                guard let data = try? Data(contentsOf: file),
                      let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                    continue
                }
                if let enabled = obj["claudeOAuthUsageEnabled"] as? Bool, enabled {
                    return file.path
                }
            }
        }
        return nil
    }
}
