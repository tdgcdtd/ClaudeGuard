import Foundation

struct ConfigLoadResult: Sendable {
    let config: AppConfig
    let errorMessage: String?
    let backupFileURL: URL?
}

final class ConfigStore: @unchecked Sendable {
    let supportDirectoryURL: URL
    let configFileURL: URL

    init(directoryURL: URL? = nil) {
        if let directoryURL {
            self.supportDirectoryURL = directoryURL
        } else {
            let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Application Support", isDirectory: true)
            self.supportDirectoryURL = appSupport.appendingPathComponent("ClaudeGuard", isDirectory: true)
        }
        self.configFileURL = self.supportDirectoryURL.appendingPathComponent("config.json", isDirectory: false)
    }

    func ensureDirectoryExists() throws {
        try PrivateFile.secureDirectory(supportDirectoryURL)
    }

    func load() -> AppConfig {
        loadWithDiagnostics().config
    }

    func loadWithDiagnostics() -> ConfigLoadResult {
        do {
            try ensureDirectoryExists()
            if !FileManager.default.fileExists(atPath: configFileURL.path) {
                let initial = AppConfig.defaultConfig.sanitized()
                try save(initial)
                return ConfigLoadResult(config: initial, errorMessage: nil, backupFileURL: nil)
            }
            var data = try PrivateFile.read(configFileURL)
            if var object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
               object.removeValue(forKey: "clashControllerSecret") != nil {
                data = try JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted, .sortedKeys])
                try PrivateFile.replace(configFileURL, with: data)
            }
            let decoded = try JSONDecoder().decode(AppConfig.self, from: data)
            try LocalEndpoints.validate(decoded)
            return ConfigLoadResult(config: decoded.sanitized(), errorMessage: nil, backupFileURL: nil)
        } catch {
            // 损坏配置时自动备份原文件，绝不静默丢弃用户的手动编辑
            let backupURL = (error is DecodingError || (error as NSError).code == 3840) ? backupCorruptedConfigIfPresent() : nil
            let fallback = AppConfig.defaultConfig.sanitized()
            let backupNote = backupURL.map { "，已备份至 \($0.lastPathComponent)" } ?? ""
            return ConfigLoadResult(
                config: fallback,
                errorMessage: "读取 config.json 失败（\(error.localizedDescription)）\(backupNote)，当前临时使用默认配置，保存前请先检查原文件",
                backupFileURL: backupURL
            )
        }
    }

    private func backupCorruptedConfigIfPresent() -> URL? {
        guard FileManager.default.fileExists(atPath: configFileURL.path) else { return nil }
        guard let data = try? PrivateFile.read(configFileURL),
              !String(decoding: data, as: UTF8.self).localizedCaseInsensitiveContains("secret") else { return nil }
        let backupURL = supportDirectoryURL.appendingPathComponent("config.json.corrupt.\(UUID().uuidString)")
        do {
            try PrivateFile.replace(backupURL, with: data)
            return backupURL
        } catch { return nil }
    }

    func save(_ config: AppConfig) throws {
        try ensureDirectoryExists()
        try LocalEndpoints.validate(config)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(config.sanitized())
        try PrivateFile.replace(configFileURL, with: data)
    }
}
