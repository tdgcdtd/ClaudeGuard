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
        try FileManager.default.createDirectory(at: supportDirectoryURL, withIntermediateDirectories: true)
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
            let data = try Data(contentsOf: configFileURL)
            let decoded = try JSONDecoder().decode(AppConfig.self, from: data)
            return ConfigLoadResult(config: decoded.sanitized(), errorMessage: nil, backupFileURL: nil)
        } catch {
            // 损坏配置时自动备份原文件，绝不静默丢弃用户的手动编辑
            let backupURL = backupCorruptedConfigIfPresent()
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
        let stamp = Int(Date().timeIntervalSince1970)
        let backupURL = supportDirectoryURL.appendingPathComponent("config.json.corrupt.\(stamp)", isDirectory: false)
        do {
            if FileManager.default.fileExists(atPath: backupURL.path) {
                try FileManager.default.removeItem(at: backupURL)
            }
            try FileManager.default.copyItem(at: configFileURL, to: backupURL)
            return backupURL
        } catch {
            return nil
        }
    }

    func save(_ config: AppConfig) throws {
        try ensureDirectoryExists()
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(config.sanitized())
        try data.write(to: configFileURL, options: [.atomic])
    }
}
