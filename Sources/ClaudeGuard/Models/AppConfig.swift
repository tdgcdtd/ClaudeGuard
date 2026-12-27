import Foundation

struct ProxyPreset: Codable, Identifiable, Equatable, Sendable {
    var id: String
    var name: String
    var proxyHost: String
    var proxyPort: Int
    var expectedExitIp: String
    var expectedCountry: String
    var expectedTimezone: String
    var strictTimezoneCheck: Bool

    var socks5Endpoint: String {
        "\(proxyHost):\(proxyPort)"
    }

    var expectedProxyFlag: String {
        "--proxy-server=socks5://\(proxyHost):\(proxyPort)"
    }

    var shortLabel: String {
        let trimmed = id.uppercased()
        if trimmed.hasPrefix("JP") { return "JP" }
        if trimmed.hasPrefix("US") { return "US" }
        if let firstWord = name.split(separator: " ").first {
            return String(firstWord.prefix(6))
        }
        return String(id.prefix(6))
    }

    func sanitized() -> ProxyPreset {
        let cleanedHost = proxyHost.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanedIp = expectedExitIp.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanedCountry = expectedCountry.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        let cleanedTz = expectedTimezone.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanedId = id.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        return ProxyPreset(
            id: cleanedId.isEmpty ? UUID().uuidString.lowercased() : cleanedId,
            name: cleanedName.isEmpty ? "未命名预设" : cleanedName,
            proxyHost: cleanedHost.isEmpty || cleanedHost.lowercased() == "localhost" ? "127.0.0.1" : cleanedHost,
            proxyPort: (1...65535).contains(proxyPort) ? proxyPort : 17892,
            expectedExitIp: cleanedIp,
            expectedCountry: cleanedCountry,
            expectedTimezone: cleanedTz,
            strictTimezoneCheck: strictTimezoneCheck
        )
    }
}

struct AppConfig: Codable, Equatable, Sendable {
    var activeDesktopPresetId: String
    var lastLaunchedDesktopPresetId: String
    var presets: [ProxyPreset]
    var blockedCountries: [String]
    var claudeAppPath: String
    var killDesktopOnSleep: Bool
    var killDonutOnSleep: Bool
    var guardRogueLaunch: Bool
    var fastProbeIntervalSec: Int
    var socketAuditIntervalSec: Int
    var exitIpVerifyIntervalSec: Int

    // v2.0.0 新增安全增强选项（向后兼容旧版 config.json）
    var useLocalSentinelProxy: Bool
    var blockOnIpv6Leak: Bool
    var freezeDesktopOnSleep: Bool
    var auditDerivedChildProcesses: Bool
    var killClaudeOnChildLeak: Bool
    var allowedLocalIpcPorts: [Int]
    var clashControllerUrl: String
    var clashControllerSecret: String

    // v2.2.0 新增 Claude Code CLI 联合守护选项（向后兼容旧版 config.json）
    var guardClaudeCli: Bool
    var syncClaudeCliProxy: Bool
    var killCliOnSleep: Bool

    enum CodingKeys: String, CodingKey {
        case activeDesktopPresetId
        case lastLaunchedDesktopPresetId
        case presets
        case blockedCountries
        case claudeAppPath
        case killDesktopOnSleep
        case killDonutOnSleep
        case guardRogueLaunch
        case fastProbeIntervalSec
        case socketAuditIntervalSec
        case exitIpVerifyIntervalSec
        case useLocalSentinelProxy
        case blockOnIpv6Leak
        case freezeDesktopOnSleep
        case auditDerivedChildProcesses
        case killClaudeOnChildLeak
        case allowedLocalIpcPorts
        case clashControllerUrl
        case guardClaudeCli
        case syncClaudeCliProxy
        case killCliOnSleep
    }

    init(
        activeDesktopPresetId: String,
        lastLaunchedDesktopPresetId: String,
        presets: [ProxyPreset],
        blockedCountries: [String],
        claudeAppPath: String,
        killDesktopOnSleep: Bool,
        killDonutOnSleep: Bool,
        guardRogueLaunch: Bool,
        fastProbeIntervalSec: Int,
        socketAuditIntervalSec: Int,
        exitIpVerifyIntervalSec: Int,
        useLocalSentinelProxy: Bool = true,
        blockOnIpv6Leak: Bool = true,
        freezeDesktopOnSleep: Bool = true,
        auditDerivedChildProcesses: Bool = true,
        killClaudeOnChildLeak: Bool = false,
        allowedLocalIpcPorts: [Int] = [],
        clashControllerUrl: String = "",
        clashControllerSecret: String = "",
        guardClaudeCli: Bool = true,
        syncClaudeCliProxy: Bool = false,
        killCliOnSleep: Bool = true
    ) {
        self.activeDesktopPresetId = activeDesktopPresetId
        self.lastLaunchedDesktopPresetId = lastLaunchedDesktopPresetId
        self.presets = presets
        self.blockedCountries = blockedCountries
        self.claudeAppPath = claudeAppPath
        self.killDesktopOnSleep = killDesktopOnSleep
        self.killDonutOnSleep = killDonutOnSleep
        self.guardRogueLaunch = guardRogueLaunch
        self.fastProbeIntervalSec = fastProbeIntervalSec
        self.socketAuditIntervalSec = socketAuditIntervalSec
        self.exitIpVerifyIntervalSec = exitIpVerifyIntervalSec
        self.useLocalSentinelProxy = useLocalSentinelProxy
        self.blockOnIpv6Leak = blockOnIpv6Leak
        self.freezeDesktopOnSleep = freezeDesktopOnSleep
        self.auditDerivedChildProcesses = auditDerivedChildProcesses
        self.killClaudeOnChildLeak = killClaudeOnChildLeak
        self.allowedLocalIpcPorts = allowedLocalIpcPorts
        self.clashControllerUrl = clashControllerUrl
        self.clashControllerSecret = clashControllerSecret
        self.guardClaudeCli = guardClaudeCli
        self.syncClaudeCliProxy = syncClaudeCliProxy
        self.killCliOnSleep = killCliOnSleep
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let def = AppConfig.defaultConfig
        self.activeDesktopPresetId = try c.decodeIfPresent(String.self, forKey: .activeDesktopPresetId) ?? def.activeDesktopPresetId
        self.lastLaunchedDesktopPresetId = try c.decodeIfPresent(String.self, forKey: .lastLaunchedDesktopPresetId) ?? def.lastLaunchedDesktopPresetId
        self.presets = try c.decodeIfPresent([ProxyPreset].self, forKey: .presets) ?? def.presets
        self.blockedCountries = try c.decodeIfPresent([String].self, forKey: .blockedCountries) ?? def.blockedCountries
        self.claudeAppPath = try c.decodeIfPresent(String.self, forKey: .claudeAppPath) ?? def.claudeAppPath
        self.killDesktopOnSleep = try c.decodeIfPresent(Bool.self, forKey: .killDesktopOnSleep) ?? def.killDesktopOnSleep
        self.killDonutOnSleep = try c.decodeIfPresent(Bool.self, forKey: .killDonutOnSleep) ?? def.killDonutOnSleep
        self.guardRogueLaunch = try c.decodeIfPresent(Bool.self, forKey: .guardRogueLaunch) ?? def.guardRogueLaunch
        self.fastProbeIntervalSec = try c.decodeIfPresent(Int.self, forKey: .fastProbeIntervalSec) ?? def.fastProbeIntervalSec
        self.socketAuditIntervalSec = try c.decodeIfPresent(Int.self, forKey: .socketAuditIntervalSec) ?? def.socketAuditIntervalSec
        self.exitIpVerifyIntervalSec = try c.decodeIfPresent(Int.self, forKey: .exitIpVerifyIntervalSec) ?? def.exitIpVerifyIntervalSec
        self.useLocalSentinelProxy = try c.decodeIfPresent(Bool.self, forKey: .useLocalSentinelProxy) ?? def.useLocalSentinelProxy
        self.blockOnIpv6Leak = try c.decodeIfPresent(Bool.self, forKey: .blockOnIpv6Leak) ?? def.blockOnIpv6Leak
        self.freezeDesktopOnSleep = try c.decodeIfPresent(Bool.self, forKey: .freezeDesktopOnSleep) ?? def.freezeDesktopOnSleep
        self.auditDerivedChildProcesses = try c.decodeIfPresent(Bool.self, forKey: .auditDerivedChildProcesses) ?? def.auditDerivedChildProcesses
        self.killClaudeOnChildLeak = try c.decodeIfPresent(Bool.self, forKey: .killClaudeOnChildLeak) ?? def.killClaudeOnChildLeak
        self.allowedLocalIpcPorts = try c.decodeIfPresent([Int].self, forKey: .allowedLocalIpcPorts) ?? def.allowedLocalIpcPorts
        self.clashControllerUrl = try c.decodeIfPresent(String.self, forKey: .clashControllerUrl) ?? def.clashControllerUrl
        self.clashControllerSecret = "" // 本次运行手动填写，永不从磁盘恢复
        self.guardClaudeCli = try c.decodeIfPresent(Bool.self, forKey: .guardClaudeCli) ?? def.guardClaudeCli
        self.syncClaudeCliProxy = try c.decodeIfPresent(Bool.self, forKey: .syncClaudeCliProxy) ?? def.syncClaudeCliProxy
        self.killCliOnSleep = try c.decodeIfPresent(Bool.self, forKey: .killCliOnSleep) ?? def.killCliOnSleep
    }

    static let defaultPresets: [ProxyPreset] = [
        ProxyPreset(
            id: "jp-static",
            name: "JP 静态代理 (主力)",
            proxyHost: "127.0.0.1",
            proxyPort: 17892,
            expectedExitIp: "203.0.113.10",
            expectedCountry: "JP",
            expectedTimezone: "Asia/Tokyo",
            strictTimezoneCheck: false
        ),
        ProxyPreset(
            id: "us-static",
            name: "US 静态代理 (备用)",
            proxyHost: "127.0.0.1",
            proxyPort: 17891,
            expectedExitIp: "198.51.100.20",
            expectedCountry: "US",
            expectedTimezone: "America/Los_Angeles",
            strictTimezoneCheck: false
        )
    ]

    static let defaultConfig = AppConfig(
        activeDesktopPresetId: "jp-static",
        lastLaunchedDesktopPresetId: "jp-static",
        presets: defaultPresets,
        blockedCountries: ["CN", "HK", "MO", "RU", "KP", "IR", "SY"],
        claudeAppPath: "/Applications/Claude.app",
        killDesktopOnSleep: false,
        killDonutOnSleep: false,
        guardRogueLaunch: true,
        fastProbeIntervalSec: 1,
        socketAuditIntervalSec: 1,
        exitIpVerifyIntervalSec: 5,
        useLocalSentinelProxy: true,
        blockOnIpv6Leak: true,
        freezeDesktopOnSleep: true,
        auditDerivedChildProcesses: true,
        killClaudeOnChildLeak: true,
        allowedLocalIpcPorts: [],
        clashControllerUrl: "",
        clashControllerSecret: "",
        guardClaudeCli: false,
        syncClaudeCliProxy: false,
        killCliOnSleep: false
    )

    var activePreset: ProxyPreset {
        presets.first(where: { $0.id == activeDesktopPresetId }) ?? presets.first ?? Self.defaultPresets[0]
    }

    func preset(for id: String) -> ProxyPreset? {
        presets.first(where: { $0.id == id })
    }

    func requiresCrossRegionConfirmation(for targetPresetId: String) -> Bool {
        let last = lastLaunchedDesktopPresetId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !last.isEmpty else { return false }
        return last != targetPresetId
    }

    func sanitized() -> AppConfig {
        var copy = self
        var cleanedPresets: [ProxyPreset] = []
        var seenIds: Set<String> = []

        for rawPreset in presets {
            var p = rawPreset.sanitized()
            if seenIds.contains(p.id) {
                var suffix = 2
                while seenIds.contains("\(p.id)-\(suffix)") {
                    suffix += 1
                }
                p.id = "\(p.id)-\(suffix)"
            }
            seenIds.insert(p.id)
            cleanedPresets.append(p)
        }

        if cleanedPresets.isEmpty {
            cleanedPresets = Self.defaultPresets
        }
        copy.presets = cleanedPresets
        if !cleanedPresets.contains(where: { $0.id == copy.activeDesktopPresetId }) {
            copy.activeDesktopPresetId = cleanedPresets[0].id
        }
        copy.blockedCountries = blockedCountries
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).uppercased() }
            .filter { !$0.isEmpty }
        let trimmedApp = claudeAppPath.trimmingCharacters(in: .whitespacesAndNewlines)
        copy.claudeAppPath = trimmedApp.isEmpty ? "/Applications/Claude.app" : trimmedApp
        // 旧版可选的低保护模式不再生效。外部会话不接管、不写入、不终止。
        copy.useLocalSentinelProxy = true
        copy.blockOnIpv6Leak = true
        copy.auditDerivedChildProcesses = true
        copy.killClaudeOnChildLeak = true
        copy.guardClaudeCli = false
        copy.syncClaudeCliProxy = false
        copy.killCliOnSleep = false
        copy.killDonutOnSleep = false
        copy.freezeDesktopOnSleep = !copy.killDesktopOnSleep
        copy.fastProbeIntervalSec = 1
        copy.socketAuditIntervalSec = 1
        copy.exitIpVerifyIntervalSec = min(10, max(5, exitIpVerifyIntervalSec))
        copy.allowedLocalIpcPorts = Array(Set(allowedLocalIpcPorts.filter { (1...65535).contains($0) })).sorted()
        copy.clashControllerUrl = clashControllerUrl.trimmingCharacters(in: .whitespacesAndNewlines)
        copy.clashControllerSecret = clashControllerSecret.trimmingCharacters(in: .whitespacesAndNewlines)
        return copy
    }
}

/// 预设编辑保存到磁盘；活动会话（包括唤醒复检）保持原配置。
struct SessionConfiguration {
    var active: AppConfig
    private(set) var pending: AppConfig? = nil
    private(set) var shouldSyncPending = false
    var saved: AppConfig { pending ?? active }

    mutating func stage(_ config: AppConfig, syncOnActivation: Bool = true) {
        shouldSyncPending = syncOnActivation
        pending = config
    }

    mutating func updateBoth(_ change: (inout AppConfig) -> Void) {
        change(&active)
        if var next = pending {
            change(&next)
            pending = next
        }
    }

    mutating func activatePending() -> Bool {
        guard let pending else { return false }
        active = pending
        self.pending = nil
        shouldSyncPending = false
        return true
    }
}
