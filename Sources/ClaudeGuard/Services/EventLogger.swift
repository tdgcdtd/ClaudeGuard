import Foundation
import AppKit
import UserNotifications

enum EventLevel: String, Sendable {
    case info = "INFO"
    case warning = "WARN"
    case killSwitch = "KILL-SWITCH"
    case sleepGuard = "SLEEP-GUARD"
    case launch = "LAUNCH"
    case sentinel = "SENTINEL"
}

final class EventLogger: @unchecked Sendable {
    let logFileURL: URL
    private let maxBytes: Int
    private let keepBytes: Int
    private let queue = DispatchQueue(label: "com.claudeguard.eventlogger", qos: .utility)

    private static let formatter: DateFormatter = {
        let df = DateFormatter()
        df.locale = Locale(identifier: "en_US_POSIX")
        df.dateFormat = "yyyy-MM-dd HH:mm:ss.SSS"
        return df
    }()

    init(logFileURL: URL? = nil, maxBytes: Int = 524_288, keepBytes: Int = 262_144) {
        if let logFileURL {
            self.logFileURL = logFileURL
        } else {
            let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Application Support", isDirectory: true)
            let dir = appSupport.appendingPathComponent("ClaudeGuard", isDirectory: true)
            self.logFileURL = dir.appendingPathComponent("events.log", isDirectory: false)
        }
        self.maxBytes = max(1024, maxBytes)
        self.keepBytes = min(max(512, keepBytes), self.maxBytes)
    }

    static func redact(_ value: String) -> String {
        let line = value.components(separatedBy: .controlCharacters.union(.newlines)).joined(separator: " ")
        let sensitive = #"(?i)://|(?:proxy|token|secret|password|apikey|api[-_]key|authorization|cookie)\s*[:=]|\bbearer\s|[^\s@]+:[^\s@]+@"#
        if line.range(of: sensitive, options: .regularExpression) != nil { return "[敏感内容已隐藏]" }
        return String(line.prefix(2048))
    }

    private func sanitizedHistory() throws -> Data {
        let data = try PrivateFile.read(logFileURL)
        let lines = String(decoding: data, as: UTF8.self).components(separatedBy: "\n")
        let cleaned = Data(lines.map(Self.redact).joined(separator: "\n").utf8)
        if cleaned != data { try PrivateFile.replace(logFileURL, with: cleaned) }
        return cleaned
    }

    func log(level: EventLevel, presetName: String?, reason: String, detail: String = "") {
        let reason = Self.redact(reason)
        let detail = Self.redact(detail)
        let presetName = presetName.map(Self.redact)
        let timestamp = Self.formatter.string(from: Date())
        let presetPart = presetName.map { " [\($0)]" } ?? ""
        let detailPart = detail.isEmpty ? "" : " | 详情: \(detail)"
        let line = "[\(timestamp)] [\(level.rawValue)]\(presetPart) \(reason)\(detailPart)\n"

        queue.sync {
            do {
                let dir = logFileURL.deletingLastPathComponent()
                try PrivateFile.secureDirectory(dir)
                var data = FileManager.default.fileExists(atPath: logFileURL.path) ? try sanitizedHistory() : Data()
                data.append(Data(line.utf8))
                if data.count > maxBytes { data = Self.utf8SafeTailSlice(data, keepBytes: keepBytes) }
                try PrivateFile.replace(logFileURL, with: data)
            } catch {
                // 日志写入失败不应阻塞安全主流程
            }
        }
    }

    func readRecentLogs(maxCharacters: Int = 20_000) -> String {
        queue.sync {
            guard let data = try? sanitizedHistory(), !data.isEmpty else {
                return "暂无安全事件记录。"
            }
            // 使用宽松 UTF-8 解码，绝不因单字节损坏返回空界面
            let text = String(decoding: data, as: UTF8.self)
            if text.isEmpty {
                return "暂无安全事件记录。"
            }
            if text.count <= maxCharacters {
                return text
            }
            let start = text.index(text.endIndex, offsetBy: -maxCharacters)
            return "... (仅显示最近记录)\n" + String(text[start...])
        }
    }

    func clearLogs() {
        queue.sync {
            try? PrivateFile.replace(logFileURL, with: Data())
        }
    }

    static func utf8SafeTailSlice(_ data: Data, keepBytes: Int) -> Data {
        guard data.count > keepBytes else { return data }
        let startOffset = data.count - keepBytes
        var slice = data.subdata(in: startOffset..<data.count)
        if let newlineIndex = slice.firstIndex(of: 0x0A), newlineIndex + 1 < slice.count {
            return slice.subdata(in: (newlineIndex + 1)..<slice.count)
        }
        // 无换行符时跳过 UTF-8 续字节 (10xxxxxx)，防止截断多字节中文字符
        var idx = 0
        while idx < slice.count && (slice[idx] & 0xC0) == 0x80 {
            idx += 1
        }
        if idx > 0 && idx < slice.count {
            slice = slice.subdata(in: idx..<slice.count)
        }
        return slice
    }

    private var canUseUserNotifications: Bool {
        Bundle.main.bundleURL.pathExtension == "app" && Bundle.main.bundleIdentifier != nil
    }

    func requestNotificationPermissionIfPossible() {
        guard canUseUserNotifications else { return }
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
    }

    func sendNotification(title: String, body: String, playSound: Bool = true) {
        guard canUseUserNotifications else { return }
        let center = UNUserNotificationCenter.current()
        center.getNotificationSettings { settings in
            let deliver = {
                let content = UNMutableNotificationContent()
                content.title = Self.redact(title)
                content.body = Self.redact(body)
                if playSound {
                    content.sound = .default
                }
                let request = UNNotificationRequest(
                    identifier: "claudeguard-\(UUID().uuidString)",
                    content: content,
                    trigger: nil
                )
                center.add(request, withCompletionHandler: nil)
            }

            if settings.authorizationStatus == .notDetermined {
                center.requestAuthorization(options: [.alert, .sound]) { granted, _ in
                    if granted { deliver() }
                }
            } else if settings.authorizationStatus == .authorized || settings.authorizationStatus == .provisional {
                deliver()
            }
        }
    }

    func triggerKillSwitchAlert(reason: String, detail: String) {
        DispatchQueue.main.async {
            if let sound = NSSound(named: NSSound.Name("Basso")) ?? NSSound(named: NSSound.Name("Sosumi")) {
                sound.play()
            } else {
                NSSound.beep()
            }
        }
        let body = detail.isEmpty ? reason : "\(reason)（\(detail)）"
        sendNotification(title: "⛔ ClaudeGuard 紧急熔断", body: body, playSound: true)
    }
}
