import Foundation

struct ClashProxyChange: Equatable, Sendable {
    var groupName: String
    var previousNode: String
    var currentNode: String
}

/// 可选只读 Clash Verge (Mihomo) External Controller 拓扑监听服务
/// 严禁写入/修改 Clash 配置，仅通过只读 GET /proxies 感知节点切换事件，缩短上游漂移检测滞后
final class ClashControllerWatcher: @unchecked Sendable {
    private var watchTask: Task<Void, Never>?
    private var lastGroupSnapshot: [String: String] = [:]
    private let session: URLSession

    var onTopologyChanged: (([ClashProxyChange]) -> Void)?

    init() {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 2.0
        cfg.timeoutIntervalForResource = 3.0
        cfg.connectionProxyDictionary = [:] // 直连本地回环控制面，不走系统代理
        self.session = URLSession(configuration: cfg)
    }

    /// 解析 Mihomo GET /proxies 返回的 JSON，提取每个代理组（含 now 字段）的当前节点映射
    static func parseProxiesSnapshot(_ data: Data) -> [String: String]? {
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let proxies = obj["proxies"] as? [String: Any] else {
            return nil
        }
        var snapshot: [String: String] = [:]
        for (name, value) in proxies {
            guard let dict = value as? [String: Any],
                  let now = dict["now"] as? String,
                  !now.isEmpty else {
                continue
            }
            snapshot[name] = now
        }
        return snapshot
    }

    static func diffSnapshots(previous: [String: String], current: [String: String]) -> [ClashProxyChange] {
        guard !previous.isEmpty else { return [] }
        var changes: [ClashProxyChange] = []
        for (group, curNode) in current {
            if let prevNode = previous[group], prevNode != curNode {
                changes.append(ClashProxyChange(groupName: group, previousNode: prevNode, currentNode: curNode))
            }
        }
        return changes.sorted { $0.groupName < $1.groupName }
    }

    func start(controllerUrl: String, secret: String, intervalSec: Int = 3) {
        stop()
        let trimmed = controllerUrl.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              let base = URL(string: trimmed.hasSuffix("/") ? String(trimmed.dropLast()) : trimmed),
              let scheme = base.scheme?.lowercased(),
              scheme == "http" || scheme == "https" else {
            return
        }
        let proxiesURL = base.appendingPathComponent("proxies")
        let sleepNs = UInt64(max(2, intervalSec)) * 1_000_000_000

        watchTask = Task { [weak self] in
            guard let self else { return }
            self.lastGroupSnapshot = [:]

            while !Task.isCancelled {
                var req = URLRequest(url: proxiesURL)
                req.httpMethod = "GET"
                if !secret.isEmpty {
                    req.setValue("Bearer \(secret)", forHTTPHeaderField: "Authorization")
                }

                if let (data, resp) = try? await self.session.data(for: req),
                   let http = resp as? HTTPURLResponse,
                   http.statusCode == 200,
                   let snapshot = Self.parseProxiesSnapshot(data) {
                    let changes = Self.diffSnapshots(previous: self.lastGroupSnapshot, current: snapshot)
                    self.lastGroupSnapshot = snapshot
                    if !changes.isEmpty && !Task.isCancelled {
                        self.onTopologyChanged?(changes)
                    }
                }

                try? await Task.sleep(nanoseconds: sleepNs)
            }
        }
    }

    func stop() {
        watchTask?.cancel()
        watchTask = nil
        lastGroupSnapshot = [:]
    }

    deinit {
        stop()
    }
}
