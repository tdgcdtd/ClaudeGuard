import Foundation
import Darwin
import Security

/// 只使用本轮的运行进程与 socket 快照，不把 Hook 端口加入通用白名单。
struct OrcaHookEvidence {
    static let bundleID = "com.stablyai.orca"
    let port: Int
    let pid: pid_t
    let sockets: [SocketConnectionRecord]

    static func parsePort(_ text: String) -> Int? {
        let key = "ORCA_AGENT_HOOK_PORT="
        let lines = text.split(whereSeparator: \.isNewline).filter { $0.hasPrefix(key) }
        guard lines.count == 1 else { return nil }
        let value = lines[0].dropFirst(key.count)
        guard let port = Int(value), String(port) == value, (1...65535).contains(port) else { return nil }
        return port
    }

    static func currentPort() -> Int? {
        let file = NSHomeDirectory() + "/Library/Application Support/orca/agent-hooks/endpoint.env"
        guard let text = readMetadata(file, limit: 16384) else { return nil }
        return parsePort(text)
    }

    static func readMetadata(_ file: String, limit: Int64) -> String? {
        let fd = open(file, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_uid == getuid(),
              info.st_mode & S_IFMT == S_IFREG, info.st_mode & 0o022 == 0,
              (1...limit).contains(info.st_size) else { return nil }
        var bytes = [UInt8](repeating: 0, count: Int(info.st_size))
        let count = bytes.withUnsafeMutableBytes { read(fd, $0.baseAddress, $0.count) }
        guard count == bytes.count, let text = String(bytes: bytes, encoding: .utf8) else { return nil }
        return text
    }

    // 校验运行实例的 Apple Developer ID、团队和包名，不能仅凭进程名或配置文件认定。
    static func isSignedOrca(_ pid: pid_t) -> Bool {
        let rule = #"identifier "com.stablyai.orca" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "6CX3WHS9HZ""#
        return matchesSignature(pid, rule: rule)
    }

    static func matchesSignature(_ pid: pid_t, rule: String) -> Bool {
        var guest: SecCode?
        var requirement: SecRequirement?
        let flags = SecCSFlags(rawValue: 0)
        let attributes = [kSecGuestAttributePid as String: NSNumber(value: pid)] as CFDictionary
        guard SecCodeCopyGuestWithAttributes(nil, attributes, flags, &guest) == errSecSuccess, let guest,
              SecRequirementCreateWithString(rule as CFString, flags, &requirement) == errSecSuccess,
              let requirement else { return false }
        return SecCodeCheckValidity(guest, flags, requirement) == errSecSuccess
    }

    static func capture(port: Int, bundles: [pid_t: String]) -> OrcaHookEvidence? {
        let candidates = bundles.filter { $0.value == bundleID }
        guard candidates.count == 1, let pid = candidates.first?.key, pid > 1,
              let before = ProcessManager.bsdMeta(for: pid), before.uid == getuid(),
              before.startTimeSec > 0,
              let sockets = SocketAuditor.readSocketsViaLibproc(pid: pid),
              isSignedOrca(pid),
              let after = ProcessManager.bsdMeta(for: pid), before.uid == after.uid,
              before.startTimeSec == after.startTimeSec, before.startMicroseconds == after.startMicroseconds
        else { return nil }
        return OrcaHookEvidence(port: port, pid: pid, sockets: sockets)
    }

    func verifies(_ socket: SocketConnectionRecord) -> Bool {
        guard socket.pid != pid, socket.isHookCandidate, socket.remotePort == port,
              sockets.contains(where: {
                  $0.pid == pid && $0.proto == "TCP" && $0.state == "LISTEN"
                      && $0.localHost == "127.0.0.1" && $0.localPort == port
              }) else { return false }
        return sockets.contains {
            $0.pid == pid && $0.isHookCandidate && $0.localPort == port && $0.remotePort == socket.localPort
        }
    }
}

extension SocketConnectionRecord {
    var isHookCandidate: Bool {
        proto == "TCP" && state == "ESTABLISHED" && localHost == "127.0.0.1"
            && remoteHost == "127.0.0.1" && (1...65535).contains(localPort)
            && remotePort != localPort
    }

    var auditReason: String {
        SocketAuditor.isLoopbackHost(remoteHost ?? "") ? "未授权本机端口" : "外网直连"
    }

    var auditDetail: String {
        let remote = remoteHost ?? "?"
        let endpoint = remotePort.map(String.init) ?? "?"
        let listener = observedLocalListener ? " | 同一进程同时监听本端地址和端口" : ""
        return "PID \(pid) \(proto) \(state) 本端=\(localHost):\(localPort) 对端=\(remote):\(endpoint) | \(auditNote ?? "对端进程未核实")\(listener)"
    }
}

extension SocketAuditOutcome {
    mutating func verifyOrcaHook(cliPids: Set<pid_t>, reserved: Set<Int>, evidence: OrcaHookEvidence?, configuredPort: Int? = nil) {
        var rejected: [SocketConnectionRecord] = []
        for var socket in leaks {
            guard cliPids.contains(socket.pid), socket.isHookCandidate, let port = socket.remotePort else {
                rejected.append(socket)
                continue
            }
            if reserved.contains(port) {
                socket.auditNote = "受保护端口，禁止 Hook 豁免"
            } else if let evidence, evidence.port == port {
                if evidence.verifies(socket) {
                    socket.auditNote = "Orca PID \(evidence.pid)，签名、监听和反向连接均已核实"
                    verifiedHooks.append(socket)
                    continue
                }
                socket.auditNote = "Orca 候选 PID \(evidence.pid)，未核实监听或反向连接"
            } else {
                if let configuredPort, configuredPort != port {
                    socket.auditNote = "对端与 Orca Hook 配置端口 \(configuredPort) 不同，对端进程未核实"
                } else {
                    socket.auditNote = "未匹配已签名 Orca 的 Hook 端点"
                }
            }
            rejected.append(socket)
        }
        leaks = rejected
    }
}

extension SocketAuditor {
    /// 仅在原规则拒绝了 CLI 的本机连接时按需核验，不影响 Desktop 与子进程的判定。
    static func auditWithCLI(pids: [pid_t], cliPids: Set<pid_t>, allowed: Set<Int>,
                             config: AppConfig, bundles: [pid_t: String], sentinel: Int? = nil) -> SocketAuditOutcome {
        // 记录采样前身份，防止将旧 PID 的连接归给新实例。
        var identities: [pid_t:ProcessManager.BsdProcessMeta] = [:]
        for pid in cliPids { identities[pid] = ProcessManager.bsdMeta(for: pid) }
        var outcome = auditProcessesWithStatus(pids: pids, allowedLoopbackPorts: allowed)
        let candidates = outcome.leaks.filter { cliPids.contains($0.pid) && $0.isHookCandidate }
        guard !candidates.isEmpty else { return outcome }
        var reserved = Set(config.presets.map(\.proxyPort)).union([7890, 7897, 6768])
        if let sentinel { reserved.insert(sentinel) }
        if let controller = URL(string: config.clashControllerUrl)?.port { reserved.insert(controller) }
        let configuredPort = OrcaHookEvidence.currentPort()
        let evidence = configuredPort.flatMap { port -> OrcaHookEvidence? in
            guard !reserved.contains(port), candidates.contains(where: { $0.remotePort == port }) else { return nil }
            return OrcaHookEvidence.capture(port: port, bundles: bundles)
        }
        outcome.verifyOrcaHook(cliPids: cliPids, reserved: reserved, evidence: evidence, configuredPort: configuredPort)
        if outcome.leaks.contains(where: { cliPids.contains($0.pid) && $0.isHookCandidate && $0.observedLocalListener }) {
            if let configuredPort { reserved.insert(configuredPort) }
            outcome.verifySelfIPC(cliPids: cliPids, reserved: reserved) { pid in
                TeamIdentity.signedInstance(pid, before: identities[pid])
            }
            if outcome.leaks.contains(where: { cliPids.contains($0.pid) && $0.isHookCandidate && $0.observedLocalListener }) {
                outcome.verifyTeamIPC(teams: TeamIdentity.resolve(cliPids), reserved: reserved)
            }
        }
        if outcome.leaks.contains(where: { cliPids.contains($0.pid) && $0.isHookCandidate }) {
            outcome.describeUnverifiedPeers(outcome.loopbackConnections, source: "受审计进程")
            for (pid, id) in bundles where id == OrcaHookEvidence.bundleID {
                if let peers = readSocketsViaLibproc(pid: pid) {
                    outcome.describeUnverifiedPeers(peers, source: "Orca 候选进程")
                }
            }
        }
        return outcome
    }
}
