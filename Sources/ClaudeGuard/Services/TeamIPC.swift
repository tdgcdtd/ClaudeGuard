import Foundation
import Darwin

// 团队文件只用于缩小候选集。另核对本机进程身份、签名和同轮已建立的两个 socket。
enum TeamIdentity {
    struct Config: Decodable {
        struct Lead: Decodable {
            let pid: pid_t
            let claimedAt: Int64
        }
        let leadProcess: Lead
        let leadSessionId: UUID

        func matches(_ pid: pid_t, started: Int64) -> Bool {
            pid > 1 && leadProcess.pid == pid && started > 0 && leadProcess.claimedAt / 1000 >= started
                && leadProcess.claimedAt / 1000 <= Int64(Date().timeIntervalSince1970)
        }
    }

    static func resolve(_ cli: Set<pid_t>) -> [pid_t:pid_t] {
        let root = NSHomeDirectory() + "/.claude/teams"
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: root) else { return [:] }
        let signedCLI = #"identifier "com.anthropic.claude-code" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "Q6L2SF6YDW""#
        var result: [pid_t:pid_t] = [:]
        let decoder = JSONDecoder()
        for name in names.prefix(128) where name.hasPrefix("session-") {
            guard let text = OrcaHookEvidence.readMetadata(root + "/" + name + "/config.json", limit: 262144),
                  let team = try? decoder.decode(Config.self, from: Data(text.utf8)),
                  name == "session-" + team.leadSessionId.uuidString.lowercased().prefix(8) else { continue }
            let lead = team.leadProcess.pid
            guard cli.contains(lead), let before = ProcessManager.bsdMeta(for: lead),
                  before.uid == getuid(), team.matches(lead, started: before.startTimeSec),
                  OrcaHookEvidence.matchesSignature(lead, rule: signedCLI) else { continue }
            var group: [pid_t:pid_t] = [lead:lead]
            for child in cli where child != lead {
                guard let info = ProcessManager.bsdMeta(for: child), info.ppid == lead,
                      info.uid == before.uid, info.startTimeSec >= before.startTimeSec,
                      OrcaHookEvidence.matchesSignature(child, rule: signedCLI),
                      let end = ProcessManager.bsdMeta(for: child), end.ppid == lead,
                      end.uid == info.uid, end.startTimeSec == info.startTimeSec,
                      end.startMicroseconds == info.startMicroseconds else { continue }
                group[child] = lead
            }
            guard let after = ProcessManager.bsdMeta(for: lead), before.uid == after.uid,
                  before.startTimeSec == after.startTimeSec, before.startMicroseconds == after.startMicroseconds
            else { continue }
            result.merge(group) { first, _ in first }
        }
        return result
    }
}

extension SocketAuditOutcome {
    // 仅附加本轮已观察到的反向连接，不将诊断信息用于放行。
    mutating func describeUnverifiedPeers(_ peers: [SocketConnectionRecord], source: String) {
        for i in leaks.indices {
            let s = leaks[i]
            guard s.isHookCandidate, let peer = peers.first(where: {
                $0.isHookCandidate && $0.localPort == s.remotePort && $0.remotePort == s.localPort
            }) else { continue }
            leaks[i].auditNote = (s.auditNote ?? "身份未核实") + " | 反向连接：\(source) PID \(peer.pid)"
        }
    }

    mutating func verifyTeamIPC(teams: [pid_t:pid_t], reserved: Set<Int>) {
        guard !teams.isEmpty else { return }
        var rejected: [SocketConnectionRecord] = []
        for var socket in leaks {
            guard socket.isHookCandidate, socket.observedLocalListener,
                  let lead = teams[socket.pid], let port = socket.remotePort,
                  !reserved.contains(port), !reserved.contains(socket.localPort),
                  !auditFailedPids.contains(socket.pid),
                  let peer = loopbackConnections.first(where: {
                      $0.isHookCandidate && $0.localPort == port && $0.remotePort == socket.localPort
                          && teams[$0.pid] == lead && ($0.pid == lead || socket.pid == lead)
                          && !auditFailedPids.contains($0.pid)
                  }) else {
                rejected.append(socket)
                continue
            }
            socket.auditNote = "Agent Team 主进程 PID \(lead)，已核验签名、本端监听和反向连接 PID \(peer.pid)"
            verifiedHooks.append(socket)
        }
        leaks = rejected
    }
}
