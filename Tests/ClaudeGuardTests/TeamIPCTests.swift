import Foundation
import Darwin
import Testing
@testable import ClaudeGuard

@Suite("Agent Team 回环通信")
struct TeamIPCTests {
    let lead: pid_t = 17482
    func record(_ pid: pid_t, _ local: Int, _ remote: Int) -> SocketConnectionRecord {
        SocketAuditor.parseSocketNameField("127.0.0.1:\(local)->127.0.0.1:\(remote) (ESTABLISHED)", pid: pid, proto: "TCP")!
    }

    @Test("同一主进程以及已核实的直属 CLI 成员必须匹配双端，其他连接仍被拦截")
    func pairing() {
        var server = record(lead, 54455, 54458)
        server.observedLocalListener = true
        for pid in [lead, 21001] {
            let peer = record(pid, 54458, 54455)
            var external = server
            external.remoteHost = "203.0.113.7"
            var audit = SocketAuditOutcome(leaks: [server, external], auditFailedPids: [44], totalSocketsInspected: 4,
                                           loopbackConnections: [server, peer])
            audit.verifyTeamIPC(teams: [lead: lead, 21001: lead], reserved: [17891])
            #expect(audit.leaks == [external])
            #expect(audit.auditFailedPids == [44])
            #expect(audit.verifiedHooks.count == 1)
        }
    }

    @Test("不信任仅有监听、无团队关系、跨团队、错误端口、协议、地址及受保护端口")
    func reject() {
        var server = record(lead, 54455, 54458)
        let peer = record(21001, 54458, 54455)
        func rejected(_ records: [SocketConnectionRecord], _ reserved: Set<Int> = [], teams: [pid_t:pid_t] = [17482:17482,21001:17482]) -> Bool {
            var audit = SocketAuditOutcome(leaks: [server], auditFailedPids: [], totalSocketsInspected: 2,
                                           loopbackConnections: [server]+records)
            audit.verifyTeamIPC(teams: teams, reserved: reserved)
            return audit.leaks.count == 1 && audit.verifiedHooks.isEmpty
        }
        #expect(rejected([peer]))
        server.observedLocalListener = true
        #expect(rejected([]))
        #expect(rejected([peer], teams: [:]))
        #expect(rejected([peer], teams: [lead:lead, 21001:21001]))
        #expect(rejected([peer], [54455]))
        #expect(rejected([peer], [54458]))
        #expect(rejected([record(21001,54458,54456)]))
        var wrong = peer
        wrong.proto = "UDP"
        #expect(rejected([wrong]))
        wrong = peer
        wrong.remoteHost = "127.0.0.2"
        #expect(rejected([wrong]))
        wrong = peer
        wrong.state = "CLOSE_WAIT"
        #expect(rejected([wrong]))
    }

    @Test("真实本机 TCP 双端，缺少签名不能自动放行，已知团队只消除这一条误报")
    func livePair() throws {
        let listener = socket(AF_INET, SOCK_STREAM, 0)
        try #require(listener >= 0)
        defer { close(listener) }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_addr.s_addr = INADDR_LOOPBACK.bigEndian
        var length = socklen_t(addr.sin_len)
        let rc = withUnsafeMutablePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                guard bind(listener, $0, length) == 0, listen(listener, 1) == 0 else { return Int32(-1) }
                return getsockname(listener, $0, &length)
            }
        }
        try #require(rc == 0)
        let client = socket(AF_INET, SOCK_STREAM, 0)
        try #require(client >= 0)
        defer { close(client) }
        let connected = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(client, $0, length) }
        }
        try #require(connected == 0)
        let server = accept(listener, nil, nil)
        try #require(server >= 0)
        defer { close(server) }
        let pid = getpid()
        let port = Int(UInt16(bigEndian: addr.sin_port))
        var audit = SocketAuditor.auditWithCLI(pids: [pid], cliPids: [pid], allowed: [], config: .defaultConfig, bundles: [:])
        let leak = try #require(audit.leaks.first { $0.localPort == port })
        #expect(leak.auditDetail.contains("反向连接"))
        #expect(leak.observedLocalListener)
        let rest = audit.leaks.filter { $0.localPort != port }
        var standalone = audit
        standalone.verifySelfIPC(cliPids: [pid], reserved: []) { $0 == pid }
        #expect(standalone.leaks == rest)
        #expect(standalone.verifiedHooks.contains { $0.localPort == port })
        audit.verifyTeamIPC(teams: [pid:pid], reserved: [])
        #expect(audit.leaks == rest)
        #expect(audit.verifiedHooks.contains { $0.localPort == port })
    }

    @Test("忽略早于进程启动的团队记录和无关 PID")
    func staleMetadata() throws {
        let json = #"{"leadProcess":{"pid":17482,"claimedAt":1002000},"leadSessionId":"00000000-0000-0000-0000-000000000001"}"#
        let team = try JSONDecoder().decode(TeamIdentity.Config.self, from: Data(json.utf8))
        #expect(team.matches(lead, started: 1000))
        #expect(!team.matches(lead, started: 1003))
        #expect(!team.matches(1, started: 1000))
        #expect(!team.matches(21001, started: 1000))
    }
}
