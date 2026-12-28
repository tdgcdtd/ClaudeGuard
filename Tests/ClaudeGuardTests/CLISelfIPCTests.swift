import Darwin
import Testing
@testable import ClaudeGuard

@Suite("Orca 普通 CLI 自连接回归")
struct CLISelfIPCTests {
    // 2026-12-27 21:43:48.851、21:44:27.546 两次运行巡检，均无团队配置。
    @Test(arguments: [(Int32(58325), 50475, 50489), (Int32(59980), 50653, 50654)])
    func replay(_ incident: (Int32, Int, Int)) throws {
        let (pid, local, remote) = incident
        func tcp(_ text: String) -> SocketConnectionRecord {
            SocketAuditor.parseSocketNameField(text, pid: pid, proto: "TCP")!
        }
        let listener = tcp("127.0.0.1:\(local) (LISTEN)")
        var inbound = tcp("127.0.0.1:\(local)->127.0.0.1:\(remote) (ESTABLISHED)")
        let client = tcp("127.0.0.1:\(remote)->127.0.0.1:\(local) (ESTABLISHED)")
        inbound.observedLocalListener = SocketAuditor.hasMatchingListener(inbound, in: [listener])
        let pair = [inbound, client]
        let leaks = pair.filter { SocketAuditor.isExternalLeak($0, allowedLoopbackPorts: [17891, local]) }
        try #require(leaks == [inbound])
        let reserved: Set<Int> = [17891, 50799, 62366, 7890, 7897, 6768]
        var audit = SocketAuditOutcome(leaks: leaks, auditFailedPids: [], totalSocketsInspected: 3,
                                       loopbackListenPorts: [local], loopbackConnections: pair)
        audit.verifyOrcaHook(cliPids: [pid], reserved: reserved, evidence: nil, configuredPort: 50799)
        audit.verifySelfIPC(cliPids: [pid], reserved: reserved) { $0 == pid }
        audit.verifyTeamIPC(teams: [:], reserved: reserved)
        #expect(audit.leaks.isEmpty)
        #expect(audit.verifiedHooks.first?.auditNote?.contains("同进程") == true)
    }

    @Test("拒绝身份、协议、监听或反向证据不全的连接，混合公网连接仍触发")
    func failClosed() {
        let pid: pid_t = 58325
        func tcp(_ text: String) -> SocketConnectionRecord {
            SocketAuditor.parseSocketNameField(text, pid: pid, proto: "TCP")!
        }
        var server = tcp("127.0.0.1:50475->127.0.0.1:50489 (ESTABLISHED)")
        let peer = tcp("127.0.0.1:50489->127.0.0.1:50475 (ESTABLISHED)")
        let external = tcp("192.0.2.10:50475->203.0.113.1:443 (ESTABLISHED)")
        let other = tcp("127.0.0.1:50475->127.0.0.1:50490 (ESTABLISHED)")
        func run(_ peers: [SocketConnectionRecord], reserved: Set<Int> = [], signed: Bool = true,
                 cli: Set<pid_t> = [58325], failed: [pid_t] = []) -> SocketAuditOutcome {
            var audit = SocketAuditOutcome(leaks: [server, external, other], auditFailedPids: failed,
                                           totalSocketsInspected: 5, loopbackConnections: [server]+peers)
            audit.verifySelfIPC(cliPids: cli, reserved: reserved) { _ in signed }
            return audit
        }
        #expect(run([peer]).leaks.count == 3)
        server.observedLocalListener = true
        #expect(run([peer]).leaks == [external, other])
        #expect(run([]).leaks.count == 3)
        #expect(run([peer], signed: false).leaks.count == 3)
        #expect(run([peer], cli: []).leaks.count == 3)
        #expect(run([peer], failed: [pid]).leaks.count == 3)
        for port in [50475, 50489] {
            #expect(run([peer], reserved: [port]).leaks.count == 3)
        }
        var wrong = peer
        wrong.pid += 1
        #expect(run([wrong]).leaks.count == 3)
        wrong = peer
        wrong.localPort += 1
        #expect(run([wrong]).leaks.count == 3)
        wrong = peer
        wrong.remotePort = 50477
        #expect(run([wrong]).leaks.count == 3)
        wrong = peer
        wrong.proto = "UDP"
        #expect(run([wrong]).leaks.count == 3)
        wrong = peer
        wrong.state = "CLOSE_WAIT"
        #expect(run([wrong]).leaks.count == 3)
        wrong = peer
        wrong.localHost = "127.0.0.2"
        #expect(run([wrong]).leaks.count == 3)
        #expect(!TeamIdentity.signedInstance(getpid(), before: ProcessManager.bsdMeta(for: getpid())))
        #expect(!TeamIdentity.signedInstance(getpid(), before: nil))
    }
}
