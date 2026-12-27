import Darwin
import Foundation
import Testing
@testable import ClaudeGuard

@Suite("Orca CLI Hook 审计")
struct OrcaHookTests {
    private let cli: pid_t = 99411
    private let orca: pid_t = 89461
    private func tcp(_ pid: pid_t, _ name: String) -> SocketConnectionRecord {
        SocketAuditor.parseSocketNameField(name, pid: pid, proto: "TCP")!
    }
    private var client: SocketConnectionRecord { tcp(cli, "127.0.0.1:51123->127.0.0.1:50799 (ESTABLISHED)") }
    private var listener: SocketConnectionRecord { tcp(orca, "127.0.0.1:50799 (LISTEN)") }
    private var peer: SocketConnectionRecord { tcp(orca, "127.0.0.1:50799->127.0.0.1:51123 (ESTABLISHED)") }

    @Test("原始规则仍拦截 50799，仅移除有证据的 CLI 连接，同时存在的异常仍保留")
    func exactPair() {
        #expect(SocketAuditor.isExternalLeak(client, allowedLoopbackPorts: [17891]))
        let external = tcp(cli, "127.0.0.1:51124->203.0.113.10:443 (ESTABLISHED)")
        let other = tcp(cli, "127.0.0.1:51125->127.0.0.1:50799 (ESTABLISHED)")
        let desktop = tcp(600, client.rawName)
        let evidence = OrcaHookEvidence(port: 50799, pid: orca, sockets: [listener, peer])
        var outcome = SocketAuditOutcome(leaks: [client, other, external, desktop], auditFailedPids: [999], totalSocketsInspected: 4)
        outcome.verifyOrcaHook(cliPids: [cli], reserved: [17891, 17892], evidence: evidence)
        #expect(outcome.leaks.map(\.localPort) == [51125, 51124, 51123])
        #expect(outcome.leaks.last?.pid == 600)
        #expect(outcome.auditFailedPids == [999])
        #expect(outcome.verifiedHooks.count == 1)
        #expect(outcome.verifiedHooks.first?.auditDetail.contains("Orca PID 89461") == true)
    }

    @Test("拒绝错误归属、监听缺失、仅端口相同、不同协议或状态、保留端口")
    func failClosed() {
        func blocked(_ request: SocketConnectionRecord, _ sockets: [SocketConnectionRecord], port: Int = 50799, reserved: Set<Int> = []) -> Bool {
            var audit = SocketAuditOutcome(leaks: [request], auditFailedPids: [], totalSocketsInspected: 1)
            audit.verifyOrcaHook(cliPids: [cli], reserved: reserved,
                                 evidence: OrcaHookEvidence(port: port, pid: orca, sockets: sockets))
            return audit.leaks.count == 1 && audit.verifiedHooks.isEmpty
        }
        #expect(blocked(client, [listener]))
        #expect(blocked(client, [peer]))
        #expect(blocked(client, [listener,peer], port: 50798))
        #expect(blocked(client, [listener,peer], reserved: [50799]))
        #expect(blocked(client, [tcp(orca, "*:50799 (LISTEN)"), peer]))
        var wrong = peer
        wrong.pid = 555
        #expect(blocked(client, [listener,wrong]))
        wrong = peer
        wrong.remoteHost = "127.0.0.2"
        #expect(blocked(client, [listener,wrong]))
        wrong = client
        wrong.proto = "UDP"
        #expect(blocked(wrong, [listener,peer]))
        wrong = client
        wrong.state = "SYN_SENT"
        #expect(blocked(wrong, [listener,peer]))
        var audit = SocketAuditOutcome(leaks: [client], auditFailedPids: [], totalSocketsInspected: 1)
        audit.verifyOrcaHook(cliPids: [cli], reserved: [], evidence: nil)
        #expect(audit.leaks.count == 1)
    }

    @Test("临时端口仅记录同进程监听证据，不因此放行")
    func temporaryPortDiagnostics() throws {
        var pair = tcp(cli, "127.0.0.1:54455->127.0.0.1:54458 (ESTABLISHED)")
        let local = tcp(cli, "127.0.0.1:54455 (LISTEN)")
        let other = tcp(orca, local.rawName)
        #expect(!SocketAuditor.hasMatchingListener(pair, in: [other, listener]))
        pair.observedLocalListener = SocketAuditor.hasMatchingListener(pair, in: [local])
        var audit = SocketAuditOutcome(leaks: [pair], auditFailedPids: [], totalSocketsInspected: 2)
        audit.verifyOrcaHook(cliPids: [cli], reserved: [], evidence: nil, configuredPort: 50799)
        let blocked = try #require(audit.leaks.first)
        #expect(blocked.auditDetail.contains("同时监听"))
        #expect(blocked.auditDetail.contains("配置端口 50799 不同"))
        #expect(audit.verifiedHooks.isEmpty)
    }

    @Test("只解析端口，配置不能执行或泄露到日志")
    func metadata() {
        #expect(OrcaHookEvidence.parsePort("ORCA_AGENT_HOOK_PORT=50799\nORCA_AGENT_HOOK_TOKEN=secret") == 50799)
        for value in ["0", "65536", "-2", "50799;echo", "50799\nORCA_AGENT_HOOK_PORT=50798"] {
            #expect(OrcaHookEvidence.parsePort("ORCA_AGENT_HOOK_PORT=" + value) == nil)
        }
        var record = client
        record.rawName = "secret"
        #expect(!record.auditDetail.contains("secret"))
        #expect(record.auditDetail.contains("127.0.0.1:51123"))
        #expect(record.auditDetail.contains("127.0.0.1:50799"))
        #expect(record.auditDetail.contains("ESTABLISHED"))
    }

    @Test("不信任进程名、错误签名或多个候选")
    func rejectImpostor() {
        #expect(!OrcaHookEvidence.isSignedOrca(getpid()))
        #expect(OrcaHookEvidence.capture(port: 50799, bundles: [getpid(): OrcaHookEvidence.bundleID]) == nil)
        #expect(OrcaHookEvidence.capture(port: 50799, bundles: [123: OrcaHookEvidence.bundleID, 124: OrcaHookEvidence.bundleID]) == nil)
    }

    @Test("可选 Orca 实机核验，仅回环握手，不发送请求",
          .enabled(if: ProcessInfo.processInfo.environment["CLAUDEGUARD_TEST_ORCA"] == "1"))
    @MainActor
    func liveOrca() throws {
        let port = try #require(OrcaHookEvidence.currentPort())
        let bundles = ProcessManager.snapshotRunningBundleIds()
        let owner = try #require(bundles.first { $0.value == OrcaHookEvidence.bundleID }?.key)
        try #require(OrcaHookEvidence.isSignedOrca(owner))
        let snapshot = try #require(OrcaHookEvidence.capture(port: port, bundles: bundles))
        try #require(snapshot.sockets.contains {
            $0.state == "LISTEN" && $0.localHost == "127.0.0.1" && $0.localPort == port
        })
        let client = socket(AF_INET, SOCK_STREAM, 0)
        try #require(client >= 0)
        defer { close(client) }
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_addr.s_addr = INADDR_LOOPBACK.bigEndian
        address.sin_port = UInt16(port).bigEndian
        let connected = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(client, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        try #require(connected == 0)
        let pids = [getpid()]
        let before = SocketAuditor.auditProcesses(pids: pids, allowedLoopbackPorts: [])
        let request = try #require(before.first { $0.remotePort == port })
        // connect 返回时 Orca 可能尚未 accept。仅在测试准备阶段等候服务端可见。
        let deadline = ProcessInfo.processInfo.systemUptime + 1
        var ready = false
        repeat {
            let sockets = SocketAuditor.readSocketsViaLibproc(pid: owner) ?? []
            ready = OrcaHookEvidence(port: port, pid: owner, sockets: sockets).verifies(request)
            if ready { break }
            usleep(5_000)
        } while ProcessInfo.processInfo.systemUptime < deadline
        try #require(ready)
        let after = SocketAuditor.auditWithCLI(pids: pids, cliPids: Set(pids), allowed: [],
                                               config: .defaultConfig, bundles: bundles)
        #expect(after.verifiedHooks.contains { $0.remotePort == port })
        #expect(!after.leaks.contains { $0.remotePort == port })
        let reserved = SocketAuditor.auditWithCLI(pids: pids, cliPids: Set(pids), allowed: [],
                                                  config: .defaultConfig, bundles: bundles, sentinel: port)
        #expect(reserved.leaks.contains { $0.remotePort == port })
    }
}
