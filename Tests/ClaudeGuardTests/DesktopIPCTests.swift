import Darwin
import Foundation
import Testing
@testable import ClaudeGuard

@Suite("Desktop Code 本地通信")
struct DesktopIPCTests {
    @Test("监听端关闭后，同一进程持有的两个已连接端点仍可核验")
    func pairedSockets() throws {
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = INADDR_LOOPBACK.bigEndian
        var size = socklen_t(address.sin_len)
        let server = socket(AF_INET, SOCK_STREAM, 0)
        try #require(server >= 0)
        var listening = true
        defer { if listening { close(server) } }
        let client = socket(AF_INET, SOCK_STREAM, 0)
        try #require(client >= 0)
        defer { close(client) }
        try withUnsafeMutablePointer(to: &address) { ptr in
            try ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                try #require(bind(server, sa, size) == 0)
                try #require(getsockname(server, sa, &size) == 0)
                try #require(listen(server, 1) == 0)
                try #require(connect(client, sa, size) == 0)
            }
        }
        let accepted = accept(server, nil, nil)
        try #require(accepted >= 0)
        defer { close(accepted) }
        close(server)
        listening = false
        let port = Int(UInt16(bigEndian: address.sin_port))
        let audit = SocketAuditor.auditProcessesWithStatus(pids: [getpid()], allowedLoopbackPorts: [])
        let pending = audit.leaks.filter { $0.localPort == port || $0.remotePort == port }
        try #require(pending.count == 2)
        let remaining = pending.filter {
            !SocketAuditor.isDesktopCodeIPC($0, peers: audit.loopbackConnections,
                                            desktop: [100], code: [getpid()], reserved: [])
        }
        #expect(remaining.isEmpty)
    }

    @Test("仅当前会话的内置二进制可参与配对")
    func codeIdentity() {
        var child = DerivedChildProcessInfo(pid: 101, ppid: 100, startTimeSec: 1,
            executablePath: NSHomeDirectory() + "/Library/Application Support/Claude/claude-code-fixed/a/claude.app/Contents/MacOS/claude",
            matchedBySessionStamp: true)
        #expect(child.isStampedDesktopCode)
        child.matchedBySessionStamp = false
        #expect(!child.isStampedDesktopCode)
        child.matchedBySessionStamp = true
        child.executablePath = "/usr/local/bin/claude"
        #expect(!child.isStampedDesktopCode)
    }

    @Test("反向四元组、进程身份、协议和代理端口必须同时满足限制")
    func strictPairing() {
        let child = SocketAuditor.parseSocketNameField("127.0.0.1:51000->127.0.0.1:65079 (ESTABLISHED)", pid: 101, proto: "TCP")!
        let host = SocketAuditor.parseSocketNameField("127.0.0.1:65079->127.0.0.1:51000 (ESTABLISHED)", pid: 100, proto: "TCP")!
        func verified(_ a: SocketConnectionRecord, _ b: SocketConnectionRecord) -> Bool {
            SocketAuditor.isDesktopCodeIPC(a, peers: [b], desktop: [100], code: [101], reserved: [7897, 17892])
        }
        #expect(verified(child, host))
        #expect(verified(host, child))
        #expect(!verified(child, child))
        var peer = host
        peer.pid = 102
        #expect(!verified(child, peer))
        peer = host
        peer.remotePort = 51001
        #expect(!verified(child, peer))
        peer = host
        peer.localHost = "127.0.0.2"
        #expect(!verified(child, peer))
        peer = host
        peer.state = "SYN_SENT"
        #expect(!verified(child, peer))
        peer = host
        peer.proto = "UDP"
        #expect(!verified(child, peer))
        var candidate = child
        peer = host
        candidate.remoteHost = "203.0.113.1"
        peer.localHost = candidate.remoteHost!
        #expect(!verified(candidate, peer))
        for port in [7897, 17892] {
            candidate = child
            peer = host
            candidate.remotePort = port
            peer.localPort = port
            #expect(!verified(candidate, peer))
        }
    }
}
