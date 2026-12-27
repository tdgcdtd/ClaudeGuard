import Foundation
import Darwin
import Testing
@testable import ClaudeGuard

/// 仅监听回环。拒绝请求或原样回送。无 DNS 查询或上游转发。
private final class FixtureProxy: @unchecked Sendable {
    let fd: Int32
    let port: Int
    private let lock = NSLock()
    private var domains: [String] = []
    var targets: [String] { lock.withLock { domains } }
    init(echo: Bool = false) throws {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        try #require(fd >= 0)
        var a = sockaddr_in()
        a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        a.sin_family = sa_family_t(AF_INET)
        a.sin_addr.s_addr = INADDR_LOOPBACK.bigEndian
        var len = socklen_t(a.sin_len)
        let rc = withUnsafeMutablePointer(to: &a) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, len) == 0 && getsockname(fd, $0, &len) == 0 && listen(fd, 16) == 0
            }
        }
        if !rc { close(fd) }
        try #require(rc)
        self.fd = fd
        self.port = Int(a.sin_port.bigEndian)
        DispatchQueue.global().async { [self] in
            while true {
                let peer = accept(fd,nil,nil)
                guard peer >= 0 else { return }
                DispatchQueue.global().async { [self] in
                    defer { close(peer) }
                    var timeout = timeval(tv_sec:3,tv_usec:0)
                    _ = setsockopt(peer,SOL_SOCKET,SO_RCVTIMEO,&timeout,socklen_t(MemoryLayout<timeval>.size))
                    func bytes(_ n:Int) -> [UInt8]? {
                        var b = [UInt8](repeating:0,count:n)
                        return recv(peer,&b,n,MSG_WAITALL) == n ? b : nil
                    }
                    guard let start = bytes(2), start[0] == 5, bytes(Int(start[1])) != nil else { return }
                    var answer: [UInt8] = [5,0]
                    guard send(peer,&answer,2,0) == 2, let prefix = bytes(5), prefix[3] == 3,
                          let data = bytes(Int(prefix[4])), bytes(2) != nil else { return }
                    lock.withLock { domains.append(String(decoding:data,as:UTF8.self)) }
                    answer = [5,echo ? 0 : 2,0,1,0,0,0,0,0,0]
                    guard send(peer,&answer,10,0) == 10, echo else { return }
                    var buffer = [UInt8](repeating:0, count:1024)
                    while true {
                        let n = recv(peer,&buffer,1024,0)
                        if n <= 0 || send(peer,&buffer,n,0) != n { return }
                    }
                }
            }
        }
    }
    func stop() { shutdown(fd,SHUT_RDWR); close(fd) }
}

@Suite("离线预检")
struct OfflineProbeTests {
    @Test("上游拒绝时阻断，启动与复查均不接触受保护站点")
    func noContact() async throws {
        let mock = try FixtureProxy()
        defer { mock.stop() }
        var config = AppConfig.defaultConfig
        config.guardClaudeCli = false
        config.presets[0].proxyPort = mock.port
        config.presets[0].expectedExitIp = "192.0.2.54"
        let report = await PreFlightChecker.runFullCheck(preset: config.activePreset, config: config, bundleMap:[:])
        #expect(!report.canPassGate)
        let result = await PreFlightChecker.verifyUpstreamExit(preset:config.activePreset,blockedCountries:[])
        if case .matched = result { Issue.record("拒绝转发时误判为放行") }
        let targets = mock.targets
        #expect(Set(targets) == Set(["www.cloudflare.com", "api64.ipify.org"]))
        #expect(!targets.contains("claude.ai"))
        #expect(!targets.contains("api.anthropic.com"))
    }
}

extension OfflineProbeTests {
    @Test("双向传输验证，启动前及挂起期禁止转发，授权后可重新连接")
    func tunnelRevocation() async throws {
        let upstream = try FixtureProxy(echo:true)
        defer { upstream.stop() }
        let gate = LocalSentinelProxy()
        let port = try await gate.start(upstreamHost:"127.0.0.1", upstreamPort:upstream.port)
        defer { gate.shutGateImmediately() }
        func client() throws -> Int32 {
            let fd = socket(AF_INET,SOCK_STREAM,0)
            try #require(fd >= 0)
            var timeout = timeval(tv_sec:2,tv_usec:0)
            _ = setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,socklen_t(MemoryLayout<timeval>.size))
            var noSignal:Int32 = 1
            _ = setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&noSignal,socklen_t(MemoryLayout<Int32>.size))
            var addr = sockaddr_in()
            addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_addr.s_addr = INADDR_LOOPBACK.bigEndian
            addr.sin_port = UInt16(port).bigEndian
            let result = withUnsafePointer(to:&addr) {
                $0.withMemoryRebound(to:sockaddr.self, capacity:1) { connect(fd,$0,socklen_t(MemoryLayout<sockaddr_in>.size)) }
            }
            if result != 0 { close(fd) }
            try #require(result == 0)
            return fd
        }
        func receive(_ fd:Int32, _ count:Int) -> String {
            var buf = [UInt8](repeating:0,count:count)
            let got = recv(fd,&buf,count,MSG_WAITALL)
            return got <= 0 ? "" : String(decoding:buf.prefix(got),as:UTF8.self)
        }
        func sendText(_ fd:Int32, _ value:String) {
            _ = value.withCString { send(fd,$0,value.utf8.count,0) }
        }
        let request = "CONNECT test.invalid:443 HTTP/1.1\r\nHost: test.invalid\r\n\r\n"
        let ok = "HTTP/1.1 200 Connection Established\r\n\r\n"
        for i in 0..<2 {
            let blocked = try client()
            sendText(blocked,request)
            #expect(receive(blocked,1).isEmpty)
            close(blocked)
            #expect(upstream.targets.count == i)
            try #require(gate.authorize(after: gate.verificationID))
            let fd = try client()
            defer { close(fd) }
            sendText(fd,request)
            try #require(receive(fd,ok.utf8.count) == ok)
            sendText(fd,"before")
            try #require(receive(fd,6) == "before")
            gate.hold()
            sendText(fd,"after")
            #expect(receive(fd,5).isEmpty)
            #expect(gate.activeConnectionCount() == 0)
        }
        #expect(upstream.targets == ["test.invalid","test.invalid"])
    }
}
