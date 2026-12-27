import Darwin
import Foundation
import Testing
@testable import ClaudeGuard

@Suite("本地隐私回归")
struct PrivacyTests {
    private func temporaryFolder() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    @Test("CLI 配置冲突文本不可泄露账号密码或查询参数")
    func diagnosticPrivacy() throws {
        let msg = try #require(ProcessManager.conflictingCliProxyEnvironment(
            environment: ["HTTPS_PROXY":"http://hiddenUser:secretMARK@localhost:7897/?token=abcMARK"],
            expectedHost: "127.0.0.1", expectedPort: 17892))
        #expect(!msg.contains("hiddenUser"))
        #expect(!msg.contains("MARK"))
    }

    @Test("日志在写入前处理凭据，文件仅属主可读写")
    func logPrivacy() throws {
        let temp = try temporaryFolder()
        defer { try? FileManager.default.removeItem(at: temp) }
        let file = temp.appendingPathComponent("events.log")
        let logger = EventLogger(logFileURL: file)
        logger.log(level: .warning, presetName: "http://me:secretMARK@localhost:1234", reason: "HTTPS_PROXY=oddMARK", detail: "Authorization: Bearer valueMARK\nhttp://a:bMARK@localhost:1234")
        let value = try String(contentsOf: file, encoding: .utf8)
        #expect(!value.contains("MARK"))
        #expect(value.split(separator: "\n").count == 1)
        #expect(!logger.readRecentLogs().contains("MARK"))
        #expect(try fileMode(file) == 0o600)
    }

    private func fileMode(_ url: URL) throws -> Int {
        let a = try FileManager.default.attributesOfItem(atPath: url.path)
        return (a[.posixPermissions] as? NSNumber)?.intValue ?? 0
    }

    @Test("控制器凭据不进入 JSON，目录和文件均限制访问")
    func configPrivacy() throws {
        let temp = try temporaryFolder()
        defer { try? FileManager.default.removeItem(at: temp) }
        let store = ConfigStore(directoryURL: temp)
        var cfg = AppConfig.defaultConfig
        cfg.clashControllerUrl = "http://127.0.0.1:9090"
        cfg.clashControllerSecret = "MARK-private-placeholder"
        try store.save(cfg)
        #expect(!(try String(contentsOf: store.configFileURL, encoding: .utf8)).contains("MARK"))
        #expect(!(String(decoding: try JSONEncoder().encode(cfg), as: UTF8.self)).contains("MARK"))
        #expect(try fileMode(store.configFileURL) == 0o600)
        #expect(try fileMode(temp) == 0o700)
    }

    @Test("无效的控制器或非本机代理不可保存")
    func rejectRemote() throws {
        let temp = try temporaryFolder()
        defer { try? FileManager.default.removeItem(at: temp) }
        let store = ConfigStore(directoryURL: temp)
        var cfg = AppConfig.defaultConfig
        cfg.clashControllerUrl = "http://example.invalid:9090"
        #expect(throws: (any Error).self) { try store.save(cfg) }
        cfg.clashControllerUrl = "http://127.0.0.1:9090"
        cfg.presets[0].proxyHost = "example.invalid"
        #expect(throws: (any Error).self) { try store.save(cfg) }
    }

    @Test("不接受未知的网络检查结果或重复检测项")
    func uncertainReport() {
        var report = PreFlightReport.initial(presetId: "sample")
        for i in report.items.indices { report.items[i].status = .passed }
        report.items[3].status = .warning
        #expect(!report.canPassGate)
        report.items[3] = report.items[0]
        #expect(!report.canPassGate)
    }

    @Test("未开展验证的本地代理不能使用未受控上游")
    func invalidRelay() async {
        let proxy = LocalSentinelProxy()
        defer { proxy.shutGateImmediately() }
        do {
            _ = try await proxy.start(upstreamHost:"example.invalid", upstreamPort:7890)
            Issue.record("accepted a nonlocal upstream")
        } catch {}
        #expect(proxy.listeningPort == nil)
    }

    @Test("挂起时已接入的真实 TCP 流被关闭，恢复后可重新接入")
    func holdRevokesClients() async throws {
        let proxy = LocalSentinelProxy()
        let port = try await proxy.start(upstreamHost:"127.0.0.1",upstreamPort:17892)
        defer { proxy.shutGateImmediately() }
        try #require(proxy.authorize(after: proxy.verificationID))
        let client = socket(AF_INET, SOCK_STREAM, 0)
        defer { close(client) }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_addr.s_addr = INADDR_LOOPBACK.bigEndian
        addr.sin_port = UInt16(port).bigEndian
        let rv = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(client,$0,socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        try #require(rv == 0)
        for _ in 0..<100 where proxy.activeConnectionCount() == 0 { try await Task.sleep(nanoseconds: 5_000_000) }
        try #require(proxy.activeConnectionCount() == 1)
        proxy.hold()
        #expect(proxy.activeConnectionCount() == 0)
        var fd = pollfd(fd:client, events:Int16(POLLIN), revents:0)
        #expect(poll(&fd,1,500) == 1)
        #expect(proxy.authorize(after: proxy.verificationID))
        #expect(proxy.listeningPort == port)
    }

    @Test("旧的直接转发和永久改写配置选项不再启用")
    func migrate() throws {
        let old = Data(#"{"guardClaudeCli":false,"syncClaudeCliProxy":true,"useLocalSentinelProxy":false,"blockOnIpv6Leak":false,"auditDerivedChildProcesses":false,"fastProbeIntervalSec":999,"exitIpVerifyIntervalSec":999}"#.utf8)
        let config = try JSONDecoder().decode(AppConfig.self, from: old).sanitized()
        #expect(!config.syncClaudeCliProxy)
        #expect(config.useLocalSentinelProxy && config.blockOnIpv6Leak)
        #expect(config.auditDerivedChildProcesses)
        #expect(config.fastProbeIntervalSec <= 2)
        #expect(config.exitIpVerifyIntervalSec <= 10)
    }
}

extension PrivacyTests {
    @Test("代理认证头不得转发到网站")
    func dropProxyAuthorization() throws {
        let parsed = try #require(SentinelProtocolParser.parsePlainHttpProxyTarget("GET http://example.invalid/ HTTP/1.1\r\nProxy-Authorization: Basic MARK\r\nHost: example.invalid\r\n\r\n"))
        #expect(!String(decoding:parsed.rewrittenHeader,as:UTF8.self).contains("MARK"))
    }

    @Test("旧明文密钥应在读取后移出配置文件")
    func retireLegacyCredentials() throws {
        let temp = try temporaryFolder()
        defer { try? FileManager.default.removeItem(at: temp) }
        let store = ConfigStore(directoryURL:temp)
        try Data(#"{"clashControllerUrl":"http://127.0.0.1:9090","clashControllerSecret":"oldMARK","unknown":"kept"}"#.utf8).write(to:store.configFileURL)
        let loaded = store.loadWithDiagnostics()
        #expect(loaded.errorMessage == nil)
        let after = try String(contentsOf:store.configFileURL,encoding:.utf8)
        #expect(!after.contains("oldMARK"))
        #expect(after.contains("kept"))
    }

    @Test("控制器地址不接受带身份或路径的 URL")
    func controllerValidation() throws {
        let dir = try temporaryFolder()
        defer { try? FileManager.default.removeItem(at:dir) }
        let store = ConfigStore(directoryURL:dir)
        for value in ["http://user:pass@127.0.0.1:9090","http://127.0.0.1:9090/?token=MARK","http://127.0.0.1:9090/other"] {
            var cfg = AppConfig.defaultConfig
            cfg.clashControllerUrl = value
            #expect(throws: (any Error).self) { try store.save(cfg) }
        }
    }
}

extension PrivacyTests {
    @Test("出口核验缺项、换区、IPv6 异常均关闭放行")
    func verifyBoth() {
        let p = AppConfig.defaultConfig.activePreset
        let cf = CdnTraceInfo.parse("ip=\(p.expectedExitIp)\nloc=\(p.expectedCountry)")
        func result(_ trace: CdnTraceInfo?, _ second: String?, _ blocked: [String] = []) -> ExitVerifyOutcome {
            PreFlightChecker.assess(trace: trace, dualStackIp: second, preset: p, blockedCountries: blocked)
        }
        let ok = ExitVerifyOutcome.matched(ip: p.expectedExitIp)
        #expect(result(cf, p.expectedExitIp) == ok)
        #expect(result(nil, p.expectedExitIp) != ok)
        #expect(result(cf, nil) != ok)
        #expect(result(cf, p.expectedExitIp, [p.expectedCountry]) != ok)
        #expect(result(cf, "2001:db8::5") != ok)
        #expect(result(CdnTraceInfo.parse("ip=\(p.expectedExitIp)"), p.expectedExitIp) != ok)
    }

    @Test("验证过期或切网后，迟到的验证结果不能重新放行")
    func expireGate() async throws {
        let proxy = LocalSentinelProxy(lifetime: 0.1)
        _ = try await proxy.start(upstreamHost:"127.0.0.1", upstreamPort:17892)
        defer { proxy.shutGateImmediately() }
        let old = proxy.verificationID
        proxy.hold()
        #expect(!proxy.authorize(after: old))
        let current = proxy.verificationID
        #expect(proxy.authorize(after: current))
        try await Task.sleep(nanoseconds:300_000_000)
        #expect(!proxy.authorize(after: current))
    }
}
