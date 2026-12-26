import Foundation
import Testing
@testable import ClaudeGuard

@Suite("ClaudeGuard v2.0 核心安全逻辑测试")
struct ClaudeGuardCoreTests {

    // MARK: - 1. cdn-cgi/trace 与严格 IP 格式校验测试

    @Test("cdn-cgi/trace 标准响应与空白字段解析")
    func parseCdnTrace() {
        let sample = """
        fl=21f123
        h=claude.ai
        ip=203.0.113.10
        ts=1732450000.123
        visit_scheme=https
        uag=curl/8.7.1
        colo=NRT
        sliver=none
        http=http/2
        loc=jp
        tls=TLSv1.3
        """
        let trace = CdnTraceInfo.parse(sample)
        #expect(trace.ip == "203.0.113.10")
        #expect(trace.loc == "JP")
        #expect(trace.colo == "NRT")
        #expect(trace.tls == "TLSv1.3")
    }

    @Test("cdn-cgi/trace 空值与异常文本处理")
    func parseMalformedCdnTrace() {
        let malformed = "<html><body>502 Bad Gateway</body></html>\nip=\nloc=  "
        let trace = CdnTraceInfo.parse(malformed)
        #expect(trace.ip == nil)
        #expect(trace.loc == nil)
    }

    @Test("严格 IPv4/IPv6 格式校验：拦截 HTTP 502/429 HTML 误报")
    func strictIpAddressValidation() {
        #expect(PreFlightChecker.isValidIpv4Address("203.0.113.10"))
        #expect(PreFlightChecker.isValidIpv6Address("2001:db8::1"))
        #expect(PreFlightChecker.isValidIpAddress("198.51.100.20"))
        #expect(PreFlightChecker.isValidIpAddress("2001:db8:85a3::8a2e:370:7334"))

        // 含冒号的 HTML 错误页或限流文本绝不能被误判为 IPv6 或合法 IP
        #expect(!PreFlightChecker.isValidIpv6Address("<html><title>502: Bad Gateway</title></html>"))
        #expect(!PreFlightChecker.isValidIpAddress("error: rate limit exceeded (429)"))
        #expect(!PreFlightChecker.isValidIpAddress("999.999.999.999"))
        #expect(!PreFlightChecker.isValidIpAddress(""))
    }

    // MARK: - 2. IP 不匹配与受限国家拦截测试

    @Test("出口 IP 精确锁死判定")
    func exitIpMatching() {
        let ok = PreFlightChecker.evaluateExitIp(actualIp: "203.0.113.10", expectedIp: "203.0.113.10")
        #expect(ok.passed)

        let drifted = PreFlightChecker.evaluateExitIp(actualIp: "198.51.100.20", expectedIp: "203.0.113.10")
        #expect(!drifted.passed)
        #expect(drifted.summary.contains("IP 不匹配"))

        let invalidHtml = PreFlightChecker.evaluateExitIp(actualIp: "502: Bad Gateway", expectedIp: "203.0.113.10")
        #expect(!invalidHtml.passed)
        #expect(invalidHtml.summary.contains("出口响应非法"))

        let missing = PreFlightChecker.evaluateExitIp(actualIp: nil, expectedIp: "203.0.113.10")
        #expect(!missing.passed)
    }

    @Test("受限国家列表拦截与跨区拦截")
    func regionPolicyFiltering() {
        let blocked = ["CN", "HK", "MO", "RU", "KP", "IR", "SY"]

        let jpPass = PreFlightChecker.evaluateRegion(actualLoc: "jp", expectedCountry: "JP", blockedCountries: blocked)
        #expect(jpPass.passed)

        let hkBlocked = PreFlightChecker.evaluateRegion(actualLoc: "hk", expectedCountry: "JP", blockedCountries: blocked)
        #expect(!hkBlocked.passed)
        #expect(hkBlocked.summary.contains("受限地区"))

        let cnBlocked = PreFlightChecker.evaluateRegion(actualLoc: "CN", expectedCountry: "US", blockedCountries: blocked)
        #expect(!cnBlocked.passed)

        let wrongRegion = PreFlightChecker.evaluateRegion(actualLoc: "SG", expectedCountry: "JP", blockedCountries: blocked)
        #expect(!wrongRegion.passed)
        #expect(wrongRegion.summary.contains("地区不符"))
    }

    // MARK: - 3. Socket 泄露判定与回环端口白名单测试

    @Test("回环连接与监听状态放行，非回环直连外网与越权回环端口零容忍拦截")
    func socketLeakDetectionAndLoopbackPortWhitelist() {
        let allowedPorts: Set<Int> = [17892, 54321]

        // 合法回环代理连接 (IPv4 / IPv6 / IPv4-mapped IPv6)
        let validV4 = SocketAuditor.parseSocketNameField("127.0.0.1:52341->127.0.0.1:17892 (ESTABLISHED)", pid: 100, proto: "TCP")
        #expect(validV4 != nil)
        #expect(!SocketAuditor.isExternalLeak(validV4!, allowedLoopbackPorts: allowedPorts))

        let validV6 = SocketAuditor.parseSocketNameField("[::1]:52342->[::1]:17892 (ESTABLISHED)", pid: 100, proto: "TCP")
        #expect(validV6 != nil)
        #expect(!SocketAuditor.isExternalLeak(validV6!, allowedLoopbackPorts: allowedPorts))

        let validMapped = SocketAuditor.parseSocketNameField("[::ffff:127.0.0.1]:52343->[::ffff:127.0.0.1]:17892 (ESTABLISHED)", pid: 100, proto: "TCP")
        #expect(validMapped != nil)
        #expect(!SocketAuditor.isExternalLeak(validMapped!, allowedLoopbackPorts: allowedPorts))

        let validDualStack = SocketAuditor.parseSocketNameField("[::7f00:1]:52344->[::7f00:1]:17892 (ESTABLISHED)", pid: 100, proto: "TCP")
        #expect(validDualStack != nil)
        #expect(!SocketAuditor.isExternalLeak(validDualStack!, allowedLoopbackPorts: allowedPorts))

        // 越权回环端口：连接 Clash 默认混流端口 7897 或另一地区端口 17891 必须判为泄露！
        let leakClashDefault = SocketAuditor.parseSocketNameField("127.0.0.1:52350->127.0.0.1:7897 (ESTABLISHED)", pid: 100, proto: "TCP")
        #expect(leakClashDefault != nil)
        #expect(SocketAuditor.isExternalLeak(leakClashDefault!, allowedLoopbackPorts: allowedPorts))

        let leakCrossRegionPort = SocketAuditor.parseSocketNameField("127.0.0.1:52351->127.0.0.1:17891 (ESTABLISHED)", pid: 100, proto: "TCP")
        #expect(leakCrossRegionPort != nil)
        #expect(SocketAuditor.isExternalLeak(leakCrossRegionPort!, allowedLoopbackPorts: allowedPorts))

        // 合法监听与未连接 UDP
        let listen = SocketAuditor.parseSocketNameField("127.0.0.1:9229 (LISTEN)", pid: 100, proto: "TCP")
        #expect(listen != nil)
        #expect(!SocketAuditor.isExternalLeak(listen!, allowedLoopbackPorts: allowedPorts))

        let wildcardUdp = SocketAuditor.parseSocketNameField("*:*", pid: 100, proto: "UDP")
        #expect(wildcardUdp != nil)
        #expect(!SocketAuditor.isExternalLeak(wildcardUdp!, allowedLoopbackPorts: allowedPorts))

        // 违规直连外网（公网 IP、TUN fake-ip、直连 UDP DNS、IPv6 外网）
        let leakTcp = SocketAuditor.parseSocketNameField("192.168.1.5:52345->160.79.104.10:443 (ESTABLISHED)", pid: 100, proto: "TCP")
        #expect(leakTcp != nil)
        #expect(SocketAuditor.isExternalLeak(leakTcp!, allowedLoopbackPorts: allowedPorts))

        let leakFakeIp = SocketAuditor.parseSocketNameField("198.18.0.1:52346->198.18.0.55:443 (SYN_SENT)", pid: 100, proto: "TCP")
        #expect(leakFakeIp != nil)
        #expect(SocketAuditor.isExternalLeak(leakFakeIp!, allowedLoopbackPorts: allowedPorts))

        let leakUdpDns = SocketAuditor.parseSocketNameField("192.168.1.5:55111->8.8.8.8:53", pid: 100, proto: "UDP")
        #expect(leakUdpDns != nil)
        #expect(SocketAuditor.isExternalLeak(leakUdpDns!, allowedLoopbackPorts: allowedPorts))

        let leakIpv6 = SocketAuditor.parseSocketNameField("[2001:db8::1]:55112->[2606:4700::6810]:443 (ESTABLISHED)", pid: 100, proto: "TCP")
        #expect(leakIpv6 != nil)
        #expect(SocketAuditor.isExternalLeak(leakIpv6!, allowedLoopbackPorts: allowedPorts))
    }

    @Test("完整 lsof -nP 输出批量解析")
    func parseLsofOutputLines() {
        let lsofText = """
        COMMAND     PID    USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
        Claude    12345 alice   42u  IPv4 0x1234567890abcdef      0t0  TCP 127.0.0.1:51000->127.0.0.1:17892 (ESTABLISHED)
        Claude\\x20 12346 alice   51u  IPv4 0x2234567890abcdef      0t0  TCP 192.168.1.8:51001->104.18.0.1:443 (ESTABLISHED)
        Claude    12345 alice   55u  IPv4 0x3234567890abcdef      0t0  UDP *:*
        """
        let records = SocketAuditor.parseLsofOutput(lsofText)
        #expect(records.count == 3)
        let leaks = records.filter { SocketAuditor.isExternalLeak($0, allowedLoopbackPorts: [17892]) }
        #expect(leaks.count == 1)
        #expect(leaks[0].pid == 12346)
        #expect(leaks[0].remoteHost == "104.18.0.1")
        #expect(leaks[0].remotePort == 443)
    }

    @Test("跨环 IPC 放行：Ring 2 派生子进程连接 Ring 1 回环 LISTEN 端口不应误判为泄露")
    func crossRingLoopbackIpcAllowed() {
        let baseAllowed: Set<Int> = [17891]

        // 模拟 Ring 1 (Claude Desktop Code 模式宿主) 在 127.0.0.1:54505 LISTEN
        let ring1Listen = SocketAuditor.parseSocketNameField("127.0.0.1:54505 (LISTEN)", pid: 1000, proto: "TCP")!
        let ring1ListenPorts: Set<Int> = [ring1Listen.localPort]

        // 模拟 Ring 2 (claude 子进程) 连接宿主 IPC 端口 127.0.0.1:54505
        let childToHostIpc = SocketAuditor.parseSocketNameField("127.0.0.1:54506->127.0.0.1:54505 (ESTABLISHED)", pid: 39402, proto: "TCP")!
        // 未合并 Ring 1 LISTEN 端口前会被误判为泄露
        #expect(SocketAuditor.isExternalLeak(childToHostIpc, allowedLoopbackPorts: baseAllowed))
        // 合并 Ring 1 LISTEN 端口后放行
        let childAllowed = baseAllowed.union(ring1ListenPorts)
        #expect(!SocketAuditor.isExternalLeak(childToHostIpc, allowedLoopbackPorts: childAllowed))

        // 越权连接 Clash 默认端口 7897 或另一地区端口 17892 仍必须拦截
        let childToClashDefault = SocketAuditor.parseSocketNameField("127.0.0.1:54507->127.0.0.1:7897 (ESTABLISHED)", pid: 39402, proto: "TCP")!
        #expect(SocketAuditor.isExternalLeak(childToClashDefault, allowedLoopbackPorts: childAllowed))
        let childToWrongPreset = SocketAuditor.parseSocketNameField("127.0.0.1:54508->127.0.0.1:17892 (ESTABLISHED)", pid: 39402, proto: "TCP")!
        #expect(SocketAuditor.isExternalLeak(childToWrongPreset, allowedLoopbackPorts: childAllowed))
    }

    // MARK: - 4. 防自杀进程路径过滤、Chromium 尾部覆盖防御与 KERN_PROCARGS2 envp 解析

    @Test("防误杀进程识别逻辑：仅匹配 Claude Desktop，绝不误杀 ClaudeGuard 或终端 CLI")
    func processSelfProtectionFilter() {
        let selfPid: pid_t = 9999

        #expect(ProcessManager.isTargetClaudeProcess(
            pid: 2001,
            executablePath: "/Applications/Claude.app/Contents/MacOS/Claude",
            bundleIdentifier: "com.anthropic.claudefordesktop",
            selfPid: selfPid
        ))
        #expect(ProcessManager.isTargetClaudeProcess(
            pid: 2002,
            executablePath: "/Applications/Claude.app/Contents/Frameworks/Claude Helper (Renderer).app/Contents/MacOS/Claude Helper (Renderer)",
            bundleIdentifier: nil,
            selfPid: selfPid
        ))

        // 绝对禁止误杀：ClaudeGuard 自身 / 同 PID / 终端 claude CLI
        #expect(!ProcessManager.isTargetClaudeProcess(
            pid: selfPid,
            executablePath: "/Applications/Claude.app/Contents/MacOS/Claude",
            bundleIdentifier: nil,
            selfPid: selfPid
        ))
        #expect(!ProcessManager.isTargetClaudeProcess(
            pid: 3001,
            executablePath: "/Applications/ClaudeGuard.app/Contents/MacOS/ClaudeGuard",
            bundleIdentifier: "com.claudeguard.app",
            selfPid: selfPid
        ))
        #expect(!ProcessManager.isTargetClaudeProcess(
            pid: 3002,
            executablePath: "/opt/homebrew/bin/claude",
            bundleIdentifier: nil,
            selfPid: selfPid
        ))
        #expect(!ProcessManager.isTargetClaudeProcess(
            pid: 3003,
            executablePath: "/Users/alice/Claudeguard/.build/release/ClaudeGuard",
            bundleIdentifier: nil,
            selfPid: selfPid
        ))
        #expect(ProcessManager.normalizedAppPrefix("/") == nil)
        #expect(ProcessManager.normalizedAppPrefix("/Applications") == nil)
        #expect(ProcessManager.normalizedAppPrefix("/Applications/Claude.app/") == "/Applications/Claude.app/")
    }

    @Test("代理参数校验：防止尾部覆盖、--no-proxy-server 与通配 bypass 绕过")
    func proxyArgumentHardening() {
        let ok = ProcessManager.hasExpectedProxyArgument(
            commandLine: "",
            arguments: [
                "/Applications/Claude.app/Contents/MacOS/Claude",
                "--proxy-server=socks5://127.0.0.1:17892",
                "--proxy-bypass-list=127.0.0.1;[::1];localhost"
            ],
            proxyHost: "127.0.0.1",
            proxyPort: 17892
        )
        #expect(ok)

        // 哨兵 HTTP 代理模式放行
        let httpOk = ProcessManager.hasExpectedProxyArgument(
            commandLine: "",
            arguments: [
                "/Applications/Claude.app/Contents/MacOS/Claude",
                "--proxy-server=http://127.0.0.1:52000"
            ],
            proxyHost: "127.0.0.1",
            proxyPort: 52000,
            allowHttpScheme: true
        )
        #expect(httpOk)

        // 防止端口前缀误匹配 (178920 != 17892)
        #expect(!ProcessManager.hasExpectedProxyArgument(
            commandLine: "",
            arguments: ["/Applications/Claude.app/Contents/MacOS/Claude", "--proxy-server=socks5://127.0.0.1:178920"],
            proxyHost: "127.0.0.1",
            proxyPort: 17892
        ))

        // 防止 Chromium 尾部 --proxy-server=direct:// 覆盖前置合法参数
        #expect(!ProcessManager.hasExpectedProxyArgument(
            commandLine: "",
            arguments: [
                "/Applications/Claude.app/Contents/MacOS/Claude",
                "--proxy-server=socks5://127.0.0.1:17892",
                "--proxy-server=direct://"
            ],
            proxyHost: "127.0.0.1",
            proxyPort: 17892
        ))

        // 防止 --no-proxy-server 与 --proxy-bypass-list=* 绕过
        #expect(!ProcessManager.hasExpectedProxyArgument(
            commandLine: "",
            arguments: [
                "/Applications/Claude.app/Contents/MacOS/Claude",
                "--proxy-server=socks5://127.0.0.1:17892",
                "--no-proxy-server"
            ],
            proxyHost: "127.0.0.1",
            proxyPort: 17892
        ))
        #expect(!ProcessManager.hasExpectedProxyArgument(
            commandLine: "",
            arguments: [
                "/Applications/Claude.app/Contents/MacOS/Claude",
                "--proxy-server=socks5://127.0.0.1:17892",
                "--proxy-bypass-list=*"
            ],
            proxyHost: "127.0.0.1",
            proxyPort: 17892
        ))
    }

    @Test("KERN_PROCARGS2 同时解析 argv 与 envp（含非法 UTF-8 字节对齐安全）")
    func kernProcArgs2WithEnvParsing() {
        var raw = Data()
        var argc: Int32 = 3
        withUnsafeBytes(of: &argc) { raw.append(contentsOf: $0) }
        raw.append(contentsOf: "/Applications/Claude.app/Contents/MacOS/Claude\0\0\0".utf8)
        raw.append(contentsOf: "/Applications/Claude.app/Contents/MacOS/Claude\0".utf8)
        // 插入一个包含非法 UTF-8 字节的参数，确保不会破坏 argc 计数导致串读 envp
        raw.append(contentsOf: [0xFF, 0xFE, 0x00])
        raw.append(contentsOf: "--proxy-server=socks5://127.0.0.1:17892\0".utf8)
        raw.append(contentsOf: "CLAUDEGUARD_SESSION=nonce-abc-123\0".utf8)
        raw.append(contentsOf: "HTTPS_PROXY=http://127.0.0.1:51234\0\0".utf8)

        let parsed = ProcessManager.parseKernProcArgs2WithEnv(raw)
        #expect(parsed.arguments.count == 3)
        #expect(parsed.arguments[0] == "/Applications/Claude.app/Contents/MacOS/Claude")
        #expect(parsed.arguments[2] == "--proxy-server=socks5://127.0.0.1:17892")
        #expect(parsed.environment["CLAUDEGUARD_SESSION"] == "nonce-abc-123")
        #expect(parsed.environment["HTTPS_PROXY"] == "http://127.0.0.1:51234")
    }

    // MARK: - 5. 内置双协议哨兵代理协议解析与实机回环绑定测试

    @Test("SentinelProtocolParser：SOCKS5 / HTTP CONNECT / Plain HTTP 协议解析与构造")
    func sentinelProtocolParser() throws {
        // HTTP CONNECT 域名与 IPv6 字面量
        let connectDomain = try #require(SentinelProtocolParser.parseHttpConnectTarget("CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n"))
        #expect(connectDomain.host == "api.anthropic.com")
        #expect(connectDomain.port == 443)
        #expect(!connectDomain.isIpLiteral)
        #expect(!connectDomain.isIpv6)

        let connectV6 = try #require(SentinelProtocolParser.parseHttpConnectTarget("CONNECT [2606:4700::6810]:443 HTTP/1.1\r\n\r\n"))
        #expect(connectV6.host == "2606:4700::6810")
        #expect(connectV6.port == 443)
        #expect(connectV6.isIpLiteral)
        #expect(connectV6.isIpv6)

        // Plain HTTP 代理请求改写
        let plain = try #require(SentinelProtocolParser.parsePlainHttpProxyTarget("GET http://example.com:8080/v1/test?a=1 HTTP/1.1\r\nHost: example.com:8080\r\nProxy-Connection: keep-alive\r\n\r\n"))
        #expect(plain.target.host == "example.com")
        #expect(plain.target.port == 8080)
        let rewrittenStr = String(decoding: plain.rewrittenHeader, as: UTF8.self)
        #expect(rewrittenStr.hasPrefix("GET /v1/test?a=1 HTTP/1.1\r\n"))
        #expect(!rewrittenStr.lowercased().contains("proxy-connection:"))

        // SOCKS5 域名 CONNECT 构造与解析回环
        let domainReq = try #require(SentinelProtocolParser.buildSocks5ConnectRequest(host: "claude.ai", port: 443))
        let parsedDomain = try #require(SentinelProtocolParser.parseSocks5ConnectRequest(domainReq))
        #expect(!parsedDomain.unsupportedCommand)
        #expect(parsedDomain.target?.host == "claude.ai")
        #expect(parsedDomain.target?.port == 443)
        #expect(parsedDomain.target?.isIpLiteral == false)

        // SOCKS5 IPv6 CONNECT 识别（供 L7 拦截器阻断）
        let v6Req = try #require(SentinelProtocolParser.buildSocks5ConnectRequest(host: "2001:db8::1", port: 443))
        let parsedV6 = try #require(SentinelProtocolParser.parseSocks5ConnectRequest(v6Req))
        #expect(parsedV6.target?.isIpv6 == true)
        #expect(parsedV6.target?.port == 443)
    }

    @Test("LocalSentinelProxy 本地回环端口绑定、Hold 闸门与 0ms 物理断闸")
    func localSentinelProxyLifecycle() async throws {
        let proxy = LocalSentinelProxy()
        let port = try await proxy.start(upstreamHost: "127.0.0.1", upstreamPort: 17892, blockIpv6Targets: true)
        #expect((1024...65535).contains(port))
        #expect(proxy.listeningPort == port)

        proxy.setHoldMode(true)
        proxy.setHoldMode(false)
        proxy.shutGateImmediately()
        #expect(proxy.listeningPort == nil)
    }

    // MARK: - 6. Clash External Controller 只读拓扑解析测试

    @Test("ClashControllerWatcher 只读代理组快照解析与节点漂移 Diff")
    func clashControllerWatcherDiff() throws {
        let json1 = """
        {
          "proxies": {
            "Claude-JP": { "type": "Selector", "now": "JP-Static-01" },
            "GLOBAL": { "type": "Selector", "now": "Auto" },
            "DIRECT": { "type": "Direct" }
          }
        }
        """.data(using: .utf8)!

        let json2 = """
        {
          "proxies": {
            "Claude-JP": { "type": "Selector", "now": "HK-Fallback-02" },
            "GLOBAL": { "type": "Selector", "now": "Auto" }
          }
        }
        """.data(using: .utf8)!

        let snap1 = try #require(ClashControllerWatcher.parseProxiesSnapshot(json1))
        let snap2 = try #require(ClashControllerWatcher.parseProxiesSnapshot(json2))
        #expect(snap1["Claude-JP"] == "JP-Static-01")
        #expect(snap1["DIRECT"] == nil)

        // 首次快照不告警
        #expect(ClashControllerWatcher.diffSnapshots(previous: [:], current: snap1).isEmpty)

        // 节点切换立即检出
        let changes = ClashControllerWatcher.diffSnapshots(previous: snap1, current: snap2)
        #expect(changes.count == 1)
        #expect(changes[0].groupName == "Claude-JP")
        #expect(changes[0].previousNode == "JP-Static-01")
        #expect(changes[0].currentNode == "HK-Fallback-02")
    }

    // MARK: - 7. 配置兼容、损坏备份、门禁规则、UTF-8 日志轮转与策略库完整性

    @Test("AppConfig v1.0 JSON 向后兼容解码与重复 Preset ID 去重")
    func appConfigBackwardCompatibilityAndDedup() throws {
        let legacyJson = """
        {
          "activeDesktopPresetId": "jp-static",
          "lastLaunchedDesktopPresetId": "jp-static",
          "presets": [
            {
              "id": "jp-static",
              "name": "JP 1",
              "proxyHost": "127.0.0.1",
              "proxyPort": 17892,
              "expectedExitIp": "203.0.113.10",
              "expectedCountry": "JP",
              "expectedTimezone": "Asia/Tokyo",
              "strictTimezoneCheck": false
            },
            {
              "id": "jp-static",
              "name": "JP Duplicate",
              "proxyHost": "127.0.0.1",
              "proxyPort": 17893,
              "expectedExitIp": "198.51.100.20",
              "expectedCountry": "JP",
              "expectedTimezone": "Asia/Tokyo",
              "strictTimezoneCheck": false
            }
          ],
          "blockedCountries": ["CN", "HK"],
          "claudeAppPath": "/Applications/Claude.app",
          "killDesktopOnSleep": true,
          "killDonutOnSleep": false,
          "guardRogueLaunch": true,
          "fastProbeIntervalSec": 2,
          "socketAuditIntervalSec": 3,
          "exitIpVerifyIntervalSec": 25
        }
        """.data(using: .utf8)!

        let decoded = try JSONDecoder().decode(AppConfig.self, from: legacyJson).sanitized()
        // v2.0 新增字段均应安全回退默认值
        #expect(decoded.useLocalSentinelProxy == true)
        #expect(decoded.blockOnIpv6Leak == true)
        #expect(decoded.freezeDesktopOnSleep == true)
        #expect(decoded.auditDerivedChildProcesses == true)
        #expect(decoded.killClaudeOnChildLeak == false)
        #expect(decoded.guardClaudeCli == true)
        #expect(decoded.syncClaudeCliProxy == true)
        #expect(decoded.killCliOnSleep == true)
        // 重复 ID 必须自动去重
        #expect(decoded.presets.count == 2)
        #expect(decoded.presets[0].id == "jp-static")
        #expect(decoded.presets[1].id == "jp-static-2")
    }

    @Test("ConfigStore 默认预置参数、持久化读写与损坏文件保护备份")
    func configStorePersistenceAndCorruptBackup() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("ClaudeGuardTests-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let store = ConfigStore(directoryURL: tempDir)
        let loaded = store.load()
        #expect(loaded.activeDesktopPresetId == "jp-static")
        #expect(loaded.presets.count == 2)
        #expect(loaded.presets[0].proxyPort == 17892)
        #expect(loaded.presets[0].expectedExitIp == "203.0.113.10")
        #expect(loaded.presets[1].proxyPort == 17891)
        #expect(loaded.presets[1].expectedExitIp == "198.51.100.20")
        #expect(loaded.requiresCrossRegionConfirmation(for: "us-static"))
        #expect(!loaded.requiresCrossRegionConfirmation(for: "jp-static"))

        var modified = loaded
        modified.activeDesktopPresetId = "us-static"
        try store.save(modified)

        let reloaded = store.load()
        #expect(reloaded.activeDesktopPresetId == "us-static")

        // 模拟 config.json 手动编辑写坏 JSON：loadWithDiagnostics 必须备份而不是静默覆写原文件
        try "{ broken json !!!".data(using: .utf8)!.write(to: store.configFileURL)
        let diag = store.loadWithDiagnostics()
        #expect(diag.errorMessage != nil)
        #expect(diag.backupFileURL != nil)
        if let backupURL = diag.backupFileURL {
            #expect(FileManager.default.fileExists(atPath: backupURL.path))
        }
    }

    @Test("PreFlightReport 放行门禁规则（含任意失败项阻断与时区非阻断警告放行）")
    func preFlightGateRules() {
        let warningPass = PreFlightReport(
            presetId: "jp-static",
            items: [
                PreFlightItemResult(kind: .localPort, status: .passed, summary: "OK", detail: "", latencyMs: 1, hasResidualClaudeProcess: false, checkedAt: Date()),
                PreFlightItemResult(kind: .exitIp, status: .passed, summary: "OK", detail: "", latencyMs: 50, hasResidualClaudeProcess: false, checkedAt: Date()),
                PreFlightItemResult(kind: .regionPolicy, status: .passed, summary: "OK", detail: "", latencyMs: nil, hasResidualClaudeProcess: false, checkedAt: Date()),
                PreFlightItemResult(kind: .dnsAndIpv6, status: .passed, summary: "OK", detail: "", latencyMs: nil, hasResidualClaudeProcess: false, checkedAt: Date()),
                PreFlightItemResult(kind: .processAndTimezone, status: .warning, summary: "时区不同", detail: "", latencyMs: nil, hasResidualClaudeProcess: false, checkedAt: Date()),
                PreFlightItemResult(kind: .anthropicTls, status: .passed, summary: "OK", detail: "", latencyMs: 120, hasResidualClaudeProcess: false, checkedAt: Date())
            ],
            completedAt: Date()
        )
        #expect(warningPass.canPassGate)

        // 项 4 (DNS/IPv6) 失败时必须阻断放行
        var ipv6Block = warningPass
        ipv6Block.items[3] = PreFlightItemResult(
            kind: .dnsAndIpv6,
            status: .failed,
            summary: "检测到 IPv6 出口泄露",
            detail: "",
            latencyMs: nil,
            hasResidualClaudeProcess: false,
            checkedAt: Date()
        )
        #expect(!ipv6Block.canPassGate)

        // 项 5 存在残留未托管进程必须阻断放行
        var residualBlock = warningPass
        residualBlock.items[4] = PreFlightItemResult(
            kind: .processAndTimezone,
            status: .failed,
            summary: "残留进程",
            detail: "",
            latencyMs: nil,
            hasResidualClaudeProcess: true,
            checkedAt: Date()
        )
        #expect(!residualBlock.canPassGate)
    }

    @Test("EventLogger 日志大小自动截断与多字节中文 UTF-8 安全切片")
    func eventLoggerAutoTrimAndUtf8SafeSlice() {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("ClaudeGuardLogTests-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let logFile = tempDir.appendingPathComponent("events.log")
        let logger = EventLogger(logFileURL: logFile, maxBytes: 2048, keepBytes: 1024)

        for idx in 0..<80 {
            logger.log(level: .sentinel, presetName: "JP主力", reason: "安全事件中文日志 #\(idx)", detail: String(repeating: "测", count: 20))
        }

        let attrs = try? FileManager.default.attributesOfItem(atPath: logFile.path)
        let size = (attrs?[.size] as? NSNumber)?.intValue ?? 0
        #expect(size > 0 && size <= 2048)

        let recent = logger.readRecentLogs()
        #expect(!recent.isEmpty)

        // 无换行纯中文超长字节切片不应截断出非法 UTF-8 续字节开头
        let chineseOnly = Data(String(repeating: "安", count: 500).utf8)
        let sliced = EventLogger.utf8SafeTailSlice(chineseOnly, keepBytes: 100)
        #expect(!sliced.isEmpty)
        #expect(String(data: sliced, encoding: .utf8) != nil)
    }

    @Test("SafeLauncher 严格 RFC 4122 UUID 校验与本地策略库写入/完整性验证")
    func claudeLocalConfigLibrarySyncAndIntegrity() throws {
        // 36 个短横线绝不能通过 UUID 校验
        #expect(!SafeLauncher.isValidLowercaseConfigId(String(repeating: "-", count: 36)))
        #expect(!SafeLauncher.isValidLowercaseConfigId("550E8400-E29B-41D4-A716-446655440000"))
        #expect(SafeLauncher.isValidLowercaseConfigId("550e8400-e29b-41d4-a716-446655440000"))

        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("ClaudeConfigLibTest-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let jpPreset = AppConfig.defaultPresets[0]
        try SafeLauncher.syncClaudeLocalConfigLibrary(preset: jpPreset, supportsHttpProxy: true, configLibraryDir: tempDir)

        let metaData = try Data(contentsOf: tempDir.appendingPathComponent("_meta.json"))
        let meta = try #require(try JSONSerialization.jsonObject(with: metaData) as? [String: Any])
        let appliedId = try #require(meta["appliedId"] as? String)
        #expect(SafeLauncher.isValidLowercaseConfigId(appliedId))

        let cfgURL = tempDir.appendingPathComponent("\(appliedId).json")
        var cfg = try #require(try JSONSerialization.jsonObject(with: Data(contentsOf: cfgURL)) as? [String: Any])
        #expect(cfg["disableAutoUpdates"] as? Bool == true)
        #expect(cfg["egressProxyUrl"] as? String == "http://127.0.0.1:17892")
        #expect(SafeLauncher.verifyClaudeLocalConfigLibraryIntegrity(expectedProxyHost: "127.0.0.1", expectedProxyPort: 17892, configLibraryDir: tempDir))

        // 模拟已有用户字段，切换到 US 预设再次同步应保留自定义字段且更新 egressProxyUrl
        cfg["customUserFlag"] = "keep-me"
        try JSONSerialization.data(withJSONObject: cfg, options: [.prettyPrinted]).write(to: cfgURL)

        let usPreset = AppConfig.defaultPresets[1]
        try SafeLauncher.syncClaudeLocalConfigLibrary(preset: usPreset, supportsHttpProxy: true, configLibraryDir: tempDir)

        let meta2 = try #require(try JSONSerialization.jsonObject(with: Data(contentsOf: tempDir.appendingPathComponent("_meta.json"))) as? [String: Any])
        #expect(meta2["appliedId"] as? String == appliedId)

        let cfg2 = try #require(try JSONSerialization.jsonObject(with: Data(contentsOf: cfgURL)) as? [String: Any])
        #expect(cfg2["disableAutoUpdates"] as? Bool == true)
        #expect(cfg2["egressProxyUrl"] as? String == "http://127.0.0.1:17891")
        #expect(cfg2["customUserFlag"] as? String == "keep-me")
        #expect(SafeLauncher.verifyClaudeLocalConfigLibraryIntegrity(expectedProxyHost: "127.0.0.1", expectedProxyPort: 17891, configLibraryDir: tempDir))

        // 若外部篡改了端口，完整性校验必须立即报错
        #expect(!SafeLauncher.verifyClaudeLocalConfigLibraryIntegrity(expectedProxyHost: "127.0.0.1", expectedProxyPort: 17892, configLibraryDir: tempDir))
    }

    @Test("SafeQuitReport 残留判定与 Ring 2 衍生子进程零误杀保护")
    func safeQuitReportAndZeroFalseKill() {
        let cleanReport = SafeQuitReport(
            initialRing1Pids: [1001, 1002, 1003],
            gracefullyExitedCount: 2,
            forceKilledRing1Pids: [1003],
            cleanedRing2Pids: [2001],
            remainingRing1Pids: []
        )
        #expect(cleanReport.isCompletelyClean)
        #expect(cleanReport.totalAffectedCount == 4)

        let residualReport = SafeQuitReport(
            initialRing1Pids: [1001, 1002],
            gracefullyExitedCount: 1,
            forceKilledRing1Pids: [],
            cleanedRing2Pids: [],
            remainingRing1Pids: [1002]
        )
        #expect(!residualReport.isCompletelyClean)

        // 空 nonce 或不存在的随机 nonce 绝不能误杀当前进程或任何无关进程
        #expect(ProcessManager.cleanupDerivedSessionChildren(sessionNonce: nil, graceMs: 0).isEmpty)
        #expect(ProcessManager.cleanupDerivedSessionChildren(sessionNonce: "   ", graceMs: 0).isEmpty)
        let unmatched = ProcessManager.cleanupDerivedSessionChildren(sessionNonce: "non-existent-\(UUID().uuidString)", graceMs: 0)
        #expect(unmatched.isEmpty)
    }

    // MARK: - 8. Claude Code CLI 进程识别、冲突环境变量与 ~/.claude/settings.json 无损代理锁测试

    @Test("Claude Code CLI 精准进程识别与防误杀红线")
    func claudeCliProcessDetectionAndSafety() {
        let selfPid: pid_t = 9999

        // 合法命中：Native 安装器、版本号路径、Homebrew Cask、npm Node 托管
        #expect(ProcessManager.isTargetClaudeCliProcess(
            pid: 4001,
            executablePath: "/Users/alice/.local/bin/claude",
            arguments: ["/Users/alice/.local/bin/claude"],
            selfPid: selfPid
        ))
        #expect(ProcessManager.isTargetClaudeCliProcess(
            pid: 4002,
            executablePath: "/Users/alice/.local/share/claude/versions/2.1.50",
            arguments: ["/Users/alice/.local/share/claude/versions/2.1.50", "--resume"],
            selfPid: selfPid
        ))
        #expect(ProcessManager.isTargetClaudeCliProcess(
            pid: 4003,
            executablePath: "/opt/homebrew/Caskroom/claude-code/2.1.50/claude",
            arguments: ["claude"],
            selfPid: selfPid
        ))
        #expect(ProcessManager.isTargetClaudeCliProcess(
            pid: 4004,
            executablePath: "/Users/alice/.nvm/versions/node/v22.0.0/bin/node",
            arguments: ["node", "--no-warnings", "/Users/alice/.nvm/versions/node/v22.0.0/lib/node_modules/@anthropic-ai/claude-code/cli.js"],
            selfPid: selfPid
        ))

        // 严禁误杀：自身 PID、ClaudeGuard、Claude Desktop、终端 grep/zsh、无关 Node 服务
        #expect(!ProcessManager.isTargetClaudeCliProcess(
            pid: selfPid,
            executablePath: "/Users/alice/.local/bin/claude",
            arguments: ["claude"],
            selfPid: selfPid
        ))
        #expect(!ProcessManager.isTargetClaudeCliProcess(
            pid: 4101,
            executablePath: "/Applications/ClaudeGuard.app/Contents/MacOS/ClaudeGuard",
            arguments: ["/Applications/ClaudeGuard.app/Contents/MacOS/ClaudeGuard"],
            selfPid: selfPid
        ))
        #expect(!ProcessManager.isTargetClaudeCliProcess(
            pid: 4102,
            executablePath: "/Applications/Claude.app/Contents/MacOS/Claude",
            arguments: ["/Applications/Claude.app/Contents/MacOS/Claude"],
            selfPid: selfPid
        ))
        #expect(!ProcessManager.isTargetClaudeCliProcess(
            pid: 4103,
            executablePath: "/bin/zsh",
            arguments: ["/bin/zsh", "-c", "grep claude README.md"],
            selfPid: selfPid
        ))
        #expect(!ProcessManager.isTargetClaudeCliProcess(
            pid: 4104,
            executablePath: "/opt/homebrew/bin/node",
            arguments: ["node", "/Users/alice/my-claude-notes/server.js"],
            selfPid: selfPid
        ))
    }

    @Test("Claude Code CLI 代理环境变量冲突检测")
    func claudeCliConflictingProxyEnvironment() {
        #expect(ProcessManager.conflictingCliProxyEnvironment(
            environment: [
                "https_proxy": "http://127.0.0.1:17891",
                "HTTPS_PROXY": "http://127.0.0.1:17891",
                "http_proxy": "http://localhost:17891"
            ],
            expectedHost: "127.0.0.1",
            expectedPort: 17891
        ) == nil)

        // 空环境变量由 ~/.claude/settings.json 托管，不误报冲突
        #expect(ProcessManager.conflictingCliProxyEnvironment(
            environment: ["PATH": "/usr/bin"],
            expectedHost: "127.0.0.1",
            expectedPort: 17891
        ) == nil)

        // 指向 Clash 默认混流端口 7897 或另一地区端口 17892 必须报冲突
        let clashConflict = ProcessManager.conflictingCliProxyEnvironment(
            environment: ["https_proxy": "http://127.0.0.1:7897"],
            expectedHost: "127.0.0.1",
            expectedPort: 17891
        )
        #expect(clashConflict != nil)

        let crossRegionConflict = ProcessManager.conflictingCliProxyEnvironment(
            environment: ["HTTPS_PROXY": "http://127.0.0.1:17892"],
            expectedHost: "127.0.0.1",
            expectedPort: 17891
        )
        #expect(crossRegionConflict != nil)
    }

    @Test("ClaudeCliGuard 无损代理锁同步与 Orca 后台轮询风险检测")
    func claudeCliGuardSyncAndOrcaCheck() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("ClaudeCliGuardTest-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)

        let settingsURL = tempDir.appendingPathComponent("settings.json")
        let jpPreset = AppConfig.defaultPresets[0]
        let usPreset = AppConfig.defaultPresets[1]

        // 初始文件缺失
        if case .missingFile = ClaudeCliGuard.inspectSettingsProxy(for: jpPreset, settingsURL: settingsURL) {
            // expected
        } else {
            Issue.record("Expected .missingFile when settings.json does not exist")
        }

        // 先写入用户已有 hooks 与自定义 env，验证无损同步不会丢失原字段
        let initialObj: [String: Any] = [
            "hooks": ["Notification": [["command": "echo hi"]]],
            "env": ["CUSTOM_USER_TOKEN": "keep-123"]
        ]
        try JSONSerialization.data(withJSONObject: initialObj, options: [.prettyPrinted]).write(to: settingsURL)

        try ClaudeCliGuard.syncSettingsProxy(for: usPreset, settingsURL: settingsURL)
        #expect(ClaudeCliGuard.inspectSettingsProxy(for: usPreset, settingsURL: settingsURL) == .synced(proxyUrl: "http://127.0.0.1:17891"))
        #expect(!ClaudeCliGuard.inspectSettingsProxy(for: jpPreset, settingsURL: settingsURL).isSynced)

        let savedRoot = try #require(try JSONSerialization.jsonObject(with: Data(contentsOf: settingsURL)) as? [String: Any])
        #expect(savedRoot["hooks"] != nil)
        let savedEnv = try #require(savedRoot["env"] as? [String: Any])
        #expect(savedEnv["CUSTOM_USER_TOKEN"] as? String == "keep-123")
        #expect(savedEnv["HTTPS_PROXY"] as? String == "http://127.0.0.1:17891")
        #expect(savedEnv["https_proxy"] as? String == "http://127.0.0.1:17891")

        // Orca 后台轮询检测
        let orcaDir = tempDir.appendingPathComponent("orca", isDirectory: true)
        try FileManager.default.createDirectory(at: orcaDir, withIntermediateDirectories: true)
        let orcaSettings = orcaDir.appendingPathComponent("settings.json")

        try #"{"claudeOAuthUsageEnabled": true}"#.data(using: .utf8)!.write(to: orcaSettings)
        let detected = try #require(ClaudeCliGuard.detectOrcaUnsafePollingFile(searchDirectories: [orcaDir]))
        #expect(URL(fileURLWithPath: detected).resolvingSymlinksInPath().path == orcaSettings.resolvingSymlinksInPath().path)

        try #"{"claudeOAuthUsageEnabled": false}"#.data(using: .utf8)!.write(to: orcaSettings)
        #expect(ClaudeCliGuard.detectOrcaUnsafePollingFile(searchDirectories: [orcaDir]) == nil)
    }
}
