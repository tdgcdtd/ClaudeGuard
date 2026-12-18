import Foundation
import Network

enum ExitVerifyOutcome: Equatable, Sendable {
    case matched(ip: String)
    case drifted(reason: String, detail: String)
    case transientError(String)
}

enum PreFlightChecker {
    private static let probeQueue = DispatchQueue(label: "com.claudeguard.portprobe", qos: .userInitiated)
    private static let curlQueue = DispatchQueue(label: "com.claudeguard.curl.io", qos: .utility, attributes: .concurrent)

    private final class ResumeOnceBox<T>: @unchecked Sendable {
        private let lock = NSLock()
        private var continuation: CheckedContinuation<T, Never>?

        init(_ continuation: CheckedContinuation<T, Never>) {
            self.continuation = continuation
        }

        func resume(returning value: T) {
            lock.lock()
            let cont = continuation
            continuation = nil
            lock.unlock()
            cont?.resume(returning: value)
        }
    }

    private final class ProcessBox: @unchecked Sendable {
        private let lock = NSLock()
        private var process: Process?
        private var cancelled = false

        func set(_ proc: Process) -> Bool {
            lock.lock()
            defer { lock.unlock() }
            if cancelled {
                return false
            }
            process = proc
            return true
        }

        func cancel() {
            lock.lock()
            cancelled = true
            let proc = process
            process = nil
            lock.unlock()
            if let proc, proc.isRunning {
                proc.terminate()
            }
        }
    }

    private final class ConnectionCancelBox: @unchecked Sendable {
        private let lock = NSLock()
        private var connection: NWConnection?
        private var timeoutWork: DispatchWorkItem?
        private var cancelled = false

        func bind(connection: NWConnection, timeout: DispatchWorkItem) -> Bool {
            lock.lock()
            defer { lock.unlock() }
            if cancelled { return false }
            self.connection = connection
            self.timeoutWork = timeout
            return true
        }

        func cancelAll() {
            lock.lock()
            cancelled = true
            let conn = connection
            let work = timeoutWork
            connection = nil
            timeoutWork = nil
            lock.unlock()
            work?.cancel()
            conn?.cancel()
        }
    }

    struct CurlResponse: Sendable {
        var exitCode: Int32
        var stdout: String
        var stderr: String
        var elapsedMs: Int
    }

    // MARK: - 纯判断与 IP 格式校验逻辑（供单元测试直接覆盖）

    static func isValidIpv4Address(_ text: String) -> Bool {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        return IPv4Address(trimmed) != nil
    }

    static func isValidIpv6Address(_ text: String) -> Bool {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        return IPv6Address(trimmed) != nil
    }

    static func isValidIpAddress(_ text: String) -> Bool {
        isValidIpv4Address(text) || isValidIpv6Address(text)
    }

    static func evaluateExitIp(actualIp: String?, expectedIp: String) -> (passed: Bool, summary: String, detail: String) {
        let expected = expectedIp.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let actual = actualIp?.trimmingCharacters(in: .whitespacesAndNewlines), !actual.isEmpty else {
            return (false, "未获取到出口 IP", "期望: \(expected)")
        }
        guard isValidIpAddress(actual) else {
            return (false, "出口响应非法", "返回内容并非有效 IP 地址")
        }
        guard !expected.isEmpty else {
            return (false, "预设未配置期望出口 IP", "实际出口 IP: \(actual)")
        }
        if actual == expected {
            return (true, actual, "与预设 \(expected) 完全一致")
        }
        return (false, "IP 不匹配: \(actual)", "期望 \(expected)，实际 \(actual)")
    }

    static func evaluateRegion(
        actualLoc: String?,
        expectedCountry: String,
        blockedCountries: [String]
    ) -> (passed: Bool, summary: String, detail: String) {
        let expected = expectedCountry.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        let blockedSet = Set(blockedCountries.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).uppercased() })

        guard let loc = actualLoc?.trimmingCharacters(in: .whitespacesAndNewlines).uppercased(), !loc.isEmpty else {
            return (false, "未获取到地区码", "期望地区: \(expected)")
        }
        if blockedSet.contains(loc) {
            return (false, "命中受限地区: \(loc)", "该地区位于 blockedCountries 拦截列表中")
        }
        if !expected.isEmpty && loc != expected {
            return (false, "地区不符: \(loc)", "期望 \(expected)，实际 \(loc)")
        }
        return (true, loc, "符合预期地区 \(expected) 且不在受限列表")
    }

    // MARK: - 本地代理端口探活（复用队列 + 立即识别 .waiting(ECONNREFUSED) + 响应 Task 取消）

    static func probeLocalPort(
        host: String,
        port: Int,
        timeoutSec: Double = 2.0
    ) async -> (alive: Bool, latencyMs: Int?, error: String?) {
        guard (1...65535).contains(port), let nwPort = NWEndpoint.Port(rawValue: UInt16(port)) else {
            return (false, nil, "无效端口号 \(port)")
        }
        let start = DispatchTime.now()
        let cancelBox = ConnectionCancelBox()

        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                let box = ResumeOnceBox<(alive: Bool, latencyMs: Int?, error: String?)>(continuation)
                let connection = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: .tcp)

                let timeoutWork = DispatchWorkItem {
                    connection.cancel()
                    box.resume(returning: (false, nil, "连接超时"))
                }

                guard cancelBox.bind(connection: connection, timeout: timeoutWork) else {
                    connection.cancel()
                    box.resume(returning: (false, nil, "检测已取消"))
                    return
                }

                probeQueue.asyncAfter(deadline: .now() + timeoutSec, execute: timeoutWork)

                connection.stateUpdateHandler = { state in
                    switch state {
                    case .ready:
                        timeoutWork.cancel()
                        let elapsedNs = DispatchTime.now().uptimeNanoseconds - start.uptimeNanoseconds
                        let ms = max(1, Int(elapsedNs / 1_000_000))
                        connection.cancel()
                        box.resume(returning: (true, ms, nil))
                    case .waiting(let error):
                        // 本地回环端口未监听时 macOS NWConnection 会立刻进入 .waiting(ECONNREFUSED)，立即判死无需空等超时
                        timeoutWork.cancel()
                        connection.cancel()
                        box.resume(returning: (false, nil, error.localizedDescription))
                    case .failed(let error):
                        timeoutWork.cancel()
                        connection.cancel()
                        box.resume(returning: (false, nil, error.localizedDescription))
                    case .cancelled:
                        timeoutWork.cancel()
                        box.resume(returning: (false, nil, "连接已取消"))
                    default:
                        break
                    }
                }

                connection.start(queue: probeQueue)
            }
        } onCancel: {
            cancelBox.cancelAll()
        }
    }

    static func probeAllPresetPorts(presets: [ProxyPreset]) async -> [PresetPortHealth] {
        await withTaskGroup(of: (Int, PresetPortHealth).self) { group in
            for (index, preset) in presets.enumerated() {
                group.addTask {
                    let result = await probeLocalPort(host: preset.proxyHost, port: preset.proxyPort, timeoutSec: 1.8)
                    let health = PresetPortHealth(
                        presetId: preset.id,
                        shortLabel: preset.shortLabel,
                        port: preset.proxyPort,
                        isAlive: result.alive,
                        latencyMs: result.latencyMs,
                        checkedAt: Date()
                    )
                    return (index, health)
                }
            }
            var ordered = Array<PresetPortHealth?>(repeating: nil, count: presets.count)
            for await (index, health) in group {
                ordered[index] = health
            }
            return ordered.compactMap { $0 }
        }
    }

    // MARK: - 异步 /usr/bin/curl 执行器（固定 -q --noproxy ""，支持 Task 取消立即终止子进程）

    private final class PipeBuffer: @unchecked Sendable {
        private let lock = NSLock()
        private var stdoutData = Data()
        private var stderrData = Data()

        func appendStdout(_ chunk: Data, limit: Int = 131_072) {
            lock.withLock {
                if stdoutData.count < limit {
                    stdoutData.append(chunk)
                }
            }
        }

        func appendStderr(_ chunk: Data, limit: Int = 32_768) {
            lock.withLock {
                if stderrData.count < limit {
                    stderrData.append(chunk)
                }
            }
        }

        func finalize(tailOut: Data, tailErr: Data) -> (String, String) {
            lock.withLock {
                if stdoutData.count < 131_072 {
                    stdoutData.append(tailOut)
                }
                if stderrData.count < 32_768 {
                    stderrData.append(tailErr)
                }
                return (
                    String(decoding: stdoutData, as: UTF8.self),
                    String(decoding: stderrData, as: UTF8.self)
                )
            }
        }
    }

    static func runCurl(arguments: [String]) async -> CurlResponse {
        let start = DispatchTime.now()
        let procBox = ProcessBox()
        // -q 屏蔽 ~/.curlrc，--noproxy "" 屏蔽环境变量 NO_PROXY 干扰
        let fullArgs = ["-q", "--noproxy", ""] + arguments

        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                let box = ResumeOnceBox<CurlResponse>(continuation)
                let process = Process()
                process.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
                process.arguments = fullArgs

                let stdoutPipe = Pipe()
                let stderrPipe = Pipe()
                process.standardOutput = stdoutPipe
                process.standardError = stderrPipe

                let buffer = PipeBuffer()

                stdoutPipe.fileHandleForReading.readabilityHandler = { handle in
                    let chunk = handle.availableData
                    if chunk.isEmpty {
                        handle.readabilityHandler = nil
                        return
                    }
                    buffer.appendStdout(chunk)
                }

                stderrPipe.fileHandleForReading.readabilityHandler = { handle in
                    let chunk = handle.availableData
                    if chunk.isEmpty {
                        handle.readabilityHandler = nil
                        return
                    }
                    buffer.appendStderr(chunk)
                }

                process.terminationHandler = { finished in
                    stdoutPipe.fileHandleForReading.readabilityHandler = nil
                    stderrPipe.fileHandleForReading.readabilityHandler = nil

                    let tailOut = stdoutPipe.fileHandleForReading.readDataToEndOfFile()
                    let tailErr = stderrPipe.fileHandleForReading.readDataToEndOfFile()
                    try? stdoutPipe.fileHandleForReading.close()
                    try? stderrPipe.fileHandleForReading.close()

                    let (out, err) = buffer.finalize(tailOut: tailOut, tailErr: tailErr)

                    let elapsedNs = DispatchTime.now().uptimeNanoseconds - start.uptimeNanoseconds
                    let ms = max(1, Int(elapsedNs / 1_000_000))
                    box.resume(returning: CurlResponse(
                        exitCode: finished.terminationStatus,
                        stdout: out,
                        stderr: err,
                        elapsedMs: ms
                    ))
                }

                guard procBox.set(process) else {
                    stdoutPipe.fileHandleForReading.readabilityHandler = nil
                    stderrPipe.fileHandleForReading.readabilityHandler = nil
                    box.resume(returning: CurlResponse(exitCode: -2, stdout: "", stderr: "任务已取消", elapsedMs: 1))
                    return
                }

                curlQueue.async {
                    do {
                        try process.run()
                    } catch {
                        stdoutPipe.fileHandleForReading.readabilityHandler = nil
                        stderrPipe.fileHandleForReading.readabilityHandler = nil
                        let elapsedNs = DispatchTime.now().uptimeNanoseconds - start.uptimeNanoseconds
                        let ms = max(1, Int(elapsedNs / 1_000_000))
                        box.resume(returning: CurlResponse(
                            exitCode: -1,
                            stdout: "",
                            stderr: error.localizedDescription,
                            elapsedMs: ms
                        ))
                    }
                }
            }
        } onCancel: {
            procBox.cancel()
        }
    }

    private static func baseSocksArgs(
        for preset: ProxyPreset,
        maxTime: Int = 10,
        connectTimeout: Int = 6,
        failOnHttpError: Bool = true
    ) -> [String] {
        var args = [
            "-sS",
            "--socks5-hostname", preset.socks5Endpoint,
            "--connect-timeout", "\(connectTimeout)",
            "--max-time", "\(maxTime)"
        ]
        if failOnHttpError {
            args.insert("-f", at: 0)
        }
        return args
    }

    // MARK: - 6 项全量并发体检引擎

    static func runFullCheck(
        preset: ProxyPreset,
        config: AppConfig,
        activeSentinelPort: Int? = nil,
        bundleMap: [pid_t: String]? = nil
    ) async -> PreFlightReport {
        // 第 1 项：先快速验证本地代理端口是否存活
        let portProbe = await probeLocalPort(host: preset.proxyHost, port: preset.proxyPort, timeoutSec: 2.0)
        let localPortItem = PreFlightItemResult(
            kind: .localPort,
            status: portProbe.alive ? .passed : .failed,
            summary: portProbe.alive
                ? "\(preset.socks5Endpoint) 监听正常"
                : "\(preset.socks5Endpoint) 未连通",
            detail: portProbe.alive
                ? "TCP 握手 \(portProbe.latencyMs ?? 1) ms"
                : (portProbe.error ?? "本地代理端口未响应，请检查 Clash Verge"),
            latencyMs: portProbe.latencyMs,
            hasResidualClaudeProcess: false,
            checkedAt: Date()
        )

        // 第 5 项：进程干净度与时区核对不依赖网络，始终执行
        let item5 = checkProcessAndTimezone(
            preset: preset,
            config: config,
            activeSentinelPort: activeSentinelPort,
            bundleMap: bundleMap
        )

        guard portProbe.alive else {
            let reason = "本地代理端口 \(preset.socks5Endpoint) 未连通，跳过上游网络检测"
            let failItem: (PreFlightCheckKind) -> PreFlightItemResult = { kind in
                PreFlightItemResult(
                    kind: kind,
                    status: .failed,
                    summary: "前置代理未就绪",
                    detail: reason,
                    latencyMs: nil,
                    hasResidualClaudeProcess: false,
                    checkedAt: Date()
                )
            }
            return PreFlightReport(
                presetId: preset.id,
                items: [
                    localPortItem,
                    failItem(.exitIp),
                    failItem(.regionPolicy),
                    failItem(.dnsAndIpv6),
                    item5,
                    failItem(.anthropicTls)
                ],
                completedAt: Date()
            )
        }

        // 第 1 项通过后并发执行上游 trace、TLS 连通性、IPv6 泄露检查
        async let traceTask = fetchTraceAndBackupIp(preset: preset)
        async let claudeTlsTask = probeTlsEndpoint(url: "https://claude.ai", preset: preset)
        async let apiTlsTask = probeTlsEndpoint(url: "https://api.anthropic.com", preset: preset)
        async let ipv6Task = probeIpv6Leak(preset: preset)

        let (traceInfo, backupIp, traceLatencyMs, traceError) = await traceTask
        let claudeTls = await claudeTlsTask
        let apiTls = await apiTlsTask
        let ipv6Result = await ipv6Task

        // 第 2 项：出口 IP 精确锁死
        let effectiveIp = traceInfo?.ip ?? backupIp
        let ipEval = evaluateExitIp(actualIp: effectiveIp, expectedIp: preset.expectedExitIp)
        let ipDetail: String
        if ipEval.passed {
            ipDetail = ipEval.detail
        } else if effectiveIp != nil {
            ipDetail = ipEval.detail
        } else {
            ipDetail = traceError ?? ipEval.detail
        }
        let item2 = PreFlightItemResult(
            kind: .exitIp,
            status: ipEval.passed ? .passed : .failed,
            summary: ipEval.summary,
            detail: ipDetail,
            latencyMs: traceLatencyMs,
            hasResidualClaudeProcess: false,
            checkedAt: Date()
        )

        // 第 3 项：地区与受限区核验
        let regionEval = evaluateRegion(
            actualLoc: traceInfo?.loc,
            expectedCountry: preset.expectedCountry,
            blockedCountries: config.blockedCountries
        )
        let item3 = PreFlightItemResult(
            kind: .regionPolicy,
            status: regionEval.passed ? .passed : .failed,
            summary: regionEval.summary,
            detail: traceInfo?.colo.map { "\(regionEval.detail) · 边缘节点 \($0)" } ?? regionEval.detail,
            latencyMs: nil,
            hasResidualClaudeProcess: false,
            checkedAt: Date()
        )

        // 第 4 项：远程 DNS（区分真实 DNS 解析失败 vs TLS 失败）与 IPv6 穿透检查
        let dnsFailed = claudeTls.isDnsError || apiTls.isDnsError || (!claudeTls.ok && !apiTls.ok)
        let item4: PreFlightItemResult
        if dnsFailed {
            item4 = PreFlightItemResult(
                kind: .dnsAndIpv6,
                status: .failed,
                summary: "远程 DNS/代理通道解析失败",
                detail: "经 socks5h 解析 claude.ai / api.anthropic.com 失败（claude: \(claudeTls.detail) | api: \(apiTls.detail)）",
                latencyMs: nil,
                hasResidualClaudeProcess: false,
                checkedAt: Date()
            )
        } else if let leakedIpv6 = ipv6Result.leakedIpv6 {
            let status: CheckStatus = config.blockOnIpv6Leak ? .failed : .warning
            item4 = PreFlightItemResult(
                kind: .dnsAndIpv6,
                status: status,
                summary: "检测到非预期 IPv6 出口",
                detail: "检测到代理放通 IPv6 出口: \(leakedIpv6)（\(config.blockOnIpv6Leak ? "已阻断启动" : "非阻断提醒")）",
                latencyMs: ipv6Result.latencyMs,
                hasResidualClaudeProcess: false,
                checkedAt: Date()
            )
        } else {
            item4 = PreFlightItemResult(
                kind: .dnsAndIpv6,
                status: .passed,
                summary: "远程 DNS 正常 · 无 IPv6 泄露",
                detail: "socks5h 远程解析正常，纯 AAAA 接口 api6.ipify.org 未返回非预期 IPv6",
                latencyMs: ipv6Result.latencyMs,
                hasResidualClaudeProcess: false,
                checkedAt: Date()
            )
        }

        // 第 6 项：Anthropic 端点 TLS 握手连通性
        let item6: PreFlightItemResult
        if claudeTls.ok && apiTls.ok {
            let maxMs = max(claudeTls.tlsMs, apiTls.tlsMs)
            item6 = PreFlightItemResult(
                kind: .anthropicTls,
                status: .passed,
                summary: "TLS 握手正常 (\(maxMs) ms)",
                detail: "claude.ai HTTP \(claudeTls.httpCode) (\(claudeTls.tlsMs) ms) · api.anthropic.com HTTP \(apiTls.httpCode) (\(apiTls.tlsMs) ms)",
                latencyMs: maxMs,
                hasResidualClaudeProcess: false,
                checkedAt: Date()
            )
        } else {
            let errSummary = !claudeTls.ok ? "claude.ai 握手失败" : "api.anthropic.com 握手失败"
            let errDetail = "claude.ai: \(claudeTls.detail) | api.anthropic.com: \(apiTls.detail)"
            item6 = PreFlightItemResult(
                kind: .anthropicTls,
                status: .failed,
                summary: errSummary,
                detail: errDetail,
                latencyMs: nil,
                hasResidualClaudeProcess: false,
                checkedAt: Date()
            )
        }

        return PreFlightReport(
            presetId: preset.id,
            items: [localPortItem, item2, item3, item4, item5, item6],
            completedAt: Date()
        )
    }

    // MARK: - 各项内部探测实现

    private static func fetchTraceAndBackupIp(preset: ProxyPreset) async -> (trace: CdnTraceInfo?, backupIp: String?, latencyMs: Int?, error: String?) {
        let primaryArgs = baseSocksArgs(for: preset, failOnHttpError: true) + ["https://claude.ai/cdn-cgi/trace"]
        let primary = await runCurl(arguments: primaryArgs)
        if primary.exitCode == 0 {
            let parsed = CdnTraceInfo.parse(primary.stdout)
            if let ip = parsed.ip, isValidIpAddress(ip), parsed.loc != nil {
                return (parsed, ip, primary.elapsedMs, nil)
            }
        }

        // 备用 1：Cloudflare 官方 trace（同时可拿 ip= 与 loc=，修复单靠 ipify 导致第 3 项必挂问题）
        let cfBackupArgs = baseSocksArgs(for: preset, maxTime: 8, connectTimeout: 5, failOnHttpError: true) + ["https://www.cloudflare.com/cdn-cgi/trace"]
        let cfBackup = await runCurl(arguments: cfBackupArgs)
        if cfBackup.exitCode == 0 {
            let parsed = CdnTraceInfo.parse(cfBackup.stdout)
            if let ip = parsed.ip, isValidIpAddress(ip), parsed.loc != nil {
                return (parsed, ip, cfBackup.elapsedMs, nil)
            }
        }

        // 备用 2：api.ipify.org（严格 -f + 合法 IP 校验）
        let ipifyArgs = baseSocksArgs(for: preset, maxTime: 6, connectTimeout: 4, failOnHttpError: true) + ["https://api.ipify.org"]
        let ipify = await runCurl(arguments: ipifyArgs)
        let candidate = ipify.exitCode == 0 ? ipify.stdout.trimmingCharacters(in: .whitespacesAndNewlines) : ""
        let validBackupIp = isValidIpAddress(candidate) ? candidate : nil

        let parsedPrimary = primary.exitCode == 0 ? CdnTraceInfo.parse(primary.stdout) : nil
        let err = primary.exitCode != 0
            ? "curl(\(primary.exitCode)): \(primary.stderr.trimmingCharacters(in: .whitespacesAndNewlines))"
            : nil
        return (parsedPrimary, validBackupIp, primary.elapsedMs, err)
    }

    private struct TlsProbeResult: Sendable {
        var ok: Bool
        var isDnsError: Bool
        var httpCode: Int
        var tlsMs: Int
        var detail: String
    }

    private static func probeTlsEndpoint(url: String, preset: ProxyPreset) async -> TlsProbeResult {
        // 不传 -f，因为 api.anthropic.com 根路径可能返回 HTTP 404/403，均代表 TLS 与 HTTP/2 握手成功
        let args = baseSocksArgs(for: preset, failOnHttpError: false) + [
            "-I",
            "-o", "/dev/null",
            "-w", "%{http_code}|%{time_appconnect}|%{ssl_verify_result}",
            url
        ]
        let resp = await runCurl(arguments: args)
        guard resp.exitCode == 0 else {
            let isDns = (resp.exitCode == 6 || resp.exitCode == 97)
            return TlsProbeResult(
                ok: false,
                isDnsError: isDns,
                httpCode: 0,
                tlsMs: resp.elapsedMs,
                detail: "curl(\(resp.exitCode)) \(resp.stderr.trimmingCharacters(in: .whitespacesAndNewlines))"
            )
        }
        let parts = resp.stdout.trimmingCharacters(in: .whitespacesAndNewlines).split(separator: "|")
        let code = parts.count > 0 ? (Int(parts[0]) ?? 0) : 0
        let appConnectSec = parts.count > 1 ? (Double(parts[1]) ?? 0.0) : 0.0
        let sslVerify = parts.count > 2 ? (Int(parts[2]) ?? -1) : -1
        let tlsMs = appConnectSec > 0 ? max(1, Int(appConnectSec * 1000.0)) : resp.elapsedMs

        let validHttp = (100..<500).contains(code)
        let sslOk = (sslVerify == 0)
        if validHttp && sslOk {
            return TlsProbeResult(ok: true, isDnsError: false, httpCode: code, tlsMs: tlsMs, detail: "HTTP \(code)")
        }
        return TlsProbeResult(
            ok: false,
            isDnsError: false,
            httpCode: code,
            tlsMs: tlsMs,
            detail: "HTTP \(code), ssl_verify=\(sslVerify)"
        )
    }

    /// 去除误作用于 IPv4 本地代理的 -6 标志，直接通过 socks5h 访问纯 AAAA 端点并用 IPv6Address 严格解析
    private static func probeIpv6Leak(preset: ProxyPreset) async -> (leakedIpv6: String?, latencyMs: Int?) {
        let args = [
            "-f", "-sS",
            "--socks5-hostname", preset.socks5Endpoint,
            "--connect-timeout", "3",
            "--max-time", "4",
            "https://api6.ipify.org"
        ]
        let resp = await runCurl(arguments: args)
        guard resp.exitCode == 0 else {
            return (nil, resp.elapsedMs)
        }
        let body = resp.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        if isValidIpv6Address(body) && body != preset.expectedExitIp {
            return (body, resp.elapsedMs)
        }
        return (nil, resp.elapsedMs)
    }

    static func checkProcessAndTimezone(
        preset: ProxyPreset,
        config: AppConfig,
        activeSentinelPort: Int? = nil,
        bundleMap: [pid_t: String]? = nil
    ) -> PreFlightItemResult {
        let processes = ProcessManager.findClaudeProcesses(
            claudeAppPath: config.claudeAppPath,
            bundleMap: bundleMap
        )
        let expectedPort = activeSentinelPort ?? preset.proxyPort
        let expectedHost = activeSentinelPort != nil ? "127.0.0.1" : preset.proxyHost

        let unproxiedMain = processes.filter { proc in
            proc.isMainProcess && !ProcessManager.hasExpectedProxyArgument(
                commandLine: proc.commandLine,
                arguments: proc.arguments,
                proxyHost: expectedHost,
                proxyPort: expectedPort,
                allowHttpScheme: true
            )
        }
        let hasMain = processes.contains(where: { $0.isMainProcess })
        let hasResidual: Bool
        let hasAliveControlled: Bool
        let processMsg: String
        if !unproxiedMain.isEmpty {
            hasResidual = true
            hasAliveControlled = false
            processMsg = "发现 \(unproxiedMain.count) 个未携带目标代理参数的 Claude 进程"
        } else if !hasMain && !processes.isEmpty {
            hasResidual = true
            hasAliveControlled = false
            processMsg = "发现 \(processes.count) 个残留 Claude Helper 进程"
        } else if !processes.isEmpty {
            hasResidual = false
            hasAliveControlled = true
            processMsg = "已有受控进程(\(processes.count))"
        } else {
            hasResidual = false
            hasAliveControlled = false
            processMsg = "无残留进程"
        }

        NSTimeZone.resetSystemTimeZone()
        let currentTz = TimeZone.autoupdatingCurrent.identifier
        let expectedTz = preset.expectedTimezone.trimmingCharacters(in: .whitespacesAndNewlines)
        let tzMatches = expectedTz.isEmpty || currentTz == expectedTz

        if hasResidual {
            return PreFlightItemResult(
                kind: .processAndTimezone,
                status: .failed,
                summary: processMsg,
                detail: "存在未受目标代理托管的进程，请点击右侧「一键清理」后再启动 | 当前时区 \(currentTz)",
                latencyMs: nil,
                hasResidualClaudeProcess: true,
                hasAliveControlledClaude: false,
                needsCliProxySync: false,
                checkedAt: Date()
            )
        }

        // 检查 Claude Code CLI 代理锁与 Orca 后台轮询状态
        var cliNeedsSync = false
        var cliWarningPart: String?
        var cliDetailParts: [String] = []
        if config.guardClaudeCli {
            let cliStatus = ClaudeCliGuard.inspectSettingsProxy(for: preset)
            switch cliStatus {
            case .synced(let url):
                cliDetailParts.append("CLI 代理已锁 (\(url))")
            case .mismatched(let actual, let expected):
                cliNeedsSync = true
                cliWarningPart = "CLI 代理未同步"
                cliDetailParts.append("~/.claude/settings.json 代理为 \(actual ?? "未配置")，期望 \(expected)")
            case .missingFile(let expected):
                if config.syncClaudeCliProxy {
                    cliNeedsSync = true
                    cliWarningPart = "CLI 代理未初始化"
                    cliDetailParts.append("尚未生成 ~/.claude/settings.json（建议同步锁死 \(expected)）")
                }
            case .unreadable(let err):
                cliNeedsSync = true
                cliWarningPart = "CLI 配置解析异常"
                cliDetailParts.append("~/.claude/settings.json 读取失败：\(err)")
            }

            if let orcaFile = ClaudeCliGuard.detectOrcaUnsafePollingFile() {
                let note = "Orca 后台 Claude 额度轮询未关闭（请到 Orca 设置关闭防偷连）"
                cliWarningPart = cliWarningPart.map { "\($0) · Orca 轮询未关" } ?? "Orca 后台轮询未关闭"
                cliDetailParts.append("\(note) @ \(orcaFile)")
            }
        }

        if !tzMatches && preset.strictTimezoneCheck {
            return PreFlightItemResult(
                kind: .processAndTimezone,
                status: .failed,
                summary: "时区不同: \(currentTz)（期望 \(expectedTz)）",
                detail: "已开启严格时区校验，请将系统时区调整为 \(expectedTz)",
                latencyMs: nil,
                hasResidualClaudeProcess: false,
                hasAliveControlledClaude: hasAliveControlled,
                needsCliProxySync: cliNeedsSync,
                checkedAt: Date()
            )
        }

        if !tzMatches || cliWarningPart != nil {
            var warnSummaries: [String] = []
            if !tzMatches {
                warnSummaries.append("时区不同: \(currentTz)（期望 \(expectedTz)）")
            }
            if let cliWarn = cliWarningPart {
                warnSummaries.append(cliWarn)
            }
            let tzDetail = tzMatches ? "时区一致 (\(currentTz))" : "系统时区与目标 \(expectedTz) 不一致（非阻断提醒）"
            let combinedDetail = ([tzDetail] + cliDetailParts).joined(separator: " | ")
            return PreFlightItemResult(
                kind: .processAndTimezone,
                status: .warning,
                summary: warnSummaries.joined(separator: " · "),
                detail: combinedDetail,
                latencyMs: nil,
                hasResidualClaudeProcess: false,
                hasAliveControlledClaude: hasAliveControlled,
                needsCliProxySync: cliNeedsSync,
                checkedAt: Date()
            )
        }

        let cliSuffix = config.guardClaudeCli ? " · CLI 代理已锁" : ""
        return PreFlightItemResult(
            kind: .processAndTimezone,
            status: .passed,
            summary: "\(processMsg) · 时区 \(currentTz)\(cliSuffix)",
            detail: cliDetailParts.isEmpty ? "无未代理残留进程，时区一致" : "无未代理残留进程，时区一致 | \(cliDetailParts.joined(separator: " | "))",
            latencyMs: nil,
            hasResidualClaudeProcess: false,
            hasAliveControlledClaude: hasAliveControlled,
            needsCliProxySync: false,
            checkedAt: Date()
        )
    }

    // MARK: - 运行期上游出口 IP 复验（严格 -f + IP 格式校验，区分真实漂移与 HTTP/网络抖动）

    static func verifyUpstreamExit(preset: ProxyPreset, blockedCountries: [String]) async -> ExitVerifyOutcome {
        let traceArgs = baseSocksArgs(for: preset, maxTime: 7, connectTimeout: 4, failOnHttpError: true) + ["https://claude.ai/cdn-cgi/trace"]
        let resp = await runCurl(arguments: traceArgs)

        if resp.exitCode == 0 {
            let trace = CdnTraceInfo.parse(resp.stdout)
            if let ip = trace.ip, isValidIpAddress(ip) {
                let ipCheck = evaluateExitIp(actualIp: ip, expectedIp: preset.expectedExitIp)
                if !ipCheck.passed {
                    return .drifted(reason: "检测到出口 IP 漂移", detail: ipCheck.detail)
                }
                if let loc = trace.loc {
                    let regionCheck = evaluateRegion(
                        actualLoc: loc,
                        expectedCountry: preset.expectedCountry,
                        blockedCountries: blockedCountries
                    )
                    if !regionCheck.passed {
                        return .drifted(reason: "检测到出口地区异常", detail: regionCheck.detail)
                    }
                }
                return .matched(ip: ip)
            }
        }

        // 备用 1：cloudflare trace（同样含 ip + loc）
        let cfArgs = baseSocksArgs(for: preset, maxTime: 6, connectTimeout: 4, failOnHttpError: true) + ["https://www.cloudflare.com/cdn-cgi/trace"]
        let cfResp = await runCurl(arguments: cfArgs)
        if cfResp.exitCode == 0 {
            let trace = CdnTraceInfo.parse(cfResp.stdout)
            if let ip = trace.ip, isValidIpAddress(ip) {
                let ipCheck = evaluateExitIp(actualIp: ip, expectedIp: preset.expectedExitIp)
                if !ipCheck.passed {
                    return .drifted(reason: "检测到出口 IP 漂移", detail: ipCheck.detail)
                }
                if let loc = trace.loc {
                    let regionCheck = evaluateRegion(
                        actualLoc: loc,
                        expectedCountry: preset.expectedCountry,
                        blockedCountries: blockedCountries
                    )
                    if !regionCheck.passed {
                        return .drifted(reason: "检测到出口地区异常", detail: regionCheck.detail)
                    }
                }
                return .matched(ip: ip)
            }
        }

        // 备用 2：api.ipify.org（严格校验合法 IP，HTML 报错页绝不误判为漂移）
        let ipifyArgs = baseSocksArgs(for: preset, maxTime: 5, connectTimeout: 3, failOnHttpError: true) + ["https://api.ipify.org"]
        let ipifyResp = await runCurl(arguments: ipifyArgs)
        if ipifyResp.exitCode == 0 {
            let ip = ipifyResp.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
            if isValidIpAddress(ip) {
                let ipCheck = evaluateExitIp(actualIp: ip, expectedIp: preset.expectedExitIp)
                if !ipCheck.passed {
                    return .drifted(reason: "检测到出口 IP 漂移", detail: ipCheck.detail)
                }
                return .matched(ip: ip)
            }
        }

        let errMsg = resp.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
        return .transientError(errMsg.isEmpty ? "出口 IP 探测超时或 HTTP 非 200" : errMsg)
    }
}
