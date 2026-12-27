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
        guard LocalEndpoints.validProxy(host, port), let nwPort = NWEndpoint.Port(rawValue: UInt16(port)) else {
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
                process.environment = ["PATH": "/usr/bin:/bin", "LC_ALL": "C"]
                process.standardInput = FileHandle.nullDevice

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
            "-sS", "--proto", "=https", "--max-filesize", "8192", "--write-out", "\\n%{http_code}",
            "--socks5-hostname", preset.socks5Endpoint,
            "--connect-timeout", "\(connectTimeout)",
            "--max-time", "\(maxTime)"
        ]
        if failOnHttpError {
            args.insert("-f", at: 0)
        }
        return args
    }

    /// 两个独立 HTTPS 目标都必须给出有效且相同的预期出口。拒绝重定向、缺失地区和未知结果。
    static func assess(trace: CdnTraceInfo?, dualStackIp: String?, preset: ProxyPreset,
                       blockedCountries: [String]) -> ExitVerifyOutcome {
        for candidate in [trace?.ip, dualStackIp] {
            if let ip = candidate, isValidIpAddress(ip), ip != preset.expectedExitIp {
                return .drifted(reason: "出口与预设不符", detail: "中立站点报告了不同的出口 IP")
            }
        }
        guard let loc = trace?.loc, loc.range(of: #"^[A-Z]{2}\z"#, options: .regularExpression) != nil,
              preset.expectedCountry.range(of: #"^[A-Z]{2}\z"#, options: .regularExpression) != nil else {
            return .transientError("缺少可信的出口地区信息")
        }
        let region = evaluateRegion(actualLoc: loc, expectedCountry: preset.expectedCountry, blockedCountries: blockedCountries)
        if !region.passed { return .drifted(reason: "出口地区不符", detail: region.summary) }
        guard let ip = trace?.ip, isValidIpAddress(ip), dualStackIp == ip else {
            return .transientError("双站点核验不完整，已拒绝放行")
        }
        return .matched(ip: ip)
    }

    private static func probe(_ url: String, _ preset: ProxyPreset) async -> String? {
        let response = await runCurl(arguments: baseSocksArgs(for: preset, maxTime: 5, connectTimeout: 3) + [url])
        guard response.exitCode == 0, response.stdout.hasSuffix("\n200"), !Task.isCancelled else { return nil }
        return String(response.stdout.dropLast(4)).trimmingCharacters(in: .whitespacesAndNewlines)
    }

    static func verifyUpstreamExit(preset: ProxyPreset, blockedCountries: [String]) async -> ExitVerifyOutcome {
        guard LocalEndpoints.validProxy(preset.proxyHost, preset.proxyPort),
              isValidIpAddress(preset.expectedExitIp), !Task.isCancelled else {
            return .transientError("请检查本机代理地址与预期出口 IP")
        }
        async let cf = probe("https://www.cloudflare.com/cdn-cgi/trace", preset)
        async let ipify = probe("https://api64.ipify.org", preset)
        return await assess(trace: cf.map(CdnTraceInfo.parse), dualStackIp: ipify, preset: preset, blockedCountries: blockedCountries)
    }

    static func runFullCheck(
        preset: ProxyPreset, config: AppConfig, activeSentinelPort: Int? = nil,
        bundleMap: [pid_t: String]? = nil
    ) async -> PreFlightReport {
        let port = await probeLocalPort(host: preset.proxyHost, port: preset.proxyPort)
        let outcome: ExitVerifyOutcome = port.alive
            ? await verifyUpstreamExit(preset: preset, blockedCountries: config.blockedCountries)
            : .transientError("本地代理不可用")
        let ok: Bool
        let message: String
        switch outcome {
        case .matched:
            ok = true
            message = "已通过"
        case .drifted(let reason, _):
            ok = false
            message = reason
        case .transientError(let error):
            ok = false
            message = error
        }
        func item(_ kind: PreFlightCheckKind, _ good: String, _ detail: String = "") -> PreFlightItemResult {
            let local = kind == .localPort
            let passed = local ? port.alive : ok
            return PreFlightItemResult(kind: kind, status: passed ? .passed : .failed,
                summary: passed ? good : message, detail: detail, latencyMs: local ? port.latencyMs : nil,
                hasResidualClaudeProcess: false, checkedAt: Date())
        }
        let process = checkProcessAndTimezone(preset: preset, config: config,
                                              activeSentinelPort: activeSentinelPort, bundleMap: bundleMap)
        return PreFlightReport(presetId: preset.id, items: [
            item(.localPort, "本机代理端口已响应"),
            item(.exitIp, "两个站点均符合预期"),
            item(.regionPolicy, "符合地区策略"),
            item(.dnsAndIpv6, "双栈站点出口符合预期", "域名交给上游解析。未检测整机 DNS 或独立 IPv6 路径。"),
            process,
            item(.neutralTls, "Cloudflare 与 ipify", "不探测 Claude 服务，无法确认其实际分流路径。")
        ], completedAt: Date())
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
        if !processes.isEmpty && activeSentinelPort == nil {
            hasResidual = true
            hasAliveControlled = false
            processMsg = "已有外部 Claude 会话，未纳入保护"
        } else if !unproxiedMain.isEmpty {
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
                detail: "存在未受目标代理托管的进程，请保存工作并手动退出后再启动 | 当前时区 \(currentTz)",
                latencyMs: nil,
                hasResidualClaudeProcess: true,
                hasAliveControlledClaude: false,
                needsCliProxySync: false,
                checkedAt: Date()
            )
        }

        return PreFlightItemResult(kind: .processAndTimezone,
            status: tzMatches ? .passed : (preset.strictTimezoneCheck ? .failed : .warning),
            summary: tzMatches ? processMsg : "时区与预设不符",
            detail: "\(processMsg) · 当前时区 \(currentTz)", latencyMs: nil,
            hasResidualClaudeProcess: false, hasAliveControlledClaude: hasAliveControlled, checkedAt: Date())
    }
}
