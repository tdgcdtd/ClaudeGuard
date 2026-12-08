import Foundation
import Network
import Darwin

enum SentinelSecurityEvent: Equatable, Sendable {
    case blockedIpv6Target(host: String, port: Int)
    case rawIpv4TargetDetected(host: String, port: Int)
    case upstreamAnomaly(String)
}

struct SentinelTarget: Equatable, Sendable {
    var host: String
    var port: Int
    var isIpLiteral: Bool
    var isIpv6: Bool
}

enum SentinelProtocolParser {
    /// 解析 HTTP CONNECT 首行，如 "CONNECT claude.ai:443 HTTP/1.1" 或 "CONNECT [2606:4700::1]:443 HTTP/1.1"
    static func parseHttpConnectTarget(_ headerText: String) -> SentinelTarget? {
        guard let firstLine = headerText.split(whereSeparator: \.isNewline).first else { return nil }
        let parts = firstLine.split(separator: " ")
        guard parts.count >= 2, parts[0].uppercased() == "CONNECT" else { return nil }
        return parseHostPort(String(parts[1]), defaultPort: 443)
    }

    /// 解析普通 HTTP 代理请求首行，如 "GET http://example.com:8080/path HTTP/1.1"
    static func parsePlainHttpProxyTarget(_ headerText: String) -> (target: SentinelTarget, rewrittenHeader: Data)? {
        let lines = headerText.components(separatedBy: "\r\n")
        guard let firstLine = lines.first else { return nil }
        let parts = firstLine.split(separator: " ", omittingEmptySubsequences: true)
        guard parts.count >= 3 else { return nil }
        let method = String(parts[0]).uppercased()
        guard method != "CONNECT" else { return nil }
        let rawUrl = String(parts[1])
        let version = String(parts[2])

        guard let url = URL(string: rawUrl), let host = url.host, !host.isEmpty else {
            return nil
        }
        let port = url.port ?? (url.scheme?.lowercased() == "https" ? 443 : 80)
        var path = url.path.isEmpty ? "/" : url.path
        if let query = url.query, !query.isEmpty {
            path += "?\(query)"
        }
        var rebuiltLines = lines
        rebuiltLines[0] = "\(method) \(path) \(version)"
        rebuiltLines = rebuiltLines.filter { !$0.lowercased().hasPrefix("proxy-connection:") }
        let rewritten = rebuiltLines.joined(separator: "\r\n")
        let isV6 = IPv6Address(host) != nil
        let isV4 = IPv4Address(host) != nil
        let target = SentinelTarget(host: host, port: port, isIpLiteral: isV4 || isV6, isIpv6: isV6)
        return (target, Data(rewritten.utf8))
    }

    static func parseHostPort(_ authority: String, defaultPort: Int) -> SentinelTarget? {
        let trimmed = authority.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        let host: String
        let port: Int
        if trimmed.hasPrefix("["), let close = trimmed.firstIndex(of: "]") {
            host = String(trimmed[trimmed.index(after: trimmed.startIndex)..<close])
            let rest = trimmed[trimmed.index(after: close)...]
            if rest.hasPrefix(":"), let p = Int(rest.dropFirst()), (1...65535).contains(p) {
                port = p
            } else if rest.isEmpty {
                port = defaultPort
            } else {
                return nil
            }
        } else if let colon = trimmed.lastIndex(of: ":") {
            host = String(trimmed[..<colon])
            guard let p = Int(trimmed[trimmed.index(after: colon)...]), (1...65535).contains(p) else {
                return nil
            }
            port = p
        } else {
            host = trimmed
            port = defaultPort
        }

        guard !host.isEmpty else { return nil }
        let isV6 = IPv6Address(host) != nil
        let isV4 = IPv4Address(host) != nil
        return SentinelTarget(host: host, port: port, isIpLiteral: isV4 || isV6, isIpv6: isV6)
    }

    /// 解析客户端发来的 RFC 1928 SOCKS5 CONNECT 请求包，返回目标与消耗字节数
    static func parseSocks5ConnectRequest(_ data: Data) -> (target: SentinelTarget?, consumed: Int, unsupportedCommand: Bool)? {
        let bytes = [UInt8](data)
        guard bytes.count >= 4 else { return nil }
        guard bytes[0] == 0x05 else { return (nil, 0, true) }
        if bytes[1] != 0x01 {
            return (nil, 4, true)
        }
        let atyp = bytes[3]
        switch atyp {
        case 0x01: // IPv4
            guard bytes.count >= 10 else { return nil }
            let ip = "\(bytes[4]).\(bytes[5]).\(bytes[6]).\(bytes[7])"
            let port = (Int(bytes[8]) << 8) | Int(bytes[9])
            guard port > 0 else { return (nil, 10, true) }
            return (SentinelTarget(host: ip, port: port, isIpLiteral: true, isIpv6: false), 10, false)
        case 0x03: // DOMAINNAME
            guard bytes.count >= 5 else { return nil }
            let len = Int(bytes[4])
            let total = 5 + len + 2
            guard bytes.count >= total else { return nil }
            let domainBytes = bytes[5..<(5 + len)]
            guard let host = String(bytes: domainBytes, encoding: .utf8), !host.isEmpty else {
                return (nil, total, true)
            }
            let port = (Int(bytes[5 + len]) << 8) | Int(bytes[5 + len + 1])
            guard port > 0 else { return (nil, total, true) }
            let isV6 = IPv6Address(host) != nil
            let isV4 = IPv4Address(host) != nil
            return (SentinelTarget(host: host, port: port, isIpLiteral: isV4 || isV6, isIpv6: isV6), total, false)
        case 0x04: // IPv6
            guard bytes.count >= 22 else { return nil }
            var addr = in6_addr()
            withUnsafeMutableBytes(of: &addr) { dst in
                for i in 0..<16 { dst[i] = bytes[4 + i] }
            }
            var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            let ipStr: String
            if inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil {
                ipStr = String(cString: buf)
            } else {
                ipStr = "::"
            }
            let port = (Int(bytes[20]) << 8) | Int(bytes[21])
            guard port > 0 else { return (nil, 22, true) }
            return (SentinelTarget(host: ipStr, port: port, isIpLiteral: true, isIpv6: true), 22, false)
        default:
            return (nil, 4, true)
        }
    }

    /// 构造发往上游 Clash Verge 的 RFC 1928 SOCKS5 CONNECT 请求（域名强制 ATYP=0x03 远端解析 DNS）
    static func buildSocks5ConnectRequest(host: String, port: Int) -> Data? {
        guard (1...65535).contains(port) else { return nil }
        var out = Data([0x05, 0x01, 0x00])
        if let v4 = IPv4Address(host) {
            out.append(0x01)
            out.append(v4.rawValue)
        } else if let v6 = IPv6Address(host) {
            out.append(0x04)
            out.append(v6.rawValue)
        } else {
            let domainData = Data(host.utf8)
            guard !domainData.isEmpty, domainData.count <= 255 else { return nil }
            out.append(0x03)
            out.append(UInt8(domainData.count))
            out.append(domainData)
        }
        out.append(UInt8((port >> 8) & 0xFF))
        out.append(UInt8(port & 0xFF))
        return out
    }

    /// 计算上游 SOCKS5 回复包期望总长度（不足返回 nil）
    static func socks5ReplyLength(_ data: Data) -> Int? {
        let bytes = [UInt8](data)
        guard bytes.count >= 4 else { return nil }
        switch bytes[3] {
        case 0x01: return 10
        case 0x03:
            guard bytes.count >= 5 else { return nil }
            return 5 + Int(bytes[4]) + 2
        case 0x04: return 22
        default: return nil
        }
    }
}

/// 纯原生 Network.framework 双协议本地哨兵代理（同端口同时支持 SOCKS5 + HTTP CONNECT）
/// 统一经由上游 SOCKS5h 转发，支持 0ms 物理断闸（forceCancel）与 Hold 挂起闸门
final class LocalSentinelProxy: @unchecked Sendable {
    private let queue = DispatchQueue(label: "com.claudeguard.sentinel.proxy", qos: .userInitiated)
    private let lock = NSLock()

    private var listener: NWListener?
    private var upstreamHost: String = "127.0.0.1"
    private var upstreamPort: Int = 17892
    private var blockIpv6Targets: Bool = true

    private var isRunning = false
    private var isHolding = false
    private var activeRelays: [UUID: SentinelRelay] = [:]
    private var heldConnections: [NWConnection] = []

    private(set) var listeningPort: Int?
    var onSecurityEvent: ((SentinelSecurityEvent) -> Void)?

    func start(upstreamHost: String, upstreamPort: Int, blockIpv6Targets: Bool = true) async throws -> Int {
        shutGateImmediately()

        lock.withLock {
            self.upstreamHost = upstreamHost
            self.upstreamPort = upstreamPort
            self.blockIpv6Targets = blockIpv6Targets
            self.isHolding = false
            self.isRunning = true
        }

        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true
        params.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: .any)
        let newListener = try NWListener(using: params)

        let boundPort: Int = try await withCheckedThrowingContinuation { continuation in
            let resumed = ResumeOnceFlag()
            newListener.stateUpdateHandler = { [weak self] state in
                switch state {
                case .ready:
                    if let port = newListener.port?.rawValue, port > 0 {
                        self?.lock.lock()
                        self?.listener = newListener
                        self?.listeningPort = Int(port)
                        self?.lock.unlock()
                        if resumed.tryMark() {
                            continuation.resume(returning: Int(port))
                        }
                    } else if resumed.tryMark() {
                        newListener.cancel()
                        continuation.resume(throwing: NSError(
                            domain: "ClaudeGuard.Sentinel",
                            code: -1,
                            userInfo: [NSLocalizedDescriptionKey: "哨兵代理未能绑定有效本地端口"]
                        ))
                    }
                case .failed(let error):
                    newListener.cancel()
                    if resumed.tryMark() {
                        continuation.resume(throwing: error)
                    }
                case .cancelled:
                    if resumed.tryMark() {
                        continuation.resume(throwing: CancellationError())
                    }
                default:
                    break
                }
            }

            newListener.newConnectionHandler = { [weak self] connection in
                self?.handleIncomingConnection(connection)
            }

            newListener.start(queue: self.queue)
        }

        return boundPort
    }

    func setHoldMode(_ holding: Bool) {
        lock.lock()
        isHolding = holding
        let toRelease: [NWConnection]
        if !holding && isRunning {
            toRelease = heldConnections
            heldConnections.removeAll()
        } else {
            toRelease = []
        }
        lock.unlock()

        for conn in toRelease {
            startRelay(for: conn)
        }
    }

    /// 0ms 物理断闸：立即关闭监听并对所有在途客户端/上游连接发送 TCP RST（forceCancel）
    func shutGateImmediately() {
        lock.lock()
        isRunning = false
        isHolding = false
        let currentListener = listener
        listener = nil
        listeningPort = nil
        let relays = Array(activeRelays.values)
        activeRelays.removeAll()
        let held = heldConnections
        heldConnections.removeAll()
        lock.unlock()

        currentListener?.newConnectionHandler = nil
        currentListener?.stateUpdateHandler = nil
        currentListener?.cancel()

        for conn in held {
            conn.forceCancel()
        }
        for relay in relays {
            relay.forceAbort()
        }
    }

    func activeConnectionCount() -> Int {
        lock.lock()
        defer { lock.unlock() }
        return activeRelays.count
    }

    private func handleIncomingConnection(_ connection: NWConnection) {
        lock.lock()
        let running = isRunning
        let holding = isHolding
        if !running {
            lock.unlock()
            connection.forceCancel()
            return
        }
        if holding {
            if heldConnections.count < 64 {
                heldConnections.append(connection)
                lock.unlock()
                // Hold 期间最多挂起 12 秒，避免连接池无限滞留
                queue.asyncAfter(deadline: .now() + 12.0) { [weak self] in
                    self?.dropHeldIfStillWaiting(connection)
                }
            } else {
                lock.unlock()
                connection.forceCancel()
            }
            return
        }
        lock.unlock()

        startRelay(for: connection)
    }

    private func dropHeldIfStillWaiting(_ connection: NWConnection) {
        lock.lock()
        if let idx = heldConnections.firstIndex(where: { $0 === connection }) {
            heldConnections.remove(at: idx)
            lock.unlock()
            connection.forceCancel()
        } else {
            lock.unlock()
        }
    }

    private func startRelay(for clientConnection: NWConnection) {
        lock.lock()
        guard isRunning else {
            lock.unlock()
            clientConnection.forceCancel()
            return
        }
        let uHost = upstreamHost
        let uPort = upstreamPort
        let blockV6 = blockIpv6Targets
        let id = UUID()
        let relay = SentinelRelay(
            id: id,
            client: clientConnection,
            upstreamHost: uHost,
            upstreamPort: uPort,
            blockIpv6Targets: blockV6,
            queue: queue,
            onSecurityEvent: { [weak self] event in
                self?.onSecurityEvent?(event)
            },
            onFinished: { [weak self] finishedId in
                self?.removeRelay(id: finishedId)
            }
        )
        activeRelays[id] = relay
        lock.unlock()

        relay.start()
    }

    private func removeRelay(id: UUID) {
        lock.lock()
        activeRelays.removeValue(forKey: id)
        lock.unlock()
    }

    private final class ResumeOnceFlag: @unchecked Sendable {
        private let lock = NSLock()
        private var done = false
        func tryMark() -> Bool {
            lock.lock()
            defer { lock.unlock() }
            if done { return false }
            done = true
            return true
        }
    }
}

private final class SentinelRelay: @unchecked Sendable {
    private enum ClientMode {
        case socks5
        case httpConnect
        case plainHttp(rewrittenRequest: Data)
    }

    let id: UUID
    private let client: NWConnection
    private var upstream: NWConnection?
    private let upstreamHost: String
    private let upstreamPort: Int
    private let blockIpv6Targets: Bool
    private let queue: DispatchQueue
    private let onSecurityEvent: (SentinelSecurityEvent) -> Void
    private let onFinished: (UUID) -> Void

    private let stateLock = NSLock()
    private var isClosed = false
    private var clientBuffer = Data()
    private var upstreamBuffer = Data()

    init(
        id: UUID,
        client: NWConnection,
        upstreamHost: String,
        upstreamPort: Int,
        blockIpv6Targets: Bool,
        queue: DispatchQueue,
        onSecurityEvent: @escaping (SentinelSecurityEvent) -> Void,
        onFinished: @escaping (UUID) -> Void
    ) {
        self.id = id
        self.client = client
        self.upstreamHost = upstreamHost
        self.upstreamPort = upstreamPort
        self.blockIpv6Targets = blockIpv6Targets
        self.queue = queue
        self.onSecurityEvent = onSecurityEvent
        self.onFinished = onFinished
    }

    func start() {
        client.stateUpdateHandler = { [weak self] state in
            switch state {
            case .ready:
                self?.readInitialClientBytes()
            case .failed, .cancelled:
                self?.closeGracefully()
            default:
                break
            }
        }
        client.start(queue: queue)
    }

    func forceAbort() {
        stateLock.lock()
        if isClosed {
            stateLock.unlock()
            return
        }
        isClosed = true
        let up = upstream
        upstream = nil
        stateLock.unlock()

        client.stateUpdateHandler = nil
        client.forceCancel()
        up?.stateUpdateHandler = nil
        up?.forceCancel()
        onFinished(id)
    }

    private func closeGracefully() {
        stateLock.lock()
        if isClosed {
            stateLock.unlock()
            return
        }
        isClosed = true
        let up = upstream
        upstream = nil
        stateLock.unlock()

        client.stateUpdateHandler = nil
        client.cancel()
        up?.stateUpdateHandler = nil
        up?.cancel()
        onFinished(id)
    }

    private var aborted: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return isClosed
    }

    // MARK: - 1. 协议探测（SOCKS5 vs HTTP CONNECT / HTTP）

    private func readInitialClientBytes() {
        guard !aborted else { return }
        client.receive(minimumIncompleteLength: 1, maximumLength: 8192) { [weak self] data, _, isComplete, error in
            guard let self, !self.aborted else { return }
            if let error {
                _ = error
                self.closeGracefully()
                return
            }
            guard let data, !data.isEmpty else {
                if isComplete { self.closeGracefully() }
                return
            }
            self.clientBuffer.append(data)
            guard let firstByte = self.clientBuffer.first else {
                self.closeGracefully()
                return
            }
            if firstByte == 0x05 {
                self.handleSocks5Greeting()
            } else {
                self.handleHttpHeader()
            }
        }
    }

    // MARK: - 2A. SOCKS5 服务端握手

    private func handleSocks5Greeting() {
        guard !aborted else { return }
        if clientBuffer.count < 2 {
            readMoreClient { self.handleSocks5Greeting() }
            return
        }
        let nMethods = Int(clientBuffer[1])
        let expected = 2 + nMethods
        if clientBuffer.count < expected {
            readMoreClient { self.handleSocks5Greeting() }
            return
        }
        clientBuffer.removeFirst(expected)

        // 回复 NO AUTH (0x05, 0x00)
        client.send(content: Data([0x05, 0x00]), completion: .contentProcessed { [weak self] error in
            guard let self, !self.aborted else { return }
            if error != nil {
                self.closeGracefully()
                return
            }
            self.handleSocks5Request()
        })
    }

    private func handleSocks5Request() {
        guard !aborted else { return }
        guard let parsed = SentinelProtocolParser.parseSocks5ConnectRequest(clientBuffer) else {
            if clientBuffer.count > 512 {
                closeGracefully()
            } else {
                readMoreClient { self.handleSocks5Request() }
            }
            return
        }
        if parsed.unsupportedCommand || parsed.target == nil {
            sendSocks5ErrorAndClose(replyCode: 0x07)
            return
        }
        clientBuffer.removeFirst(parsed.consumed)
        let target = parsed.target!
        inspectAndConnectUpstream(target: target, mode: .socks5)
    }

    private func sendSocks5ErrorAndClose(replyCode: UInt8) {
        let reply = Data([0x05, replyCode, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        client.send(content: reply, completion: .contentProcessed { [weak self] _ in
            self?.closeGracefully()
        })
    }

    // MARK: - 2B. HTTP CONNECT / 普通 HTTP 代理握手

    private func handleHttpHeader() {
        guard !aborted else { return }
        let delimiter = Data([0x0D, 0x0A, 0x0D, 0x0A]) // \r\n\r\n
        guard let range = clientBuffer.range(of: delimiter) else {
            if clientBuffer.count > 16_384 {
                closeGracefully()
            } else {
                readMoreClient { self.handleHttpHeader() }
            }
            return
        }

        let headerData = clientBuffer.subdata(in: 0..<range.upperBound)
        clientBuffer.removeSubrange(0..<range.upperBound)
        guard let headerText = String(data: headerData, encoding: .utf8) else {
            closeGracefully()
            return
        }

        if let connectTarget = SentinelProtocolParser.parseHttpConnectTarget(headerText) {
            inspectAndConnectUpstream(target: connectTarget, mode: .httpConnect)
        } else if let plain = SentinelProtocolParser.parsePlainHttpProxyTarget(headerText) {
            inspectAndConnectUpstream(target: plain.target, mode: .plainHttp(rewrittenRequest: plain.rewrittenHeader))
        } else {
            sendHttpErrorAndClose(status: "400 Bad Request")
        }
    }

    private func sendHttpErrorAndClose(status: String) {
        let resp = "HTTP/1.1 \(status)\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
        client.send(content: Data(resp.utf8), completion: .contentProcessed { [weak self] _ in
            self?.closeGracefully()
        })
    }

    private func readMoreClient(next: @escaping () -> Void) {
        client.receive(minimumIncompleteLength: 1, maximumLength: 8192) { [weak self] data, _, isComplete, error in
            guard let self, !self.aborted else { return }
            if error != nil || (data == nil && isComplete) {
                self.closeGracefully()
                return
            }
            if let data, !data.isEmpty {
                self.clientBuffer.append(data)
                next()
            } else if isComplete {
                self.closeGracefully()
            }
        }
    }

    // MARK: - 3. L7 防泄露审计与上游 SOCKS5h 隧道建立

    private func inspectAndConnectUpstream(target: SentinelTarget, mode: ClientMode) {
        guard !aborted else { return }

        if target.isIpv6 && blockIpv6Targets && !SocketAuditor.isLoopbackHost(target.host) {
            onSecurityEvent(.blockedIpv6Target(host: target.host, port: target.port))
            switch mode {
            case .socks5: sendSocks5ErrorAndClose(replyCode: 0x02)
            case .httpConnect, .plainHttp: sendHttpErrorAndClose(status: "403 Forbidden")
            }
            return
        }

        if target.isIpLiteral && !target.isIpv6 && !SocketAuditor.isLoopbackHost(target.host) {
            onSecurityEvent(.rawIpv4TargetDetected(host: target.host, port: target.port))
        }

        guard let nwPort = NWEndpoint.Port(rawValue: UInt16(clamping: upstreamPort)) else {
            closeGracefully()
            return
        }

        let up = NWConnection(host: NWEndpoint.Host(upstreamHost), port: nwPort, using: .tcp)
        stateLock.lock()
        if isClosed {
            stateLock.unlock()
            up.forceCancel()
            return
        }
        self.upstream = up
        stateLock.unlock()

        var handshakeCompleted = false
        up.stateUpdateHandler = { [weak self] state in
            guard let self, !self.aborted else { return }
            switch state {
            case .ready:
                self.performUpstreamSocks5Handshake(upstream: up, target: target, mode: mode) {
                    handshakeCompleted = true
                }
            case .waiting(let err):
                if !handshakeCompleted {
                    self.onSecurityEvent(.upstreamAnomaly("上游代理 \(self.upstreamHost):\(self.upstreamPort) 拒绝连接: \(err.localizedDescription)"))
                    self.failClientAndClose(mode: mode)
                }
            case .failed(let err):
                if !handshakeCompleted {
                    self.onSecurityEvent(.upstreamAnomaly("上游代理连接失败: \(err.localizedDescription)"))
                }
                self.closeGracefully()
            case .cancelled:
                self.closeGracefully()
            default:
                break
            }
        }
        up.start(queue: queue)
    }

    private func failClientAndClose(mode: ClientMode) {
        switch mode {
        case .socks5: sendSocks5ErrorAndClose(replyCode: 0x04)
        case .httpConnect, .plainHttp: sendHttpErrorAndClose(status: "502 Bad Gateway")
        }
    }

    private func performUpstreamSocks5Handshake(
        upstream: NWConnection,
        target: SentinelTarget,
        mode: ClientMode,
        onConnected: @escaping () -> Void
    ) {
        upstream.send(content: Data([0x05, 0x01, 0x00]), completion: .contentProcessed { [weak self] err in
            guard let self, !self.aborted else { return }
            if err != nil {
                self.onSecurityEvent(.upstreamAnomaly("上游 SOCKS5 问候发送失败"))
                self.failClientAndClose(mode: mode)
                return
            }
            upstream.receive(minimumIncompleteLength: 2, maximumLength: 2) { [weak self] data, _, _, err in
                guard let self, !self.aborted else { return }
                guard err == nil, let data, data.count == 2, data[0] == 0x05, data[1] == 0x00 else {
                    self.onSecurityEvent(.upstreamAnomaly("上游 SOCKS5 握手协商被拒绝"))
                    self.failClientAndClose(mode: mode)
                    return
                }
                guard let connectReq = SentinelProtocolParser.buildSocks5ConnectRequest(host: target.host, port: target.port) else {
                    self.failClientAndClose(mode: mode)
                    return
                }
                upstream.send(content: connectReq, completion: .contentProcessed { [weak self] err in
                    guard let self, !self.aborted else { return }
                    if err != nil {
                        self.onSecurityEvent(.upstreamAnomaly("上游 SOCKS5 CONNECT 发送失败"))
                        self.failClientAndClose(mode: mode)
                        return
                    }
                    self.readUpstreamSocks5Reply(upstream: upstream, mode: mode, onConnected: onConnected)
                })
            }
        })
    }

    private func readUpstreamSocks5Reply(
        upstream: NWConnection,
        mode: ClientMode,
        onConnected: @escaping () -> Void
    ) {
        upstream.receive(minimumIncompleteLength: 1, maximumLength: 512) { [weak self] data, _, isComplete, err in
            guard let self, !self.aborted else { return }
            if err != nil || (data == nil && isComplete) {
                self.onSecurityEvent(.upstreamAnomaly("上游 SOCKS5 建连响应中断"))
                self.failClientAndClose(mode: mode)
                return
            }
            if let data, !data.isEmpty {
                self.upstreamBuffer.append(data)
            }
            guard let expectedLen = SentinelProtocolParser.socks5ReplyLength(self.upstreamBuffer) else {
                if self.upstreamBuffer.count > 512 || isComplete {
                    self.failClientAndClose(mode: mode)
                } else {
                    self.readUpstreamSocks5Reply(upstream: upstream, mode: mode, onConnected: onConnected)
                }
                return
            }
            if self.upstreamBuffer.count < expectedLen {
                if isComplete {
                    self.failClientAndClose(mode: mode)
                } else {
                    self.readUpstreamSocks5Reply(upstream: upstream, mode: mode, onConnected: onConnected)
                }
                return
            }

            let reply = self.upstreamBuffer.subdata(in: 0..<expectedLen)
            self.upstreamBuffer.removeSubrange(0..<expectedLen)
            guard reply[0] == 0x05, reply[1] == 0x00 else {
                self.onSecurityEvent(.upstreamAnomaly("上游代理拒绝转发 (SOCKS5 REP=\(reply[1]))"))
                self.failClientAndClose(mode: mode)
                return
            }

            onConnected()
            self.completeHandshakeAndStartRelay(upstream: upstream, mode: mode)
        }
    }

    // MARK: - 4. 完成客户端应答并启动双向背压转发

    private func completeHandshakeAndStartRelay(upstream: NWConnection, mode: ClientMode) {
        let startPumps = { [weak self] in
            guard let self, !self.aborted else { return }
            let extraClient = self.clientBuffer
            self.clientBuffer.removeAll(keepingCapacity: false)
            let extraUpstream = self.upstreamBuffer
            self.upstreamBuffer.removeAll(keepingCapacity: false)

            if !extraClient.isEmpty {
                upstream.send(content: extraClient, completion: .contentProcessed { [weak self] err in
                    if err != nil { self?.closeGracefully(); return }
                    self?.pump(from: self!.client, to: upstream)
                })
            } else {
                self.pump(from: self.client, to: upstream)
            }

            if !extraUpstream.isEmpty {
                self.client.send(content: extraUpstream, completion: .contentProcessed { [weak self] err in
                    if err != nil { self?.closeGracefully(); return }
                    self?.pump(from: upstream, to: self!.client)
                })
            } else {
                self.pump(from: upstream, to: self.client)
            }
        }

        switch mode {
        case .socks5:
            let okReply = Data([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
            client.send(content: okReply, completion: .contentProcessed { [weak self] err in
                if err != nil { self?.closeGracefully(); return }
                startPumps()
            })
        case .httpConnect:
            let okReply = Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8)
            client.send(content: okReply, completion: .contentProcessed { [weak self] err in
                if err != nil { self?.closeGracefully(); return }
                startPumps()
            })
        case .plainHttp(let rewrittenRequest):
            upstream.send(content: rewrittenRequest, completion: .contentProcessed { [weak self] err in
                if err != nil { self?.closeGracefully(); return }
                startPumps()
            })
        }
    }

    private func pump(from src: NWConnection, to dst: NWConnection) {
        guard !aborted else { return }
        src.receive(minimumIncompleteLength: 1, maximumLength: 32_768) { [weak self] data, _, isComplete, error in
            guard let self, !self.aborted else { return }
            if let data, !data.isEmpty {
                dst.send(content: data, completion: .contentProcessed { [weak self] sendErr in
                    guard let self, !self.aborted else { return }
                    if sendErr != nil {
                        self.closeGracefully()
                        return
                    }
                    if isComplete || error != nil {
                        self.closeGracefully()
                    } else {
                        self.pump(from: src, to: dst)
                    }
                })
            } else {
                self.closeGracefully()
            }
        }
    }
}
