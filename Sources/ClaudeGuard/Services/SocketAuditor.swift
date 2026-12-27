import Foundation
import Network
import Darwin

struct SocketEndpoint: Equatable, Sendable {
    var host: String
    var port: Int
}

struct SocketConnectionRecord: Equatable, Sendable {
    var pid: pid_t
    var proto: String
    var localHost: String
    var localPort: Int
    var remoteHost: String?
    var remotePort: Int?
    var state: String
    var rawName: String
    var auditNote: String? = nil
    var observedLocalListener = false

    var remoteDisplay: String {
        guard let remoteHost else { return rawName }
        if let remotePort {
            return "\(remoteHost):\(remotePort)"
        }
        return remoteHost
    }
}

struct SocketAuditOutcome: Equatable, Sendable {
    var leaks: [SocketConnectionRecord]
    var auditFailedPids: [pid_t]
    var totalSocketsInspected: Int
    var loopbackListenPorts: Set<Int> = []
    var loopbackConnections: [SocketConnectionRecord] = []
    var verifiedHooks: [SocketConnectionRecord] = []
}

enum SocketAuditor {
    // MARK: - 纯解析与泄露判定（供单元测试直接验证）

    static func stripBrackets(_ host: String) -> String {
        var cleaned = host.trimmingCharacters(in: .whitespacesAndNewlines)
        if cleaned.hasPrefix("[") && cleaned.hasSuffix("]") && cleaned.count >= 2 {
            cleaned.removeFirst()
            cleaned.removeLast()
        }
        return cleaned
    }

    static func isLoopbackHost(_ rawHost: String) -> Bool {
        let host = stripBrackets(rawHost).lowercased()
        guard !host.isEmpty else { return false }

        if host == "localhost" || host == "::1" || host == "0:0:0:0:0:0:0:1"
            || host == "::7f00:1" || host == "::ffff:7f00:1" {
            return true
        }
        if host == "127.0.0.1" {
            return true
        }
        let ipv4Candidate = host.hasPrefix("::ffff:") ? String(host.dropFirst("::ffff:".count)) : host
        let octets = ipv4Candidate.split(separator: ".")
        if octets.count == 4,
           let first = Int(octets[0]), first == 127,
           octets.allSatisfy({ Int($0).map { (0...255).contains($0) } ?? false }) {
            return true
        }
        return false
    }

    static func isWildcardOrUnspecifiedHost(_ rawHost: String) -> Bool {
        let host = stripBrackets(rawHost).lowercased()
        return host.isEmpty || host == "*" || host == "0.0.0.0" || host == "::" || host == "0:0:0:0:0:0:0:0"
    }

    /// 严格外网/越权端口泄露判定：
    /// 1. 远端非回环 -> 零容忍泄露
    /// 2. 远端为回环但传入了 allowedLoopbackPorts -> 仅允许目标代理端口/哨兵端口及进程自有监听 IPC 端口（封堵串流到 Clash 默认 7897 或另一地区端口）
    static func isExternalLeak(
        _ record: SocketConnectionRecord,
        allowedLoopbackPorts: Set<Int>? = nil
    ) -> Bool {
        let upperState = record.state.uppercased()
        if upperState == "LISTEN" {
            return false
        }
        guard let remote = record.remoteHost, !isWildcardOrUnspecifiedHost(remote) else {
            return false
        }
        if !isLoopbackHost(remote) {
            return true
        }
        if let allowedPorts = allowedLoopbackPorts, let rport = record.remotePort, rport > 0 {
            return !allowedPorts.contains(rport)
        }
        return false
    }

    private static func isEstablishedLoopback(_ socket: SocketConnectionRecord) -> Bool {
        guard socket.proto == "TCP", socket.state == "ESTABLISHED",
              let remote = socket.remoteHost, let port = socket.remotePort,
              (1...65535).contains(port), (1...65535).contains(socket.localPort),
              socket.localHost != remote || socket.localPort != port else { return false }
        return isLoopbackHost(socket.localHost) && isLoopbackHost(remote)
    }

    // 只豁免本轮实际观察到的反向连接，不把客户端临时端口加入白名单。
    static func isDesktopCodeIPC(
        _ socket: SocketConnectionRecord, peers: [SocketConnectionRecord],
        desktop: Set<pid_t>, code: Set<pid_t>, reserved: Set<Int>
    ) -> Bool {
        guard isEstablishedLoopback(socket), let port = socket.remotePort,
              !reserved.contains(port), !reserved.contains(socket.localPort),
              code.contains(socket.pid) || desktop.contains(socket.pid) else { return false }
        return peers.contains { peer in
            (code.contains(peer.pid) || (code.contains(socket.pid) && desktop.contains(peer.pid)))
                && peer.localPort == port && peer.remotePort == socket.localPort
                && peer.localHost == socket.remoteHost && peer.remoteHost == socket.localHost
                && isEstablishedLoopback(peer)
        }
    }

    static func parseEndpoint(_ token: String) -> SocketEndpoint? {
        let trimmed = token.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        if trimmed.hasPrefix("["), let closeBracket = trimmed.firstIndex(of: "]") {
            let host = String(trimmed[trimmed.index(after: trimmed.startIndex)..<closeBracket])
            let afterBracket = trimmed[trimmed.index(after: closeBracket)...]
            if afterBracket.hasPrefix(":") {
                let portStr = String(afterBracket.dropFirst())
                let port = portStr == "*" ? 0 : (Int(portStr) ?? -1)
                guard port >= 0 else { return nil }
                return SocketEndpoint(host: host, port: port)
            }
            return SocketEndpoint(host: host, port: 0)
        }

        if let lastColon = trimmed.lastIndex(of: ":") {
            let host = String(trimmed[..<lastColon])
            let portStr = String(trimmed[trimmed.index(after: lastColon)...])
            let port = portStr == "*" ? 0 : (Int(portStr) ?? -1)
            guard !host.isEmpty, port >= 0 else { return nil }
            return SocketEndpoint(host: host, port: port)
        }

        return nil
    }

    static func parseSocketNameField(
        _ nameField: String,
        pid: pid_t = 0,
        proto: String = "TCP"
    ) -> SocketConnectionRecord? {
        var working = nameField.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !working.isEmpty else { return nil }

        var state = ""
        if working.hasSuffix(")"), let openParen = working.lastIndex(of: "(") {
            state = String(working[working.index(after: openParen)..<working.index(before: working.endIndex)])
                .trimmingCharacters(in: .whitespaces)
            working = String(working[..<openParen]).trimmingCharacters(in: .whitespaces)
        }

        if let arrowRange = working.range(of: "->") {
            let localStr = String(working[..<arrowRange.lowerBound])
            let remoteStr = String(working[arrowRange.upperBound...])
            guard let localEp = parseEndpoint(localStr),
                  let remoteEp = parseEndpoint(remoteStr) else {
                return nil
            }
            return SocketConnectionRecord(
                pid: pid,
                proto: proto.uppercased(),
                localHost: localEp.host,
                localPort: localEp.port,
                remoteHost: remoteEp.host,
                remotePort: remoteEp.port,
                state: state.isEmpty ? "CONNECTED" : state,
                rawName: nameField
            )
        }

        guard let localEp = parseEndpoint(working) else {
            return nil
        }
        return SocketConnectionRecord(
            pid: pid,
            proto: proto.uppercased(),
            localHost: localEp.host,
            localPort: localEp.port,
            remoteHost: nil,
            remotePort: nil,
            state: state.isEmpty ? "UNCONNECTED" : state,
            rawName: nameField
        )
    }

    static func parseLsofOutput(_ output: String) -> [SocketConnectionRecord] {
        var results: [SocketConnectionRecord] = []
        for rawLine in output.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !line.isEmpty, !line.hasPrefix("COMMAND") else { continue }

            let tokens = line.split(whereSeparator: { $0.isWhitespace }).map(String.init)
            guard tokens.count >= 9, let pid = pid_t(tokens[1]) else { continue }

            let nodeIndex = tokens.firstIndex(where: { $0 == "TCP" || $0 == "UDP" })
            guard let idx = nodeIndex, idx + 1 < tokens.count else { continue }

            let proto = tokens[idx]
            let nameField = tokens[(idx + 1)...].joined(separator: " ")
            if let record = parseSocketNameField(nameField, pid: pid, proto: proto) {
                results.append(record)
            }
        }
        return results
    }

    // MARK: - 实时进程 Socket 审计（修复 libproc 返回 0 报错处理 + 自动扩容 + lsof 回退 + 严格端口白名单）

    static func auditProcesses(
        pids: [pid_t],
        allowedLoopbackPorts: Set<Int>? = nil
    ) -> [SocketConnectionRecord] {
        auditProcessesWithStatus(pids: pids, allowedLoopbackPorts: allowedLoopbackPorts).leaks
    }

    // 只用于诊断，不凭监听记录判断连接方向或授予豁免。
    static func hasMatchingListener(_ socket: SocketConnectionRecord, in records: [SocketConnectionRecord]) -> Bool {
        records.contains {
            $0.pid == socket.pid && $0.proto == "TCP" && $0.state == "LISTEN"
                && $0.localHost == socket.localHost && $0.localPort == socket.localPort
        }
    }

    static func auditProcessesWithStatus(
        pids: [pid_t],
        allowedLoopbackPorts: Set<Int>? = nil
    ) -> SocketAuditOutcome {
        let validPids = pids.filter { $0 > 1 }
        guard !validPids.isEmpty else {
            return SocketAuditOutcome(leaks: [], auditFailedPids: [], totalSocketsInspected: 0)
        }

        var allRecords: [SocketConnectionRecord] = []
        var fallbackPids: [pid_t] = []

        for pid in validPids {
            if let pidRecords = readSocketsViaLibproc(pid: pid) {
                allRecords.append(contentsOf: pidRecords)
            } else {
                fallbackPids.append(pid)
            }
        }

        var failedPids: [pid_t] = []
        if !fallbackPids.isEmpty {
            if let lsofRecords = readSocketsViaLsof(pids: fallbackPids) {
                allRecords.append(contentsOf: lsofRecords)
            } else {
                failedPids = fallbackPids.filter { ProcessManager.isPidAlive($0) }
            }
        }

        // 将被审计进程自身建立的回环 LISTEN 端口自动加入 IPC 白名单，避免误杀进程内部通信，同时拦截 Clash 默认端口/其他地区端口
        var listenPorts: Set<Int> = []
        for rec in allRecords where rec.state.uppercased() == "LISTEN" && rec.localPort > 0 {
            if isLoopbackHost(rec.localHost) || isWildcardOrUnspecifiedHost(rec.localHost) {
                listenPorts.insert(rec.localPort)
            }
        }
        let effectiveAllowedPorts = allowedLoopbackPorts?.union(listenPorts)

        var leaks = allRecords.filter { isExternalLeak($0, allowedLoopbackPorts: effectiveAllowedPorts) }
        for i in leaks.indices where isEstablishedLoopback(leaks[i]) && listenPorts.contains(leaks[i].localPort) {
            leaks[i].observedLocalListener = hasMatchingListener(leaks[i], in: allRecords)
        }
        return SocketAuditOutcome(
            leaks: leaks,
            auditFailedPids: failedPids,
            totalSocketsInspected: allRecords.count,
            loopbackListenPorts: listenPorts,
            loopbackConnections: allRecords.filter(isEstablishedLoopback)
        )
    }

    /// 修复：Darwin proc_pidinfo 失败时返回 0 并设置 errno（从不返回 -1），需依据 errno 触发 lsof 回退；缓冲区满时自动扩容重试
    static func readSocketsViaLibproc(pid: pid_t) -> [SocketConnectionRecord]? {
        errno = 0
        let initialBytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
        if initialBytes <= 0 {
            let err = errno
            if err == ESRCH {
                return [] // 进程已退出
            }
            if err != 0 {
                return nil // 触发 lsof 回退
            }
            // 进程存活但返回 0 字节（正常进程至少有 stdin/stdout/stderr），视为不可读触发回退
            return ProcessManager.isPidAlive(pid) ? nil : []
        }

        let fdStride = MemoryLayout<proc_fdinfo>.stride
        var count = max(64, Int(initialBytes) / fdStride + 64)
        var fdList: [proc_fdinfo] = []
        var actualBytes: Int32 = 0

        for attempt in 0..<3 {
            fdList = [proc_fdinfo](repeating: proc_fdinfo(), count: count)
            errno = 0
            actualBytes = fdList.withUnsafeMutableBufferPointer { buf in
                proc_pidinfo(pid, PROC_PIDLISTFDS, 0, buf.baseAddress, Int32(count * fdStride))
            }
            if actualBytes <= 0 {
                let err = errno
                if err == ESRCH { return [] }
                return nil
            }
            if Int(actualBytes) < count * fdStride || attempt == 2 {
                break
            }
            count *= 2
        }

        let actualCount = Int(actualBytes) / fdStride
        var records: [SocketConnectionRecord] = []

        for i in 0..<actualCount {
            let fd = fdList[i]
            guard fd.proc_fdtype == PROX_FDTYPE_SOCKET else { continue }

            var sockInfo = socket_fdinfo()
            let sockInfoSize = Int32(MemoryLayout<socket_fdinfo>.stride)
            errno = 0
            let ret = proc_pidfdinfo(pid, fd.proc_fd, PROC_PIDFDSOCKETINFO, &sockInfo, sockInfoSize)
            guard ret == sockInfoSize else { continue }

            let kind = sockInfo.psi.soi_kind
            let family = sockInfo.psi.soi_family
            if kind == SOCKINFO_TCP {
                let tcp = sockInfo.psi.soi_proto.pri_tcp
                let stateName = tcpStateName(tcp.tcpsi_state)
                if let record = buildRecord(pid: pid, proto: "TCP", family: family, inSock: tcp.tcpsi_ini, state: stateName) {
                    records.append(record)
                }
            } else if kind == SOCKINFO_IN {
                let protoName = sockInfo.psi.soi_protocol == IPPROTO_UDP ? "UDP" : "IP(\(sockInfo.psi.soi_protocol))"
                let inSock = sockInfo.psi.soi_proto.pri_in
                if let record = buildRecord(pid: pid, proto: protoName, family: family, inSock: inSock, state: protoName) {
                    records.append(record)
                }
            }
        }

        return records
    }

    /// 修复双栈顺序：先依据 soi_family == AF_INET6 完整解析 16 字节 IPv6（绝不对真实 IPv6 地址截断读 ina_46.i46a_addr4）
    private static func buildRecord(
        pid: pid_t,
        proto: String,
        family: Int32,
        inSock: in_sockinfo,
        state: String
    ) -> SocketConnectionRecord? {
        let lport = Int(UInt16(bigEndian: UInt16(truncatingIfNeeded: inSock.insi_lport)))
        let fport = Int(UInt16(bigEndian: UInt16(truncatingIfNeeded: inSock.insi_fport)))

        let isV4Flag = (inSock.insi_vflag & UInt8(INI_IPV4)) != 0
        let isV6Flag = (inSock.insi_vflag & UInt8(INI_IPV6)) != 0
        let localHost: String
        let remoteHost: String?

        if family == AF_INET6 || (isV6Flag && !isV4Flag) {
            if isV4Flag && !isV6Flag {
                // XNU AF_INET6 PCB 承载纯 IPv4 映射连接时仅置 INI_IPV4
                localHost = formatIPv4(inSock.insi_laddr.ina_46.i46a_addr4) ?? "0.0.0.0"
                let rawRemote = formatIPv4(inSock.insi_faddr.ina_46.i46a_addr4)
                remoteHost = (rawRemote != nil && (!isWildcardOrUnspecifiedHost(rawRemote!) || fport > 0)) ? rawRemote : nil
            } else {
                localHost = formatIPv6(inSock.insi_laddr.ina_6) ?? "::"
                let rawRemote = formatIPv6(inSock.insi_faddr.ina_6)
                remoteHost = (rawRemote != nil && (!isWildcardOrUnspecifiedHost(rawRemote!) || fport > 0)) ? rawRemote : nil
            }
        } else if family == AF_INET || isV4Flag {
            localHost = formatIPv4(inSock.insi_laddr.ina_46.i46a_addr4) ?? "0.0.0.0"
            let rawRemote = formatIPv4(inSock.insi_faddr.ina_46.i46a_addr4)
            remoteHost = (rawRemote != nil && (!isWildcardOrUnspecifiedHost(rawRemote!) || fport > 0)) ? rawRemote : nil
        } else {
            return nil
        }

        let remotePort: Int? = remoteHost != nil ? fport : nil
        let rawName: String
        if let remoteHost, let remotePort {
            rawName = "\(localHost):\(lport)->\(remoteHost):\(remotePort) (\(state))"
        } else {
            rawName = "\(localHost):\(lport) (\(state))"
        }

        return SocketConnectionRecord(
            pid: pid,
            proto: proto,
            localHost: localHost,
            localPort: lport,
            remoteHost: remoteHost,
            remotePort: remotePort,
            state: state,
            rawName: rawName
        )
    }

    private static func formatIPv4(_ addr: in_addr) -> String? {
        var copy = addr
        var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        guard inet_ntop(AF_INET, &copy, &buffer, socklen_t(INET_ADDRSTRLEN)) != nil else {
            return nil
        }
        return String(cString: buffer)
    }

    private static func formatIPv6(_ addr: in6_addr) -> String? {
        var copy = addr
        var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard inet_ntop(AF_INET6, &copy, &buffer, socklen_t(INET6_ADDRSTRLEN)) != nil else {
            return nil
        }
        return String(cString: buffer)
    }

    private static func tcpStateName(_ state: Int32) -> String {
        switch state {
        case TSI_S_CLOSED: return "CLOSED"
        case TSI_S_LISTEN: return "LISTEN"
        case TSI_S_SYN_SENT: return "SYN_SENT"
        case TSI_S_SYN_RECEIVED: return "SYN_RCVD"
        case TSI_S_ESTABLISHED: return "ESTABLISHED"
        case TSI_S__CLOSE_WAIT: return "CLOSE_WAIT"
        case TSI_S_FIN_WAIT_1: return "FIN_WAIT_1"
        case TSI_S_CLOSING: return "CLOSING"
        case TSI_S_LAST_ACK: return "LAST_ACK"
        case TSI_S_FIN_WAIT_2: return "FIN_WAIT_2"
        case TSI_S_TIME_WAIT: return "TIME_WAIT"
        default: return "STATE_\(state)"
        }
    }

    private static func readSocketsViaLsof(pids: [pid_t]) -> [SocketConnectionRecord]? {
        guard !pids.isEmpty else { return [] }
        let pidArg = pids.map(String.init).joined(separator: ",")
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/sbin/lsof")
        process.arguments = ["-nP", "-a", "-p", pidArg, "-iTCP", "-iUDP"]
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = FileHandle.nullDevice
        do {
            try process.run()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            // lsof 在进程无匹配 socket 时返回 exitCode == 1 且 stdout 为空，属正常结果
            guard process.terminationStatus == 0 || process.terminationStatus == 1,
                  let text = String(data: data, encoding: .utf8) else {
                return nil
            }
            return parseLsofOutput(text)
        } catch {
            return nil
        }
    }
}
