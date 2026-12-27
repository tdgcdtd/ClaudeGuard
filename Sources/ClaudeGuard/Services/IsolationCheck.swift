import Foundation
import Darwin

/// 不读取任何应用配置；仅对两个临时监听的 IPv4 回环端口做系统能力测试。
enum IsolationCheck {
    private struct Endpoint {
        let fd: Int32
        let port: Int
        init() throws {
            let listener = socket(AF_INET, SOCK_STREAM, 0)
            guard listener >= 0 else { throw LaunchFailure("无法创建本机测试套接字") }
            var addr = sockaddr_in()
            addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_addr.s_addr = INADDR_LOOPBACK.bigEndian
            var len = socklen_t(MemoryLayout<sockaddr_in>.size)
            let ok = withUnsafeMutablePointer(to: &addr) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    bind(listener, $0, len) == 0 && listen(listener, 8) == 0 && getsockname(listener, $0, &len) == 0
                }
            }
            guard ok, fcntl(listener, F_SETFD, FD_CLOEXEC) == 0 else {
                close(listener)
                throw LaunchFailure("无法监听本机临时端口")
            }
            fd = listener
            port = Int(UInt16(bigEndian: addr.sin_port))
        }
    }

    static func run() throws {
        let allowed = try Endpoint()
        defer { close(allowed.fd) }
        let denied = try Endpoint()
        defer { close(denied.fd) }
        let policy = try SafeLauncher.profile(port: allowed.port)
        func canConnect(port: Int, sandboxed: Bool, viaChild: Bool = false) throws -> Bool {
            let process = Process()
            let args = ["-G", "1", "-vz", "127.0.0.1", String(port)]
            let command = viaChild ? ["/bin/sh", "-c", #""$@"; exit $?"#, "child", "/usr/bin/nc"] + args : ["/usr/bin/nc"] + args
            process.executableURL = URL(fileURLWithPath: sandboxed ? "/usr/bin/sandbox-exec" : command[0])
            process.arguments = sandboxed ? ["-p", policy] + command : Array(command.dropFirst())
            process.environment = ["PATH":"/usr/bin:/bin", "LC_ALL":"C"]
            let stderr = Pipe()
            process.standardError = stderr
            process.standardInput = FileHandle.nullDevice
            process.standardOutput = FileHandle.nullDevice
            try process.run()
            process.waitUntilExit()
            let message = String(decoding: stderr.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            if process.terminationStatus == 0 { return true }
            guard message.contains("Operation not permitted") else {
                throw LaunchFailure("系统无法确认端口拦截，拒绝启动")
            }
            return false
        }
        guard try canConnect(port: denied.port, sandboxed: false),
              try canConnect(port: allowed.port, sandboxed: true),
              try !canConnect(port: denied.port, sandboxed: true),
              try canConnect(port: allowed.port, sandboxed: true, viaChild: true),
              try !canConnect(port: denied.port, sandboxed: true, viaChild: true) else {
            throw LaunchFailure("回环网络隔离自检未通过")
        }
    }
}
