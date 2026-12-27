import Foundation
import Darwin

/// 仅用于本应用自己的支持目录。拒绝符号链接、硬链接和其他用户拥有的文件。
enum PrivateFile {
    static func secureDirectory(_ url: URL) throws {
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true,
                                                 attributes: [.posixPermissions: 0o700])
        let fd = open(url.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw CocoaError(.fileWriteNoPermission) }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_uid == geteuid(), fchmod(fd, 0o700) == 0 else {
            throw CocoaError(.fileWriteNoPermission)
        }
    }

    static func read(_ url: URL) throws -> Data {
        let fd = open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard fd >= 0 else { throw CocoaError(.fileReadNoPermission) }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? handle.close() }
        var info = stat()
        guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG,
              info.st_nlink == 1, info.st_uid == geteuid(), fchmod(fd, 0o600) == 0,
              info.st_size <= 8_388_608 else { throw CocoaError(.fileReadNoPermission) }
        return try handle.readToEnd() ?? Data()
    }

    static func replace(_ url: URL, with data: Data) throws {
        let directory = url.deletingLastPathComponent()
        try secureDirectory(directory)
        let temp = directory.appendingPathComponent(".tmp-" + UUID().uuidString)
        let fd = open(temp.path, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw CocoaError(.fileWriteNoPermission) }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? handle.close(); unlink(temp.path) }
        try handle.write(contentsOf: data)
        try handle.synchronize()
        guard rename(temp.path, url.path) == 0 else { throw CocoaError(.fileWriteUnknown) }
    }
}

enum LocalEndpoints {
    static func validProxy(_ host: String, _ port: Int) -> Bool {
        host == "127.0.0.1" && (1...65535).contains(port)
    }

    static func controller(_ input: String) -> URL? {
        guard input.range(of: #"^https?://127\.0\.0\.1:[1-9][0-9]{0,4}/?\z"#, options: .regularExpression) != nil,
              let url = URL(string: input), let port = url.port, port <= 65535 else { return nil }
        return url
    }

    static func validSecret(_ text: String) -> Bool {
        text.utf8.count <= 1024 && text.utf8.allSatisfy { (33...126).contains($0) }
    }

    static func validate(_ config: AppConfig) throws {
        guard config.presets.allSatisfy({ validProxy($0.proxyHost, $0.proxyPort) }),
              config.clashControllerUrl.isEmpty || controller(config.clashControllerUrl) != nil,
              validSecret(config.clashControllerSecret),
              !config.clashControllerUrl.isEmpty || config.clashControllerSecret.isEmpty else {
            throw NSError(domain: "ClaudeGuard", code: 10, userInfo: [
                NSLocalizedDescriptionKey: "代理和控制器仅接受 127.0.0.1 和有效端口。控制器地址须为 http(s)://127.0.0.1:端口，密钥仅限本次运行。"
            ])
        }
    }
}
