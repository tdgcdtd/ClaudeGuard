import AppKit

@main
enum ClaudeGuardMain {
    static func main() {
        if CommandLine.arguments.dropFirst().first == "check-isolation" {
            do {
                try IsolationCheck.run()
                print("PASS · 仅本机回环测试通过。受限进程及其子进程可连接指定端口，其他测试端口拒绝连接。")
                return
            } catch {
                FileHandle.standardError.write(Data((error.localizedDescription + "\n").utf8))
                exit(1)
            }
        }
        let app = NSApplication.shared
        if CommandLine.arguments.dropFirst().first == "run-cli" {
            var args = Array(CommandLine.arguments.dropFirst(2))
            if args.first == "--" { args.removeFirst() }
            app.setActivationPolicy(.prohibited)
            Task { @MainActor in
                let guardCLI = ClaudeCliGuard()
                let result = await guardCLI.run(arguments: args)
                exit(result)
            }
            app.run()
            return
        }
        let delegate = MainActor.assumeIsolated { AppDelegate() }
        MainActor.assumeIsolated {
            app.delegate = delegate
        }
        app.run()
    }
}
