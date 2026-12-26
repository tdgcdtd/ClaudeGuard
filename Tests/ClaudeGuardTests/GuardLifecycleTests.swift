import Darwin
import Foundation
import Testing
@testable import ClaudeGuard

@Suite("守护生命周期")
struct GuardLifecycleTests {
    private func withChild(expectTermination: Bool = false, _ body: (String, pid_t) throws -> Void) throws {
        let nonce = UUID().uuidString
        // macOS 对系统二进制的环境可见性有限，构建仅休眠的本地夹具。
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(nonce)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: folder) }
        let source = folder.appendingPathComponent("fixture.c")
        let binary = folder.appendingPathComponent("fixture")
        try "#include <unistd.h>\nint main(void) { sleep(30); return 0; }".write(to: source, atomically: true, encoding: .utf8)
        let clang = Process()
        clang.executableURL = URL(fileURLWithPath: "/usr/bin/clang")
        clang.arguments = [source.path, "-o", binary.path]
        try clang.run()
        clang.waitUntilExit()
        try #require(clang.terminationStatus == 0)
        let process = Process()
        process.executableURL = binary
        process.environment = [ProcessManager.sessionEnvKey: nonce]
        try process.run()
        defer {
            if process.isRunning {
                _ = kill(process.processIdentifier, SIGCONT)
                process.terminate()
            }
            process.waitUntilExit()
        }
        try body(nonce, process.processIdentifier)
        if expectTermination {
            for _ in 0..<100 where process.isRunning { usleep(10_000) }
            try #require(!process.isRunning)
            #expect(process.terminationReason == .uncaughtSignal)
            #expect(process.terminationStatus == SIGKILL)
        }
    }

    private func stopped(_ pid: pid_t, expected: Bool) -> Bool {
        for _ in 0..<50 {
            if ProcessManager.bsdMeta(for: pid)?.isStopped == expected { return true }
            usleep(10_000)
        }
        return false
    }

    @Test("冻结并恢复本次会话，排除其他会话、已暂停进程和过期身份")
    func freezeAndResume() throws {
        try withChild { nonce, pid in
            #expect(SessionChild.freeze(session: nil).isEmpty)
            #expect(SessionChild.freeze(session: UUID().uuidString).isEmpty)
            #expect(stopped(pid, expected: false))
            try #require(ProcessManager.allProcessIds().contains(pid))
            try #require(ProcessManager.executablePath(for: pid) != nil)
            try #require(ProcessManager.procArgsAndEnv(for: pid)?.environment[ProcessManager.sessionEnvKey] == nonce)
            let children = SessionChild.freeze(session: nonce)
            try #require(children.map(\.pid) == [pid])
            try #require(stopped(pid, expected: true))
            #expect(SessionChild.freeze(session: nonce).isEmpty)
            var stale = children[0]
            stale.startSeconds -= 1
            #expect(!stale.resume())
            #expect(stopped(pid, expected: true))
            #expect(children[0].resume())
            #expect(stopped(pid, expected: false))
        }
    }

    @Test("紧急退出只清理当前会话，已冻结进程也能退出")
    func emergencyCleanup() throws {
        try withChild(expectTermination: true) { nonce, pid in
            #expect(SessionChild.terminate(session: nil, frozen: []).isEmpty)
            #expect(SessionChild.terminate(session: UUID().uuidString, frozen: []).isEmpty)
            #expect(SessionChild.freeze(session: nonce, excluding: [pid]).isEmpty)
            let frozen = SessionChild.freeze(session: nonce)
            try #require(stopped(pid, expected: true))
            #expect(SessionChild.terminate(session: UUID().uuidString, frozen: frozen).isEmpty)
            #expect(stopped(pid, expected: true))
            #expect(SessionChild.terminate(session: nonce, frozen: frozen) == [pid])
        }
        try withChild(expectTermination: true) { nonce, pid in
            #expect(SessionChild.terminate(session: nonce, frozen: []) == [pid])
        }
    }

    @Test("切网与紧急复验交错、取消替换和上一轮迟到的结果均不得提前放行")
    func verificationOwnership() {
        var holds = VerificationHolds()
        let oldPath = holds.begin(.path)
        let urgent = holds.begin(.urgent)
        let newPath = holds.begin(.path)
        #expect(holds.finish(.path, token: oldPath) == false)
        #expect(holds.finish(.urgent, token: urgent) == false)
        #expect(holds.finish(.path, token: newPath) == true)
        #expect(holds.finish(.path, token: newPath) == false)
        let previous = holds.begin(.urgent)
        holds = VerificationHolds()
        let current = holds.begin(.urgent)
        #expect(holds.finish(.urgent, token: previous) == false)
        #expect(holds.finish(.urgent, token: current) == true)
    }

    @Test("守护中保存预设不改变当前出口，快捷开关不覆盖待生效设置")
    func deferredConfig() {
        let original = AppConfig.defaultConfig
        var settings = SessionConfiguration(active: original)
        var updated = original
        updated.presets[0].proxyPort = 34567
        updated.claudeAppPath = "/Applications/Next.app"
        updated.blockedCountries = ["XX"]
        settings.stage(updated)
        #expect(settings.active == original)
        #expect(settings.saved == updated)
        settings.updateBoth { $0.killDesktopOnSleep = false }
        #expect(settings.active.activePreset.proxyPort == original.activePreset.proxyPort)
        #expect(!settings.saved.killDesktopOnSleep)
        #expect(settings.saved.activePreset.proxyPort == 34567)
        let applied = settings.activatePending()
        #expect(applied)
        #expect(settings.active.activePreset.proxyPort == 34567)
        #expect(settings.active.blockedCountries == ["XX"])
        let duplicate = settings.activatePending()
        #expect(!duplicate)
    }

    @Test("从磁盘重载设置不触发自动改写 CLI 配置")
    func reloadPreservesCliSettings() {
        var settings = SessionConfiguration(active: .defaultConfig)
        settings.stage(.defaultConfig, syncOnActivation: false)
        #expect(!settings.shouldSyncPending)
        settings.stage(.defaultConfig)
        #expect(settings.shouldSyncPending)
        _ = settings.activatePending()
        #expect(!settings.shouldSyncPending)
    }
}
