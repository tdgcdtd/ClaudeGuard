import Foundation
import Darwin

/// 仅管理当前启动会话中具有印记的进程。恢复时使用进程出生时间，避免向复用的 PID 发信号。
struct SessionChild: Sendable {
    let pid: pid_t
    var startSeconds: Int64
    private let session: String
    private let startMicroseconds: UInt64

    private init(session: String, pid: pid_t, meta: ProcessManager.BsdProcessMeta) {
        self.session = session
        self.pid = pid
        startSeconds = meta.startTimeSec
        startMicroseconds = meta.startMicroseconds
    }

    private var currentMeta: ProcessManager.BsdProcessMeta? {
        guard let meta = ProcessManager.bsdMeta(for: pid), meta.uid == getuid(),
              meta.startTimeSec == startSeconds, meta.startMicroseconds == startMicroseconds
        else { return nil }
        return meta
    }

    private static func members(session: String?, excluding: Set<pid_t>) -> [SessionChild] {
        guard let session, UUID(uuidString: session) != nil else { return [] }
        return (ProcessManager.descendants(of: getpid()) ?? []).compactMap { pid in
            guard pid > 1, pid != getpid(), !excluding.contains(pid),
                  let meta = ProcessManager.bsdMeta(for: pid), meta.uid == getuid(), meta.startTimeSec > 0,
                  ProcessManager.procArgsAndEnv(for: pid)?.environment[ProcessManager.sessionEnvKey] == session,
                  let path = ProcessManager.executablePath(for: pid), !path.isEmpty,
                  !path.hasSuffix("/ClaudeGuard"), !path.contains("/ClaudeGuard.app/")
            else { return nil }
            return SessionChild(session: session, pid: pid, meta: meta)
        }
    }

    static func freeze(session: String?, excluding: Set<pid_t> = []) -> [SessionChild] {
        members(session: session, excluding: excluding).filter {
            $0.currentMeta?.isStopped == false && kill($0.pid, SIGSTOP) == 0
        }
    }

    // 先清理已暂停的进程，再复核仍在运行的会话成员。不会按进程名扩大范围。
    static func terminate(session: String?, frozen: [SessionChild]) -> [pid_t] {
        guard let session, UUID(uuidString: session) != nil else { return [] }
        var affected: Set<pid_t> = []
        func terminateMember(_ child: SessionChild) {
            guard child.session == session, let meta = child.currentMeta else { return }
            if meta.isStopped { child.resume() }
            if child.currentMeta != nil, kill(child.pid, SIGTERM) == 0 {
                affected.insert(child.pid)
            }
        }
        frozen.forEach(terminateMember)
        members(session: session, excluding: affected).forEach(terminateMember)
        return affected.sorted()
    }

    @discardableResult
    func resume() -> Bool {
        currentMeta != nil && kill(pid, SIGCONT) == 0
    }
}
