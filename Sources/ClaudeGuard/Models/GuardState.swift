import Foundation

enum GuardPhase: Equatable, Sendable {
    case checking
    case wakingUp
    case readySafe
    case readyWithWarning(String)
    case blockedPreFlight(String)
    case guarding(
        startedAt: Date,
        presetId: String,
        controlledPidCount: Int,
        cliPidCount: Int,
        ring2ChildCount: Int,
        sentinelPort: Int?,
        lastIpVerifiedAt: Date?
    )
    case frozenOnWake(
        presetId: String,
        frozenPids: [pid_t],
        reason: String
    )
    case killSwitchLocked(reason: String, detail: String, triggeredAt: Date)

    var isGuarding: Bool {
        if case .guarding = self { return true }
        return false
    }

    var isFrozen: Bool {
        if case .frozenOnWake = self { return true }
        return false
    }

    var isLocked: Bool {
        if case .killSwitchLocked = self { return true }
        return false
    }

    var canLaunch: Bool {
        switch self {
        case .readySafe, .readyWithWarning:
            return true
        case .guarding(_, _, let desktopCount, let cliCount, _, _, _):
            // 仅在守护 Claude Code CLI 且 Desktop 未启动时，允许继续一键安全启动 Desktop
            return desktopCount == 0 && cliCount > 0
        case .checking, .wakingUp, .blockedPreFlight, .frozenOnWake, .killSwitchLocked:
            return false
        }
    }

    var statusColorCategory: StatusColorCategory {
        switch self {
        case .readySafe, .guarding:
            return .green
        case .checking, .wakingUp, .readyWithWarning, .frozenOnWake:
            return .yellow
        case .blockedPreFlight, .killSwitchLocked:
            return .red
        }
    }
}

enum StatusColorCategory: Equatable, Sendable {
    case green
    case yellow
    case red
}
