import SwiftUI

struct StatusPopoverView: View {
    @ObservedObject var coordinator: GuardCoordinator
    var onOpenSettings: () -> Void
    var onOpenLogs: () -> Void
    var onQuitRequested: () -> Void

    private static let timeFormatter: DateFormatter = {
        let df = DateFormatter()
        df.locale = Locale(identifier: "en_US_POSIX")
        df.dateFormat = "HH:mm:ss"
        return df
    }()

    var body: some View {
        VStack(spacing: 10) {
            statusBanner
            presetAndPortsSection
            checkItemsSection
            if let err = coordinator.statusErrorBanner, !coordinator.phase.isLocked {
                errorNoteBanner(err)
            } else if let notice = coordinator.statusNoticeBanner, !coordinator.phase.isLocked {
                noticeNoteBanner(notice)
            }
            actionSection
            Divider()
            quickTogglesAndFooter
        }
        .padding(14)
        .frame(width: 420)
        .background(Color(nsColor: .windowBackgroundColor))
    }

    // MARK: - 1. 顶部状态横幅

    private var statusBanner: some View {
        let info = bannerPresentation(for: coordinator.phase)
        return HStack(alignment: .center, spacing: 10) {
            Image(systemName: info.icon)
                .font(.system(size: 20, weight: .semibold))
                .foregroundColor(info.tint)

            VStack(alignment: .leading, spacing: 2) {
                Text(info.title)
                    .font(.system(size: 13.5, weight: .semibold))
                    .foregroundColor(.primary)
                Text(info.subtitle)
                    .font(.system(size: 11.5))
                    .foregroundColor(.secondary)
                    .lineLimit(2)
            }
            Spacer(minLength: 4)
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .fill(info.tint.opacity(0.12))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .stroke(info.tint.opacity(0.35), lineWidth: 1)
        )
    }

    private func bannerPresentation(for phase: GuardPhase) -> (icon: String, title: String, subtitle: String, tint: Color) {
        switch phase {
        case .checking:
            return ("hourglass.circle.fill", "正在执行 6 项全量环境体检...", "校验本地端口、出口 IP、地区策略、IPv6 与 TLS 握手", .orange)
        case .wakingUp:
            return ("moon.zzz.fill", "唤醒恢复中（待复检）", "等待 Wi-Fi 与 Clash Verge 稳定后将自动复检", .orange)
        case .readySafe:
            return ("checkmark.shield.fill", "环境安全，可启动 Claude Desktop", "6 项体检全绿 · 目标 \(coordinator.config.activePreset.expectedExitIp)", .green)
        case .readyWithWarning(let warn):
            return ("exclamationmark.shield.fill", "核心安全已通过（含非阻断提醒）", warn, .orange)
        case .blockedPreFlight(let reason):
            return ("xmark.shield.fill", "环境异常，已禁止启动", reason, .red)
        case .guarding(_, let presetId, let pidCount, let cliCount, let childCount, let sentinelPort, _):
            let presetName = coordinator.config.preset(for: presetId)?.name ?? presetId
            let targetDesc: String
            if pidCount > 0 && cliCount > 0 {
                targetDesc = "桌面 \(pidCount) · CLI \(cliCount)"
            } else if cliCount > 0 {
                targetDesc = "Claude Code CLI · \(cliCount) 进程"
            } else {
                targetDesc = "托管 \(pidCount) 进程"
            }
            let childSuffix = childCount > 0 ? " + \(childCount) 子进程" : ""
            let sentinelSuffix = sentinelPort.map { " · 哨兵 :\($0)" } ?? ""
            return (
                "lock.shield.fill",
                "安全 · 守护中（\(presetName)）",
                "实时防泄露监控中 · \(targetDesc)\(childSuffix)\(sentinelSuffix)",
                .green
            )
        case .frozenOnWake(let presetId, let frozenPids, let reason):
            let presetName = coordinator.config.preset(for: presetId)?.name ?? presetId
            return (
                "pause.circle.fill",
                "已安全冻结（\(presetName) · \(frozenPids.count) 进程）",
                reason,
                .orange
            )
        case .killSwitchLocked(let reason, let detail, _):
            return ("bolt.shield.fill", "已触发熔断：\(reason)", "\(detail) — 请排查后点击「重新体检」解锁", .red)
        }
    }

    // MARK: - 2. 多预设切换与 Donut 全预设端口状态条

    private var presetAndPortsSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Text("桌面预设")
                    .font(.system(size: 12, weight: .medium))
                    .foregroundColor(.secondary)

                Picker("", selection: Binding(
                    get: { coordinator.config.activeDesktopPresetId },
                    set: { coordinator.selectPreset($0) }
                )) {
                    ForEach(coordinator.config.presets) { preset in
                        Text("\(preset.name) (:\(preset.proxyPort))")
                            .tag(preset.id)
                    }
                }
                .labelsHidden()
                .disabled(coordinator.phase.isGuarding || coordinator.phase.isFrozen || coordinator.isBusyLaunching || coordinator.isBusyStopping)
            }

            HStack(spacing: 6) {
                Text("全端口:")
                    .font(.system(size: 11, weight: .medium))
                    .foregroundColor(.secondary)

                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        ForEach(coordinator.config.presets) { preset in
                            let health = coordinator.portHealthList.first(where: { $0.presetId == preset.id })
                            portPill(preset: preset, health: health)
                        }
                    }
                }

                Spacer(minLength: 2)

                Button {
                    Task { await coordinator.refreshAllPorts() }
                } label: {
                    Image(systemName: "arrow.clockwise")
                        .font(.system(size: 11, weight: .semibold))
                }
                .buttonStyle(.borderless)
                .help("刷新所有预设代理端口状态（含 Donut Browser 所用端口）")
                .disabled(coordinator.isCheckingPorts)
            }
        }
        .padding(9)
        .background(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(Color(nsColor: .controlBackgroundColor))
        )
    }

    private func portPill(preset: ProxyPreset, health: PresetPortHealth?) -> some View {
        let isAlive = health?.isAlive
        let dotColor: Color = isAlive == true ? .green : (isAlive == false ? .red : .gray)
        let latencyText = health?.latencyMs.map { " \($0)ms" } ?? ""
        return HStack(spacing: 4) {
            Circle()
                .fill(dotColor)
                .frame(width: 7, height: 7)
            Text("\(preset.shortLabel) :\(preset.proxyPort)\(latencyText)")
                .font(.system(size: 11, weight: .medium, design: .monospaced))
        }
        .padding(.horizontal, 7)
        .padding(.vertical, 3)
        .background(
            Capsule()
                .fill(dotColor.opacity(0.10))
        )
        .overlay(
            Capsule()
                .stroke(dotColor.opacity(0.28), lineWidth: 0.8)
        )
    }

    // MARK: - 3. 6 项体检明细列表

    private var checkItemsSection: some View {
        VStack(spacing: 5) {
            ForEach(coordinator.report.items) { item in
                HStack(alignment: .top, spacing: 8) {
                    statusIcon(for: item.status)
                        .frame(width: 16, height: 16)
                        .padding(.top, 1)

                    VStack(alignment: .leading, spacing: 1.5) {
                        HStack {
                            Text("\(item.kind.rawValue). \(item.kind.title)")
                                .font(.system(size: 12, weight: .medium))
                            Spacer()
                            if let checkedAt = item.checkedAt {
                                Text(Self.timeFormatter.string(from: checkedAt))
                                    .font(.system(size: 10, design: .monospaced))
                                    .foregroundColor(.secondary)
                            }
                        }

                        HStack(spacing: 6) {
                            Text(item.summary)
                                .font(.system(size: 11))
                                .foregroundColor(item.status == .failed ? .red : (item.status == .warning ? .orange : .secondary))
                                .lineLimit(1)
                                .truncationMode(.middle)

                            Spacer(minLength: 4)

                            if item.hasResidualClaudeProcess && !coordinator.phase.isGuarding && !coordinator.phase.isFrozen {
                                Button("一键清理") {
                                    coordinator.cleanResidualProcesses()
                                }
                                .controlSize(.mini)
                                .buttonStyle(.borderedProminent)
                                .tint(.red)
                            } else if item.needsCliProxySync && !coordinator.phase.isGuarding && !coordinator.phase.isFrozen {
                                Button("同步 CLI 代理") {
                                    coordinator.syncClaudeCliProxyNow()
                                }
                                .controlSize(.mini)
                                .buttonStyle(.borderedProminent)
                                .tint(.orange)
                            }
                        }

                        if (item.status == .failed || item.status == .warning),
                           !item.detail.isEmpty,
                           item.detail != item.summary {
                            Text(item.detail)
                                .font(.system(size: 10))
                                .foregroundColor(.secondary)
                                .lineLimit(2)
                                .truncationMode(.tail)
                        }
                    }
                }
                .padding(.horizontal, 8)
                .padding(.vertical, 5)
                .background(
                    RoundedRectangle(cornerRadius: 6, style: .continuous)
                        .fill(Color(nsColor: .controlBackgroundColor).opacity(0.75))
                )
                .help(item.detail.isEmpty ? item.summary : item.detail)
            }
        }
    }

    @ViewBuilder
    private func statusIcon(for status: CheckStatus) -> some View {
        switch status {
        case .pending:
            Image(systemName: "circle.dotted")
                .foregroundColor(.secondary)
        case .checking:
            ProgressView()
                .scaleEffect(0.55)
        case .passed:
            Image(systemName: "checkmark.circle.fill")
                .foregroundColor(.green)
        case .warning:
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundColor(.orange)
        case .failed:
            Image(systemName: "xmark.octagon.fill")
                .foregroundColor(.red)
        }
    }

    private func errorNoteBanner(_ text: String) -> some View {
        Text(text)
            .font(.system(size: 11))
            .foregroundColor(.red)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(7)
            .background(
                RoundedRectangle(cornerRadius: 6)
                    .fill(Color.red.opacity(0.08))
            )
    }

    private func noticeNoteBanner(_ text: String) -> some View {
        HStack(spacing: 6) {
            Image(systemName: "checkmark.circle.fill")
                .font(.system(size: 11.5))
                .foregroundColor(.green)
            Text(text)
                .font(.system(size: 11))
                .foregroundColor(.primary)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 4)
            Button {
                coordinator.dismissNoticeBanner()
            } label: {
                Image(systemName: "xmark")
                    .font(.system(size: 9.5, weight: .semibold))
                    .foregroundColor(.secondary)
            }
            .buttonStyle(.borderless)
            .help("关闭提示")
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(7)
        .background(
            RoundedRectangle(cornerRadius: 6)
                .fill(Color.green.opacity(0.10))
        )
    }

    // MARK: - 4. 核心操作区

    @ViewBuilder
    private var actionSection: some View {
        if case .guarding(let startedAt, _, let pidCount, let cliCount, let childCount, let sentinelPort, let lastIpVerifiedAt) = coordinator.phase {
            VStack(spacing: 8) {
                HStack(spacing: 8) {
                    let quitLabel = (pidCount == 0 && cliCount > 0) ? "安全退出 CLI" : (cliCount > 0 ? "安全退出 Desktop+CLI" : "安全退出 Claude")
                    Button {
                        coordinator.requestSafeQuitClaude()
                    } label: {
                        HStack(spacing: 5) {
                            if coordinator.isBusyStopping {
                                ProgressView().scaleEffect(0.6)
                            } else {
                                Image(systemName: "power.circle.fill")
                            }
                            Text(coordinator.isBusyStopping ? "安全退出并核查残留..." : quitLabel)
                                .fontWeight(.semibold)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 3)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.blue)
                    .controlSize(.large)
                    .disabled(coordinator.isBusyStopping)
                    .help("先发送正常退出信号保存会话与草稿，3 秒内自动清理任何残留 Helper、CLI 与衍生子进程，不进入熔断锁定态")

                    Button {
                        coordinator.triggerEmergencyKillSwitch(
                            reason: "用户手动触发一键紧急熔断",
                            detail: "主动强杀所有受控 Claude Desktop 与 CLI 进程"
                        )
                    } label: {
                        HStack(spacing: 4) {
                            Image(systemName: "bolt.slash.fill")
                            Text("紧急熔断")
                                .fontWeight(.semibold)
                        }
                        .padding(.vertical, 3)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.red)
                    .controlSize(.large)
                    .help("0ms 物理断闸并立即 SIGKILL 强杀所有受控进程，进入熔断锁定态")
                }

                if pidCount == 0 && cliCount > 0 {
                    Button {
                        coordinator.requestSafeLaunch()
                    } label: {
                        HStack(spacing: 5) {
                            if coordinator.isBusyLaunching {
                                ProgressView().scaleEffect(0.6)
                            } else {
                                Image(systemName: "play.shield.fill")
                            }
                            Text(coordinator.isBusyLaunching ? "安全启动 Desktop 中..." : "同时安全启动 Claude Desktop")
                                .font(.system(size: 11.5, weight: .medium))
                        }
                        .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(coordinator.isBusyLaunching || coordinator.isBusyStopping)
                }

                TimelineView(.periodic(from: .now, by: 1.0)) { context in
                    let elapsed = max(0, Int(context.date.timeIntervalSince(startedAt)))
                    let durationText = formatDuration(elapsed)
                    let ipTimeText = lastIpVerifiedAt.map { Self.timeFormatter.string(from: $0) } ?? "等待复验"
                    let childText = childCount > 0 ? "+\(childCount)子" : ""
                    let sentinelText = sentinelPort.map { " · :\($0)" } ?? ""
                    let procSummary = cliCount > 0
                        ? (pidCount > 0 ? "桌\(pidCount)/CLI\(cliCount)\(childText)" : "CLI \(cliCount)\(childText)")
                        : "进程 \(pidCount)\(childText)"
                    HStack {
                        Text("已守护 \(durationText)")
                        Text("·")
                        Text("\(procSummary)\(sentinelText)")
                        Spacer()
                        Text("出口复验: \(ipTimeText)")
                    }
                    .font(.system(size: 10.5, design: .monospaced))
                    .foregroundColor(.secondary)
                }
            }
        } else if case .frozenOnWake(_, let frozenPids, _) = coordinator.phase {
            VStack(spacing: 8) {
                HStack(spacing: 8) {
                    Button {
                        coordinator.retryUnfreezeFrozenClaude()
                    } label: {
                        HStack {
                            Image(systemName: "play.circle.fill")
                            Text("重新体检并解冻")
                                .fontWeight(.semibold)
                        }
                        .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.green)
                    .controlSize(.large)

                    Button {
                        coordinator.triggerEmergencyKillSwitch(
                            reason: "用户手动强杀已冻结的 Claude Desktop",
                            detail: "原冻结 PID 数: \(frozenPids.count)"
                        )
                    } label: {
                        HStack(spacing: 4) {
                            Image(systemName: "bolt.slash.fill")
                            Text("立即强杀")
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.red)
                    .controlSize(.large)
                }

                Text("已冻结 \(frozenPids.count) 个进程，网络复检通过后恢复")
                    .font(.system(size: 10.5))
                    .foregroundColor(.secondary)
            }
        } else {
            HStack(spacing: 8) {
                Button {
                    coordinator.requestSafeLaunch()
                } label: {
                    HStack {
                        if coordinator.isBusyLaunching {
                            ProgressView().scaleEffect(0.65)
                        } else {
                            Image(systemName: "play.shield.fill")
                        }
                        Text(coordinator.isBusyLaunching ? "安全启动复核中..." : "安全启动 Claude Desktop")
                            .fontWeight(.semibold)
                    }
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .tint(.green)
                .controlSize(.large)
                .disabled(!coordinator.phase.canLaunch || coordinator.isBusyLaunching)

                Button {
                    Task {
                        await coordinator.runPreFlightCheck(manualUnlock: true)
                    }
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: "arrow.triangle.2.circlepath")
                        Text("重新体检")
                    }
                }
                .controlSize(.large)
                .disabled(coordinator.phase == .checking || coordinator.phase == .wakingUp || coordinator.isBusyLaunching)
            }
        }
    }

    private func formatDuration(_ totalSeconds: Int) -> String {
        let h = totalSeconds / 3600
        let m = (totalSeconds % 3600) / 60
        let s = totalSeconds % 60
        if h > 0 {
            return String(format: "%02d:%02d:%02d", h, m, s)
        }
        return String(format: "%02d:%02d", m, s)
    }

    // MARK: - 5. 底部快捷开关与工具栏

    private var quickTogglesAndFooter: some View {
        VStack(alignment: .leading, spacing: 6) {
            Toggle("合盖休眠前自动关闭 Claude Desktop", isOn: Binding(
                get: { coordinator.config.killDesktopOnSleep },
                set: { coordinator.updateToggle(killDesktopOnSleep: $0) }
            ))
            .font(.system(size: 11.5))

            if !coordinator.config.killDesktopOnSleep {
                Toggle("改为合盖前 SIGSTOP 冻结保活（唤醒复检通过后自动解冻）", isOn: Binding(
                    get: { coordinator.config.freezeDesktopOnSleep },
                    set: { coordinator.updateToggle(freezeDesktopOnSleep: $0) }
                ))
                .font(.system(size: 11))
                .padding(.leading, 14)
            }

            Toggle("合盖休眠前同时关闭 Donut Browser", isOn: Binding(
                get: { coordinator.config.killDonutOnSleep },
                set: { coordinator.updateToggle(killDonutOnSleep: $0) }
            ))
            .font(.system(size: 11.5))

            Toggle("自动守护 Claude Code CLI（终端 / Orca 直连防泄露）", isOn: Binding(
                get: { coordinator.config.guardClaudeCli },
                set: { coordinator.updateToggle(guardClaudeCli: $0) }
            ))
            .font(.system(size: 11.5))

            Toggle("拦截未走代理的手动启动", isOn: Binding(
                get: { coordinator.config.guardRogueLaunch },
                set: { coordinator.updateToggle(guardRogueLaunch: $0) }
            ))
            .font(.system(size: 11.5))

            Toggle("开机自动启动 ClaudeGuard", isOn: Binding(
                get: { coordinator.loginItemEnabled },
                set: { coordinator.setLoginItem($0) }
            ))
            .font(.system(size: 11.5))

            HStack(spacing: 8) {
                Button("编辑预设配置") {
                    onOpenSettings()
                }
                .controlSize(.small)

                Button("查看熔断日志") {
                    onOpenLogs()
                }
                .controlSize(.small)

                Spacer()

                Button("退出") {
                    onQuitRequested()
                }
                .controlSize(.small)
            }
            .padding(.top, 4)
        }
        .toggleStyle(.checkbox)
    }
}
