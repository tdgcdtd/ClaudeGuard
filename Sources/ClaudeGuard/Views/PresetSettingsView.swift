import SwiftUI
import AppKit

struct EditablePresetRow: Identifiable, Equatable {
    let rowId: UUID
    var preset: ProxyPreset

    var id: UUID { rowId }
}

@MainActor
final class PresetSettingsDraft: ObservableObject {
    @Published var draftConfig: AppConfig
    @Published var presetRows: [EditablePresetRow]
    @Published var selectedRowId: UUID?
    @Published var blockedCountriesText: String
    @Published var allowedLocalIpcPortsText: String
    @Published var feedbackMessage: String?

    init(coordinator: GuardCoordinator) {
        let cfg = coordinator.savedConfig
        self.draftConfig = cfg
        let rows = cfg.presets.map { EditablePresetRow(rowId: UUID(), preset: $0) }
        self.presetRows = rows
        self.selectedRowId = rows.first(where: { $0.preset.id == cfg.activeDesktopPresetId })?.rowId ?? rows.first?.rowId
        self.blockedCountriesText = cfg.blockedCountries.joined(separator: ", ")
        self.allowedLocalIpcPortsText = cfg.allowedLocalIpcPorts.map(String.init).joined(separator: ", ")
        self.feedbackMessage = nil
    }

    func syncFromCoordinator(_ coordinator: GuardCoordinator) {
        let cfg = coordinator.savedConfig
        self.draftConfig = cfg
        let rows = cfg.presets.map { EditablePresetRow(rowId: UUID(), preset: $0) }
        self.presetRows = rows
        self.selectedRowId = rows.first(where: { $0.preset.id == cfg.activeDesktopPresetId })?.rowId ?? rows.first?.rowId
        self.blockedCountriesText = cfg.blockedCountries.joined(separator: ", ")
        self.allowedLocalIpcPortsText = cfg.allowedLocalIpcPorts.map(String.init).joined(separator: ", ")
        self.feedbackMessage = nil
    }
}

struct PresetSettingsView: View {
    @ObservedObject var coordinator: GuardCoordinator
    @ObservedObject var draft: PresetSettingsDraft

    var body: some View {
        VStack(spacing: 12) {
            HStack(spacing: 12) {
                presetSidebar
                Divider()
                presetDetailEditor
            }
            .frame(minHeight: 245)

            Divider()

            ScrollView {
                globalSettingsSection
                    .padding(.vertical, 2)
            }
            .frame(maxHeight: 250)

            Divider()
            footerToolbar
        }
        .padding(14)
        .frame(minWidth: 700, minHeight: 560)
    }

    private var presetSidebar: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("代理预设列表")
                .font(.headline)

            List(selection: $draft.selectedRowId) {
                ForEach(draft.presetRows) { row in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(row.preset.name.isEmpty ? row.preset.id : row.preset.name)
                            .font(.system(size: 12.5, weight: .medium))
                        Text("\(row.preset.socks5Endpoint) → \(row.preset.expectedCountry)")
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundColor(.secondary)
                    }
                    .tag(row.rowId)
                }
            }
            .frame(width: 215)
            .listStyle(.bordered)

            HStack {
                Button("+ 新增") {
                    addNewPreset()
                }
                Button("删除") {
                    deleteSelectedPreset()
                }
                .disabled(draft.presetRows.count <= 1)
            }
        }
    }

    @ViewBuilder
    private var presetDetailEditor: some View {
        if let selectedRowId = draft.selectedRowId,
           let index = draft.presetRows.firstIndex(where: { $0.rowId == selectedRowId }) {
            Form {
                TextField("预设 ID (唯一标识):", text: $draft.presetRows[index].preset.id)
                TextField("显示名称:", text: $draft.presetRows[index].preset.name)
                TextField("代理 Host:", text: $draft.presetRows[index].preset.proxyHost)
                TextField("代理端口 (Port):", value: $draft.presetRows[index].preset.proxyPort, format: .number)
                TextField("期望出口 IP:", text: $draft.presetRows[index].preset.expectedExitIp)
                TextField("期望国家码 (如 JP/US):", text: $draft.presetRows[index].preset.expectedCountry)
                TextField("期望时区 (如 Asia/Tokyo):", text: $draft.presetRows[index].preset.expectedTimezone)
                Toggle("时区不一致时阻断启动 (strictTimezoneCheck)", isOn: $draft.presetRows[index].preset.strictTimezoneCheck)
            }
            .formStyle(.grouped)
        } else {
            Text("请选择左侧一个预设进行编辑")
                .foregroundColor(.secondary)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private var globalSettingsSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("高级防护与 v2.0 哨兵策略")
                .font(.system(size: 12.5, weight: .semibold))

            HStack(spacing: 12) {
                Text("受限国家码:")
                    .frame(width: 115, alignment: .trailing)
                TextField("CN, HK, MO, RU, KP, IR, SY", text: $draft.blockedCountriesText)
            }
            HStack(spacing: 12) {
                Text("Claude 路径:")
                    .frame(width: 115, alignment: .trailing)
                TextField("/Applications/Claude.app", text: $draft.draftConfig.claudeAppPath)
            }
            HStack(spacing: 12) {
                Text("允许回环 IPC 端口:")
                    .frame(width: 115, alignment: .trailing)
                TextField("留空仅放行代理端口，可填逗号分隔端口号如 3000, 8080", text: $draft.allowedLocalIpcPortsText)
            }
            HStack(spacing: 12) {
                Text("Clash API 地址:")
                    .frame(width: 115, alignment: .trailing)
                TextField("可选只读监控，如 http://127.0.0.1:9097（留空关闭）", text: $draft.draftConfig.clashControllerUrl)
            }
            HStack(spacing: 12) {
                Text("Clash API Secret:")
                    .frame(width: 115, alignment: .trailing)
                SecureField("无鉴权留空", text: $draft.draftConfig.clashControllerSecret)
            }

            HStack(spacing: 16) {
                HStack {
                    Text("端口心跳(秒):")
                    TextField("", value: $draft.draftConfig.fastProbeIntervalSec, format: .number)
                        .frame(width: 48)
                }
                HStack {
                    Text("Socket审计(秒):")
                    TextField("", value: $draft.draftConfig.socketAuditIntervalSec, format: .number)
                        .frame(width: 48)
                }
                HStack {
                    Text("出口复验(秒):")
                    TextField("", value: $draft.draftConfig.exitIpVerifyIntervalSec, format: .number)
                        .frame(width: 48)
                }
                Spacer()
            }
            .padding(.leading, 12)

            VStack(alignment: .leading, spacing: 5) {
                Toggle("自动守护 Claude Code CLI（发现终端/Orca 启动 claude 后自动接管 Socket 审计与出口复验）", isOn: $draft.draftConfig.guardClaudeCli)
                Toggle("自动同步 ~/.claude/settings.json 代理锁至当前活跃预设（确保 CLI 与 Desktop 同区）", isOn: $draft.draftConfig.syncClaudeCliProxy)
                    .disabled(!draft.draftConfig.guardClaudeCli)
                    .padding(.leading, 16)
                Toggle("合盖休眠前自动切断运行中的 Claude Code CLI 进程", isOn: $draft.draftConfig.killCliOnSleep)
                    .disabled(!draft.draftConfig.guardClaudeCli)
                    .padding(.leading, 16)
                Toggle("启用内置双协议本地哨兵代理（推荐：0ms TCP RST 断闸 + 统一 HTTP/SOCKS5 代理 + 拦截 L7 IPv6）", isOn: $draft.draftConfig.useLocalSentinelProxy)
                Toggle("检测到 IPv6 出口泄露时阻断启动（推荐开启）", isOn: $draft.draftConfig.blockOnIpv6Leak)
                Toggle("未启用休眠强杀时，合盖自动 SIGSTOP 冻结 Claude 进程（唤醒复检通过后自动解冻）", isOn: $draft.draftConfig.freezeDesktopOnSleep)
                Toggle("启用 Ring 2 衍生子进程审计（审计 MCP / Node 等由 Claude 派生的子进程直连）", isOn: $draft.draftConfig.auditDerivedChildProcesses)
                Toggle("Ring 2 衍生子进程直连泄露时连带熔断 Claude 主进程（默认仅强杀泄露子进程并告警）", isOn: $draft.draftConfig.killClaudeOnChildLeak)
                    .disabled(!draft.draftConfig.auditDerivedChildProcesses)
                    .padding(.leading, 16)
            }
            .toggleStyle(.checkbox)
            .padding(.top, 2)
        }
        .font(.system(size: 12))
    }

    private var footerToolbar: some View {
        HStack {
            Button("在 Finder 显示 config.json") {
                NSWorkspace.shared.activateFileViewerSelecting([coordinator.configStore.configFileURL])
            }
            Button("从磁盘重新加载") {
                guard coordinator.reloadConfigFromDisk() else {
                    draft.feedbackMessage = "读取失败，保留当前配置"
                    return
                }
                draft.syncFromCoordinator(coordinator)
                draft.feedbackMessage = coordinator.hasPendingConfig ? "守护结束后生效" : "已重新加载磁盘配置"
            }

            .disabled(!coordinator.canEditConfig)

            Button("同步 CLI 代理锁") {
                coordinator.syncClaudeCliProxyNow()
                draft.feedbackMessage = "已同步 ~/.claude/settings.json"
            }

            if let feedbackMessage = draft.feedbackMessage {
                Text(feedbackMessage)
                    .font(.system(size: 11.5))
                    .foregroundColor(.green)
            }

            Spacer()

            Button(coordinator.phase.isGuarding || coordinator.phase.isFrozen ? "保存供下次使用" : "保存并应用") {
                saveChanges()
            }
            .disabled(!coordinator.canEditConfig)
            .buttonStyle(.borderedProminent)
        }
    }

    private func addNewPreset() {
        let suffix = Int.random(in: 100...999)
        let newPreset = ProxyPreset(
            id: "custom-\(suffix)",
            name: "自定义预设 \(suffix)",
            proxyHost: "127.0.0.1",
            proxyPort: 17893,
            expectedExitIp: "",
            expectedCountry: "JP",
            expectedTimezone: "Asia/Tokyo",
            strictTimezoneCheck: false
        )
        let newRow = EditablePresetRow(rowId: UUID(), preset: newPreset)
        draft.presetRows.append(newRow)
        draft.selectedRowId = newRow.rowId
    }

    private func deleteSelectedPreset() {
        guard draft.presetRows.count > 1, let selectedRowId = draft.selectedRowId else { return }
        draft.presetRows.removeAll { $0.rowId == selectedRowId }
        draft.selectedRowId = draft.presetRows.first?.rowId
    }

    private func saveChanges() {
        let selectedIndex = draft.selectedRowId.flatMap { rowId in
            draft.presetRows.firstIndex(where: { $0.rowId == rowId })
        }

        var updated = draft.draftConfig
        updated.presets = draft.presetRows.map(\.preset)
        updated.blockedCountries = draft.blockedCountriesText
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).uppercased() }
            .filter { !$0.isEmpty }
        updated.allowedLocalIpcPorts = draft.allowedLocalIpcPortsText
            .split(separator: ",")
            .compactMap { Int($0.trimmingCharacters(in: .whitespacesAndNewlines)) }
            .filter { (1...65535).contains($0) }

        guard coordinator.applyUpdatedConfig(updated) else {
            draft.feedbackMessage = "保存失败，保留原配置"
            return
        }

        let savedConfig = coordinator.savedConfig
        let refreshedRows = savedConfig.presets.map { EditablePresetRow(rowId: UUID(), preset: $0) }
        draft.draftConfig = savedConfig
        draft.presetRows = refreshedRows
        if let idx = selectedIndex, refreshedRows.indices.contains(idx) {
            draft.selectedRowId = refreshedRows[idx].rowId
        } else {
            draft.selectedRowId = refreshedRows.first(where: { $0.preset.id == savedConfig.activeDesktopPresetId })?.rowId ?? refreshedRows.first?.rowId
        }
        draft.blockedCountriesText = savedConfig.blockedCountries.joined(separator: ", ")
        draft.allowedLocalIpcPortsText = savedConfig.allowedLocalIpcPorts.map(String.init).joined(separator: ", ")
        draft.feedbackMessage = coordinator.hasPendingConfig ? "守护结束后生效" : "配置已保存"
    }
}
