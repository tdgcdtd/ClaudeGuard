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
    @Published var feedbackMessage: String?

    init(coordinator: GuardCoordinator) {
        let cfg = coordinator.savedConfig
        self.draftConfig = cfg
        let rows = cfg.presets.map { EditablePresetRow(rowId: UUID(), preset: $0) }
        self.presetRows = rows
        self.selectedRowId = rows.first(where: { $0.preset.id == cfg.activeDesktopPresetId })?.rowId ?? rows.first?.rowId
        self.blockedCountriesText = cfg.blockedCountries.joined(separator: ", ")
        self.feedbackMessage = nil
    }

    func syncFromCoordinator(_ coordinator: GuardCoordinator) {
        let cfg = coordinator.savedConfig
        self.draftConfig = cfg
        let rows = cfg.presets.map { EditablePresetRow(rowId: UUID(), preset: $0) }
        self.presetRows = rows
        self.selectedRowId = rows.first(where: { $0.preset.id == cfg.activeDesktopPresetId })?.rowId ?? rows.first?.rowId
        self.blockedCountriesText = cfg.blockedCountries.joined(separator: ", ")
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
            Text("本次会话的防护策略")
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
                Text("Clash API 地址:")
                    .frame(width: 115, alignment: .trailing)
                TextField("可选只读监控，如 http://127.0.0.1:9097（留空关闭）", text: $draft.draftConfig.clashControllerUrl)
                    .onChange(of: draft.draftConfig.clashControllerUrl) { _ in draft.draftConfig.clashControllerSecret = "" }
            }
            HStack(spacing: 12) {
                Text("Clash API Secret:")
                    .frame(width: 115, alignment: .trailing)
                SecureField("仅本次运行有效，重启后需重新输入", text: $draft.draftConfig.clashControllerSecret)
            }

            HStack {
                Text("出口复验间隔（秒）")
                Stepper("\(draft.draftConfig.exitIpVerifyIntervalSec)", value: $draft.draftConfig.exitIpVerifyIntervalSec, in: 5...10)
            }
            Text("固定启用哨兵、受限启动和进程树检查。切网或复验失败会断开已有连接。")
            Text("不接管外部 CLI。请使用 ClaudeGuard run-cli 启动，详见 README。")
            Text("中立站点探测无法验证每个目标的实际分流，也无法证明系统 DNS 或 IPv6 无泄露。")
                .foregroundColor(.secondary)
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
        draft.feedbackMessage = coordinator.hasPendingConfig ? "守护结束后生效" : "配置已保存"
    }
}
