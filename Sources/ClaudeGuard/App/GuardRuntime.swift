import AppKit

/// 协调器使用的系统操作。测试可替换进程、网络和监听器，保留真实的配置读写与状态转换。
struct GuardRuntime {
    var monitorSystem = true
    var confirmRegion: @MainActor (String, String) -> Bool = { lastName, targetName in
        let alert = NSAlert()
        alert.alertStyle = .critical
        alert.messageText = "跨区启动风险警告"
        alert.informativeText = "上次桌面端使用「\(lastName)」启动，当前目标为「\(targetName)」。跨区切换存在账号关联风控风险（Claude Desktop 共用本地登录态目录），是否确认切换？"
        alert.addButton(withTitle: "确认跨区启动")
        alert.addButton(withTitle: "取消")
        if #available(macOS 14.0, *) {
            NSApp.activate()
        } else {
            NSApp.activate(ignoringOtherApps: true)
        }
        return alert.runModal() == .alertFirstButtonReturn
    }
    var syncCLI: (ProxyPreset) throws -> Void = { try ClaudeCliGuard.syncSettingsProxy(for: $0) }
    var waitForNetwork: () async -> Void = { try? await Task.sleep(nanoseconds: 3_000_000_000) }
    var check: @MainActor (AppConfig, Int?) async -> (PreFlightReport, [PresetPortHealth]) = { config, port in
        let bundles = ProcessManager.snapshotRunningBundleIds()
        async let report = PreFlightChecker.runFullCheck(preset: config.activePreset, config: config,
                                                         activeSentinelPort: port, bundleMap: bundles)
        async let ports = PreFlightChecker.probeAllPresetPorts(presets: config.presets)
        return await (report, ports)
    }
    var launch: @MainActor (AppConfig, Int?, String) async throws -> Int = { config, port, nonce in
        try await SafeLauncher.launch(preset: config.activePreset, config: config,
                                      sentinelPort: port, sessionNonce: nonce).count
    }
    var hasDesktop: @MainActor (String) -> Bool = {
        !ProcessManager.findClaudeProcesses(claudeAppPath: $0, bundleMap: ProcessManager.snapshotRunningBundleIds()).isEmpty
    }
    var cliCount: (String) -> Int = { ProcessManager.findClaudeCliProcesses(claudeAppPath: $0).count }
    var freeze: (String, [pid_t: String]) -> [pid_t] = { ProcessManager.freezeClaudeProcesses(claudeAppPath: $0, bundleMap: $1) }
    var resume: ([pid_t], String) -> [pid_t] = { ProcessManager.unfreezeClaudeProcesses($0, claudeAppPath: $1) }
    var killDesktop: (String, [pid_t: String]?) -> [pid_t] = { ProcessManager.killAllClaudeImmediately(claudeAppPath: $0, bundleMap: $1) }
    var killCLI: (String) -> [pid_t] = { ProcessManager.killAllClaudeCliImmediately(claudeAppPath: $0) }
}
