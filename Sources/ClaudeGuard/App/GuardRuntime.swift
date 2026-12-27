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
    var waitForNetwork: () async -> Void = { try? await Task.sleep(nanoseconds: 3_000_000_000) }
    var check: @MainActor (AppConfig, Int?) async -> (PreFlightReport, [PresetPortHealth]) = { config, port in
        let bundles = ProcessManager.snapshotRunningBundleIds()
        async let report = PreFlightChecker.runFullCheck(preset: config.activePreset, config: config,
                                                         activeSentinelPort: port, bundleMap: bundles)
        async let ports = PreFlightChecker.probeAllPresetPorts(presets: config.presets)
        return await (report, ports)
    }
    var launch: @MainActor (AppConfig, Int?, String) async throws -> Int = { config, port, nonce in
        try await SafeLauncher.launch(config: config, sentinelPort: port, sessionNonce: nonce)
    }
    var hasDesktop: @MainActor (String) -> Bool = { _ in SafeLauncher.desktop?.isCurrent == true }
    var freeze: @MainActor (String, [pid_t: String]) -> [pid_t] = { _, _ in
        SafeLauncher.desktop?.signal(SIGSTOP) ?? []
    }
    var resume: @MainActor ([pid_t], String) -> [pid_t] = { pids, _ in
        guard let process = SafeLauncher.desktop, pids.contains(process.pid) else { return [] }
        return process.signal(SIGCONT)
    }
    var killDesktop: @MainActor (String, [pid_t: String]?) -> [pid_t] = { _, _ in
        SafeLauncher.desktop?.signal(SIGTERM) ?? []
    }
}
