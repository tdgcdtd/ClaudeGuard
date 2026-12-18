# ClaudeGuard

macOS 原生超轻量级菜单栏安全守护工具（Apple Silicon / Intel 通用，macOS 13+），专为在 Clash Verge（TUN 模式 + 本地回环链式代理端口）环境下安全使用 **Claude Desktop**（并兼顾监控 **Donut Browser** 端口健康）而设计。

核心闭环：**启动前 6 项 `socks5h` 全量环境体检 → 内置双协议本地哨兵代理启动与官方策略库锁定 → 运行期 Ring 1/Ring 2 多维度监控与休眠冻结保护 → 异常 0ms TCP RST 断闸 + `SIGKILL` 熔断告警**。

---

## v2.0.0 核心升级亮点

- **内置纯原生双协议本地哨兵代理 (`LocalSentinelProxy`)**：
  - 基于 macOS 原生 `Network.framework`，在 `127.0.0.1` 动态绑定随机端口，**同端口同时兼容 SOCKS5 与 HTTP CONNECT / Plain HTTP**，并统一经由上游 Clash Verge 的 `socks5h`（`ATYP=0x03` 远端解析 DNS）转发；
  - 彻底解决纯 SOCKS5 端口与 Claude Desktop `egressProxyUrl`（要求 `http://`）及内置子进程环境变量不兼容的问题；
  - 触发熔断时**先于进程信号执行 0ms `forceCancel()`（TCP RST）物理断闸**，并在 L7 协议层直接拦截原始 IPv6 目标连接，记录异常原始 IPv4 直连尝试。
- **Ring 1 + Ring 2 分级进程与回环端口白名单审计**：
  - **Ring 1**：严格锁定 `/Applications/Claude.app/`（含软链接归一化与动态 Helper 前缀）与 `com.anthropic.claudefordesktop` 全部进程，通过 Darwin `libproc`（带 `errno` 诊断、动态缓冲区扩容与 `lsof` 兜底，审计持续失败时自动 fail-closed）和严格**回环端口白名单**（自动识别 Claude 自身监听 IPC 端口，封堵串流到 Clash 默认 `7897` 或另一地区代理端口 `17891`）实现零盲区监控；
  - **Ring 2**：借助进程启动时注入的 `CLAUDEGUARD_SESSION` 环境变量印记（`KERN_PROCARGS2` 读取）与 `ppid + startTime` 进程树，自动审计由 Claude 派生的 MCP / Node 等衍生子进程直连泄露（默认精准强杀泄露子进程并告警，可选连带熔断主进程）。
- **休眠保活冻结闸门（`SIGSTOP` / `SIGCONT`）**：
  - 默认合盖休眠前 0ms 断闸并直接 `SIGKILL` 切断 Claude Desktop（消除 300ms 临终发包窗口）；
  - 当用户关闭「休眠强杀」时，默认启用 **休眠冻结保活**：合盖前挂起哨兵代理并发送内核级 `SIGSTOP` 冻结 Claude 进程，唤醒等待网络与 Clash Verge 稳定并自动通过全量复检后再 `SIGCONT` 无缝解冻（草稿不丢、唤醒瞬间零发包）；退出 ClaudeGuard 时自动清理/解冻，绝不遗留假死进程。
- **可选只读 Clash Verge (Mihomo) External Controller 拓扑监听**：
  - 在设置中填入本地只读控制地址（如 `http://127.0.0.1:9097`）后，仅通过只读 `GET /proxies` 感知代理组节点切换，第一时间触发紧急出口复验（不修改任何 Clash 配置）。
- **Claude Code CLI 联合守护与代理锁自动同步（v2.2 新增）**：
  - **零误杀精准识别**：覆盖 Anthropic 原生安装器（`~/.local/bin/claude` / `~/.local/share/claude/versions/*`）、Homebrew Cask（`claude-code`）以及 npm/bun 托管的 `@anthropic-ai/claude-code` 进程，绝不误杀 `zsh`/`grep` 或无关 `node` 进程；
  - **终端 / Orca 自动无感接管**：空闲态以纯 C 内核遍历（CPU `< 0.1%`）自动发现 Claude Code CLI 启动；若代理环境安全则自动接管进入实时守护（支持与 Claude Desktop 联合守护，也支持单开 CLI 守护），若处于熔断锁定态、代理断连或环境变量冲突则秒级拦截强杀；
  - **`~/.claude/settings.json` 无损代理锁同步 + 篡改监控**：完整保留 `hooks` 等已有配置，将大小写 `HTTP_PROXY`/`HTTPS_PROXY` 锁死为当前活跃预设端口，并通过 `DispatchSource` 实时监控代理锁变更，同时在体检中自动检测本机 Orca 是否未关闭 `claudeOAuthUsageEnabled` 后台轮询；
  - **完整闭环保护**：CLI 同样纳入 `libproc` Socket 直连与越权端口白名单审计、25 秒上游出口 IP 复验、合盖休眠前自动切断，以及「安全退出」/「一键紧急熔断」。
- **一键「安全退出 Claude Desktop」（v2.1 新增）**：
  - 区别于高危应急的「紧急熔断」，运行期点击 **「安全退出 Claude」** 会先保持本地哨兵代理畅通、发送标准 macOS 优雅退出信号让 Electron 正常保存会话与草稿，随后轮询等待最多 3 秒；
  - 若发现顽固残留的主进程或孤儿 `Claude Helper`，自动先 0ms 断闸再 `SIGKILL` 彻底清零，并按本次会话 `CLAUDEGUARD_SESSION` 印记一并清理派生的 MCP / Node 衍生子进程；
  - 最终二次复核确认 **0 进程残留**，自动关闭哨兵代理并恢复正常绿灯待机态（不触发红色熔断锁定与告警音）。
- **全面安全加固**：
  - 彻底封堵熔断锁定态并发绕过、`config.json` 损坏覆写（自动 `.corrupt.<timestamp>` 备份）、Chromium 尾部 `--proxy-server` / `--no-proxy-server` 参数覆盖、HTTP 502/429 错误页误报 IP 漂移、以及 `Claude-3p/configLibrary` 运行期篡改（`DispatchSource` 文件监控）。

---

## 核心特性与设计红线

- **纯原生零第三方依赖**：Swift 5.9+ / AppKit (`NSStatusItem` + `NSPopover`) + SwiftUI + `Network`，无 Dock 图标（`LSUIElement = true`）；后台空闲真实物理内存（`footprint`）**< 35 MB**、空闲 CPU **< 0.5%**。
- **零系统侵入**：不申请 `sudo`/root、不写入 `pf` 防火墙规则、不修改 Clash Verge 配置或 macOS 系统代理设置；退出后本机网络完全不受影响。
- **防误杀安全红线**：Ring 1 熔断严格限定在 `com.anthropic.claudefordesktop` 或 `/Applications/Claude.app/`，绝不误杀 `ClaudeGuard` 自身、终端 CLI 或其他应用。
- **启动前 6 项全量体检（全走 `--socks5-hostname` + `-q --noproxy ""`）**：
  1. `NWConnection` 本地监听端口存活与延迟探测（同时提供全预设端口胶囊条确认 Donut Browser 端口健康）
  2. `https://claude.ai/cdn-cgi/trace`（主）、`https://www.cloudflare.com/cdn-cgi/trace` 与 `https://api.ipify.org` 出口 IP 100% 精确锁死校验（严格 `IPv4Address`/`IPv6Address` 格式校验）
  3. 地区码校验与高风险地区（`CN`/`HK`/`MO`/`RU`/`KP`/`IR`/`SY`）强制拦截
  4. 远程 DNS 解析可用性与 IPv6 穿透泄露检测（默认 `blockOnIpv6Leak: true` 阻断放行）
  5. 未带代理参数的残留 Claude 进程扫描（提供一键清理）与时区核对（支持非阻断提醒或严格阻断）
  6. `https://claude.ai` 与 `https://api.anthropic.com` TLS 握手验证与耗时统计
- **桌面端防串区锁 & 内置更新器直连封堵**：
  - 切换地区预设启动时强制弹出高危二次确认，防止手滑串号；
  - 启动前自动同步 Claude Desktop 官方本地策略库（`~/Library/Application Support/Claude-3p/configLibrary/`），写入 `disableAutoUpdates: true`（阻断内置 `Squirrel.framework` / `NSURLSession` 绕过代理直连）与 `egressProxyUrl`，同时向 Claude 注入 `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` / `NODE_USE_ENV_PROXY=1` 环境变量，启动后执行 6×250ms 密集突发审计消除冷启动真空期。

> **安全边界说明**：由于遵循「零 root / 零 `pf` 防火墙 / 零系统侵入」红线，ClaudeGuard 属于用户态应用层安全哨兵（通过内置哨兵代理、官方策略库、`--proxy-server`、环境变量与秒级 `libproc` Socket 审计构建纵深防御）。对于极端情况下完全无视所有代理参数且在单次毫秒级短连接内就完成发送的第三方二进制程序，用户态轮询审计存在物理检测下限；如需内核级全阻断，须配合操作系统级防火墙策略。

---

## 安装方式

### 方式 1：直接下载预编译通用包（推荐）
前往 [GitHub Releases](https://github.com/tdgcdtd/ClaudeGuard/releases) 下载 `ClaudeGuard-v2.2.0-macOS-universal.zip`，解压后将 `ClaudeGuard.app` 拖入 `/Applications` 即可。
> 因使用本地 ad-hoc 签名，首次打开若提示无法验证开发者，可在系统「隐私与安全性」中点击「仍要打开」，或执行：
> `xattr -cr /Applications/ClaudeGuard.app`

### 方式 2：从源码编译打包
```bash
git clone https://github.com/tdgcdtd/ClaudeGuard.git
cd ClaudeGuard

# 编译 Universal Binary（arm64 + x86_64）并生成 ClaudeGuard.app
chmod +x build_app.sh
./build_app.sh

# 安装到 /Applications
rm -rf /Applications/ClaudeGuard.app && cp -R ./ClaudeGuard.app /Applications/
```

---

## 首次配置说明 (`config.json`)

首次启动会自动生成配置文件：`~/Library/Application Support/ClaudeGuard/config.json`（完全向后兼容 v1.0.0 配置文件，自动补全 v2.0 新增字段）。默认模板使用 RFC 5737 示例出口 IP（`203.0.113.10` 与 `198.51.100.20`），**请在首次运行后点击 Popover 底部「编辑预设配置」将 `expectedExitIp` 修改为你自己的静态住宅出口 IP**：

```json
{
  "activeDesktopPresetId": "jp-static",
  "lastLaunchedDesktopPresetId": "jp-static",
  "presets": [
    {
      "id": "jp-static",
      "name": "JP 静态代理 (主力)",
      "proxyHost": "127.0.0.1",
      "proxyPort": 17892,
      "expectedExitIp": "203.0.113.10",
      "expectedCountry": "JP",
      "expectedTimezone": "Asia/Tokyo",
      "strictTimezoneCheck": false
    },
    {
      "id": "us-static",
      "name": "US 静态代理 (备用)",
      "proxyHost": "127.0.0.1",
      "proxyPort": 17891,
      "expectedExitIp": "198.51.100.20",
      "expectedCountry": "US",
      "expectedTimezone": "America/Los_Angeles",
      "strictTimezoneCheck": false
    }
  ],
  "blockedCountries": ["CN", "HK", "MO", "RU", "KP", "IR", "SY"],
  "claudeAppPath": "/Applications/Claude.app",
  "killDesktopOnSleep": true,
  "killDonutOnSleep": false,
  "guardRogueLaunch": true,
  "fastProbeIntervalSec": 2,
  "socketAuditIntervalSec": 3,
  "exitIpVerifyIntervalSec": 25,
  "useLocalSentinelProxy": true,
  "blockOnIpv6Leak": true,
  "freezeDesktopOnSleep": true,
  "auditDerivedChildProcesses": true,
  "killClaudeOnChildLeak": false,
  "allowedLocalIpcPorts": [],
  "clashControllerUrl": "",
  "clashControllerSecret": "",
  "guardClaudeCli": true,
  "syncClaudeCliProxy": true,
  "killCliOnSleep": true
}
```

---

## 测试与核查指南

### 1. 运行单元测试（Swift Testing）
```bash
# 若当前仅安装了 CommandLineTools（未安装完整 Xcode），需显式指定 TestingMacros 插件路径
swift test --disable-xctest --enable-swift-testing \
  -Xswiftc -load-plugin-library \
  -Xswiftc /Library/Developer/CommandLineTools/usr/lib/swift/host/plugins/testing/libTestingMacros.dylib
```

### 2. 验证 Claude Desktop 启动参数与内置哨兵代理
点击 **「安全启动 Claude Desktop」** 进入 **`安全 · 守护中`** 后，Popover 底部会显示当前绑定的本地哨兵端口（如 `:51234`），也可在终端检查进程参数：
```bash
ps -ww -axo pid,command | grep "/Applications/Claude.app/Contents/MacOS/Claude" | grep -v grep
```
应能看到 `--proxy-server=http://127.0.0.1:<sentinelPort>`（关闭哨兵模式时为 `socks5://127.0.0.1:<proxyPort>`）、`--proxy-bypass-list=127.0.0.1;[::1];localhost` 与 `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`。

### 3. 模拟断代理触发秒级熔断测试
1. 在 **`安全 · 守护中`** 状态下，停用 Clash Verge 中对应端口监听。
2. 2 秒内 ClaudeGuard 会立即触发紧急熔断：0ms 断开哨兵代理全部 TCP 连接，随后 `SIGKILL` 强杀 `/Applications/Claude.app/` 全部进程，菜单栏变为红灯 **`熔断`**，弹出系统通知并写入 `~/Library/Application Support/ClaudeGuard/events.log`。
3. 恢复端口后，点击 Popover 中的 **「重新体检」** 解锁。

### 4. 核查后台常驻内存与空闲 CPU 占用
```bash
PGID=$(pgrep -x ClaudeGuard)
ps -o pid,rss,%cpu,comm -p "$PGID"
footprint "$PGID" | head -n 10
```
- `footprint` 显示进程真实独立物理内存（与「活动监视器 -> 内存」口径一致，后台空闲远低于 35 MB 红线）；
- `ps -o rss`（单位 KB）会将系统共用的只读 `dyld shared cache` 计入其中；
- 未运行 Claude Desktop 时空闲 `%cpu` 接近 `0.0%`。

---

## License

[MIT License](LICENSE)
