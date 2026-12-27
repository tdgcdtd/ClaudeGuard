# ClaudeGuard 本地安全修订版

本目录基于 [tdgcdtd/ClaudeGuard 的 main 快照 bbf99aa](https://github.com/tdgcdtd/ClaudeGuard/tree/bbf99aaf0933326ba77cce4db7586200f02385f8)，保留原项目的 MIT 许可证。构建标识为 2.2.5（本地构建 10）。上游未发布或审定这份修改。

## 使用前先看

**不要把预检通过当成真实公网 IP 绝不会暴露的保证。** 本工具约束由它启动的会话。独立打开的客户端、浏览器登录页、第三方工具、系统服务以及代理自身的直连均可能在这个范围之外。

1. 请先保存工作，退出已运行的 Claude Desktop 和旧版本 ClaudeGuard。使用可信、只供本任务使用的本机 SOCKS5 代理。上游需自行保证域名解析和所有目标都走指定出口，且代理异常时拒绝转发。检查是否存在 [DIRECT 直连](https://wiki.metacubex.one/config/proxies/built-in/) 或故障时直连的分流规则。
2. 建议先备份 `~/Library/Application Support/ClaudeGuard`。新旧程序共用该目录，新版读到有效旧 JSON 时会移除顶层 `clashControllerSecret`，并收紧文件权限。注意旧日志、旧备份、已分享内容仍可能有敏感数据。曾经保存过真实密钥的用户应轮换密钥。
3. 打开测试版，进入“编辑预设配置”，填入 `127.0.0.1`、实际 SOCKS5 端口、可信的预期出口 IP 与两位国家码。自带的 IP 仅为示例，不能直接用于实际会话。控制器可选，仅接受本机数字地址与明确端口。密钥仅保存在当前桌面进程的内存里。变更地址或重启后重新输入。
4. 通过菜单启动桌面端。启动前会检查 Claude 应用路径、签名和进程身份。若已存在独立桌面进程，请自己保存工作并退出。休眠默认先停止转发并暂停受管桌面进程，复检通过才恢复。断流会中断请求，进程退出可能造成未保存的工作丢失。

本次修改不再改写 Claude 的配置库、自动更新设置或 `~/.claude/settings.json`。如果旧版本已修改过，先对照自己的备份核对代理和 `disableAutoUpdates`。本版不推测或覆盖历史设置。旧设置若与本次代理冲突，可能导致应用无法联网。

## 构建和检查

需要 macOS、Swift 工具链及系统自带的 `sandbox-exec`、`nc`、`curl`。以下命令在源码根目录执行。

```sh
bash build_app.sh --native
./ClaudeGuard-Hardened.app/Contents/MacOS/ClaudeGuard check-isolation
```

`--native` 构建当前架构。脚本输出采用 ad hoc 本机签名，未做开发者公证，不会安装应用。自检只连接两个随机回环 TCP 端口，验证受限进程与子进程可访问允许端口，且被禁止访问另外一个原本可用的端口。每次启动受管程序前也执行这项检查。不要关闭系统安全功能来运行本包。

在包含 Swift Testing 的 Xcode 开发环境中可执行 `swift test --no-parallel`。在本次使用的 Apple Silicon 和 Command Line Tools 组合上，执行以下离线脚本。脚本在临时目录复制源码，限制测试进程只能使用回环网络，结束后清理临时目录。最后的系统隔离自检在外层运行，不读取真实配置。

```sh
bash Tools/verify-local.sh
```

## 受管 CLI

运行前先在桌面设置中保存并确认目标预设。在终端从构建目录执行以下命令。双横线后可追加 Claude Code 参数。

```sh
./ClaudeGuard-Hardened.app/Contents/MacOS/ClaudeGuard run-cli --
```

依次搜索 `~/.local/bin/claude`、`/opt/homebrew/bin/claude`、`/usr/local/bin/claude`。包装器先核验出口，再启动 CLI。HTTP(S) 代理变量指向本次会话的 HTTP CONNECT 端口，参见 [Claude Code 网络配置](https://code.claude.com/docs/en/network-config)。程序不修改 shell 启动文件。直接输入 `claude`、Orca 后台请求和其他独立启动的 CLI 均不受管。CLI 有独立的代理端口与生命周期，休眠时停止转发并请求退出。CLI 不从桌面进程获取控制器密钥，需认证的控制器不提供 CLI 切换提示。

## 保护和限制

| 环节 | 本次修改 | 仍需注意 |
|---|---|---|
| 出口检查 | 通过本机 SOCKS5h 并行请求 Cloudflare trace 与 [ipify 双栈接口](https://www.ipify.org/)，同时核对预期 IP 和地区。预检和周期复查不请求 Claude 或 Anthropic 域名 | 两个检测服务会看到代理实际给它们使用的出口。服务不可用时会阻断。不同目标可能命中不同规则 |
| 连接管理 | 本地监听初始拒绝转发，验证有效期 16 秒，默认复验间隔 5 秒。处理切网、节点变化或上游异常时关闭现有连接。旧验证结果不能解除新的挂起 | 事件送达和定期检查都需要时间。已发出的数据无法撤回。控制器只提供额外提示，无法取代出口核验 |
| 网络限制 | 受管程序在系统限制下仅允许向本次本地 TCP 端口发起 IP 连接。保留 Unix 套接字用于本机通信。禁用 QUIC，哨兵只支持 SOCKS5 CONNECT 和 HTTP CONNECT | `man sandbox-exec` 已将该工具列为弃用。系统更新、桌面应用自己的沙箱、MCP、本地 IPC、登录或更新可能不兼容。无可用限制时拒绝普通启动 |
| 进程和审计 | 约每秒检查受管会话的进程树与连接。审计读失败即停止转发。信号范围按父子关系、会话标记、UID 和进程出生时间核对，使用 SIGTERM 请求退出 | 进程可以忽略退出信号。未继承限制的独立程序和系统代发流量，需另外检查 |
| DNS 与 IPv6 | 域名交给上游解析，阻断显式 IPv6 目标，双栈目标报告不同出口或结果未知时阻断 | 没有独立验证 IPv6-only 路径、系统 DNS 和上游实际解析位置。双栈抽查无法代替整机抓包 |
| 数据保护 | 不记录完整代理凭据，通知和日志先脱敏。目录权限 0700，配置和日志 0600。控制器请求不跟随跳转 | 只向你信任的本机控制器发送密钥。同一账户下的其他程序和有权限的系统服务仍可能访问本机数据。哨兵回环端口没有独立的客户端鉴权 |

若要求系统级强制阻断，需要另外在受控设备上部署和验证出站策略，例如使用 [Apple Network Extension](https://developer.apple.com/documentation/networkextension) 实现相应的过滤。此版本不安装系统扩展，不改路由或全局代理。
