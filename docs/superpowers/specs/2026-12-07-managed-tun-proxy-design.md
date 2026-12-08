# AntigravityProxy 受管 TUN 代理设计

日期：2026-12-07

状态：已批准

关联设计：`docs/superpowers/specs/2026-12-04-antigravity-proxy-design.md`

## 1. 意图

目标部署环境可能无法直连 Google，但可以访问一个现成的 mixed 代理端口。AntigravityProxy 必须在管理员显式启用后自行建立和监管透明 TUN，使 `agy` 的安装、登录、ACP、模型查询和 `/usage` 全部通过代理；不能只依赖 `HTTP_PROXY` 等环境变量，因为 `agy` 或其内部组件可能绕过这些变量。

代理功能默认关闭。关闭时不修改系统路由、不启动代理核心，也不要求额外权限。开启状态持久化，Proxy、容器或 Windows 重启后自动恢复；只有 TUN、路由、DNS 和 Google 出口验证全部通过后，系统才允许启动 `agy`。

## 2. 已确认需求

- Windows 单 EXE 和 Linux Docker 均支持项目受管代理。
- 使用项目管理的固定版本 `sing-box` 和 TUN；不依赖管理员预装特定代理软件。
- 上游是一个现成的 mixed 端口，可位于本机、宿主机、局域网或公网。本机代理进程自身的远端出口和防环路由由部署者负责。
- 支持无认证以及可选用户名/密码认证。
- 不支持订阅、节点选择、规则集管理、多个上游或自动切换。
- Windows 启用后允许接管整机默认网络路由。
- Windows TUN 失效时不得阻断与 Proxy 无关的应用；只保留 `agy` 的定向防直连规则并立即终止其完整进程树。
- Windows 不要求无人登录时自动恢复；由用户登录并启动 EXE，随后按持久化状态恢复 TUN。
- Linux Docker 中 TUN 只影响 Proxy 容器的网络命名空间。
- DNS 也必须经过代理；回环、局域网、管理入口和上游代理地址必须避免代理环路。
- 代理或 TUN 失效时 fail closed：立即终止全部 `agy`/ACP，失败运行任务和排队任务，暂停新请求；恢复后只接受新任务，不重放旧任务。
- 启用状态、非秘密配置和诊断状态持久化；密码不得进入日志、SQLite 明文字段、诊断响应或生成的支持包。

## 3. 非目标

- 不把 AntigravityProxy 做成通用代理客户端。
- 不解析订阅、不选择节点、不实现复杂分流规则。
- 不提供多个代理配置或自动故障切换。
- 不让调用 API 的外部 Key 选择或覆盖上游代理。
- 不保证宿主机上与 Proxy 无关的应用在 Windows TUN 开启后仍使用原来的公网出口；后台必须明确提示该影响。
- 不用 Proxy 读取、保存或刷新 Google OAuth token。

## 4. 方案比较

### 4.1 仅注入标准代理变量

为 `agy` 设置 `HTTP_PROXY`、`HTTPS_PROXY`、`ALL_PROXY` 和 `NO_PROXY`。实现简单，但无法证明 `agy` 的所有连接都遵守这些变量，不能满足“保证走代理”。仅保留为 TUN 之外的兼容辅助层。

### 4.2 对接已有 Clash/Mihomo/sing-box

通过某个既有代理核心的控制 API 打开 TUN。体积较小，但依赖管理员预装的软件、控制 API、认证方式和版本，无法满足统一 Windows EXE 与 Docker 交付。

### 4.3 项目托管 sing-box + TUN（选定）

项目固定、校验和管理 `sing-box` 版本，生成最小运行配置并监督生命周期。Linux TUN 位于容器网络命名空间；Windows TUN 使用 Wintun 并接管整机默认路由。标准代理变量继续作为辅助，但透明路由和路由检查才是硬门槛。

此方案增加了平台权限、路由恢复和代理核心供应链责任，但能够在两种交付形态中提供一致、可验证的 fail-closed 行为。

## 5. 总体架构

新增 `ManagedTunnelManager`，拥有一个状态机和一个受管 `sing-box` 子进程。

```text
管理后台
   │ 配置/启停/测试
   ▼
ManagedTunnelManager ──► SecretStore
   │
   ├── 生成私有 sing-box 配置
   ├── 启动 TUN、监督进程与路由
   ├── DNS/路由/Google 出口探测
   ├── 提供受控代理环境给 AgyLocator/AgyManager
   └── 状态变化 ──► AgyManager + Scheduler suspension
                         │
                         └── install/login/acp/models/usage
```

状态至少包括：

- `disabled`：配置关闭，未修改路由。
- `starting`：准备配置、驱动/设备、子进程和路由。
- `verifying`：验证 TUN 接口、路由、DNS 和 Google HTTPS。
- `ready`：允许启动或继续创建新的 `agy` 工作。
- `degraded`：一次探测失败，立即触发 fail-closed，等待确认清理完成。
- `suspended`：阻止新任务，后台显示固定诊断；周期重试。
- `stopping`：先终止 `agy`，再停止隧道并恢复路由。
- `error`：配置、权限、驱动或恢复失败，需要管理员处理。

同一 Proxy 实例只允许一个 tunnel manager 和一个代理核心进程。

## 6. 配置模型

持久化非秘密字段：

- `enabled: bool`，默认 `false`。
- `upstream_host: str`，支持 IP 或主机名。
- `upstream_port: int`，范围 1–65535。
- `username: str | null`。
- `password_secret_ref: str | null`，SQLite 只保存引用和是否已配置。
- `remote_dns_url: https URL`，提供安全默认值并允许管理员修改。
- `probe_url: https URL`，默认使用稳定的 Google 204 探测地址。
- `probe_interval_seconds`，使用保守固定默认值，允许后台配置合理范围。
- `connect_timeout_seconds` 和 `probe_timeout_seconds`，有界配置。

mixed 上游按 SOCKS5 outbound 交给 `sing-box`，因为 mixed 端口同时接受 SOCKS5。对明确支持代理的下载和 CLI 子进程，同时构造：

- `HTTP_PROXY=http://<mixed-endpoint>`
- `HTTPS_PROXY=http://<mixed-endpoint>`
- `ALL_PROXY=socks5h://<mixed-endpoint>`
- `NO_PROXY` 仅包含回环、管理入口和必须直连的本地地址

用户名和密码进行 URL 百分号编码。环境映射只在受管子进程内存在，不写日志，不进入异常文本。

项目始终过滤宿主机偶然存在的代理变量；仅注入后台启用且验证过的受管配置，避免不可审计的隐式代理状态。

## 7. 代理核心与供应链

- 每个平台固定 `sing-box` 和 Wintun 版本、下载来源及 SHA-256。
- Windows 单 EXE 内嵌压缩后的受管 helper/驱动资源，首次启用时提取到 Proxy 私有数据目录；仍只交付一个用户可见 EXE。
- Docker 镜像包含固定的 Linux `sing-box` helper，但仍不包含 `agy`。
- 每次启动校验 helper 哈希、普通文件身份、所有者和权限；校验失败不得执行。
- 版本升级必须是显式应用升级或后台管理员确认的固定清单升级，不能从不受信任 URL 自动选择最新版。
- 生成的 `sing-box` 配置位于私有运行目录，权限限制为当前用户身份；停止后删除。密码不得进入命令行、日志、SQLite 字段或 API。最终运行配置允许在 ACL/0600 私有临时文件中短暂包含原值，helper 读取并进入 ready 后立即删除；崩溃恢复会清理遗留文件。

## 8. Secret 存储

- Windows 使用当前登录用户范围的 DPAPI/Windows Credential Manager；不创建无人值守服务身份。
- Linux Docker 使用容器内已部署的 Secret Service/keyring；entrypoint 先启动 D-Bus 和 keyring，再启动 Proxy。
- SQLite 仅保存 secret 引用、用户名和“已配置密码”布尔值。
- 后台设置密码采用写入专用接口，读取接口永不返回原值。
- 修改上游或清除密码需要管理员会话、CSRF 和 TOTP 保护下的既有管理认证。
- secret store 不可用时，启用或自动恢复代理失败并保持 suspended；不得退回明文数据库或日志。

此处保存的是代理密码，不改变“Proxy 不保存 Google OAuth token”的约束。

## 9. sing-box 配置与路由

生成的配置只包含所需组件：

- 一个 TUN inbound。
- 一个 SOCKS5 outbound，指向 mixed 上游。
- 一个 block outbound，供 fail-closed 规则使用。
- 远程 DNS，经 SOCKS5 outbound 请求。
- 明确的直连例外：回环、必要的容器/宿主管理网段、mixed 上游当前解析出的 IP。
- 其余公网流量进入 SOCKS5 outbound。
- `strict_route`、自动路由和平台等价防泄漏设置。

上游为主机名时，在 TUN 建立前使用受限 bootstrap DNS 解析，只允许解析该单一主机名；结果固定进本次运行配置并加入直连例外。健康重建时重新解析。TUN 就绪后，普通 DNS 不再使用宿主机解析器。

禁止以下配置：空上游、回环到 TUN 自身、上游地址被重新送入 TUN、代理 URL 中的控制字符、非 HTTPS 探测 URL、包含用户信息的诊断输出。

## 10. Linux Docker

- Proxy 与 `sing-box` 在同一个容器和网络命名空间中；应用直接管理子进程，不挂载 Docker socket。
- 默认 Compose 不授予 TUN 权限。启用受管 TUN 的部署 profile 增加 `/dev/net/tun`、`NET_ADMIN` 和必要 sysctl。
- 容器继续以非 root 应用用户运行；仅 helper 获得建立 TUN/路由所需能力，启动后尽可能收缩能力。
- TUN 和默认路由只影响该容器，不改变虚拟机上其他容器或宿主应用。
- 容器停止会终止 Proxy、`agy` 和 `sing-box`，网络命名空间随容器销毁，无遗留宿主路由。
- 若管理员在没有 TUN profile/设备/能力的部署中开启功能，后台返回可操作诊断并保持 suspended。

Compose 增加代理相关配置示例，但不写入真实密码。密码通过后台写入 Secret Service，或在首次启动前通过一次性 Docker secret 导入后立即转存并清除应用引用。

## 11. Windows 单 EXE

- 功能关闭时不请求提升权限、不安装驱动、不修改路由。
- 首次启用时检查管理员权限、提取并校验 `sing-box`/Wintun，完成必要的驱动准备。Windows 重启后不会在登录前自动启动；用户登录并启动 EXE 后，应用读取持久化启用状态并恢复。
- 启用后使用 Wintun TUN 和严格自动路由，接管整机默认公网路由；后台在确认动作前明确提示影响范围。
- 保留回环、局域网、管理地址和 mixed 上游直连，避免中断后台访问和代理环路。
- 程序只对 mixed 上游当前解析出的地址建立直连排除，不识别、控制或跟踪本机监听进程。本机代理客户端必须自行保证其远端连接绑定物理出口或采用其他无环路路由；项目仅通过后续路由和出口健康检查判断整体链路是否可用。
- Proxy、`agy` 和 `sing-box` 分别纳入可终止的 Windows Job Object。已验证的绝对 `agy.exe` 在所有非 Wintun 活动接口上安装临时出站阻断规则；新增或变化的物理接口会先 suspended，再更新规则。规则不作用于无关应用。
- TUN 异常时先保持 `agy.exe` 阻断规则，立即关闭整个 `agy` Job 并回收已知后代，再处理 helper 和路由。全部后代确认退出后才允许移除规则。
- 本设计不启用全机 kill switch。对受管 `agy.exe` 提供非 TUN 防直连，对其已知进程树提供立即终止；不宣称能对 `agy` 启动的任意第三方网络工具提供零包级、恶意对抗型隔离。这与项目的可信单管理员 guardrail 边界一致。
- 停止顺序是：暂停调度 → 终止并回收 `agy`/ACP → 停止 helper → 验证路由恢复 → 更新状态。
- 路由恢复失败属于 `error`，后台显示管理员修复指引；不得宣称代理已安全关闭。

## 12. `agy` 全生命周期集成

所有 `agy` 入口只从同一个 `AgyEnvironmentProvider` 获取环境：

- `--version` 与 `acp --help` 检测。
- 官方安装器下载及安装器子进程。
- 更新。
- `agy acp --login`。
- `agy acp --process-per-session --sandbox`。
- 模型列表。
- `/usage`、健康与额度探测。

代理启用时，任何入口都必须先通过 tunnel 状态门槛。网络 `ready` 后允许安装、更新、登录修复和受限账号探测；只有账号已认证且额度状态允许时才开放 ACP 任务。未达到相应门槛返回固定的 `proxy_unavailable`、`upstream_authentication_required`、`quota_exhausted` 或 `proxy_configuration_error`，不能尝试直连。

当前 `AgyLocator.environment()` 只保留系统路径并主动丢弃代理变量；改造后仍拒绝宿主机变量，但从受管 provider 注入已验证的四个标准代理变量。

当前安装器 HTTP 客户端使用 `trust_env=False`；继续保持 `trust_env=False`，但显式传入受管代理 transport/URL，避免接受宿主机隐式配置。安装脚本子进程获得同一受管环境。

## 13. 启动与健康验证

启用后的启动门槛按顺序执行：

1. 校验设置、secret、helper 哈希和平台权限。
2. 解析并固定上游地址，生成私有配置。
3. 启动 `sing-box`，等待 TUN 接口和进程 ready。
4. 检查目标 Google 探测地址的实际路由指向 TUN 接口。
5. 清除 `HTTP_PROXY` 等环境变量，用普通 HTTPS 客户端访问 `probe_url`，证明透明流量可达。
6. 验证 DNS 请求走远程 DNS/TUN，而不是宿主解析器。
7. 网络门槛成功后进入 `network_ready`，允许安装、更新、登录和受限 `/usage` 探测。
8. 若 `agy` 已登录，执行 `agy -p /usage --output-format json`，区分认证、额度和网络错误；登录过期保持账号 suspended，但继续允许管理员重新登录。
9. 网络 ready、认证有效且额度允许后进入 `runtime_ready`，允许 ACP 任务。额度耗尽不影响代理网络 ready，也不阻止登录修复或手动探测。

不能仅凭 Google URL 请求成功判定 TUN 生效；在原本可直连的环境中，请求可能绕过 TUN。因此路由接口检查与无代理变量 HTTPS 请求必须同时通过。

周期探测至少包含 helper 存活、TUN 接口、目标路由和 HTTPS；已登录时按现有额度周期执行 `/usage`。探测内容和响应正文不得写普通日志。

## 14. Fail-closed 与恢复

任一条件触发 fail-closed：

- helper 退出或失去响应。
- TUN 接口或受管路由消失。
- DNS 泄漏检查失败。
- Google HTTPS 连续一次硬失败或达到短暂抖动的有限阈值。
- 配置/secret 在运行中被撤销或更改。
- 平台报告路由被外部修改。

处理顺序：

1. 原子地将 tunnel 状态改为 `degraded/suspended`，阻止新任务和新 `agy` 子进程。
2. 终止所有运行中的 ACP 会话、登录和只读 CLI 命令；运行任务失败为固定上游代理错误。
3. 立即失败全部排队任务；不等待代理恢复。
4. 回收完整进程树和终端资源。
5. 停止或重建隧道并进行完整启动验证。
6. 恢复后只接受新任务，不重放任何旧 prompt、安装或登录输入。

并发竞态必须保证一个任务只有一个终态；代理失效、用户取消、正常完成和 `agy` 崩溃之间由既有 compare-and-set 终态机制裁决。

## 15. 后台与 API

系统设置新增“受管代理”区域：

- 默认关闭的启用开关。
- 上游主机、端口、可选用户名和“设置/替换/清除密码”。
- 远程 DNS 和 Google 探测 URL 的高级设置。
- 保存、仅测试上游、启用并完整验证、停用、立即重试。代理关闭时“仅测试上游”不得启动 TUN或修改路由；完整 TUN/DNS/Google 验证必须通过单独的启用确认。
- Windows 全机路由影响确认；Docker 权限/profile 缺失提示。
- 状态卡：状态、平台、helper 版本、TUN 接口、最近成功/失败时间、失败阶段、路由/DNS/HTTPS/`agy` 子检查。

API 只返回脱敏诊断：主机可按现有单管理员策略显示，密码、代理 URL userinfo、原始探测响应、外部 IP 和完整配置不得返回。

安全边界不抵御同一 Windows 登录用户或同一 Linux 容器 UID 下的恶意 Agent terminal 主动连接 OS keyring、调试 Proxy 或读取其可访问的进程资源；Agent terminal 仍过滤代理密码环境并受工作目录 guardrail。更强的同账户秘密隔离需要独立 OS 身份/容器，超出首版范围。

设置变更采用先验证后切换：创建候选隧道或进入受控停止窗口，验证成功后替换活动配置；失败则保持 suspended，不回退直连。

## 16. 错误和审计

固定错误类别：

- `proxy_disabled`
- `proxy_configuration_error`
- `proxy_secret_unavailable`
- `proxy_privilege_required`
- `proxy_helper_invalid`
- `proxy_upstream_unreachable`
- `proxy_tun_failed`
- `proxy_route_failed`
- `proxy_dns_failed`
- `proxy_google_probe_failed`
- `proxy_lost`

审计记录管理员启停、配置字段变化（不含密码）、测试结果分类、自动恢复和 fail-closed 触发。普通日志仅记录阶段、固定错误码、关联 ID 和耗时。

## 17. 测试策略

### 17.1 单元测试

- 配置校验、IPv4/IPv6/主机名、端口、控制字符和 URL 编码。
- secret 写入/替换/清除，读取接口永不回显。
- sing-box 配置生成、上游直连排除、DNS 走代理和无密码日志。
- 环境 provider 过滤宿主变量，只注入受管变量。
- 状态机、并发启停、重启恢复和失败优先级。
- fail-closed 与任务终态竞态。

### 17.2 假进程与平台测试

- helper ready、崩溃、挂起、错误输出、配置拒绝和哈希失败。
- Windows 路由/TUN/Job Object 使用接口替身；需要专用 runner 的原生 Wintun 测试单独标记。
- Linux network namespace 中验证 TUN 默认路由、上游排除、远程 DNS和无直连回退。
- `AgyLocator`、安装器、登录、ACP、模型和 `/usage` 全部收到同一受管环境。
- 代理掉线时运行任务和队列立即失败，所有 `agy` 子进程被回收。

### 17.3 实机门槛

Linux Docker 和 Windows VM 各执行一次：

1. 证明未启用时不修改路由。
2. 启用后确认目标路由为 TUN，Google HTTPS 成功。
3. 完成 `agy acp --login`。
4. 无交互 `/usage` 成功。
5. 执行 ACP 普通请求和内部联网工具。
6. 断开 mixed 上游，确认 `agy` 立即终止且没有直连流量。
7. 恢复上游，确认只接受新任务。
8. 重启 Proxy/容器/Windows，确认启用状态、代理 secret、keyring 登录和 `/usage` 均恢复。

抓包或平台流量计数必须证明失效窗口内没有 `agy` 直连公网。证据脱敏后写入部署验证文档。

## 18. 部署与升级

- `compose.yml` 保持默认无额外网络能力；提供明确的 managed-tun profile/覆盖文件。
- README 说明 `/dev/net/tun`、`NET_ADMIN`、非 root helper、上游可达地址和宿主机代理地址映射。
- Windows 文档说明管理员权限、整机路由影响、Wintun 提取目录、防火墙软件冲突和恢复流程。
- helper 版本和配置 schema 升级必须先停 `agy`，完成新隧道验证后再恢复服务。
- 降级若无法解析新配置，保持代理 suspended，不自动删除 secret 或回退直连。

## 19. 对现有计划的影响

- Task 1：扩展 `AgyLocator`/`AgyManager` 环境和安装器下载接口。
- Task 2：Docker keyring 实机验证必须在受管 TUN 中重新执行，并增加上游掉线测试。
- Task 3：`AcpProcessManager` 启动前依赖 tunnel readiness；代理丢失时停止服务代际。
- Task 4：Agent 创建的终端只继承经审查的终端环境；不把代理密码暴露给任意终端命令。`agy` 自身的受管环境与 Agent terminal 环境分离。
- Task 5：scheduler 增加 tunnel suspension reason，并在代理失效时失败运行与排队任务。
- Task 6：健康与额度监控合并代理子检查，后台显示脱敏诊断。
- Phase 4：Windows EXE、Dockerfile、Compose、后台设置 UI 和部署实机门槛纳入代理交付。

### 19.1 凭据安装绑定加固

最终审查否决了仅把随机安装 ID 存在 SQLite 的方案：复制数据库会复制 ID，从而让另一个 data-dir 读取、替换或清除原部署的原生 keyring secret。也不采用“同一 OS 身份只能使用一个 data-dir”的全局锁，因为它会阻止本来安全的独立部署。

采用以下绑定：

- SQLite 继续只保存固定公共引用 `managed-proxy-upstream`，不保存密码。
- 非秘密安装绑定同时包含随机 UUID 与规范化 data-dir 身份的 SHA-256；实际 keyring item 使用两者的完整值命名。
- data-dir 身份必须基于解析 junction/symlink、大小写和点段后的规范绝对路径；相同目录的别名得到相同身份。
- 数据库被复制或移动到另一个规范目录时，必须生成新安装绑定并保持代理 suspended，直到用户重新输入密码；不得读取、删除或自动认领原目录的 secret。
- 旧版共享 item 的归属无法被可靠证明，因此禁止自动 adoption。升级后需要重新输入一次上游密码，旧 item 保持不可访问，避免 stale 数据库抢占。
- secret 读取路径不得在持有 SQLite writer 时再次启动写事务。安装绑定在进入配置 writer/网络探测前完成。
- Alembic downgrade 保留该非秘密安装绑定行；旧版本忽略未知设置，重新升级复用原绑定，不得把已有原生 secret 变成孤儿。

### 19.2 Durable authority 闭环

Task 12 的五轮修复证明，仅在任务入队、ACP session 分配或 lease 创建时检查一次 generation 仍不足以阻止已撤销状态产生新的网络副作用。最终 authority 必须覆盖真实副作用边界，而不是只覆盖准备阶段。

- durable authority snapshot 由完整安装绑定、全部非秘密配置字段及其 generation、完整 transition（或明确不存在）、route owner 和内存服务 generation 共同组成；任一部分变化都撤销旧 snapshot。
- ACP prompt 在等待 SDK sender lock、执行最终 admission 和写出首个 prompt frame 的整个区间内必须持有同一个 SQLite writer authority。检查完成后再释放 writer、随后写帧不符合要求。被 supersede 的 prompt 必须在产生 wire side effect 前以固定代理错误终止。
- ACP 等待 sender lock 的期限为一秒，短于 SQLite 默认五秒的 busy timeout。未发送的 prompt 到期后释放 writer 并结束本次请求。已写出的 prompt 在等待 drain 和模型响应时不再持有 writer。
- 已取得的 `AgyExecutionLease` 每次创建子进程都必须重新取得其原 snapshot 的 durable authority，并一直持有到子进程启动且 terminate/reap 回调注册完成。仅检查 lease 的内存 revoked 标志不符合要求。
- 受管 CLI worker 的注册与实际 OS 进程创建分别取得同一 snapshot 的 authority。ACP 服务、登录和一次性 CLI 命令在注册 native 清理后释放 writer。ACP 工作区内由代理工具创建的普通终端进程仍使用独立的终端策略。
- scheduler 的入队、持久化、ACP 分配检查仍作为早期拒绝，但不能替代 wire-send authority；复用已有 ACP 服务同样经过最终 authority。
- disable 的 candidate 与 base config/generation 必须在同一个 SQLite writer 中生成并 stage。若 direct settings writer 已提交更新，disable 必须基于新值构造 candidate；若更新发生在预期 generation 之后，旧操作失败并保留新值，不能把旧字段写回。
- enable/disable/restore 的 success audit、最终 durable authority 校验和内存 admission 发布必须属于同一个 writer checkpoint。同一 superseded 操作不得先记录 success、随后返回 failure；失败审计仍保留固定错误码与既有 fail-closed 语义。
- helper 退出早于最终 commit checkpoint 时回滚 success audit。在 commit checkpoint 取得发布权后，事务成功提交才发布 ready，之后观察到的 helper 退出由独立的 fail-closed 转换处理。
- 旧版本遗留且缺少新 baseline/checkpoint 的 transition 不能自动补权，必须 fail closed 并由显式的新操作 restage。

测试必须用独立 SQLite writer 和可控 sender/child-launch barrier 复现：sender lock 等待期间 generation 变化、复用 ACP session、旧 lease 新建 child、disable read/stage 之间 direct update，以及 success audit 前 supersede。测试要断言没有 prompt frame、没有新 child、没有配置回滚、没有虚假 success audit，并保留现有队列失败、进程回收和秘密不落盘保证。

## 20. 验收标准

1. 默认关闭时不启动 helper、不要求管理员/TUN 权限、不改变路由。
2. 开启后，Windows 和 Linux Docker 都只有在 TUN 路由、远程 DNS 和 Google HTTPS 验证通过后才允许 `agy` 运行。
3. 安装、登录、ACP、模型和 `/usage` 使用同一受管代理环境。
4. mixed 上游可位于任意可达地址，并支持可选用户名/密码；项目不自动管理本机上游代理进程的远端路由。
5. helper/TUN/路由/DNS/上游失效时，`agy.exe` 的非 TUN 出站规则保持生效，全部已知 `agy` 进程树立即终止，运行和排队任务失败，新任务 suspended，不自动重放；无关 Windows 应用不被全机断网。
6. Docker/Proxy 进程重启后自动恢复已启用代理；Windows OS 重启后由用户登录并启动 EXE，再自动恢复。验证失败保持 suspended。
7. Windows 明确确认全机路由影响；Linux TUN 仅影响 Proxy 容器。
8. 代理密码不出现在 SQLite 明文字段、日志、异常、API、命令行或支持包。
9. Linux Docker 与 Windows VM 的实机断网/恢复/重启证据均通过后，才能宣称受管代理功能可用于生产。
10. 配置或 credential generation 被替换后，旧 ACP session、旧 lease 和旧 transition 均不能再写出 prompt、启动子进程、覆盖新配置或写入 success audit。
