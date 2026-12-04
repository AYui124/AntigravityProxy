# AntigravityProxy 设计文档

日期：2026-12-04

状态：已批准

批准日期：2026-12-04

目标版本：首个可运行版本

## 1. 背景与意图

AntigravityProxy 是一个面向单个可信管理员、可从远程网络访问的 Agent 代理服务。它通过 Agent Client Protocol（ACP）驱动服务器上已安装并登录的 Google Antigravity CLI（`agy`），再向外提供 OpenAI Responses、OpenAI Chat Completions 和 Anthropic Messages 兼容接口。

系统不仅代理普通聊天，还要承载 Antigravity 的 Skill、联网搜索、文件读写和命令执行等长时间 Agent 任务。外部调用方应能继续使用熟悉的 OpenAI/Anthropic SDK；管理员则通过内置后台管理 API Key、模型别名、工作目录、请求记录、Token 用量、`agy` 安装与登录、账号健康和额度。

该项目不读取、不保存、不刷新 Google OAuth token。认证始终由 `agy` 自己完成和持有；Proxy 只负责启动官方登录流程、转发终端交互并观察结果。

## 2. 用户与使用场景

### 2.1 用户

- 唯一管理员：项目所有者本人，通过远程管理后台操作系统。
- API 调用方：管理员自己的多个客户端、项目或自动化，以不同 API Key 区分和统计。
- 上游账号：一个由 `agy` CLI 登录的 Antigravity 账号。

### 2.2 典型流程

1. 管理员首次启动服务，用控制台或 Docker 日志中生成的一次性初始化令牌创建管理员账户并绑定 Google Authenticator。
2. 管理员在后台检测或安装 `agy`，启动 `agy acp --login` 的远程终端登录流程，并在自己的浏览器完成 Google 登录后把一次性授权码交回 CLI。
3. 管理员配置允许的工作目录、模型别名和 API Key。
4. 客户端通过任一兼容协议发起聊天或 Agent 任务，可选择流式返回。
5. Proxy 校验 API Key、模型映射和工作目录，进入最多三并发的公平队列，再通过 ACP 执行任务。
6. 后台展示完整请求、回复、工具事件、Token 用量、队列状态、账号健康与 5 小时/周额度。

## 3. 目标

- 提供稳定的 OpenAI Responses、Chat Completions 和 Anthropic Messages 兼容入口。
- 支持 SSE 流式输出、普通同步输出和 Responses 后台任务。
- 支持 Responses 的 `previous_response_id` 链式与分支续聊。
- 支持文本、图片和文件输入，以及 OpenAI 兼容 Files API。
- 支持多个下游 API Key，并按 Key 记录完整内容和 Token 用量。
- 将文件与命令操作限制在管理员配置的工作目录内，作为单个可信用户的防误操作护栏，同时允许出站互联网访问。
- 在一个实例中最多并行运行三个 Agent 任务，并对超限请求公平排队。
- 管理 `agy` 的发现、安装、更新、登录、版本、模型、健康和额度探测。
- 提供美观、响应式、亮暗主题一致的管理后台。
- 支持 Windows 单 EXE 和 Linux Docker 部署。

## 4. 非目标

- 不支持多个 Antigravity 上游账号、账号池或账号轮换。
- 不支持多个 Proxy 副本、分布式任务队列或高可用部署。
- 不实现或保存 Google OAuth、refresh token 或 Google 登录 callback。
- 不支持客户端传入的 OpenAI/Anthropic 自定义 `tools`、`functions` 或 `tool_choice`。
- 不实现 OpenAI Conversations API；Chat Completions 和 Anthropic Messages 保持原有的客户端历史语义。
- 不提供每 API Key 请求数、Token 或金额配额，也不估算费用。
- 不在应用内终止 TLS；HTTPS 由反向代理负责。
- 不提供多租户隔离。API Key 代表同一管理员的不同客户端，而不是互不信任的租户。
- 不承诺 Windows 单 EXE 等同于虚拟机或容器级安全边界。
- 不试图分析或拦截任意恶意 Shell 命令的所有间接副作用；需要敌对代码隔离时应改用独立容器或虚拟机，不属于首版目标。

## 5. 反目标

以下结果即使功能可用也视为失败：

- Proxy 需要读取或持久化 OAuth token 才能运行。
- 为兼容协议而分别维护三套 Agent 执行逻辑。
- 把 Antigravity 内部工具事件伪装为需要客户端执行的 function/tool call，导致工具重复执行。
- 依靠提示词约束工作目录，而没有真实路径校验和运行时限制。
- 管理后台靠大量手写 CSS 拼布局，导致亮暗主题不一致或移动端错位。
- Docker 重建后丢失 `agy` 安装、登录状态、数据库或附件。
- API Key、管理员密码、TOTP secret、恢复码或登录授权码出现在普通日志中。

## 6. 关键约束

- 语言：Python。
- 上游执行：`agy acp`，ACP v1 JSON-RPC over stdio。
- 单实例、单上游账号、默认全局三并发。
- 本地持久化，不能要求 Redis、PostgreSQL 或外部消息队列。
- Windows 交付单个 Proxy EXE；`agy` 是外部可安装依赖。
- Docker 镜像不预装 `agy`；管理员可从后台运行官方安装流程。
- 完整请求内容和 Response 状态保留 30 天；聚合统计长期保留。
- 文件系统操作只允许管理员指定目录；互联网出站访问允许。
- 仅在可信反向代理之后远程使用。

## 7. 方案比较与选择

### 7.1 方案 A：FastAPI + React + Mantine + SQLite（已选择）

后端使用 FastAPI 提供兼容 API、管理 API、SSE/WebSocket 和静态前端；React + Mantine 构建管理后台；SQLite 保存配置、请求和会话。

优点：

- Mantine 自带 AppShell、Grid、表单、弹窗、通知、主题和响应式能力，手写 CSS 少。
- FastAPI 适合异步子进程、SSE、WebSocket 和 OpenAPI 管理接口。
- SQLite 适合单实例，Windows 和 Docker 部署简单。
- 前端静态资源可嵌入 Windows 单 EXE。

代价：

- 需要独立的前端构建步骤。
- 单文件 EXE 的构建和动态资源定位需要专门验证。

### 7.2 方案 B：FastAPI + Jinja/HTMX + Tailwind/DaisyUI

优点是运行时和打包更简单；缺点是高交互数据表格、流式任务、主题状态和复杂筛选更难维护，前后端耦合较重。

### 7.3 方案 C：FastAPI + React + Tailwind + shadcn/ui

优点是视觉定制自由度最高；缺点是需要自行组合更多布局和响应式类，容易重新引入间距、对齐和移动端维护成本。

### 7.4 选择理由

项目是管理控制台而非营销站点，核心是密集数据、状态、表格、表单和响应式操作。Mantine 在美观、一致性、移动端和低手写 CSS 之间最均衡，因此选择方案 A。

## 8. 总体架构

```text
OpenAI / Anthropic 客户端
          │ HTTPS（反向代理终止）
          ▼
┌──────────────────────────────────────────┐
│ AntigravityProxy / FastAPI               │
│                                          │
│  协议适配层 ─► 统一请求/事件模型          │
│       │              │                   │
│       │              ▼                   │
│       │        公平队列 / 三并发调度器     │
│       │              │                   │
│       │              ▼                   │
│       │        ACP 进程与会话管理器        │
│       │              │ stdio JSON-RPC     │
│       │              ▼                   │
│       │         agy acp / Agent          │
│       │                                  │
│  管理 API ─ React + Mantine 后台          │
│       │                                  │
│  SQLite / 附件目录 / 聚合任务             │
└──────────────────────────────────────────┘
          │
          ├── 指定工作目录
          └── 出站互联网
```

三个协议适配器只负责验证、字段转换、事件映射和错误格式；所有请求进入同一内部任务模型、调度器和 ACP 执行层。

## 9. 公开 API

### 9.1 认证

- OpenAI 风格接口接受 `Authorization: Bearer <key>`。
- Anthropic Messages 同时接受标准 `x-api-key`；可兼容 Bearer 以方便通用客户端。
- API Key 只在创建时完整显示，数据库仅保存带盐哈希、可识别前缀、名称和状态。
- 禁用或删除的 Key 立即失效。

### 9.2 OpenAI Responses

首版提供：

- `POST /v1/responses`
- `GET /v1/responses/{response_id}`
- `DELETE /v1/responses/{response_id}`
- `POST /v1/responses/{response_id}/cancel`

支持：

- 普通与 SSE 流式响应。
- `background: true` 后台执行、轮询与取消。
- `previous_response_id` 链式续聊与分支。
- `store` 默认 `true`；可检索 Response 保存 30 天。
- `store: false` 时不提供后续 API 检索或 `previous_response_id` 续聊，但管理员审计记录仍按本地 30 天策略保存。
- 历史链中所有输入 Token 计入新一轮用量。
- 初始输入中的 developer 消息属于历史；顶层 `instructions` 只作用于当前请求。
- 不实现 Conversations API；`previous_response_id` 与 conversation 不混用。

Response ID 由 Proxy 生成并映射到 `agy`/ACP 会话。引用前校验所属 API Key，禁止跨 Key 读取或续聊。

### 9.3 Chat Completions

- `POST /v1/chat/completions`
- 普通和 SSE 流式响应。
- 客户端每次携带完整消息历史；Proxy 不增加非标准服务端会话。
- 内部 Agent 工具调用不会作为 `tool_calls` 返回给客户端。

### 9.4 Anthropic Messages

- `POST /v1/messages`
- 支持普通和 Anthropic 标准事件流。
- 保持 Messages 的客户端历史语义，不增加服务端会话 ID。
- 内部 Agent 工具调用不会作为 `tool_use` 返回给客户端。

### 9.5 Models

- `GET /v1/models` 返回后台启用的外部模型别名。
- 别名映射到 `agy models` 返回的实际模型，可附带默认 effort。
- 请求记录同时保存外部别名、实际模型和实际 effort。
- 实际模型消失时映射标记为异常并拒绝新请求。

### 9.6 Files

提供 OpenAI 兼容的：

- `POST /v1/files`
- `GET /v1/files`
- `GET /v1/files/{file_id}`
- `DELETE /v1/files/{file_id}`

文件严格归属于创建它的 API Key。支持 Responses `input_file`、`input_image`，Chat 图片内容块，以及 Anthropic image/document 内容块。支持 Base64、HTTPS URL 和已上传 `file_id`。

远程 URL 下载必须：

- 仅允许 HTTP/HTTPS。
- 阻止环回、RFC1918、链路本地、保留地址和云元数据地址。
- 每次重定向重新做 DNS/IP 校验，防止 DNS rebinding。
- 使用大小、时间和重定向次数限制。

首版默认值由实现者确定并可配置；建议单文件 50 MiB、单请求附件总量 200 MiB。

### 9.7 不支持的参数

请求携带客户端 `tools`、`functions` 或非空 `tool_choice` 时返回协议对应的 `unsupported_parameter`，不静默忽略，也不传给 `agy`。

其他无法映射的参数应按协议返回明确错误；兼容性文档列出支持矩阵，不宣称完整覆盖所有供应商扩展。

### 9.8 SDK 兼容基线

首版兼容目标不是复刻供应商的全部模型能力，而是确保以下官方 SDK 可直接完成项目支持范围内的调用：

- OpenAI Python SDK：Responses、Chat Completions、Models 和 Files。
- OpenAI Node SDK：Responses、Chat Completions、Models 和 Files。
- Anthropic Python/TypeScript SDK：Messages。

每次发布固定并记录用于兼容测试的 SDK 版本；升级 SDK 前运行契约测试。首版字段策略如下：

- 支持基础文本、多模态内容块、system/developer/instructions、model、stream、background、store、`previous_response_id`、metadata 和对应协议所需的最大输出 Token 字段。
- OpenAI `reasoning.effort` 可覆盖模型别名的默认 effort；Anthropic extended thinking 首版不支持。
- 最大输出 Token 在 Proxy 适配层执行；达到限制时取消当前 ACP turn，并映射为协议对应的长度结束原因。若 `agy` 不能提供足够细的增量用量，则使用保守的本地 Token 估算，并在兼容文档中注明误差边界。
- 采样参数、停止序列、logprobs、seed、prediction、service tier、prompt caching 控制、structured output/JSON schema，以及未列出的供应商专用能力，首版返回明确的 `unsupported_parameter`，不静默忽略。
- `metadata` 仅由 Proxy 保存和返回，不传给 `agy`。

契约测试至少覆盖各 SDK 的同步文本、流式文本、图片/文件、认证失败、模型错误、取消、额度不足和不支持参数；OpenAI SDK 另覆盖 Responses 续聊、background、Files，Anthropic SDK 另覆盖标准 Messages 事件流。

## 10. 内部统一模型与事件流

### 10.1 统一请求

内部请求至少包含：

- 协议、API Key、请求 ID。
- 外部模型别名、实际 `agy` 模型、effort。
- 当前轮 instructions/system/developer 内容。
- 标准化消息与多模态内容块。
- Response 父链或完整客户端历史。
- 选定工作目录。
- stream/background/store 标志。
- 客户端断线与取消信号。

### 10.2 统一事件

ACP 事件先转换为内部事件：任务开始、增量文本、内部工具开始/进度/结果、用量、等待、错误、取消和完成。协议适配器再将可公开事件映射成：

- Responses SSE 事件序列。
- Chat Completions chunk 和 `[DONE]`。
- Anthropic message/content block 事件序列。

内部工具事件完整写入审计记录和后台实时详情，但不向客户端输出为待执行工具调用。无法无损映射的内部进度不进入标准协议流。

### 10.3 ACP 权限与澄清

- 对已授权工作目录内、符合 `agy` 沙箱规则的权限请求自动批准。
- 对目录外文件操作和其他不符合预设规则的权限请求自动拒绝，不在标准 API 请求中等待管理员临时审批。
- Agent 发起澄清或 elicitation 时，将问题转换为一次正常的 assistant 文本回复并结束当前轮次。
- Responses 客户端通过 `previous_response_id` 回复；Chat Completions 和 Anthropic Messages 客户端按各自原有方式携带历史和回答。
- 首版不在管理后台增加“暂停任务等待人工回复”的非标准状态。

### 10.4 错误映射

统一错误分类至少包括：认证、无效参数、模型不可用、文件不可用、工作目录拒绝、排队超时、额度不足、上游认证失效、上游错误、客户端取消和内部错误。每个适配器输出对应协议的 HTTP 状态、错误类型和关联请求 ID。

## 11. ACP 与 `agy` 生命周期

### 11.1 发现与安装

后台按以下顺序查找：管理员显式配置路径、Proxy 管理安装目录、`PATH`、平台默认目录。发现后执行：

- `agy --version`
- `agy acp --help`
- `agy models`（优先机器可读格式）

所有运行时调用使用解析后的绝对路径，不依赖 Web 服务启动时的 shell `PATH`。

安装操作只允许已完成密码 + TOTP 的管理员执行，并在最终执行前明确确认。使用 Google 官方安装脚本：Windows PowerShell 安装器或 Linux 安装器。安装日志实时展示但必须清理敏感内容。更新使用 `agy update`。

Docker 中 `agy` 安装到持久卷内固定目录；容器重建后继续使用。Docker 镜像本身不包含 `agy`。

### 11.2 登录

- 后台启动 `agy acp --login` 的远程终端流程。
- 通过仅管理员可访问的 WebSocket 展示授权 URL 和提示。
- 管理员在本地浏览器完成 Google 登录，Google 页面显示一次性授权码。
- 管理员把授权码提交给后台，后台仅将其写入正在运行的 CLI stdin。
- Proxy 不解析、不读取、不存储 OAuth token，也不实现 callback。
- 登录授权码不得进入普通日志，流程结束后从内存清除。

### 11.3 ACP 运行

Proxy 管理一个 `agy acp --process-per-session` 服务进程，通过 stdio JSON-RPC 创建和恢复会话。每个任务使用校验后的工作目录；并发会话由 ACP 的独立 worker 进程隔离。ACP 进程异常退出时：

- 标记在途任务失败并映射上游错误。
- 使用有上限的退避重启。
- 不自动重放可能有副作用的任务。
- 后台显示最近退出原因和日志位置。

### 11.4 健康与额度

以独立只读命令探测账号：

```text
agy -p /usage --output-format json
```

保存原始 JSON 和解析字段，以兼容 CLI 版本变化。展示 5 小时额度、周额度、剩余量、重置时间、最近成功探测和连续失败次数。

采用定时缓存和后台手动刷新，不在每个代理请求前执行。建议默认每 15 分钟探测一次；异常或接近重置时可缩短周期。

额度不足时：

- 不启动新任务，新请求返回协议兼容的 `429 insufficient_quota`。
- 所有未启动排队任务立即失败，不保留到重置后。
- 已运行任务继续。
- 探测恢复后自动解除停用，只接受新请求，不重放旧任务。

### 11.5 Docker Secret Service 风险

官方 `agy` 在 Linux 使用 Secret Service/D-Bus 保存认证资料。Docker 交付必须包含可用的 D-Bus session 和 Secret Service/keyring daemon，并把 keyring 数据持久化；否则登录可能成功但重启后无法读取凭据。

第二阶段必须完成 Secret Service/keyring 部署验证。这是第二阶段的阻断条件，验证通过并记录实测命令和结果后，才能宣称 Docker 部署就绪。验证项目如下。

- 容器内 `agy acp --login` 可完成远程授权码登录。
- 重启容器后 `agy` 能从持久化 keyring 静默登录。
- keyring 解锁材料通过 Docker secret 或部署环境提供，不写入镜像、仓库或普通日志。

若官方 CLI 在目标版本不支持该模式，Docker 部署应明确失败并给出诊断，不能退回由 Proxy 保存 OAuth token。

## 12. 工作目录与执行边界

- 管理员创建工作目录记录，保存规范化真实绝对路径、显示名和状态。
- API Key 绑定允许目录，并指定一个默认目录。
- 若 Key 绑定多个目录，客户端可通过 Proxy 扩展头 `X-Antigravity-Workspace` 选择已授权目录；不提供时使用默认目录。
- 每次请求对路径执行 realpath/规范化、Windows 大小写和盘符处理、符号链接解析以及根目录包含关系校验。
- 上传附件写入该 Key 的隔离附件目录，不可通过文件名逃逸。
- ACP 使用 `--sandbox`，对权限请求执行 allow/deny；Proxy 可识别的文件读取、写入、删除和命令工作目录只允许指定根目录。
- 不默认使用 `--dangerously-skip-permissions`。
- Docker 只 bind mount 管理员声明的工作目录；根文件系统尽量只读，数据与 keyring 使用独立可写卷。
- 允许 Agent 出站访问互联网，不为 Agent 自动开放额外入站端口。

由于服务面向单一可信管理员，该边界是强防误操作护栏，用于减少路径错误和提示注入扩散，不是针对恶意任意 Shell 的安全沙箱，也不宣称能承载恶意租户。在 Windows 上，Shell 命令的完整 OS 级副作用隔离以 `agy` 官方沙箱能力为上限，部署文档必须明确这一点。

## 13. 调度、取消与恢复

### 13.1 并发与队列

- 默认全局并发上限：3，可由管理员配置。
- API Key 不配置独立并发、请求数或 Token 配额；所有 Key 共享全局并发，并通过按 Key 公平调度避免单个 Key 独占队列。
- 超限请求进入按 API Key 公平的 FIFO 队列。
- 默认排队超时：10 分钟，可配置。
- 排队超时返回协议兼容错误。
- 客户端在任务启动前断开时立即移除排队项。

### 13.2 已运行任务断线

- 普通 Responses、Chat Completions 和 Messages：客户端断开后取消任务。
- Responses `background: true`：客户端断开后继续，可查询和取消。
- 取消原因和已产生 Token 仍写入记录。

### 13.3 进程重启

- 队列保存在内存；Proxy 重启时排队任务标记失败。
- 在途任务不自动恢复或重放，标记为 `interrupted`。
- 已完成的 Responses 会话和审计记录保存在 SQLite，重启后仍可查询或用 `previous_response_id` 续聊。

## 14. 数据与保留策略

### 14.1 SQLite

使用 SQLite WAL 模式和迁移系统。单实例内统一写入，避免多个进程直接共享连接。建议实体：

- 管理员、TOTP、恢复码、管理会话。
- API Key、工作目录、Key-目录绑定。
- 模型别名。
- 请求、任务、Response、Response 链、标准化内容项。
- 工具事件、附件、用量。
- `agy` 安装状态、健康快照和额度快照。
- 日/小时/API Key/协议/模型聚合表。

### 14.2 30 天数据

以下数据默认保留 30 天：

- 完整请求参数和消息正文。
- 完整回复、流式事件汇总和错误。
- 内部工具调用、参数、结果和文件操作记录。
- Response 状态、父链和可恢复会话映射。
- 上传附件与远程下载文件。

到期任务按引用关系安全清理；后台允许手动删除单条记录或清空历史。

### 14.3 长期数据

按 API Key、协议、模型、日期和状态聚合的请求量、成功率、延迟及 Token 明细长期保留，不保存金额估算。

### 14.4 Token 字段

保存 `agy` 返回的：

- `input_tokens`
- `output_tokens`
- `thinking_tokens`
- `cache_read_tokens`
- `total_tokens`

协议响应尽量映射到对应 usage 字段，同时在后台保留原始明细和原始上游 JSON。

## 15. 管理后台

### 15.1 技术与视觉

- React + Mantine。
- Mantine AppShell、Grid/Flex/Stack、表单和断点系统负责布局，不用大段页面级手写 CSS。
- Tabler Icons；图表优先 Mantine Charts。
- 同一信息架构提供亮色、暗色和跟随系统三种主题模式。
- 桌面端采用侧栏，窄屏折叠为抽屉；表格在移动端改为卡片或可控横向滚动。
- 中文优先，技术字段和错误码保留英文原值。

### 15.2 页面

- 总览：请求量、成功率、Token、延迟、运行/排队任务、账号额度和近期异常。
- 请求记录：筛选、详情、完整输入输出、工具时间线、用量和关联 Response 链。
- API Key：创建、一次性展示、命名、禁用、删除、绑定目录和查看统计。
- 模型映射：刷新 `agy models`，配置外部别名、实际模型、effort 和启用状态。
- 工作目录：新增、校验、启停和 Key 绑定。
- 文件：列表、大小、类型、归属 Key、引用请求、删除和占用统计。
- 任务：运行中与排队任务，管理员可取消。
- `agy` 管理：检测、安装、更新、版本、ACP 能力、登录、模型、健康和额度。
- 系统设置：并发、排队超时、探测频率、数据清理、可信代理和日志级别。

## 16. 管理认证与安全

### 16.1 首次初始化

- 首次启动生成高熵一次性初始化令牌，仅输出到本机控制台或 Docker 日志。
- 初始化页面必须提交该令牌，才能设置管理员用户名、密码和 TOTP。
- 完成后令牌立即失效，实例不再开放注册。
- 管理员重置只能通过服务器侧显式命令生成新的短期令牌。

### 16.2 登录

- 单管理员账户。
- 密码使用 Argon2id 等现代密码哈希。
- Google Authenticator 兼容 TOTP，启用时必须输入一次验证码确认。
- 生成一次性恢复码；数据库仅保存恢复码哈希。
- 登录限速、失败锁定、会话轮换和安全审计。
- 管理会话使用服务端 session；Cookie 设置 `Secure`、`HttpOnly`、`SameSite=Strict`。
- 所有状态变更接口启用 CSRF 防护。

### 16.3 反向代理

- 应用只提供 HTTP，由 Nginx、Caddy、Cloudflare Tunnel 等终止 HTTPS。
- 只有来自显式可信代理地址的请求才接受 `Forwarded`/`X-Forwarded-*`。
- 部署文档提供 Nginx/Caddy 配置示例，但不把反向代理打进主镜像。

### 16.4 日志与敏感数据

- 普通应用日志使用结构化 JSON 和请求关联 ID。
- 管理员密码、TOTP secret、恢复码、API Key 原文、登录授权码、Cookie 和任何 CLI 凭据必须清理。
- 完整提示词、回复和工具内容保存在受管理认证保护的审计数据库，不重复写入普通日志。

## 17. 部署

### 17.1 Windows 单 EXE

- 使用适合 Python/FastAPI 的单文件打包工具生成一个 Proxy EXE，并嵌入前端构建产物和迁移资源。
- 运行数据、数据库、附件和配置保存在 EXE 外部的明确数据目录。
- 可检测系统 `agy`，也可由后台运行官方 PowerShell 安装器安装到当前服务用户目录。
- 服务用户必须与完成 `agy` 登录的 Windows 用户一致，才能访问 Windows Credential Manager。
- 提供控制台运行和注册为 Windows 服务的说明。

### 17.2 Linux Docker

- 多阶段构建：前端构建阶段 + Python 运行阶段。
- 镜像包含 Proxy 及其依赖，但不包含 `agy`。
- `compose.yml` 提供：应用数据卷、`agy` 安装目录卷、CLI HOME/keyring 卷、管理员声明的工作目录 bind mount、健康检查和 HTTP 端口。
- 使用非 root 用户运行；需要的安装目录由该用户拥有。
- 支持后台执行官方安装器并把 `agy` 安装到持久卷。
- entrypoint 启动 D-Bus session 和 Secret Service/keyring daemon，再启动 Proxy；具体方案必须通过部署 spike 证明可重启持久化。
- 反向代理在 compose 外部或由部署者自行添加。

## 18. 可观测性与运维

- `/health/live` 只表示 Proxy 进程存活。
- `/health/ready` 检查数据库迁移、调度器和 `agy`/ACP 可用性；额度不足不等于进程不健康，但会在详情中报告 suspended。
- 后台显示 ACP 进程、CLI 版本、最近额度探测、连续失败、队列长度和数据库/附件占用。
- CLI 版本、模型列表和 usage JSON 解析必须允许未知字段，并在解析失败时保留原始输出供诊断。
- 定期清理 30 天数据并验证孤儿附件。

## 19. 关键验收标准

1. 官方 OpenAI/Anthropic SDK 能分别完成一次普通文本请求和一次流式请求。
2. Responses 可通过 `previous_response_id` 连续两轮，并在服务重启后继续；30 天到期后返回不存在。
3. `store: false` 不可被 API 检索或作为续聊父响应。
4. Chat Completions 和 Messages 不引入非标准会话状态。
5. 三个任务可并行执行，第四个进入队列；10 分钟排队超时生效。
6. 普通流式客户端断线会取消任务；background Response 不会。
7. 额度不足会立即拒绝新请求并清空未运行队列，额度恢复后自动解除。
8. 一个 API Key 不能读取另一个 Key 的 Response 或文件。
9. Proxy 管理的文件路径、上传目录和 ACP 权限判定不能被路径遍历、符号链接或 Windows 大小写技巧绕过；任意恶意 Shell 的 OS 级隔离不在验收范围。
10. 客户端 `tools/functions` 被明确拒绝，Antigravity 内部工具仍可执行并出现在后台时间线。
11. Windows EXE 能启动、初始化、服务前端并调用已安装 `agy`。
12. Docker 可从后台安装 `agy`、完成远程登录，并在容器重启后保留 CLI 登录状态。
13. 后台在桌面和手机宽度均无横向布局破坏，可切换亮暗主题。
14. 普通日志中不存在 API Key 原文、TOTP secret、恢复码、登录授权码或 CLI 凭据。
15. 指定版本的 OpenAI Python/Node SDK 和 Anthropic Python/TypeScript SDK 契约测试通过。

## 20. 留给实现者的决定

- 具体 Python 包、ORM、迁移库、测试框架和打包工具版本。
- SQLite 表结构、索引、聚合粒度和清理批次大小。
- ACP Python 客户端采用现有库还是实现所需的最小 JSON-RPC 客户端。
- 统一内容块和事件类型的具体类结构。
- 文件大小、请求体大小、远程下载超时等默认值，只要可配置且符合本文建议范围。
- Mantine 的具体品牌色、字体、圆角、阴影和图表配色。
- Secret Service 容器方案的具体 daemon 与解锁机制，但不得让 Proxy 保存 OAuth token。

## 21. 官方参考

- [Antigravity CLI 安装](https://antigravity.google/docs/getting-started?tab=cli)
- [Antigravity ACP](https://antigravity.google/docs/ide/extensions/acp/)
- [Antigravity Headless mode](https://antigravity.google/docs/cli/headless/)
- [Antigravity CLI reference](https://antigravity.google/docs/cli/reference)
- [Antigravity authentication](https://antigravity.google/docs/install)
- [OpenAI conversation state](https://developers.openai.com/api/docs/guides/conversation-state)
- [OpenAI Responses API reference](https://developers.openai.com/api/reference/python/resources/responses/methods/create)

