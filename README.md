# AntigravityProxy

第一阶段提供基于 FastAPI 和 SQLite 的管理 API。管理员可以管理工作区、API 密钥、密钥与工作区的绑定、模型别名和系统设置。创建模型别名时，目标模型必须在应用注入的模型目录中。默认目录为空。

> [!WARNING]
> **账号封禁风险：即使通过 ACP 调用 Antigravity，也无法保证账号的Antigravity使用权限不被暂停。**
> Google 目前并未公开可量化的判定标准；请求如果被认为是在将 AGY
> 模型能力抽离出来，作为其他 Agent 的底层模型，可能违反Google使用条款。请自行评估并承担相关风险，
> 尽量使用家庭小号，避免使用重要的主账号。

## 本地开发

Windows 单文件 EXE 的构建、运行和服务注册步骤见 [Windows 部署说明](docs/deployment/windows.md)。

在仓库根目录使用 Python 3.12 和 uv。以下命令安装开发依赖，并将 SQLite 数据库迁移到当前版本。

```sh
uv sync
uv run alembic upgrade head
```

默认数据目录为当前目录下的 `data`。如需更换位置，请在运行迁移、服务和重置命令前设置 `ANTIGRAVITY_PROXY_DATA_DIR`。PowerShell 示例为 `$env:ANTIGRAVITY_PROXY_DATA_DIR = 'C:\antigravity-data'`，Linux shell 示例为 `export ANTIGRAVITY_PROXY_DATA_DIR="$HOME/antigravity-data"`。

启动服务时也会自动运行迁移。以下命令在本机回环地址启动单个服务进程。

```sh
uv run uvicorn antigravity_proxy.main:create_app --factory --host 127.0.0.1 --port 8000 --no-proxy-headers --ws-max-size 8192
```

本机可访问 `http://127.0.0.1:8000/health/live` 检查存活状态，正常响应为 `{"status":"ok"}`。管理会话使用 Secure Cookie，开发时通过受信任的反向代理终止 HTTPS，再将请求转发到上述监听地址。`--no-proxy-headers` 保留直接连接方的地址，供应用判断代理身份。受信任的边缘代理必须剥离或覆盖客户端传入的 `Forwarded` 和所有 `X-Forwarded-*` 请求头，只向应用转发代理自己确认的客户端地址和协议。需要使用转发的客户端地址时，在管理设置 `trusted_proxies` 中配置受信任代理的 CIDR。修改 CIDR 后需重启服务才能生效。

## 远程 CLI 登录

已登录的管理员客户端可通过同源的 `wss://<主机>/admin/api/agy/login` 建立连接。边缘代理应保留公开的 Host，并按上文配置受信任代理和 HTTPS 来源协议。连接携带现有管理员 Cookie，URL 不带查询参数。接受连接后的 5 秒内发送 JSON 文本帧 `{"type":"csrf","token":"<会话的 csrf_token>"}`。服务端返回 `{"type":"url","value":"<授权链接>"}` 和 `{"type":"prompt","value":"authorization_code"}`，只在收到提示后发送一次 `{"type":"code","code":"<一次性授权码>"}`。取消时发送 `{"type":"cancel"}` 或关闭连接。

服务端以 `status` 事件返回最终状态。`completed` 表示 CLI 退出码为 0，`busy` 表示已有登录进程。其余状态为 `unavailable`、`cancelled`、`timed_out`、`output_limit` 或 `failed`。容器重启后的认证配额验证步骤见 [密钥环验证说明](deploy/keyring-spike/README.md)。

## 管理员初始化和恢复

1. 首次启动在本地终端输出一次性设置令牌。通过 HTTPS 向 `POST /admin/api/setup/totp` 提交 `token`，将返回的配置信息导入 Google Authenticator 或兼容的 TOTP 应用。
2. 向 `POST /admin/api/setup/complete` 提交 `token`、`username`、`password` 和 `totp_code`，妥善保存返回的一次性恢复码。
3. 向 `POST /admin/api/auth/login` 提交用户名和密码。使用返回的 `pending_id` 和新的动态码 `code` 完成 `POST /admin/api/auth/totp`，或使用一次性恢复码完成 `POST /admin/api/auth/recovery`。客户端应保存会话 Cookie，并在后续管理写请求中将返回的 `csrf_token` 作为 `X-CSRF-Token` 请求头发送。

API 密钥的创建响应只返回一次完整密钥。后续可通过管理 API 查看密钥名称、前缀和状态。

在服务所在机器上运行以下命令可撤销已有管理员会话，并在终端生成新的设置令牌。将 `./data` 换成该实例现有的数据目录，然后重新完成初始化步骤。

```sh
uv run antigravity-proxy admin-reset --data-dir ./data
```

## 开发检查

```sh
uv run ruff check .
uv run mypy src
uv run pytest -v
```

## License

本项目采用 [MIT License](LICENSE)。
