# AntigravityProxy

AntigravityProxy 是一个使用 Python 开发的代理服务，计划通过 ACP 调用
Antigravity CLI，并将其封装为可供外部系统调用的 Agent API。

> 项目目前处于早期开发阶段，接口设计和使用方式可能随实现推进而调整。

## 项目目标

- 通过 ACP 驱动 Antigravity CLI。
- 将 CLI 能力封装为稳定、易集成的 Agent API。
- 支持请求转发、执行状态管理和结果返回。
- 为后续的流式响应、会话管理、认证和可观测性预留扩展空间。

## 预期调用流程

```text
外部调用方
    │
    ▼
AntigravityProxy Agent API
    │
    ▼
ACP
    │
    ▼
Antigravity CLI
```

## 技术栈

- Python
- ACP
- Antigravity CLI

具体的 Python 版本、Web 框架和依赖管理方案将在首个可运行版本中确定。

## 初步路线图

- [ ] 定义 Agent API 请求和响应模型
- [ ] 接入 ACP 与 Antigravity CLI
- [ ] 实现基础代理服务
- [ ] 支持流式输出与任务状态查询
- [ ] 增加配置、日志、错误处理和认证
- [ ] 补充测试、部署说明和 API 文档

## 开发状态

当前仓库已完成项目初始化，功能代码尚未开始实现。

## License

本项目采用 [MIT License](LICENSE)。
