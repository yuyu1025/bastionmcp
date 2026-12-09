<img src="assets/icon.svg" width="64" height="64" alt="">

# BastionMCP

面向个人开发者与小型运维团队的 **AI-Native 多机云堡垒机**。单二进制可执行文件，内嵌 MetaCubeXD 风格 Preact PWA 审批台，支持 Docker / systemd 一键部署。

## 核心特性

- **控制面 / 执行面严格隔离**：AI Agent 仅通过 `/mcp`（Streamable HTTP `2025-03-26` + Bearer Token）交互，永远无法接触受管主机 SSH 密钥或原始网络通道。
- **AST 级命令策略引擎**：基于 `tree-sitter-bash` 拆解管道、逻辑链、命令替换与重定向，按木桶原则执行 `suggest` / `auto-edit` / `full-auto` 三态策略，Fail-Closed 防绕过 + `denied_paths` 归一化与 `realpath` 软链接校验。
- **持久化 `tmux` 会话**：复用纯 Rust `russh` 连接池，通过 SSH2 多路复用 + 远端临时脚本 `source` + 原子状态文件，零回显竞态、完整保留 `cd`/环境变量、防 OOM 截断。
- **异步审批 + VAPID Web Push**：高危操作 500ms 内非阻塞挂起工单，通过纯 Rust `web-push-native` + `reqwest (rustls)` 推送手机锁屏通知，支持单次批准或 15 分钟同类子命令免审。
- **全链路审计与脱敏**：SQLite WAL 持久化审批工单与审计流水，响应输出自动脱敏（API Key / Bearer / PEM 私钥）与 UTF-8 安全头尾截断。

## 快速开始

### 1. 构建单二进制
```bash
cd web-ui && pnpm install && pnpm build && cd ..
cargo build --release
```

### 2. 生成配置与密钥
```bash
mkdir -p config data
cp config/bastion.example.toml config/bastion.toml
cp config/hosts.example.toml config/hosts.toml
cp config/policies.example.toml config/policies.toml

# 生成 Web 审批台管理员密码 Argon2id 哈希
./target/release/bastion-mcp hash-password

# 生成 VAPID Web Push 公私钥对
./target/release/bastion-mcp gen-vapid
```

将输出的 `web_admin_password_hash` 与 `[web_push]` 密钥填入 `config/bastion.toml`，并在 `config/hosts.toml` 填好目标主机 SSH 信息与 Host Key 指纹（可通过 `ssh-keyscan <host> | ssh-keygen -lf -` 获取）。

### 3. 启动服务
```bash
./target/release/bastion-mcp serve --config-dir ./config
```

- Web 审批台：`http://127.0.0.1:8787/`
- MCP 端点：`http://127.0.0.1:8787/mcp`（需携带 `Authorization: Bearer <mcp_bearer_token>`）
- 配套 Agent Skill：[skills/bastion-ops/SKILL.md](skills/bastion-ops/SKILL.md)

### 4. Docker / systemd 部署
- Docker：`docker build -t bastion-mcp . && docker run -d -p 8787:8787 -v ./config:/etc/bastion:ro -v ./data:/var/lib/bastion/data bastion-mcp`
- systemd：参考 [deploy/bastion-mcp.service](deploy/bastion-mcp.service)
