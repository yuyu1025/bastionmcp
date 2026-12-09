<p align="center">
  <img src="assets/icon.svg" width="72" height="72" alt="BastionMCP Logo">
</p>

<h1 align="center">BastionMCP</h1>

<p align="center">
  <strong>AI-Native 多机云堡垒机</strong> · 单二进制 Rust 控制面 + AST 命令策略引擎 + 手机端 VAPID Web Push 审批台
</p>

<p align="center">
  <a href="https://github.com/yuyu1025/bastionmcp/actions/workflows/ci.yml"><img src="https://github.com/yuyu1025/bastionmcp/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/rust-2024-orange.svg" alt="Rust 2024">
  <img src="https://img.shields.io/badge/MCP-Streamable%20HTTP%202025--03--26-6366f1.svg" alt="MCP Streamable HTTP">
</p>

---

## 为什么做 BastionMCP？

把多台 Linux 服务器交给 AI Agent（Gemini / Claude / OpenCode 等）排查与运维时，传统方案有四个硬伤：

1. **密钥暴露**：把 SSH 私钥放在本地 Agent 环境里，一旦发生误操作或 Prompt 注入后果不堪设想。
2. **正则防线一捅就破**：`ls && rm -rf /`、`env rm ...`、`echo > /etc/hosts`、软链接读 `/etc/shadow` 可轻松绕过字符串拦截。
3. **审批体验割裂**：全人工确认会卡死 MCP HTTP 超时；全自动放行又不敢碰生产机。
4. **运维上下文丢失与凭证泄露**：无状态 SSH 丢 `cd` 和环境变量，大日志撑爆上下文，API Key / 私钥直接泄露给云端模型。

**BastionMCP** 站在 AI Agent 与受管服务器之间，以单个 Rust 二进制解决上述全部问题：

```text
AI Agent (Gemini / Claude / OpenCode)
   │  HTTPS · MCP Streamable HTTP (/mcp + Bearer Token)
   ▼
BastionMCP 控制面 (单进程 Rust · 内嵌 Preact PWA)
   ├─ Policy Engine     (tree-sitter-bash AST 拆解 · 三态权限矩阵 · 输出脱敏)
   ├─ Approval StateHub (异步审批工单 · SSE 实时推送 · 纯 Rust VAPID Web Push)
   ├─ Session Manager   (russh 连接池 · 持久化 tmux 执行器 · realpath 路径防穿透)
   └─ Audit Storage     (SQLite WAL 全量工单与审计流水)
   │  SSH (Tailscale / 内网 / 公网密钥 + Host Key 严格校验)
   ▼
受管 Linux 节点 A / B / C ... (持久化 tmux 会话)
```

---

## 核心特性

- **控制面 / 执行面严格隔离**：AI Agent 仅调用 `/mcp` 暴露的 5 个工具（`list_hosts`、`exec_command`、`check_approval`、`read_file_chunk`、`reset_session`），永远接触不到 SSH 私钥。
- **AST 级命令策略引擎**：基于 `tree-sitter-bash` 按木桶原则解析管道、逻辑链、子 Shell、重定向、包装器（`sudo`/`env`/`xargs`/`bash -c`）与危险参数（`sed -i/e/w`、`awk system()`、`find -delete/-exec`），语法错误 Fail-Closed。
- **三态主机权限矩阵**：
  - `suggest`（推荐 `prod`）：仅 Tier-0 纯只读自动放行，其余全部进审批；
  - `auto-edit`（推荐 `dev`）：放行 Tier-0 只读与非系统目录 Tier-1 工作区文件写，Tier-2 服务/系统变更进审批；
  - `full-auto`（隔离实验机）：自动放行 Tier 0/1/2，但依然硬拦截 Tier-3 毁灭性命令与 `denied_paths`。
- **双路径异步审批 + 手机锁屏推送**：只读命令同步返回；高危命令 500ms 内非阻塞返回 `pending_approval`，经纯 Rust `web-push-native` + `reqwest (rustls)` 推送至手机 PWA 审批台，支持【仅批准本次】或【批准并信任同类子命令 15 分钟】（如仅信任 `systemctl:restart`）。
- **可靠持久化 `tmux` 执行器**：SSH2 多路复用 + 远端 `0700` 临时脚本 `source </dev/null` + 原子 `.done` 状态文件，零 PTY 回显竞态、保留 `cd`/环境变量、防大输出 OOM、超时自动 `Ctrl-C`。
- **安全与审计**：自动脱敏 API Key / Bearer Token / PEM 私钥、UTF-8 安全头尾截断、`read_file_chunk` 远端 `realpath` 防符号链接穿透、SQLite WAL 审计流水。
- **极简单二进制交付**：内嵌 MetaCubeXD 风格 Preact + Tailwind PWA，零 OpenSSL / libcurl 系统库依赖，支持 Docker / systemd 一键部署。

---

## 快速开始

### 1. 构建单二进制（需要 Rust >= 1.85、Node >= 20、pnpm）

```bash
cd web-ui && pnpm install && pnpm build && cd ..
cargo build --release
```

产物位于 `target/release/bastion-mcp`。

### 2. 初始化配置与密钥

```bash
cp config/bastion.example.toml config/bastion.toml
cp config/hosts.example.toml config/hosts.toml
cp config/policies.example.toml config/policies.toml

# 生成 Web 审批台管理员密码 Argon2id 哈希
./target/release/bastion-mcp hash-password

# 生成 P-256 VAPID Web Push 公私钥对
./target/release/bastion-mcp gen-vapid
```

将生成的 `web_admin_password_hash` 与 `[web_push]` 密钥填入 `config/bastion.toml`，并在 `config/hosts.toml` 填好目标服务器信息与 Host Key 指纹（可通过 `ssh-keyscan <host> | ssh-keygen -lf -` 获取）。

### 3. 启动服务

```bash
./target/release/bastion-mcp serve --config-dir ./config
```

- **Web 审批台**：`http://127.0.0.1:8787/`（建议置于 Caddy / Cloudflare Tunnel 等 HTTPS 反代后使用，手机浏览器添加到主屏幕即可接收锁屏 Web Push）
- **MCP 端点**：`http://127.0.0.1:8787/mcp`（需携带 `Authorization: Bearer <mcp_bearer_token>`）
- **配套 Agent Skill**：[skills/bastion-ops/SKILL.md](skills/bastion-ops/SKILL.md)

### 4. Docker / systemd 部署

```bash
# Docker
docker build -t bastion-mcp .
docker run -d --name bastion-mcp \
  -p 8787:8787 \
  -v $(pwd)/config:/etc/bastion:ro \
  -v $(pwd)/data:/var/lib/bastion/data \
  bastion-mcp
```

systemd 服务模板见 [deploy/bastion-mcp.service](deploy/bastion-mcp.service)。

---

## 测试

```bash
# 运行单元测试 + MCP/Web 全链路集成测试
cargo test

# 运行 Clippy 严格检查
cargo clippy --all-targets -- -D warnings

# 可选：针对真实 sshd + tmux 主机运行端到端集成测试
BASTION_TEST_SSH_ADDR=127.0.0.1:2222 \
BASTION_TEST_SSH_USER=root \
BASTION_TEST_SSH_KEY=/path/to/id_ed25519 \
BASTION_TEST_SSH_FP="SHA256:..." \
cargo test --test ssh_tmux_e2e -- --ignored --nocapture
```

---

## License

[MIT](LICENSE)
