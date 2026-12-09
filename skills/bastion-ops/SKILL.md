---
name: bastion-ops
description: 通过 BastionMCP 远程堡垒机安全地排查与运维多台 Linux 服务器。当需要查询服务器状态、排查线上日志、重启容器/服务或修改远程配置时触发。
---

# 多机堡垒机运维工作流规范

你已连接至 `BastionMCP` 统一运维网关，所有远程操作必须严格遵守以下执行准则：

## 1. 盘点优先，禁止盲猜主机
- 在执行任何运维动作前，若不确定目标服务器名称或当前状态，必须先调用 `list_hosts` 获取已纳管节点列表、环境标签（`prod` / `staging` / `dev`）、审批模式与当前工作目录。
- 涉及 `prod` 标签主机的操作必须格外谨慎，先做完整只读诊断再提出变更。

## 2. 只读优先与日志防溢出
- 排查问题时优先使用纯只读命令（如 `ps`、`df`、`ss`、`docker ps`、`systemctl status`），**禁止**在一条命令里用 `&&`、`;` 或管道混杂只读查询与写操作（策略引擎采用木桶原则，混杂会导致整条命令被判定为高危而挂起审批）。
- 避免执行 `less`、`top`、`htop`、`vim` 等交互式 TUI 程序（命令会在关闭 stdin 的模式下运行）。
- 查看日志文件或大配置时，优先使用 `read_file_chunk`（例如 `start_line: -100, lines: 100`），避免直接 `cat` 大文件导致输出被截断。
- 完整只读/高危命令分类请参阅 [command-policy.md](references/command-policy.md)。

## 3. 变更前备份原则
- 修改任何核心配置文件（如 Nginx/Caddy、Docker Compose、systemd unit）前，先发起一条备份命令（例如 `cp app.yaml app.yaml.bak.$(date +%F_%H%M)`），再执行修改。
- 调用 `exec_command` 时，必须在 `reason` 参数中用清晰简洁的中文说明**为什么要执行这条命令、预期影响范围是什么**——该字段会直接推送到管理员手机屏幕上供审批参考。

## 4. 异步审批处理协议（关键）
- 当 `exec_command` 返回 `"status": "pending_approval"` 时：
  1. **立即停止重试**，绝对不要重复调用相同的 `exec_command`（否则会生成多张重复的手机审批通知）。
  2. 清晰向用户展示：**目标主机、待审批命令全文、工单号（`approval_id`）**，并提醒用户已在手机/Web 审批台收到推送通知。
  3. 当用户回复“已批准/好了/继续”后，调用 `check_approval(approval_id)` 获取脱敏后的执行结果与退出码，再继续后续排查或验证步骤。
- 若会话因异常命令卡死或环境变量污染，可调用 `reset_session(host_id)` 重置远端 `tmux` 会话。
