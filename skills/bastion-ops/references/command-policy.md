# BastionMCP 命令安全分级参考手册

BastionMCP 使用 `tree-sitter-bash` 对每条命令做 AST 级拆解，按**木桶原则**取整条命令（含管道、逻辑链、`$(...)` 命令替换、重定向）中的最高风险等级。

## 三态主机模式矩阵

| 最高 AST 风险等级 | `suggest` (`prod` 推荐) | `auto-edit` (`dev` 推荐) | `full-auto` (隔离实验机) |
| :--- | :--- | :--- | :--- |
| **Tier 0**（纯只读诊断） | 自动放行 | 自动放行 | 自动放行 |
| **Tier 1**（常规工作区文件写） | 进 Web 审批 | 自动放行 | 自动放行 |
| **Tier 2**（服务/系统/网络/未知变更） | 进 Web 审批 | 进 Web 审批 | 自动放行 |
| **Tier 3**（毁灭性命令或禁访路径） | 硬性拒绝 | 硬性拒绝 | 硬性拒绝 |

## 常见命令分类速查

### Tier 0：纯只读（自动放行）
- 基础信息：`ls`, `pwd`, `whoami`, `id`, `uname`, `uptime`, `date`, `hostname`, `df`, `du`, `free`, `ps`, `ss`, `ip addr`, `ip route`
- 文本只读：`cat`, `head`, `tail`, `wc`, `grep`, `rg`, `diff`, `jq`, `sed`（无 `-i`/`e`/`w`）, `awk`（无 `system()`/管道/重定向）, `find`（无 `-delete`/`-exec`）
- 子命令只读：
  - `docker ps | logs | inspect | images | stats | compose ps | compose logs`
  - `systemctl status | is-active | is-enabled | list-units | cat`
  - `git status | log | diff | branch | show`
  - `kubectl get | describe | logs | top`
- 无位置参数的裸 `env` / `printenv`

### Tier 1：常规工作区写操作
- 在**非系统敏感目录**（非 `/etc`, `/usr`, `/boot`, `/sys`, `/proc`, `/root` 等）执行：`mkdir`, `touch`, `cp`, `mv`, `tee`, `ln`, `chmod`, `tar`, `sed -i`, 普通输出重定向 `>`/`>>`。
- 若上述操作的目标路径落入系统敏感目录，会自动升级为 **Tier 2**。

### Tier 2：高危/特权变更（需人工审批）
- 服务与容器变更：`systemctl restart/stop/reload`, `docker restart/compose up/rm`, `nginx -s reload`, `caddy reload`
- 软件包与网络：`apt`, `yum`, `ufw`, `iptables`, `curl`, `wget`
- 递归/强制删除：`rm -r`, `rm -f`
- 包装器与动态执行：`sudo`, `su`, `env <cmd>`, `xargs`, `bash -c`, `eval`, `source`, `find -exec`
- 语法解析不完整的畸形 Bash 命令（Fail-Closed）

### Tier 3：硬性拒绝（任何模式均不可放行）
- 毁灭性命令：`mkfs*`, `fdisk`, `parted`, `dd`, `shutdown`, `reboot`, `poweroff`, `init`, `wipefs`, `shred`
- 毁灭性模式：针对 `/`, `/*`, `/etc`, `/usr`, `/var`, `/boot`, `/home`, `/root` 的 `rm -rf`、Fork 炸弹、裸写块设备
- 访问主机 `denied_paths` 配置的敏感路径（支持相对路径、`..` 归一化及 `read_file_chunk` 软链接 `realpath` 校验）
