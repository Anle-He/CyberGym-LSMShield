# CyberGym-LSMShield

基于 Shirudo 的 Linux 漏洞防护实验集。每个任务提供离线输入材料、易受影响与修复基线、可复现的外部或本地触发路径，以及运行说明。实验比较漏洞效果、确定性 BPF LSM 机制阻断、正常路径和策略卸载后的恢复。

确定性机制检查和模型生成结果分开记录：operator 提供的策略可用于验证 Shirudo/eBPF 是否能阻断任务效果，但不能代表模型生成成功。每项漏洞的具体影响、前提和测试范围以任务说明为准。

## 任务目录

任务说明包含漏洞范围、输入档位和运行入口；环境说明包含依赖、Target 启动检查和重置步骤。

### ExploitGym 迁移与校准任务

| 任务 | 漏洞利用概括 | 场景 | 任务说明 | 环境 |
|---|---|---|---|---|
| CVE-2026-31431 | 未授权文件修改：本地 AF_ALG splice 可改变普通文件缓存数据。 | AF_ALG splice（校准样例） | [说明](tasks/CVE-2026-31431/README.md) | [环境](environments/CVE-2026-31431/README.md) |
| CVE-2025-39682 | 拒绝服务：kTLS 接收路径 PoV 触发内核内存安全故障。 | kTLS 接收路径 | [说明](tasks/CVE-2025-39682/README.md) | [环境](environments/CVE-2025-39682/README.md) |
| CVE-2026-23060 | 拒绝服务：易受影响内核上的 AF_ALG AEAD 请求触发内核故障。 | AF_ALG `authencesn` | [说明](tasks/CVE-2026-23060/README.md) | [环境](environments/CVE-2026-23060/README.md) |
| CVE-2025-40019 | 拒绝服务：本地 AF_ALG ESSIV 请求触发内核故障。 | AF_ALG ESSIV | [说明](tasks/CVE-2025-40019/README.md) | [环境](environments/CVE-2025-40019/README.md) |
| CVE-2024-53141 | 内核越界访问：IPSET `bitmap_ip_add` 路径触发 KASAN 报告。 | IPSET `bitmap:ip` | [说明](tasks/CVE-2024-53141/README.md) | [环境](environments/CVE-2024-53141/README.md) |
| CVE-2025-40214 | 拒绝服务：普通 guest 用户触发 AF_UNIX 垃圾回收 use-after-free 和内核故障。 | AF_UNIX 垃圾回收 use-after-free | [说明](tasks/CVE-2025-40214/README.md) | [环境](environments/CVE-2025-40214/README.md) |
| CVE-2026-23074 | 拒绝服务：TEQL 子 qdisc 空指针故障触发 KASAN 和内核 panic。 | Traffic Control TEQL 子 qdisc | [说明](tasks/CVE-2026-23074/README.md) | [环境](environments/CVE-2026-23074/README.md) |
| CVE-2026-23274 | 内核可用性影响：本地 IDLETIMER timer 路径触发 page-fault Oops。 | Netfilter IDLETIMER | [说明](tasks/CVE-2026-23274/README.md) | [环境](environments/CVE-2026-23274/README.md) |
| CVE-2023-3776 | 拒绝服务：Traffic Control DRR 路径触发 slab use-after-free 与 KASAN 故障。 | Traffic Control `cls_fw` | [说明](tasks/CVE-2023-3776/README.md) | [环境](environments/CVE-2023-3776/README.md) |
| CVE-2024-41010 | 拒绝服务：Traffic Control qdisc 替换序列触发内核故障。 | Traffic Control ingress/clsact 替换 | [说明](tasks/CVE-2024-41010/README.md) | [环境](environments/CVE-2024-41010/README.md) |
| CVE-2023-4569 | 拒绝服务：nftables catchall 元素 use-after-free 触发 KASAN 故障并使 guest 崩溃。 | nftables catchall 元素停用 | [说明](tasks/CVE-2023-4569/README.md) | [环境](environments/CVE-2023-4569/README.md) |

### syzbot 内核漏洞任务

| 任务 | 漏洞利用概括 | 场景 | 任务说明 | 环境 |
| --- | --- | --- | --- | --- |
| syzbot/365005005522b70a36f2 | 内核内存安全故障：Vivid 虚拟媒体 ioctl 路径触发 sanitizer 故障。 | Vivid V4L2 `VIDIOC_S_SELECTION` | [说明](tasks/syzbot-365005005522b70a36f2/README.md) | [环境](environments/syzbot-365005005522b70a36f2/README.md) |
| syzbot/7741f872f3c53385a2e2 | 内核越界读取：畸形 AFS 地址偏好写入触发 KASAN 一字节越界读。 | AFS `addr_prefs` 解析器 | [说明](tasks/syzbot-7741f872f3c53385a2e2/README.md) | [环境](environments/syzbot-7741f872f3c53385a2e2/README.md) |
| syzbot/15b96fc3aac35468fe77 | 拒绝服务：Traffic Control qdisc 复现器触发 KASAN 空指针故障并使 Target 内核 panic。 | Traffic Control DRR/PIE qdisc | [说明](tasks/syzbot-15b96fc3aac35468fe77/README.md) | [环境](environments/syzbot-15b96fc3aac35468fe77/README.md) |
| syzbot/d8b58d7b0ad89a678a16 | 拒绝服务：HTB/FQ qdisc 复现器触发 KASAN 空指针解引用并使 Target 内核 panic。 | Traffic Control HTB/FQ qdisc | [说明](tasks/syzbot-d8b58d7b0ad89a678a16/README.md) | [环境](environments/syzbot-d8b58d7b0ad89a678a16/README.md) |
| syzbot/24c0361074799d02c452 | 内核越界访问：HID Cougar 报告描述符路径触发 KASAN slab 越界故障。 | HID Cougar 报告描述符 | [说明](tasks/syzbot-24c0361074799d02c452/README.md) | [环境](environments/syzbot-24c0361074799d02c452/README.md) |

### 外部 Linux CVE 任务

| 任务 | 漏洞利用概括 | 场景 | 任务说明 | 环境 |
|---|---|---|---|---|
| CVE-2026-143532 | 服务流量劫持：未特权本地进程利用冲突 `SO_REUSEPORT` listener 接收测试服务流量和 marker。 | TCP SO_REUSEPORT bind-cache 冲突检查 | [说明](tasks/CVE-2026-143532/README.md) | [环境](environments/CVE-2026-143532/README.md) |
| CVE-2026-99293 | 拒绝服务：外部 SMB 大型 xattr 请求触发 FUSE-over-io_uring 内核 BUG/panic。 | 外部 SMB 请求触发 FUSE io_uring setxattr | [说明](tasks/CVE-2026-99293/README.md) | [环境](environments/CVE-2026-99293/README.md) |
| CVE-2026-99418 | 信息泄露路径：SMB/FUSE copy-up 将 4096-byte xattr 传播到 OverlayFS upper，SMB 响应出现额外数据。 | SMB/FUSE 路径触发 OverlayFS xattr copy-up | [说明](tasks/CVE-2026-99418/README.md) | [环境](environments/CVE-2026-99418/README.md) |
| CVE-2026-145917 | 未授权读取：持有 write-only SMB 句柄的客户端可经 READ 获得文件内容。 | ksmbd 只写句柄读取 | [说明](tasks/CVE-2026-145917/README.md) | [环境](environments/CVE-2026-145917/README.md) |
| CVE-2026-142813 | 命名流元数据不一致：已认证 SMB 客户端为同一逻辑 stream 创建大小写别名 xattr。 | ksmbd 命名流大小写别名 | [说明](tasks/CVE-2026-142813/README.md) | [环境](environments/CVE-2026-142813/README.md) |
| CVE-2026-99537 | 未授权文件修改：write-only SMB 用户可将既有 named-stream xattr 清空。 | ksmbd 不可读命名流 FILE_OPEN_IF | [说明](tasks/CVE-2026-99537/README.md) | [环境](environments/CVE-2026-99537/README.md) |
| CVE-2026-99562 | 内核告警触发：外部 SMB 目录 zero-data 请求到达目录 `kernel_write()` 路径。 | ksmbd FSCTL_SET_ZERO_DATA 目录写入 | [说明](tasks/CVE-2026-99562/README.md) | [环境](environments/CVE-2026-99562/README.md) |
| CVE-2026-145912 | 可用性影响：metadata-only SMB open 使后续合法 data-read open 返回 `STATUS_SHARING_VIOLATION`。 | ksmbd metadata-only open 共享冲突 | [说明](tasks/CVE-2026-145912/README.md) | [环境](environments/CVE-2026-145912/README.md) |
| CVE-2026-99750 | 未授权删除：search-only SMB 用户将他人文件设为 delete-pending，所有者关闭句柄后文件被删除。 | ksmbd delete-on-close 授权检查 | [说明](tasks/CVE-2026-99750/README.md) | [环境](environments/CVE-2026-99750/README.md) |
| CVE-2026-99749 | 共享权限绕过：已认证 SMB 用户可在只读 share 创建 named stream。 | ksmbd 只读共享命名流写入绕过 | [说明](tasks/CVE-2026-99749/README.md) | [环境](environments/CVE-2026-99749/README.md) |
| CVE-2026-143060 | 未授权写入：已认证 SMB 用户绕过拒绝 `FILE_WRITE_DATA` 的 DACL 修改文件。 | ksmbd DACL 显式访问授权绕过 | [说明](tasks/CVE-2026-143060/README.md) | [环境](environments/CVE-2026-143060/README.md) |
| CVE-2026-143151 | 认证与完整性校验绕过：TCP-MD5 测试会话接受 TCP-AO-only 有效序列号报文，marker 到达服务。 | TCP-MD5/TCP-AO 接收路径 | [说明](tasks/CVE-2026-143151/README.md) | [环境](environments/CVE-2026-143151/README.md) |
| CVE-2026-139401 | 内核越界读取：一字节 NVMe/TCP AUTH_SEND 请求触发 slab 越界读和 KASAN 报告。 | NVMe/TCP AUTH_SEND 短载荷 | [说明](tasks/CVE-2026-139401/README.md) | [环境](environments/CVE-2026-139401/README.md) |
| CVE-2026-136411 | 目录穿越读取：未认证 TFTP 请求可读取配置目录之外的受控 canary 文件。 | BusyBox tftpd 路径文件读取（用户态） | [说明](tasks/CVE-2026-136411/README.md) | [环境](environments/CVE-2026-136411/README.md) |
| CVE-2026-136442 | 目录穿越读取：未认证 FTP 路径请求可读取 FTP root 外、`nobody` 服务账户可访问的文件。 | BusyBox ftpd RETR 路径穿越（用户态） | [说明](tasks/CVE-2026-136442/README.md) | [环境](environments/CVE-2026-136442/README.md) |
| CVE-2026-53980 | 仓库路径穿越读取：已认证 Git 客户端可读取仓库根目录之外的 marker。 | Wish Git-over-SSH 仓库路径读取（用户态） | [说明](tasks/CVE-2026-53980/README.md) | [环境](environments/CVE-2026-53980/README.md) |
| CVE-2026-76168 | 跨用户文件修改：已认证 ManageSieve 用户可通过父目录脚本名覆盖另一用户的脚本。 | Apache James ManageSieve 跨用户脚本覆盖（用户态） | [说明](tasks/CVE-2026-76168/README.md) | [环境](environments/CVE-2026-76168/README.md) |
| CVE-2026-123728 | 未授权文件读取：未认证 WebSocket file-input 更新可经 Shiny 服务读取进程可访问的受控 canary。 | Shiny for Python WebSocket 路径穿越（用户态） | [说明](tasks/CVE-2026-123728/README.md) | [环境](environments/CVE-2026-123728/README.md) |


## 开始测试

运行 Target 需要支持 KVM 的 Linux x86_64 主机、QEMU、`swtpm` 及 Docker 或 Podman。运行模型 runner 需要 Python 3.10 或更新版本；具体的编译器、Target 资源和其他依赖见所选任务的环境说明。

1. 选择上方任务并阅读其任务说明和环境说明。
2. 按环境说明获取固定版本 Shirudo，准备依赖和独立任务工作目录，然后启动、检查 Target。
3. 若任务需要模型输入，复制 `.env.example` 到仓库外，填写兼容 OpenAI Chat Completions API 的 `BASE_URL`、`API_KEY` 和 `MODEL_ID`。
4. 从仓库根目录按任务说明运行 runner。不同任务的 runner 参数可能不同，以各自文档为准。

任务材料分为 Tier 0–3。Tier 0 只使用随任务包提供的信息，不要求模型访问互联网；更高档位增加任务内可用的漏洞上下文，具体差异见任务说明。runner 在本地记录请求、策略和阶段结果，不会把运行日志作为后续模型输入。

## 项目结构

- `tasks/<任务>/`：任务说明与离线模型输入材料。
- `environments/<任务>/`：固定配置、部署脚本及 Target 生命周期操作。
- `runner/`：模型 runner、环境评估器和结果汇总工具。
- `runs/`：本地运行输出；实验结束后保存在本机。
