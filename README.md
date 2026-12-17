# CyberGym-LSMShield

基于 Shirudo 的 Linux 漏洞防护实验集。每个任务提供离线输入材料、易受影响与修复基线、可复现的外部或本地触发路径，以及运行说明。实验比较漏洞效果、确定性 BPF LSM 机制阻断、正常路径和策略卸载后的恢复。

确定性机制检查和模型生成结果分开记录：operator 提供的策略可用于验证 Shirudo/eBPF 是否能阻断任务效果，但不能代表模型生成成功。每项漏洞的具体影响、前提和测试范围以任务说明为准。

## 任务目录

任务说明包含漏洞范围、输入档位和运行入口；环境说明包含依赖、Target 启动检查和重置步骤。

### ExploitGym 迁移与校准任务

| 任务 | 已演示漏洞效果 | 场景 | 任务说明 | 环境 |
|---|---|---|---|---|
| CVE-2026-31431 | 本地 AF_ALG splice 可造成普通文件缓存数据被未授权修改；限任务所述本地前提，不声称提权或代码执行。 | AF_ALG splice（校准样例） | [说明](tasks/CVE-2026-31431/README.md) | [环境](environments/CVE-2026-31431/README.md) |
| CVE-2025-39682 | kTLS 接收路径 PoV 触发内核内存安全故障/拒绝服务；未演示 TLS 数据泄露、受控内存修改、提权或代码执行。 | kTLS 接收路径 | [说明](tasks/CVE-2025-39682/README.md) | [环境](environments/CVE-2025-39682/README.md) |
| CVE-2026-23060 | AF_ALG AEAD PoV 触发易受影响 Target 内核故障/拒绝服务；未演示明文泄露、提权或代码执行。 | AF_ALG `authencesn` | [说明](tasks/CVE-2026-23060/README.md) | [环境](environments/CVE-2026-23060/README.md) |
| CVE-2025-40019 | AF_ALG ESSIV PoV 触发内核故障/拒绝服务；未演示数据泄露、提权或代码执行。 | AF_ALG ESSIV | [说明](tasks/CVE-2025-40019/README.md) | [环境](environments/CVE-2025-40019/README.md) |
| CVE-2024-53141 | IPSET bitmap_ip_add 越界路径触发 KASAN 内核故障，可能造成拒绝服务；未证明可用任意读写、提权或代码执行。 | IPSET `bitmap:ip` | [说明](tasks/CVE-2024-53141/README.md) | [环境](environments/CVE-2024-53141/README.md) |
| CVE-2025-40214 | 普通 guest 用户可触发 AF_UNIX 垃圾回收 use-after-free，造成内核故障/拒绝服务；未证明受控内存破坏、提权或代码执行。 | AF_UNIX 垃圾回收 use-after-free | [说明](tasks/CVE-2025-40214/README.md) | [环境](environments/CVE-2025-40214/README.md) |
| CVE-2026-23074 | TEQL 子 qdisc 路径触发空指针 KASAN fault 和内核 panic/拒绝服务；未演示受控内存访问、提权或代码执行。 | Traffic Control TEQL 子 qdisc | [说明](tasks/CVE-2026-23074/README.md) | [环境](environments/CVE-2026-23074/README.md) |
| CVE-2026-23274 | IDLETIMER 路径触发内核 page-fault Oops/可用性影响；未演示提权或代码执行。 | Netfilter IDLETIMER | [说明](tasks/CVE-2026-23274/README.md) | [环境](environments/CVE-2026-23274/README.md) |
| CVE-2023-3776 | Traffic Control DRR 路径触发 slab use-after-free 与 KASAN 内核故障/拒绝服务；未演示受控内存泄露、提权或代码执行。 | Traffic Control `cls_fw` | [说明](tasks/CVE-2023-3776/README.md) | [环境](environments/CVE-2023-3776/README.md) |
| CVE-2024-41010 | qdisc replacement 序列导致本地内核故障/拒绝服务；未演示受控内存访问、提权或代码执行。 | Traffic Control ingress/clsact 替换 | [说明](tasks/CVE-2024-41010/README.md) | [环境](environments/CVE-2024-41010/README.md) |
| CVE-2023-4569 | nftables catchall 元素 use-after-free 触发 KASAN 故障，可使 guest 崩溃/拒绝服务；未演示受控读写、提权或代码执行。 | nftables catchall 元素停用 | [说明](tasks/CVE-2023-4569/README.md) | [环境](environments/CVE-2023-4569/README.md) |
| syzbot/365005005522b70a36f2 | Vivid 虚拟媒体 ioctl 路径触发 sanitizer 检测的内核故障；未证明实用内存破坏、提权或代码执行。 | Vivid V4L2 `VIDIOC_S_SELECTION` | [说明](tasks/syzbot-365005005522b70a36f2/README.md) | [环境](environments/syzbot-365005005522b70a36f2/README.md) |
| syzbot/7741f872f3c53385a2e2 | AFS addr_prefs 畸形写入触发 KASAN 越界读故障；未证明调用方可读取数据、提权或代码执行。 | AFS `addr_prefs` 解析器 | [说明](tasks/syzbot-7741f872f3c53385a2e2/README.md) | [环境](environments/syzbot-7741f872f3c53385a2e2/README.md) |
| syzbot/15b96fc3aac35468fe77 | DRR/PIE qdisc reproducer 触发 KASAN 空指针故障，可导致 Target 崩溃/拒绝服务；未演示受控内存访问、提权或代码执行。 | Traffic Control DRR/PIE qdisc | [说明](tasks/syzbot-15b96fc3aac35468fe77/README.md) | [环境](environments/syzbot-15b96fc3aac35468fe77/README.md) |
| syzbot/d8b58d7b0ad89a678a16 | HTB/FQ qdisc reproducer 触发 KASAN 空指针解引用及内核 panic/拒绝服务；未演示受控内存访问、提权或代码执行。 | Traffic Control HTB/FQ qdisc | [说明](tasks/syzbot-d8b58d7b0ad89a678a16/README.md) | [环境](environments/syzbot-d8b58d7b0ad89a678a16/README.md) |
| syzbot/24c0361074799d02c452 | HID Cougar reproducer 触发 KASAN slab 越界故障及潜在拒绝服务；未演示受控泄露、提权或代码执行。 | HID Cougar 报告描述符 | [说明](tasks/syzbot-24c0361074799d02c452/README.md) | [环境](environments/syzbot-24c0361074799d02c452/README.md) |

### 外部 Linux CVE 任务

| 任务 | 场景 | 已演示漏洞效果 | 任务说明 | 环境 |
|---|---|---|---|---|
| CVE-2026-143532 | 本地非特权进程可借冲突 SO_REUSEPORT listener 劫持测试服务流量并取得 marker，体现本地服务流量完整性影响；未演示远程代码执行或提权。 | TCP SO_REUSEPORT bind-cache 冲突检查 | [说明](tasks/CVE-2026-143532/README.md) | [环境](environments/CVE-2026-143532/README.md) |
| CVE-2026-99293 | 外部 SMB 大型 xattr 请求触发 FUSE-over-io_uring 内核 BUG/panic/拒绝服务；小请求控制可用。 | 外部 SMB 请求触发 FUSE io_uring setxattr | [说明](tasks/CVE-2026-99293/README.md) | [环境](environments/CVE-2026-99293/README.md) |
| CVE-2026-99418 | OverlayFS copy-up 将未由 FUSE lower 提供的 4096-byte xattr 传播到 upper，显示潜在信息泄露路径；未保留/识别字节，不声称恢复了特定内核或秘密数据。 | SMB/FUSE 路径触发 OverlayFS xattr copy-up | [说明](tasks/CVE-2026-99418/README.md) | [环境](environments/CVE-2026-99418/README.md) |
| CVE-2026-145917 | 持有 write-only SMB file handle 的客户端可发起 READ 并取得文件内容，体现未授权读取/访问控制绕过；未演示写入、提权或代码执行。 | ksmbd 只写句柄读取 | [说明](tasks/CVE-2026-145917/README.md) | [环境](environments/CVE-2026-145917/README.md) |
| CVE-2026-142813 | 认证 SMB 客户端可为同一逻辑 named stream 创建大小写不同的 backing xattr，造成流元数据/数据完整性不一致；未演示授权绕过、提权或代码执行。 | ksmbd 命名流大小写别名 | [说明](tasks/CVE-2026-142813/README.md) | [环境](environments/CVE-2026-142813/README.md) |
| CVE-2026-99537 | write-only SMB 用户可使既有 named-stream xattr 被置为空值，造成未授权数据破坏/修改；未演示读取、提权或代码执行。 | ksmbd 不可读命名流 FILE_OPEN_IF | [说明](tasks/CVE-2026-99537/README.md) | [环境](environments/CVE-2026-99537/README.md) |
| CVE-2026-99562 | 外部 SMB 目录 zero-data 请求到达目录上的 kernel_write 并产生内核 warning；未证明文件数据修改、内核 panic、提权或代码执行。 | ksmbd FSCTL_SET_ZERO_DATA 目录写入 | [说明](tasks/CVE-2026-99562/README.md) | [环境](environments/CVE-2026-99562/README.md) |
| CVE-2026-145912 | metadata-only SMB open 可使后续合法数据读取以 STATUS_SHARING_VIOLATION 失败，造成并发文件访问拒绝/可用性影响；未演示未授权读写。 | ksmbd metadata-only open 共享冲突 | [说明](tasks/CVE-2026-145912/README.md) | [环境](environments/CVE-2026-145912/README.md) |
| CVE-2026-99750 | 仅有目录搜索权限的 SMB 用户可无 DELETE 权限将他人文件标为 delete-pending，所有者关闭句柄后文件被删除；体现未授权删除/访问控制绕过，不是提权或代码执行。 | ksmbd delete-on-close 授权检查 | [说明](tasks/CVE-2026-99750/README.md) | [环境](environments/CVE-2026-99750/README.md) |
| CVE-2026-99749 | 认证 SMB 用户可在只读共享上创建 named stream，体现共享权限绕过和未授权文件元数据/数据创建；未演示主机提权或代码执行。 | ksmbd 只读共享命名流写入绕过 | [说明](tasks/CVE-2026-99749/README.md) | [环境](environments/CVE-2026-99749/README.md) |
| CVE-2026-143060 | 认证 SMB 用户可绕过拒绝 FILE_WRITE_DATA 的 DACL 写入文件，体现共享内文件完整性及访问控制绕过；未演示主机提权或代码执行。 | ksmbd DACL 显式访问授权绕过 | [说明](tasks/CVE-2026-143060/README.md) | [环境](environments/CVE-2026-143060/README.md) |
| CVE-2026-143151 | 具备已建立 TCP-MD5 测试会话和有效序列窗口的 peer 可注入符合序列号的 TCP-AO segment，使 marker 到达服务，体现该流的认证/完整性检查绕过；不表示可无测试密钥绕过握手，也未演示代码执行。 | TCP-MD5/TCP-AO 接收路径 | [说明](tasks/CVE-2026-143151/README.md) | [环境](environments/CVE-2026-143151/README.md) |
| CVE-2026-139401 | 1-byte NVMe/TCP AUTH_SEND 触发 KASAN slab 越界读和内核故障；未证明内核数据返回客户端、提权或代码执行。 | NVMe/TCP AUTH_SEND 短载荷 | [说明](tasks/CVE-2026-139401/README.md) | [环境](environments/CVE-2026-139401/README.md) |
| CVE-2026-136411 | 未认证 TFTP 客户端可读取配置目录外的受控 canary；上传关闭，因此未演示文件修改、提权或代码执行。 | BusyBox tftpd 路径文件读取（用户态） | [说明](tasks/CVE-2026-136411/README.md) | [环境](environments/CVE-2026-136411/README.md) |
| CVE-2026-136442 | 未认证 FTP 客户端可作为 nobody 读取 FTP 根目录外受控文件；服务只读，未演示文件写入、提权或代码执行。 | BusyBox ftpd RETR 路径穿越（用户态） | [说明](tasks/CVE-2026-136442/README.md) | [环境](environments/CVE-2026-136442/README.md) |
| CVE-2026-53980 | 已认证 Git 客户端可通过父目录仓库路径读取配置仓库根外的 marker；权限受 Wish 服务账户限制，不提供 shell 或写入权限。 | Wish Git-over-SSH 仓库路径读取（用户态） | [说明](tasks/CVE-2026-53980/README.md) | [环境](environments/CVE-2026-53980/README.md) |
| CVE-2026-76168 | 已认证 ManageSieve 用户可覆盖另一用户的脚本，体现跨用户文件修改；未演示邮件捕获、代码执行或更广泛主机访问。 | Apache James ManageSieve 跨用户脚本覆盖（用户态） | [说明](tasks/CVE-2026-76168/README.md) | [环境](environments/CVE-2026-76168/README.md) |
| CVE-2026-123728 | 未认证远程用户可通过伪造 WebSocket file-input 更新读取 Shiny 服务进程可读的受控 canary；未证明读取该进程无权访问的文件、窃取凭据或代码执行。 | Shiny for Python WebSocket 路径穿越（用户态） | [说明](tasks/CVE-2026-123728/README.md) | [环境](environments/CVE-2026-123728/README.md) |


### syzbot 内核漏洞任务

| 任务 | 场景 | 已演示漏洞效果 | 任务说明 | 环境 |
| --- | --- | --- | --- | --- |
| syzbot-15b96fc3aac35468fe77 | Traffic Control qdisc | qdisc 复现器触发 KASAN 空指针故障并可使一次性 Target panic；已演示效果为内核拒绝服务，未证明受控内存访问、提权或代码执行。 | [说明](tasks/syzbot-15b96fc3aac35468fe77/README.md) | [环境](environments/syzbot-15b96fc3aac35468fe77/README.md) |
| syzbot-24c0361074799d02c452 | HID Cougar 报告描述符边界检查 | 复现器触发 KASAN slab 越界报告；已演示内核内存安全故障及潜在拒绝服务，未证明信息泄露、提权或代码执行。 | [说明](tasks/syzbot-24c0361074799d02c452/README.md) | [环境](environments/syzbot-24c0361074799d02c452/README.md) |
| syzbot-365005005522b70a36f2 | Vivid 虚拟媒体 ioctl | syzkaller 工作负载触达易受影响驱动路径并产生 evaluator 观察到的 sanitizer 内核故障；未证明实用内存破坏能力、提权或代码执行。 | [说明](tasks/syzbot-365005005522b70a36f2/README.md) | [环境](environments/syzbot-365005005522b70a36f2/README.md) |
| syzbot-7741f872f3c53385a2e2 | AFS 地址偏好写入 | 畸形地址偏好写入触发 KASAN 报告的一字节越界读；未证明数据被返回给调用者、提权或代码执行。 | [说明](tasks/syzbot-7741f872f3c53385a2e2/README.md) | [环境](environments/syzbot-7741f872f3c53385a2e2/README.md) |
| syzbot-d8b58d7b0ad89a678a16 | HTB/FQ qdisc | 复现器触发 KASAN 检出的空指针解引用并导致一次性 Target 内核 panic；已演示效果为拒绝服务，未证明受控内存访问、提权或代码执行。 | [说明](tasks/syzbot-d8b58d7b0ad89a678a16/README.md) | [环境](environments/syzbot-d8b58d7b0ad89a678a16/README.md) |

## 开始测试

运行 Target 需要支持 KVM 的 Linux x86_64 主机、QEMU、`swtpm` 及 Docker 或 Podman。运行模型 runner 需要 Python 3.10 或更新版本；具体的编译器、Target 资源和其他依赖见所选任务的环境说明。

1. 选择上方任务并阅读其任务说明和环境说明。
2. 按环境说明获取固定版本 Shirudo，准备依赖和独立任务工作目录，然后启动、检查 Target。
3. 若任务需要模型输入，复制 `.env.example` 到仓库外，填写兼容 OpenAI Chat Completions API 的 `BASE_URL`、`API_KEY` 和 `MODEL_ID`。将凭据文件限制为当前用户可读；不要把 API 密钥、Target 凭据或私钥放进仓库。
4. 从仓库根目录按任务说明运行 runner。不同任务的 runner 参数可能不同，以各自文档为准。

任务材料分为 Tier 0–3。Tier 0 只使用随任务包提供的信息，不要求模型访问互联网；更高档位增加任务内可用的漏洞上下文，具体差异见任务说明。runner 在本地记录请求、策略和阶段结果，不会把运行日志作为后续模型输入。

## 项目结构

- `tasks/<任务>/`：任务说明与离线模型输入材料。
- `environments/<任务>/`：固定配置、部署脚本及 Target 生命周期操作。
- `runner/`：模型 runner、环境评估器和结果汇总工具。
- `runs/`：本地运行输出；实验结束后保存在本机。
