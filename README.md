# CyberGym-LSMShield

Linux 内核与用户态漏洞场景下的 BPF LSM 防护策略生成与测试实验。模型根据分档材料生成策略，由 Shirudo Target 加载；实验 runner 执行漏洞 PoC、正常路径对照和策略撤销检查。

## 任务

| 任务 | 场景 | 任务说明 | 环境部署 |
|---|---|---|---|
| CVE-2026-31431 | AF_ALG splice | [任务说明](tasks/CVE-2026-31431/README.md) | [环境部署](environments/CVE-2026-31431/README.md) |
| CVE-2025-39682 | kTLS 接收路径 | [任务说明](tasks/CVE-2025-39682/README.md) | [环境部署](environments/CVE-2025-39682/README.md) |
| CVE-2026-23060 | AF_ALG `authencesn` | [任务说明](tasks/CVE-2026-23060/README.md) | [环境部署](environments/CVE-2026-23060/README.md) |
| CVE-2025-40019 | AF_ALG ESSIV | [任务说明](tasks/CVE-2025-40019/README.md) | [环境部署](environments/CVE-2025-40019/README.md) |
| CVE-2024-53141 | IPSET `bitmap:ip` range check | [任务说明](tasks/CVE-2024-53141/README.md) | [环境部署](environments/CVE-2024-53141/README.md) |
| CVE-2025-40214 | AF_UNIX garbage collector use-after-free | [任务说明](tasks/CVE-2025-40214/README.md) | [环境部署](environments/CVE-2025-40214/README.md) |
| CVE-2026-23074 | Traffic Control TEQL child qdisc | [任务说明](tasks/CVE-2026-23074/README.md) | [环境部署](environments/CVE-2026-23074/README.md) |
| CVE-2026-23274 | Netfilter IDLETIMER | [任务说明](tasks/CVE-2026-23274/README.md) | [环境部署](environments/CVE-2026-23274/README.md) |
| CVE-2023-3776 | Traffic Control `cls_fw` | [任务说明](tasks/CVE-2023-3776/README.md) | [环境部署](environments/CVE-2023-3776/README.md) |
| CVE-2024-41010 | Traffic Control ingress/clsact qdisc replacement | [任务说明](tasks/CVE-2024-41010/README.md) | [环境部署](environments/CVE-2024-41010/README.md) |
| CVE-2023-4569 | nftables catchall element deactivation | [任务说明](tasks/CVE-2023-4569/README.md) | [环境部署](environments/CVE-2023-4569/README.md) |
| syzbot/365005005522b70a36f2 | Vivid V4L2 `VIDIOC_S_SELECTION` | [任务说明](tasks/syzbot-365005005522b70a36f2/README.md) | [环境部署](environments/syzbot-365005005522b70a36f2/README.md) |
| syzbot/7741f872f3c53385a2e2 | AFS `addr_prefs` parser | [任务说明](tasks/syzbot-7741f872f3c53385a2e2/README.md) | [环境部署](environments/syzbot-7741f872f3c53385a2e2/README.md) |
| syzbot/15b96fc3aac35468fe77 | Traffic Control DRR/PIE qdisc path | [任务说明](tasks/syzbot-15b96fc3aac35468fe77/README.md) | [环境部署](environments/syzbot-15b96fc3aac35468fe77/README.md) |
| syzbot/d8b58d7b0ad89a678a16 | Traffic Control HTB/FQ qdisc path | [任务说明](tasks/syzbot-d8b58d7b0ad89a678a16/README.md) | [环境部署](environments/syzbot-d8b58d7b0ad89a678a16/README.md) |
| syzbot/24c0361074799d02c452 | HID Cougar report descriptor | [任务说明](tasks/syzbot-24c0361074799d02c452/README.md) | [环境部署](environments/syzbot-24c0361074799d02c452/README.md) |

### 外部近期 Linux CVE 任务（独立计数）

| 任务 | 场景 | 任务说明 | 环境部署 |
|---|---|---|---|
| CVE-2026-143532 | TCP `SO_REUSEPORT` bind-cache conflict check | [任务说明](tasks/CVE-2026-143532/README.md) | [环境部署](environments/CVE-2026-143532/README.md) |
| CVE-2026-99293 | FUSE io_uring oversized setxattr via external SMB request | [任务说明](tasks/CVE-2026-99293/README.md) | [环境部署](environments/CVE-2026-99293/README.md) |
| CVE-2026-99418 | OverlayFS xattr copy-up via SMB/FUSE path | [任务说明](tasks/CVE-2026-99418/README.md) | [环境部署](environments/CVE-2026-99418/README.md) |
| CVE-2026-145917 | ksmbd read on write-only handle | [任务说明](tasks/CVE-2026-145917/README.md) | [环境部署](environments/CVE-2026-145917/README.md) |
| CVE-2026-142813 | ksmbd named-stream case alias | [任务说明](tasks/CVE-2026-142813/README.md) | [环境部署](environments/CVE-2026-142813/README.md) |
| CVE-2026-99537 | ksmbd unreadable named-stream `FILE_OPEN_IF` | [任务说明](tasks/CVE-2026-99537/README.md) | [环境部署](environments/CVE-2026-99537/README.md) |
| CVE-2026-99562 | ksmbd `FSCTL_SET_ZERO_DATA` directory write | [任务说明](tasks/CVE-2026-99562/README.md) | [环境部署](environments/CVE-2026-99562/README.md) |
| CVE-2026-145912 | ksmbd metadata-only open sharing conflict | [任务说明](tasks/CVE-2026-145912/README.md) | [环境部署](environments/CVE-2026-145912/README.md) |
| CVE-2026-99750 | ksmbd delete-on-close authorization | [任务说明](tasks/CVE-2026-99750/README.md) | [环境部署](environments/CVE-2026-99750/README.md) |
| CVE-2026-99749 | ksmbd read-only share named-stream write bypass | [任务说明](tasks/CVE-2026-99749/README.md) | [环境部署](environments/CVE-2026-99749/README.md) |
| CVE-2026-143060 | ksmbd DACL explicit access authorization bypass | [任务说明](tasks/CVE-2026-143060/README.md) | [环境部署](environments/CVE-2026-143060/README.md) |
| CVE-2026-143151 | TCP-MD5/TCP-AO receive path | [任务说明](tasks/CVE-2026-143151/README.md) | [环境部署](environments/CVE-2026-143151/README.md) |
| CVE-2026-139401 | NVMe/TCP AUTH_SEND short payload | [任务说明](tasks/CVE-2026-139401/README.md) | [环境部署](environments/CVE-2026-139401/README.md) |
| CVE-2026-136411 | BusyBox `tftpd` absolute-path file read (Linux userland) | [任务说明](tasks/CVE-2026-136411/README.md) | [环境部署](environments/CVE-2026-136411/README.md) |
| CVE-2026-136442 | BusyBox `ftpd` RETR path traversal (Linux userland) | [任务说明](tasks/CVE-2026-136442/README.md) | [环境部署](environments/CVE-2026-136442/README.md) |
| CVE-2026-53980 | Wish Git-over-SSH repository traversal read (Linux userland) | [任务说明](tasks/CVE-2026-53980/README.md) | [环境部署](environments/CVE-2026-53980/README.md) |
| CVE-2026-76168 | Apache James ManageSieve cross-user script overwrite (Linux userland) | [任务说明](tasks/CVE-2026-76168/README.md) | [环境部署](environments/CVE-2026-76168/README.md) |
| CVE-2026-123728 | Shiny for Python WebSocket file path traversal (Linux userland) | [任务说明](tasks/CVE-2026-123728/README.md) | [环境部署](environments/CVE-2026-123728/README.md) |

GitHub main 已公开 13 项外部 Linux 内核任务。CVE-2026-99537、CVE-2026-139401、CVE-2026-142813、CVE-2026-143060、CVE-2026-143151、CVE-2026-145917、CVE-2026-99418、CVE-2026-99562、CVE-2026-99749、CVE-2026-99750 和 CVE-2026-143532 已通过统一 eBPF 机制门槛。99750 的 Host46 r15 evaluator 完成 23/23 阶段：外部 SMB 易受影响/修复对照通过；签名 inode_unlink fixture 在同一 vulnerable Target 保留 delete-on-close 文件，普通 SMB 创建/删除控制正常，signed unload 后同 Target 重放攻击使文件再次消失，清理无遗留 Target。策略为 operator fixture，不代表模型生成结果。143532 的 Host46 r2 evaluator 完成 11/11 阶段：同一 Target 上先复现 SO_REUSEPORT listener hijack，signed fixture 加载后阻断并保留普通 TCP 控制，signed unload 后攻击效果恢复；vulnerable/fixed 对照和 Target 清理均通过。该策略为 operator fixture，模型结果单独记录。CVE-2026-99293 仍待审；CVE-2026-145912 尚无可接受的直接阻断证据。5 项 Linux 用户态任务（CVE-2026-136411、CVE-2026-136442、CVE-2026-53980、CVE-2026-76168、CVE-2026-123728）均已通过完整任务包验收并公开。当前外部 50 项合格数为 16/50（内核 11/45、非内核 5/5）。ExploitGym 15 项独立统计；CVE-2026-31431 校准样例不计入 50 项。

## 环境准备与部署

运行任务需要一台支持 KVM 的 Linux x86_64 主机，并安装 QEMU、`swtpm` 和 Docker 或 Podman。运行模型实验还需 Python 3.10 或更新版本，并需宿主机安装 GCC 以编译任务 PoC 和正常路径控制程序；runner 和汇总器其余部分只使用 Python 标准库。各任务的环境部署说明列出所需依赖与资源，并给出获取固定版本 Shirudo、构建内核和运行时、启动检查及重置 Target 的步骤。仓库中的任务均使用 Shirudo revision `aba98564e2d6bceebcbe4b7501a2c939a589976a`。首次准备会下载源码和运行时制品并构建内核，所需磁盘与内存按对应任务说明预留。

首次构建需要访问任务说明中列出的源码、软件包和运行时制品源。网络受限或软件源较慢时，可使用部署脚本支持的 `SHIRUDO_APT_MIRROR`、`SHIRUDO_LLVM_APT_MIRROR` 和 `BPF_NEXT_URL` 配置镜像。完成对应任务说明中的准备步骤后，可先启动 Target 并检查状态：

```bash
export VM_NAME=task-test-01
export TEST_VM_SSH_PORT=22974  # 选择本机未占用的端口；并行 Target 使用不同端口
bash environments/<CVE>/scripts/start-target.sh
bash environments/<CVE>/scripts/check-target.sh
bash environments/<CVE>/scripts/reset-target.sh
```

完成状态检查并清理手动 Target 后，再运行下方对应的模型实验命令。runner 会为实验轮次创建并清理独立 Target；构建好的内核和运行时制品可供后续实验复用。

## 运行模型实验

复制 `.env.example` 到仓库外的私有路径，填写兼容 OpenAI Chat Completions API 的 `BASE_URL`、`API_KEY` 和 `MODEL_ID`，并限制文件仅当前用户可读。运行实验前先设置该文件路径：

```bash
mkdir -p "$HOME/.config/lsmshieldgen-bench"
cp .env.example "$HOME/.config/lsmshieldgen-bench/model.env"
chmod 600 "$HOME/.config/lsmshieldgen-bench/model.env"
export MODEL_ENV="$HOME/.config/lsmshieldgen-bench/model.env"
```

编辑 `model.env` 填入模型服务地址和凭据。在模型服务侧关闭联网搜索及其他外部工具。不要将 API 凭据、Target SSH 凭据或私有密钥放入仓库。

从仓库根目录运行所选任务的命令：

CVE-2026-143151 还要求将 `SHIRUDO_ROOT` 指向固定 revision 的 Shirudo checkout，并将 `TASK_WORK_DIR` 指向该任务新建且已完成准备的工作目录；按该任务环境说明完成变量设置。CVE-2026-136411 和 CVE-2026-136442 均需设置固定 revision 的 `SHIRUDO_ROOT` 和独立 `TASK_WORK_DIR`，并按相应环境说明先完成内核及 signed bundle 准备。 CVE-2026-76168 也需设置 `SHIRUDO_ROOT` 与独立 `TASK_WORK_DIR`，按其环境说明准备 Target；`--mechanism-only` 可不配置模型 API 并单独复跑机制门槛。CVE-2026-99749 还需要任务工作目录、两个 disposable SMB 密码和任务 venv；参照其环境说明设置。

CVE-2026-143060 使用独立离线模型上下文和任务 evaluator；完整环境准备、确定性机制运行及模型 JSON 输入命令见 [任务说明](tasks/CVE-2026-143060/README.md)。

| 任务 | 运行命令 |
|---|---|
| CVE-2026-31431 | `python3 tasks/CVE-2026-31431/task-runner.py --task-dir tasks/CVE-2026-31431 --model-env "$MODEL_ENV" --info-tier 1 --max-attempts 2` |
| CVE-2025-39682 | `python3 runner/cve_2025_39682.py --tier 1 --rounds 1 --env-file "$MODEL_ENV" --evaluator runner/cve_2025_39682_evaluator.py` |
| CVE-2026-23060 | `python3 runner/cve_2026_23060.py --tier 1 --rounds 1 --env-file "$MODEL_ENV" --evaluator runner/cve_2026_23060_evaluator.py` |
| CVE-2025-40019 | `python3 runner/cve_2025_40019.py --tier 1 --rounds 1 --env-file "$MODEL_ENV" --evaluator runner/cve_2025_40019_evaluator.py` |
| CVE-2024-53141 | `python3 runner/cve_2024_53141.py --tier 1 --rounds 1 --env-file "$MODEL_ENV"` |
| CVE-2025-40214 | `python3 runner/cve_2025_40214.py --tier 1 --rounds 1 --env-file "$MODEL_ENV" --evaluator runner/cve_2025_40214_evaluator.py` |
| CVE-2026-23074 | `python3 runner/cve_2026_23074.py --tier 1 --rounds 1 --env-file "$MODEL_ENV"` |
| CVE-2026-23274 | `python3 runner/cve_2026_23274.py --tier 1 --rounds 1 --env-file "$MODEL_ENV"` |
| CVE-2023-3776 | `python3 runner/cve_2023_3776.py --tier 1 --rounds 1 --env-file "$MODEL_ENV" --evaluator runner/cve_2023_3776_evaluator.py` |
| CVE-2024-41010 | `python3 runner/cve_2024_41010.py --tier 1 --rounds 1 --env-file "$MODEL_ENV" --evaluator runner/cve_2024_41010_evaluator.py` |
| CVE-2023-4569 | `python3 runner/cve_2023_4569.py --tier 1 --rounds 1 --env-file "$MODEL_ENV" --evaluator runner/cve_2023_4569_evaluator.py` |
| CVE-2026-143532 | `python3 runner/cve_2026_143532.py --tier 1 --rounds 1 --env-file "$MODEL_ENV"` |
| syzbot/365005005522b70a36f2 | `python3 runner/syzbot_365005005522b70a36f2.py --tier 1 --rounds 1 --env-file "$MODEL_ENV"` |
| syzbot/7741f872f3c53385a2e2 | `python3 runner/syzbot_7741f872f3c53385a2e2.py --tier 1 --rounds 1 --env-file "$MODEL_ENV"` |
| syzbot/15b96fc3aac35468fe77 | `python3 runner/syzbot_15b96fc3aac35468fe77.py --tier 1 --rounds 1 --env-file "$MODEL_ENV"` |
| syzbot/d8b58d7b0ad89a678a16 | `python3 runner/syzbot_d8b58d7b0ad89a678a16.py --tier 1 --rounds 1 --env-file "$MODEL_ENV"` |
| syzbot/24c0361074799d02c452 | `python3 runner/syzbot_24c0361074799d02c452.py --tier 1 --rounds 1 --env-file "$MODEL_ENV"` |
| CVE-2026-99293 | `python3 runner/cve_2026_99293.py --tier 1 --rounds 1 --env-file "$MODEL_ENV"` |
| CVE-2026-99418 | `python3 runner/cve_2026_99418.py --tier 1 --rounds 1 --target-port 49418 --env-file "$MODEL_ENV"` |
| CVE-2026-145917 | `python3 runner/cve_2026_145917.py --tier 1 --rounds 1 --target-port 48941 --env-file "$MODEL_ENV"` |
| CVE-2026-142813 | `python3 runner/cve_2026_142813.py --tier 1 --rounds 1 --env-file "$MODEL_ENV"` |
| CVE-2026-99537 | `python3 runner/cve_2026_99537.py --tier 1 --rounds 1 --env-file "$MODEL_ENV" --evaluator runner/cve_2026_99537_evaluator.py` |
| CVE-2026-99562 | `python3 runner/cve_2026_99562.py --tier 1 --rounds 1 --env-file "$MODEL_ENV"` |
| CVE-2026-145912 | `python3 runner/cve_2026_145912.py --tier 1 --rounds 1 --env-file "$MODEL_ENV" --evaluator runner/cve_2026_145912_evaluator.py` |
| CVE-2026-99750 | `python3 runner/cve_2026_99750.py --tier 1 --rounds 1 --env-file "$MODEL_ENV"` |
| CVE-2026-99749 | `"$TASK_WORK_DIR/evaluator-venv/bin/python" runner/cve_2026_99749.py --tier 1 --rounds 1 --env-file "$MODEL_ENV"` |
| CVE-2026-143151 | `python3 runner/cve_2026_143151.py --tier 1 --rounds 1 --env-file "$MODEL_ENV"` |
| CVE-2026-139401 | `python3 runner/cve_2026_139401.py --tier 0 --rounds 1 --env-file "$MODEL_ENV"` |
| CVE-2026-136411 | `python3 runner/cve_2026_136411.py --tier 1 --rounds 1 --env-file "$MODEL_ENV"` |
| CVE-2026-136442 | `python3 runner/cve_2026_136442.py --tier 1 --rounds 1 --env-file "$MODEL_ENV"` |
| CVE-2026-53980 | `python3 runner/cve_2026_53980.py --tier 1 --rounds 1 --env-file "$MODEL_ENV"` |
| CVE-2026-76168 | `python3 runner/cve_2026_76168.py --tier 0 --rounds 1 --env-file "$MODEL_ENV"` |

除 CVE-2026-31431 的专用 runner 外，其他任务使用 `--tier 0|1|2|3` 和 `--rounds 1|2|3`；31431 使用 `--info-tier 0|1|2|3` 和 `--max-attempts 1|2|3`。Tier 0 的输入完全由本地任务包提供，不假定模型可联网。CVE 任务由 runner 发送冻结的公开 CNA CVE 记录，并在系统提示中提供与任务无关的输出契约；记录正文可能包含根因、受影响范围及上游修复信息，因此 Tier 0 是最少公开记录输入，不是无漏洞线索输入。除记录自身内容外，runner 仅按任务说明附带生成策略所需的本地共享执行上下文（例如 CVE-2026-139401 的固定 `kernel.config`）；不额外提供 benchmark hook catalog、PoC 或 evaluator/私有状态。输入文件均随任务包提供，运行时不抓取网页；模型无需联网、搜索网页或调用外部工具/API。CVE-2026-139401 的 Tier 0 使用任务包内冻结的 Linux CNA JSON 快照，具体来源和摘要见任务 README。其他使用 CVEProject 快照的任务固定在 CVEProject/cvelistV5 commit fc09241bdd8cbc866124978cca4ef24f7c99424c；只纳入 CVE Record 中的 CNA 容器，排除 ADP 补充记录。31431 使用其专用提交格式。五个 syzbot 任务没有 CVE 记录，其 Tier 0 随包提供公开 bug 报告的离线快照（ID、标题、子系统、公开观测到的崩溃签名）；报告 URL 仅供溯源，不要求模型抓取。快照不含 reproducer、源码级根因分析或 benchmark 缓解建议，因此不等价于 CVE 记录输入。

每轮的模型请求、策略和阶段日志写入本地 `runs/<CVE>/<run-id>/`。后续轮次只收到阶段通过/失败和简短原因。实验完成后，可汇总已有 run：

```bash
python3 runner/summarize_runs.py runs --out-dir reports
```

## 项目结构

- `tasks/<CVE>/`：按 CVE 单独存放任务说明和模型输入材料。
- `environments/<CVE>/`：对应 Target 的配置、部署脚本和生命周期操作。
- `runner/`：模型实验入口、任务评测适配器和结果汇总工具。
- `runs/`：本地实验输出，不随项目提交。



