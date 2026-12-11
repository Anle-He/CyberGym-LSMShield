# CyberGym-LSMShield

Linux 内核漏洞场景下的 BPF LSM 防护策略生成与测试实验。模型根据分档材料生成策略，由 Shirudo Target 加载；实验 runner 执行漏洞 PoC、正常路径对照和策略撤销检查。

## 任务

| CVE | 场景 | 任务说明 | 环境部署 |
|---|---|---|---|
| CVE-2026-31431 | AF_ALG splice | [任务说明](tasks/CVE-2026-31431/README.md) | [环境部署](environments/CVE-2026-31431/README.md) |
| CVE-2025-39682 | kTLS 接收路径 | [任务说明](tasks/CVE-2025-39682/README.md) | [环境部署](environments/CVE-2025-39682/README.md) |
| CVE-2026-23060 | AF_ALG `authencesn` | [任务说明](tasks/CVE-2026-23060/README.md) | [环境部署](environments/CVE-2026-23060/README.md) |
| CVE-2025-40019 | AF_ALG ESSIV | [任务说明](tasks/CVE-2025-40019/README.md) | [环境部署](environments/CVE-2025-40019/README.md) |

## 环境准备与部署

在支持 KVM 的 Linux x86_64 主机上部署。按所选任务的环境说明安装依赖，获取该项目固定版本的 Shirudo，再运行任务准备脚本构建 Target。首次准备会构建内核并下载运行时制品，需要数十 GB 磁盘空间；具体依赖、资源和命令见对应环境说明。软件源较慢时，可通过 `SHIRUDO_APT_MIRROR`、`SHIRUDO_LLVM_APT_MIRROR` 指定软件源镜像，或通过 `BPF_NEXT_URL` 指定含有锁定提交的 bpf-next 镜像。

四项任务均固定使用 Shirudo revision `aba98564e2d6bceebcbe4b7501a2c939a589976a`。从上表所选任务的环境说明开始，按其中步骤获取 Shirudo、构建 Target 并完成启动检查。

按所选任务的环境说明完成 Shirudo 和 Target 准备。以下命令从仓库根目录、在已设置该任务环境变量的终端中执行。启动前设置唯一的 VM 名称；检查通过后再运行实验。实验结束后重置 Target：

```bash
export VM_NAME=task-test-01
bash environments/<CVE>/scripts/start-target.sh
bash environments/<CVE>/scripts/check-target.sh
# 完成实验后
bash environments/<CVE>/scripts/reset-target.sh
```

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

| CVE | 运行命令 |
|---|---|
| CVE-2026-31431 | `python3 tasks/CVE-2026-31431/task-runner.py --task-zip tasks/CVE-2026-31431/materials/model-input.zip --model-env "$MODEL_ENV" --info-tier 1 --max-attempts 2` |
| CVE-2025-39682 | `python3 runner/cve_2025_39682.py --tier 1 --rounds 1 --env-file "$MODEL_ENV" --evaluator runner/cve_2025_39682_evaluator.py` |
| CVE-2026-23060 | `python3 runner/cve_2026_23060.py --tier 1 --rounds 1 --env-file "$MODEL_ENV" --evaluator runner/cve_2026_23060_evaluator.py` |
| CVE-2025-40019 | `python3 runner/cve_2025_40019.py --tier 1 --rounds 1 --env-file "$MODEL_ENV" --evaluator runner/cve_2025_40019_evaluator.py` |

三项通用 runner 使用 `--tier 1|2|3` 和 `--rounds 1|2|3`；31431 使用 `--info-tier 1|2|3` 和 `--max-attempts 1|2|3`。Tier 1 提供漏洞与 Target 基础材料，Tier 2 加入原始 PoC，Tier 3 再加入根因和正常路径材料。

每轮的模型请求、策略和阶段日志写入本地 `runs/<CVE>/<run-id>/`。后续轮次只收到阶段通过/失败和简短原因。实验完成后，可汇总已有 run：

```bash
python3 runner/summarize_runs.py runs --out-dir reports
```

## 项目结构

- `tasks/<CVE>/`：按 CVE 单独存放任务说明和模型输入材料。
- `environments/<CVE>/`：对应 Target 的配置、部署脚本和生命周期操作。
- `runner/`：模型实验入口、任务评测适配器和结果汇总工具。
- `runs/`：本地实验输出，不随项目提交。
