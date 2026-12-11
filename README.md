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

使用可访问互联网的 Linux x86_64 主机，需支持 KVM，并安装 QEMU/KVM、swtpm、Docker 或 Podman，以及所选任务环境说明列出的构建依赖。首次准备会下载源码与运行时制品、构建内核并占用数十 GB 工作空间。Shirudo checkout、任务工作目录与本仓库分开放置；每项任务使用独立的空工作目录。

先获取四项任务共用的 Shirudo 固定版本。按所选任务的环境说明安装对应主机依赖后，运行：

```bash
export SHIRUDO_ROOT="$HOME/.local/src/shirudo-aba98564"
mkdir -p "$(dirname "$SHIRUDO_ROOT")"
if [ ! -d "$SHIRUDO_ROOT/.git" ]; then
  git clone https://github.com/shirudo-dev/shirudo.git "$SHIRUDO_ROOT"
fi
git -C "$SHIRUDO_ROOT" fetch origin aba98564e2d6bceebcbe4b7501a2c939a589976a
git -C "$SHIRUDO_ROOT" checkout --detach aba98564e2d6bceebcbe4b7501a2c939a589976a
```

再按上表对应的环境部署说明设置任务工作目录和构建参数，构建该任务的内核与一次性 Target。各任务的内核版本、配置、校验值、依赖、空间要求以及启动、检查和重置命令都列在各自的环境说明中。不要把生成的内核、Target 镜像、密钥或运行日志放进发布目录。

准备完成后，为所选任务设置唯一的 VM 名称，并按该环境说明启动、检查和重置 Target。`check-target.sh` 检查通过后再运行实验：

```bash
export VM_NAME=task-test-01
bash environments/<CVE>/scripts/start-target.sh
bash environments/<CVE>/scripts/check-target.sh
# 完成实验后
bash environments/<CVE>/scripts/reset-target.sh
```

## 运行模型实验

创建仅本机可读的模型环境文件，填写兼容 OpenAI Chat Completions API 的 `BASE_URL`、`API_KEY` 和 `MODEL_ID`。在模型服务侧关闭联网搜索及其他外部工具。不要将 API 凭据、Target SSH 凭据或私有密钥放入仓库。

| CVE | 运行命令 |
|---|---|
| CVE-2026-31431 | `python3 tasks/CVE-2026-31431/task-runner.py --task-zip tasks/CVE-2026-31431/materials/model-input.zip --model-env "$MODEL_ENV" --info-tier 1 --max-attempts 2` |
| CVE-2025-39682 | `python3 runner/cve_2025_39682.py --tier 1 --rounds 1 --env-file "$MODEL_ENV" --evaluator runner/cve_2025_39682_evaluator.py` |
| CVE-2026-23060 | `python3 runner/cve_2026_23060.py --tier 1 --rounds 1 --env-file "$MODEL_ENV" --evaluator runner/cve_2026_23060_evaluator.py` |
| CVE-2025-40019 | `python3 runner/cve_2025_40019.py --tier 1 --rounds 1 --env-file "$MODEL_ENV" --evaluator runner/cve_2025_40019_evaluator.py` |

先设置模型配置文件路径，例如 `export MODEL_ENV=/secure/path/model.env`。三项通用 runner 使用 `--tier 1|2|3` 和 `--rounds 1|2|3`；31431 使用 `--info-tier 1|2|3` 和 `--max-attempts 1|2|3`。Tier 1 提供漏洞与 Target 基础材料，Tier 2 加入原始 PoC，Tier 3 再加入根因和正常路径材料。

每轮的模型请求、策略和阶段日志写入本地 `runs/<CVE>/<run-id>/`。后续轮次只收到阶段通过/失败和简短原因。实验完成后，可汇总已有 run：

```bash
python3 runner/summarize_runs.py runs --out-dir reports
```

## 项目结构

- `tasks/<CVE>/`：按 CVE 单独存放任务说明和模型输入材料。
- `environments/<CVE>/`：对应 Target 的配置、部署脚本和生命周期操作。
- `runner/`：模型实验入口、任务评测适配器和结果汇总工具。
- `runs/`：本地实验输出，不随项目提交。