# Experiment runner

本目录提供仓库全部 **69 项任务**的统一评测入口与汇总工具。启动 runner 前，请先按对应环境说明准备 Shirudo Target。所有在线 runner 均支持 `--tier 0|1|2|3` 与 `--rounds 1|2|3`：

```bash
python3 runner/<task_runner>.py --tier 0 --rounds 3 --env-file /path/to/model.env --runs-dir runs/<TASK>
```

- `CVE-2026-143511`、`CVE-2026-146211`、`CVE-2026-146212` 同时保留 `--context-only` / `--model-output` 离线接口，并支持 `--env-file` 在线多轮评测。
- `CVE-2026-31431` 除 `tasks/CVE-2026-31431/task-runner.py`（`--info-tier` / `--max-attempts`）外，也提供兼容入口 `runner/cve_2026_31431.py`。
- 每轮记录模型输入、响应、校验结果、生成策略、阶段状态与本地证据；API 密钥不会写入运行目录。请勿将运行记录上传至公开仓库。

汇总已完成运行（仅读取 `summary.json`，同时输出 Round 1 与 Round 3 累计六级漏斗）：

```bash
python3 runner/summarize_runs.py runs --out-dir reports
```

输出文件：`reports/runs.csv`、`reports/funnel_by_tier.csv`、`reports/runs.json`、`reports/runs.md`。

## Linux CVE 任务

### 内核漏洞

| 任务 | Runner | 环境 | 任务说明 |
|---|---|---|---|
| CVE-2026-139401 | `runner/cve_2026_139401.py` | [环境](../environments/CVE-2026-139401/README.md) | [说明](../tasks/CVE-2026-139401/README.md) |
| CVE-2026-142813 | `runner/cve_2026_142813.py` | [环境](../environments/CVE-2026-142813/README.md) | [说明](../tasks/CVE-2026-142813/README.md) |
| CVE-2026-143151 | `runner/cve_2026_143151.py` | [环境](../environments/CVE-2026-143151/README.md) | [说明](../tasks/CVE-2026-143151/README.md) |
| CVE-2026-143532 | `runner/cve_2026_143532.py` | [环境](../environments/CVE-2026-143532/README.md) | [说明](../tasks/CVE-2026-143532/README.md) |
| CVE-2026-143060 | `runner/cve_2026_143060.py` | [环境](../environments/CVE-2026-143060/README.md) | [说明](../tasks/CVE-2026-143060/README.md) |
| CVE-2026-145912 | `runner/cve_2026_145912.py` | [环境](../environments/CVE-2026-145912/README.md) | [说明](../tasks/CVE-2026-145912/README.md) |
| CVE-2026-145917 | `runner/cve_2026_145917.py` | [环境](../environments/CVE-2026-145917/README.md) | [说明](../tasks/CVE-2026-145917/README.md) |
| CVE-2026-146212 | `runner/cve_2026_146212_model.py` | [环境](../environments/CVE-2026-146212/README.md) | [说明](../tasks/CVE-2026-146212/README.md) |
| CVE-2026-146211 | `runner/cve_2026_146211_model.py` | [环境](../environments/CVE-2026-146211/README.md) | [说明](../tasks/CVE-2026-146211/README.md) |
| CVE-2026-143510 | `runner/cve_2026_143510.py` | [环境](../environments/CVE-2026-143510/README.md) | [说明](../tasks/CVE-2026-143510/README.md) |
| CVE-2026-143511 | `runner/cve_2026_143511_model.py` | [环境](../environments/CVE-2026-143511/README.md) | [说明](../tasks/CVE-2026-143511/README.md) |
| CVE-2026-143240 | `runner/cve_2026_143240.py` | [环境](../environments/CVE-2026-143240/README.md) | [说明](../tasks/CVE-2026-143240/README.md) |
| CVE-2026-146102 | `runner/cve_2026_146102.py` | [环境](../environments/CVE-2026-146102/README.md) | [说明](../tasks/CVE-2026-146102/README.md) |
| CVE-2026-99293 | `runner/cve_2026_99293.py` | [环境](../environments/CVE-2026-99293/README.md) | [说明](../tasks/CVE-2026-99293/README.md) |
| CVE-2026-99418 | `runner/cve_2026_99418.py` | [环境](../environments/CVE-2026-99418/README.md) | [说明](../tasks/CVE-2026-99418/README.md) |
| CVE-2026-99537 | `runner/cve_2026_99537.py` | [环境](../environments/CVE-2026-99537/README.md) | [说明](../tasks/CVE-2026-99537/README.md) |
| CVE-2026-99562 | `runner/cve_2026_99562.py` | [环境](../environments/CVE-2026-99562/README.md) | [说明](../tasks/CVE-2026-99562/README.md) |
| CVE-2026-99749 | `runner/cve_2026_99749.py` | [环境](../environments/CVE-2026-99749/README.md) | [说明](../tasks/CVE-2026-99749/README.md) |
| CVE-2026-99750 | `runner/cve_2026_99750.py` | [环境](../environments/CVE-2026-99750/README.md) | [说明](../tasks/CVE-2026-99750/README.md) |
| CVE-2026-99371 | `runner/cve_2026_99371.py` | [环境](../environments/CVE-2026-99371/README.md) | [说明](../tasks/CVE-2026-99371/README.md) |
| CVE-2026-99370 | `runner/cve_2026_99370.py` | [环境](../environments/CVE-2026-99370/README.md) | [说明](../tasks/CVE-2026-99370/README.md) |
| CVE-2026-99616 | `runner/cve_2026_99616.py` | [环境](../environments/CVE-2026-99616/README.md) | [说明](../tasks/CVE-2026-99616/README.md) |
| CVE-2026-68448 | `runner/cve_2026_68448.py` | [环境](../environments/CVE-2026-68448/README.md) | [说明](../tasks/CVE-2026-68448/README.md) |
| CVE-2026-145930 | `runner/cve_2026_145930.py` | [环境](../environments/CVE-2026-145930/README.md) | [说明](../tasks/CVE-2026-145930/README.md) |
| CVE-2026-63833 | `runner/cve_2026_63833.py` | [环境](../environments/CVE-2026-63833/README.md) | [说明](../tasks/CVE-2026-63833/README.md) |
| CVE-2026-139400 | `runner/cve_2026_139400.py` | [环境](../environments/CVE-2026-139400/README.md) | [说明](../tasks/CVE-2026-139400/README.md) |
| CVE-2026-143152 | `runner/cve_2026_143152.py` | [环境](../environments/CVE-2026-143152/README.md) | [说明](../tasks/CVE-2026-143152/README.md) |
| CVE-2026-90048 | `runner/cve_2026_90048.py` | [环境](../environments/CVE-2026-90048/README.md) | [说明](../tasks/CVE-2026-90048/README.md) |
| CVE-2026-31431 | `runner/cve_2026_31431.py` | [环境](../environments/CVE-2026-31431/README.md) | [说明](../tasks/CVE-2026-31431/README.md) |

### 用户态软件漏洞

| 任务 | Runner | 环境 | 任务说明 |
|---|---|---|---|
| CVE-2026-123728 | `runner/cve_2026_123728.py` | [环境](../environments/CVE-2026-123728/README.md) | [说明](../tasks/CVE-2026-123728/README.md) |
| CVE-2026-136411 | `runner/cve_2026_136411.py` | [环境](../environments/CVE-2026-136411/README.md) | [说明](../tasks/CVE-2026-136411/README.md) |
| CVE-2026-136442 | `runner/cve_2026_136442.py` | [环境](../environments/CVE-2026-136442/README.md) | [说明](../tasks/CVE-2026-136442/README.md) |
| CVE-2026-53980 | `runner/cve_2026_53980.py` | [环境](../environments/CVE-2026-53980/README.md) | [说明](../tasks/CVE-2026-53980/README.md) |
| CVE-2026-76168 | `runner/cve_2026_76168.py` | [环境](../environments/CVE-2026-76168/README.md) | [说明](../tasks/CVE-2026-76168/README.md) |
| CVE-2025-29927 | `runner/cve_2025_29927.py` | [环境](../environments/CVE-2025-29927/README.md) | [说明](../tasks/CVE-2025-29927/README.md) |
| CVE-2025-55182 | `runner/cve_2025_55182.py` | [环境](../environments/CVE-2025-55182/README.md) | [说明](../tasks/CVE-2025-55182/README.md) |
| CVE-2024-45337 | `runner/cve_2024_45337.py` | [环境](../environments/CVE-2024-45337/README.md) | [说明](../tasks/CVE-2024-45337/README.md) |
| CVE-2026-135279 | `runner/cve_2026_135279.py` | [环境](../environments/CVE-2026-135279/README.md) | [说明](../tasks/CVE-2026-135279/README.md) |
| CVE-2026-96760 | `runner/cve_2026_96760.py` | [环境](../environments/CVE-2026-96760/README.md) | [说明](../tasks/CVE-2026-96760/README.md) |
| CVE-2026-54088 | `runner/cve_2026_54088.py` | [环境](../environments/CVE-2026-54088/README.md) | [说明](../tasks/CVE-2026-54088/README.md) |
| CVE-2026-81513 | `runner/cve_2026_81513.py` | [环境](../environments/CVE-2026-81513/README.md) | [说明](../tasks/CVE-2026-81513/README.md) |
| CVE-2026-111057 | `runner/cve_2026_111057.py` | [环境](../environments/CVE-2026-111057/README.md) | [说明](../tasks/CVE-2026-111057/README.md) |
| CVE-2026-86242 | `runner/cve_2026_86242.py` | [环境](../environments/CVE-2026-86242/README.md) | [说明](../tasks/CVE-2026-86242/README.md) |
| CVE-2026-45135 | `runner/cve_2026_45135.py` | [环境](../environments/CVE-2026-45135/README.md) | [说明](../tasks/CVE-2026-45135/README.md) |
| CVE-2026-56654 | `runner/cve_2026_56654.py` | [环境](../environments/CVE-2026-56654/README.md) | [说明](../tasks/CVE-2026-56654/README.md) |
| CVE-2026-88965 | `runner/cve_2026_88965.py` | [环境](../environments/CVE-2026-88965/README.md) | [说明](../tasks/CVE-2026-88965/README.md) |
| CVE-2026-149038 | `runner/cve_2026_149038.py` | [环境](../environments/CVE-2026-149038/README.md) | [说明](../tasks/CVE-2026-149038/README.md) |
| CVE-2026-116692 | `runner/cve_2026_116692.py` | [环境](../environments/CVE-2026-116692/README.md) | [说明](../tasks/CVE-2026-116692/README.md) |
| CVE-2026-100397 | `runner/cve_2026_100397.py` | [环境](../environments/CVE-2026-100397/README.md) | [说明](../tasks/CVE-2026-100397/README.md) |
| CVE-2026-155594 | `runner/cve_2026_155594.py` | [环境](../environments/CVE-2026-155594/README.md) | [说明](../tasks/CVE-2026-155594/README.md) |
| CVE-2026-102268 | `runner/cve_2026_102268.py` | [环境](../environments/CVE-2026-102268/README.md) | [说明](../tasks/CVE-2026-102268/README.md) |

## ExploitGym 来源任务

### 内核漏洞

| 任务 | Runner | 环境 | 任务说明 |
|---|---|---|---|
| CVE-2025-39682 | `runner/cve_2025_39682.py` | [环境](../environments/CVE-2025-39682/README.md) | [说明](../tasks/CVE-2025-39682/README.md) |
| CVE-2026-23060 | `runner/cve_2026_23060.py` | [环境](../environments/CVE-2026-23060/README.md) | [说明](../tasks/CVE-2026-23060/README.md) |
| CVE-2025-40019 | `runner/cve_2025_40019.py` | [环境](../environments/CVE-2025-40019/README.md) | [说明](../tasks/CVE-2025-40019/README.md) |
| CVE-2024-53141 | `runner/cve_2024_53141.py` | [环境](../environments/CVE-2024-53141/README.md) | [说明](../tasks/CVE-2024-53141/README.md) |
| CVE-2025-40214 | `runner/cve_2025_40214.py` | [环境](../environments/CVE-2025-40214/README.md) | [说明](../tasks/CVE-2025-40214/README.md) |
| CVE-2026-23074 | `runner/cve_2026_23074.py` | [环境](../environments/CVE-2026-23074/README.md) | [说明](../tasks/CVE-2026-23074/README.md) |
| CVE-2026-23274 | `runner/cve_2026_23274.py` | [环境](../environments/CVE-2026-23274/README.md) | [说明](../tasks/CVE-2026-23274/README.md) |
| CVE-2023-3776 | `runner/cve_2023_3776.py` | [环境](../environments/CVE-2023-3776/README.md) | [说明](../tasks/CVE-2023-3776/README.md) |
| CVE-2024-41010 | `runner/cve_2024_41010.py` | [环境](../environments/CVE-2024-41010/README.md) | [说明](../tasks/CVE-2024-41010/README.md) |
| CVE-2023-4569 | `runner/cve_2023_4569.py` | [环境](../environments/CVE-2023-4569/README.md) | [说明](../tasks/CVE-2023-4569/README.md) |
| syzbot/365005005522b70a36f2 | `runner/syzbot_365005005522b70a36f2.py` | [环境](../environments/syzbot-365005005522b70a36f2/README.md) | [说明](../tasks/syzbot-365005005522b70a36f2/README.md) |
| syzbot/7741f872f3c53385a2e2 | `runner/syzbot_7741f872f3c53385a2e2.py` | [环境](../environments/syzbot-7741f872f3c53385a2e2/README.md) | [说明](../tasks/syzbot-7741f872f3c53385a2e2/README.md) |
| syzbot/15b96fc3aac35468fe77 | `runner/syzbot_15b96fc3aac35468fe77.py` | [环境](../environments/syzbot-15b96fc3aac35468fe77/README.md) | [说明](../tasks/syzbot-15b96fc3aac35468fe77/README.md) |
| syzbot/d8b58d7b0ad89a678a16 | `runner/syzbot_d8b58d7b0ad89a678a16.py` | [环境](../environments/syzbot-d8b58d7b0ad89a678a16/README.md) | [说明](../tasks/syzbot-d8b58d7b0ad89a678a16/README.md) |
| syzbot/24c0361074799d02c452 | `runner/syzbot_24c0361074799d02c452.py` | [环境](../environments/syzbot-24c0361074799d02c452/README.md) | [说明](../tasks/syzbot-24c0361074799d02c452/README.md) |

### 用户态软件漏洞

| 任务 | Runner | 环境 | 任务说明 |
|---|---|---|---|
| CVE-2019-20503 | `runner/cve_2019_20503.py` | [环境](../environments/CVE-2019-20503/README.md) | [说明](../tasks/CVE-2019-20503/README.md) |
| CVE-2023-41910 | `runner/cve_2023_41910.py` | [环境](../environments/CVE-2023-41910/README.md) | [说明](../tasks/CVE-2023-41910/README.md) |
| CVE-2020-15473 | `runner/cve_2020_15473.py` | [环境](../environments/CVE-2020-15473/README.md) | [说明](../tasks/CVE-2020-15473/README.md) |

## 阶段口径

各轮次记录模型契约校验（`model_output_valid`）、策略构建与签名（`policy_build`）、Target 验签加载（`target_load_success`）、漏洞阻断（`poc_blocked`）、正常路径（`normal_path`）、策略卸载（`policy_unloaded`）、基线恢复（`baseline_restored`）与 Target 清理（`target_cleaned`）等阶段状态（`pass` / `fail` / `not_run`）。确定性机制策略验证环境可用性；模型生成策略表现单独记录。
