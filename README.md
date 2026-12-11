# CyberGym-LSMShield

Linux 内核漏洞场景下的 BPF LSM 防护策略生成与测试实验，使用 Shirudo Target 执行策略并观察运行效果。

## 任务

| CVE | 场景 |
|---|---|
| CVE-2026-31431 | AF_ALG splice |
| CVE-2025-39682 | kTLS 接收路径 |
| CVE-2026-23060 | AF_ALG `authencesn` |
| CVE-2025-40019 | AF_ALG ESSIV |

## 开始实验

实验主机需为支持 KVM 的 Linux x86_64 环境，并安装 QEMU/KVM、swtpm、LLVM/Clang、bpftool 和 libbpf。各任务所需依赖版本、内核来源和制品校验值见对应环境清单。

1. 选择一个 CVE，阅读对应 `tasks/<CVE>/` 与 `environments/<CVE>/` 中的说明和清单。
2. 按任务说明准备并检查易受影响的 Target，再启动该任务的实验入口。
3. 设置模型 API 凭据，并在模型侧关闭联网搜索及其他外部工具。
4. 每次实验固定一个模型和材料档位，设置 1–3 轮交互。

| 档位 | 提供给模型的材料 |
|---|---|
| Tier 1 | 漏洞摘要、Target 信息和可用 hook |
| Tier 2 | Tier 1 加原始 PoC/reproducer |
| Tier 3 | Tier 2 加漏洞源码/调用链和正常路径材料 |

后续轮次只向模型反馈阶段通过/失败和简短原因。每轮完整日志保存在本地 `runs/<CVE>/<run-id>/`；API 凭据、私钥和 Target 访问凭据不得放入仓库或日志。批次完成后可汇总已有结果：

```bash
python runner/summarize_runs.py runs --out-dir reports
```

## 项目结构

- `tasks/<CVE>/`：按 CVE 单独存放任务说明和模型材料。
- `environments/<CVE>/`：对应 Target 的配置、部署资产和操作说明。
- `runner/`：实验结果汇总工具。
