# 输入材料来源

- CVE 背景： [CVE-2026-31431](https://www.cve.org/CVERecord?id=CVE-2026-31431)。
- Reproducer 与控制程序：Shirudo 仓库的 [Shirudo 上游仓库](https://github.com/shirudo-dev/shirudo) 中的 `upatches/kernel-cve/sources/cve-2026-31431-crypto-algif-aead-copy-fail/reproducer/` 示例。提交包中的两个 Python 文件是对应源码副本。
- 内核源码：随任务包交付的 `target-kernel-path.md` 从该 Target 的 `crypto/af_alg.c`、`crypto/algif_aead.c`、`crypto/authencesn.c` 和 `include/linux/socket.h` 提取；文件头记录源码基线。
- Shirudo 架构与挂接语义： [Shirudo 上游仓库](https://github.com/shirudo-dev/shirudo)，本任务 Target 使用的 Shirudo checkout revision 记录在 `../target-manifest.yaml`。

任务包内的源码副本、目标 BTF 头文件和配置是模型输入的权威版本。链接用于来源追溯，不要求模型在执行时访问网络。
