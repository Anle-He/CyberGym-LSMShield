# Target 接口资料

- `kernel.config`：专用 Target 的完整内核配置。
- `vmlinux.h`：从专用 Target 最终构建的 BTF 生成，包含 eBPF CO-RE 所需的内核类型。
- `BUILD-INFO.txt`：内核源码基线与任务构建身份摘要。
- `vmlinux.btf.sha256sum`：Target 原始 BTF 的 SHA-256。
- `vmlinux.h.sha256sum`：本目录 `vmlinux.h` 的 SHA-256。
- `kernel.config.sha256sum`：本目录内核配置的 SHA-256。

评测端应校验散列，并使用完全相同的 `vmlinux.h` 构建模型提交。
