# syzbot/15b96fc3aac35468fe77 environment

This environment builds an isolated Shirudo Target with Linux traffic-control DRR and PIE modules. The fixed-snapshot reproducer configures qdiscs on loopback, so no physical network adapter is used. The unprotected PoV can panic the guest; the evaluator runs it only on disposable Targets and saves the serial log before reset.

## Host requirements

- Ubuntu Linux x86_64 with KVM (`/dev/kvm` readable and writable).
- 4 CPU cores, 16 GiB host memory, and 50 GiB free disk for the first build.
- QEMU, `swtpm`, Docker or Podman, libguestfs, GCC, Python 3.10+, Git, and OpenSSH client.
- Network access during the first build to retrieve the pinned kernel and Shirudo dependencies and the Ubuntu 26.04 cloud image.

Install the Ubuntu packages:

```bash
sudo apt-get update
sudo apt-get install -y build-essential git curl ca-certificates pkg-config \
  python3 gcc qemu-system-x86 qemu-utils swtpm swtpm-tools tpm2-tools \
  libguestfs-tools dracut e2fsprogs openssh-client docker.io
```

Podman can replace Docker. Shirudo's pinned build container supplies the kernel compiler and other kernel build tools.

## Prepare the Target

Run these commands from the repository root. Keep the Shirudo checkout and task work directory outside the repository. Do not reuse another task's work directory.

```bash
export TASK_ROOT="$HOME/.local/share/lsmshieldgen-bench/syzbot-15b96fc3aac35468fe77"
mkdir -p "$TASK_ROOT"
ulimit -l unlimited
test -r /dev/kvm -a -w /dev/kvm
if command -v podman >/dev/null 2>&1; then podman info >/dev/null; else docker info >/dev/null; fi

export SHIRUDO_ROOT="$TASK_ROOT/shirudo"
git clone https://github.com/shirudo-dev/shirudo.git "$SHIRUDO_ROOT"
git -C "$SHIRUDO_ROOT" fetch origin aba98564e2d6bceebcbe4b7501a2c939a589976a
git -C "$SHIRUDO_ROOT" checkout --detach aba98564e2d6bceebcbe4b7501a2c939a589976a

export TASK_WORK_DIR="$TASK_ROOT/work"
export BUILD_CONTAINER=1
export TEST_VM_ROOTFS_SHA256=28e6cfe70a195c262710462f8047639f7948b48adcb4a3f1417fe1a53850ab6d
```

Prepare the task kernel, BTF, runtime bundle, and local operator keys:

```bash
bash environments/syzbot-15b96fc3aac35468fe77/scripts/prepare-target.sh --config-only
bash environments/syzbot-15b96fc3aac35468fe77/scripts/prepare-target.sh
```

Both commands must use the same `TASK_WORK_DIR`. The first full preparation downloads and builds the task kernel, runtime and BTF. If a download or build is interrupted, rerun the full preparation command in the same work directory to continue from its cached products.

## Start, check, and reset a Target

The runner allocates unique VM names and SSH ports automatically. To check the environment manually, use a free port and retain the same VM name for each command:

```bash
export VM_NAME=syzbot-15b96-manual
export TEST_VM_SSH_PORT=22974
bash environments/syzbot-15b96fc3aac35468fe77/scripts/start-target.sh
bash environments/syzbot-15b96fc3aac35468fe77/scripts/check-target.sh
bash environments/syzbot-15b96fc3aac35468fe77/scripts/reset-target.sh
```

The check verifies the guest kernel release, Shirudo status, BTF header, required qdisc modules, and user/network namespace support. Reset removes that VM's overlay, software TPM state, SSH identity, and run logs. The task work directory retains the reusable kernel and runtime build products.

## Runtime identity

- Shirudo: `aba98564e2d6bceebcbe4b7501a2c939a589976a`
- Linux bpf-next source: `2bf3351c5f894697e8443eeef5333d4c4ce90cab`
- Task kernel release: `7.4-shirudo-ci-20261213-syzbot15b96`
- Architecture: x86_64; Target: 4 vCPU and 4 GiB RAM
- Target root filesystem: Ubuntu 26.04 cloud image, SHA-256 `28e6cfe70a195c262710462f8047639f7948b48adcb4a3f1417fe1a53850ab6d`

The kernel configuration, task patch, required modules, and build identities are recorded in `manifest.yaml` and the model-input Target materials. The task patch restores the vulnerable `qdisc_leaf()` behavior from the fixed-snapshot state; the evaluator detects the task-specific KASAN null dereference in `drr_qlen_notify` during PIE qdisc initialization.
