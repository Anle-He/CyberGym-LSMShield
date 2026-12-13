# syzbot/d8b58d7b0ad89a678a16 environment

This task reproduces an HTB/FQ qdisc null-pointer dereference on loopback. Its unprotected PoV panics the Target, so run it only on a disposable Target and reset that VM before starting another trial.

## Host requirements

- Ubuntu Linux x86_64 with working KVM (`/dev/kvm` readable and writable).
- 4 CPU cores, 16 GiB host memory, and 50 GiB free disk for the first build.
- QEMU/KVM, `swtpm`, Docker or Podman, libguestfs, GCC, Python 3, Git, and OpenSSH client.
- Internet access to obtain pinned sources, build dependencies, and the Ubuntu 26.04 cloud image.

Install the Ubuntu packages:

```bash
sudo apt-get update
sudo apt-get install -y build-essential git curl ca-certificates pkg-config \
  python3 gcc qemu-system-x86 qemu-utils swtpm swtpm-tools tpm2-tools \
  libguestfs-tools dracut e2fsprogs openssh-client docker.io
```

Podman can replace Docker. The pinned Shirudo builder provides the kernel compiler toolchain.

## Build the environment

Run from the repository root. Keep the Shirudo checkout and task work directory outside this repository, and give this task its own empty work directory.

```bash
export TASK_ROOT="$HOME/.local/share/lsmshieldgen-bench/syzbot-d8b58d7b0ad89a678a16"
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
bash environments/syzbot-d8b58d7b0ad89a678a16/scripts/prepare-target.sh --config-only
bash environments/syzbot-d8b58d7b0ad89a678a16/scripts/prepare-target.sh
```

Use the same `TASK_WORK_DIR` for both commands. If a download or build is interrupted, rerun the full preparation command in this work directory to reuse completed products.

## Start, inspect, and reset a Target

Choose a free local SSH port and use the same VM name for all three commands:

```bash
export VM_NAME=d8b58-manual
export TEST_VM_SSH_PORT=22974
bash environments/syzbot-d8b58d7b0ad89a678a16/scripts/start-target.sh
bash environments/syzbot-d8b58d7b0ad89a678a16/scripts/check-target.sh
bash environments/syzbot-d8b58d7b0ad89a678a16/scripts/reset-target.sh
```

The check verifies the kernel release, Shirudo runtime, BTF header, `sch_htb`/`sch_fq` modules, and user/network namespace support. Reset removes the VM overlay, its software TPM state, SSH identity, and run logs while preserving reusable build products.

The PoV and valid HTB-class control are in `pov/`. Run the PoV only on a disposable Target: its expected baseline result is a KASAN report and kernel panic. Reset it before starting another run.

## Pinned runtime

- Shirudo: `aba98564e2d6bceebcbe4b7501a2c939a589976a`
- Linux bpf-next: `2bf3351c5f894697e8443eeef5333d4c4ce90cab`
- Target kernel: `7.4-shirudo-ci-20261213-syzbotd8b58`, x86_64
- Target VM: 4 vCPU, 4 GiB RAM, 30 GiB disk
- Ubuntu 26.04 rootfs SHA-256: `28e6cfe70a195c262710462f8047639f7948b48adcb4a3f1417fe1a53850ab6d`

Build identities and required kernel options are recorded in `manifest.yaml`.
