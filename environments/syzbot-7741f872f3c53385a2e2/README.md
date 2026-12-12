# syzbot/7741f872f3c53385a2e2 Target environment

This environment builds the vulnerable AFS address-preferences parser on the Shirudo-pinned Linux source and starts it as a disposable QEMU/KVM Target. The PoV writes a malformed token to `/proc/self/net/afs/addr_prefs`; the expected baseline is a one-byte KASAN slab out-of-bounds read in `afs_split_string()`.

## Host requirements

Use Linux x86-64 with KVM, Docker or Podman, and the [Shirudo Quickstart host dependencies](https://docs.shirudo.dev/start/quickstart.html), including QEMU, `swtpm`, libguestfs, dracut, TPM tools, Git, and OpenSSH. Reserve at least 50 GiB for the kernel build, runtime artifacts, and VM workspace. The disposable Target uses 4 vCPUs, 4 GiB RAM, and a 30 GiB disk. The task build container supplies its pinned kernel toolchain.

## Prepare the environment

From the repository root, choose a task workspace outside the Shirudo checkout. Clone Shirudo at the revision recorded in `manifest.yaml`:

```bash
TASK_ROOT="$HOME/.local/share/lsmshieldgen-bench/syzbot-7741f872f3c53385a2e2"
mkdir -p "$TASK_ROOT"
export SHIRUDO_ROOT="$TASK_ROOT/shirudo"
git clone https://github.com/shirudo-dev/shirudo.git "$SHIRUDO_ROOT"
git -C "$SHIRUDO_ROOT" fetch origin aba98564e2d6bceebcbe4b7501a2c939a589976a
git -C "$SHIRUDO_ROOT" checkout --detach aba98564e2d6bceebcbe4b7501a2c939a589976a
export TASK_WORK_DIR="$TASK_ROOT/work"
export BUILD_CONTAINER=1
ulimit -l unlimited
test -r /dev/kvm -a -w /dev/kvm
```

Prepare the Target kernel and Shirudo runtime. Use the same empty `TASK_WORK_DIR` for both commands:

```bash
envdir="$PWD/environments/syzbot-7741f872f3c53385a2e2"
bash "$envdir/scripts/prepare-target.sh" --config-only
bash "$envdir/scripts/prepare-target.sh"
```

## Check and reset a Target

Each manual Target needs a fresh name and unused local SSH port. The runner allocates these automatically and uses separate disposable Targets for each evaluation phase.

```bash
export VM_NAME=syzbot-7741-manual-01
export TEST_VM_SSH_PORT=22081
bash "$envdir/scripts/start-target.sh"
bash "$envdir/scripts/check-target.sh"
```

A manual baseline check can run the one-shot PoV as root. The Target may be affected by the reproducer; reset it immediately afterward and use a new Target for subsequent checks.

```bash
bash "$envdir/scripts/build-pov.sh"
TARGET_KEY="$TASK_WORK_DIR/target-private/$VM_NAME/id_ed25519"
scp -i "$TARGET_KEY" -P "$TEST_VM_SSH_PORT" \
  -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes \
  "$TASK_WORK_DIR/syzbot-7741-repro-once" root@127.0.0.1:/tmp/
ssh -i "$TARGET_KEY" -p "$TEST_VM_SSH_PORT" \
  -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes \
  root@127.0.0.1 'timeout 15s /tmp/syzbot-7741-repro-once; dmesg | grep -E "BUG: KASAN|afs_split_string|slab-out-of-bounds" | tail -20'
bash "$envdir/scripts/reset-target.sh"
```

For model experiments, keep `SHIRUDO_ROOT` and `TASK_WORK_DIR` set in the shell and follow the task command in the repository [README](../../README.md). The evaluator creates fresh Targets and cleans them after each phase. Run records stay under `runs/` and should remain outside public uploads.

## Fixed inputs

The task uses ExploitGym snapshot `18afb9b633b3b246c5dd681ac30936887fb57587`, Shirudo `aba98564e2d6bceebcbe4b7501a2c939a589976a`, and bpf-next `2bf3351c5f894697e8443eeef5333d4c4ce90cab`. The task-specific configuration enables IPv6 RxRPC so AFS initializes in the Target. Configuration and patch hashes, kernel release, and reference artifact digests are recorded in `manifest.yaml`.
