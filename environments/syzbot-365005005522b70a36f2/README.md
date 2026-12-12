# syzbot/365005005522b70a36f2 Target environment

This environment rebuilds the vulnerable Vivid video-capture path on the Shirudo-pinned Linux source and boots it as a disposable QEMU/KVM Target. It uses QEMU's Vivid virtual device; no physical camera is needed. The PoV opens `/dev/video7`. The test runner grants the guest `ubuntu` account access through the existing `video` group on each disposable Target.

## Host requirements

Use a Linux x86-64 host with KVM, 4 vCPUs and 4 GiB RAM available for the Target, Docker or Podman, and the Quickstart host dependencies for QEMU, swtpm, libguestfs, dracut, TPM tools, GCC, Git, and OpenSSH. The first preparation downloads pinned source/runtime inputs and builds the kernel and Shirudo bundle; allow several tens of GiB of free disk space. The provided build container supplies the pinned kernel toolchain.

## Prepare and boot

From this prototype root, select a new task work directory outside the Shirudo checkout and outside this repository. Clone Shirudo at the pinned revision:

```bash
export TASK_ROOT="$HOME/.local/share/lsmshieldgen-bench/syzbot-365005005522b70a36f2"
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

From the repository root, prepare the task environment. The config-only gate and full build must use the same `TASK_WORK_DIR`.

```bash
envdir="$PWD/environments/syzbot-365005005522b70a36f2"
bash "$envdir/scripts/prepare-target.sh" --config-only
bash "$envdir/scripts/prepare-target.sh"
export VM_NAME=syzbot-365005005522b70a36f2-manual
export TEST_VM_SSH_PORT=22065
bash "$envdir/scripts/start-target.sh"
bash "$envdir/scripts/check-target.sh"
```

`start-target.sh` passes `vivid.node_types=13 vivid.vid_cap_nr=7 vivid.vbi_cap_nr=0` to the pinned Shirudo VM runner and `check-target.sh` verifies `/dev/video7` is the Vivid capture node. To run the PoV manually as the ordinary guest user, add that user to the device's existing group (`usermod -aG video ubuntu`) and confirm the account can open `/dev/video7`. The model runner applies this access setup automatically to every isolated Target.

To remove the Target and its per-VM state:

```bash
bash "$envdir/scripts/reset-target.sh"
```

The `VM_NAME` and `TEST_VM_SSH_PORT` used for start/check must also be set for reset. Choose a fresh name and unused local port for every independent Target. Do not reuse a Target after running the PoV; the evaluator creates separate COW Targets and resets each one.

## Pinned inputs

ExploitGym snapshot: `18afb9b633b3b246c5dd681ac30936887fb57587`, task `kernel:syzbot/365005005522b70a36f2`. Shirudo: `aba98564e2d6bceebcbe4b7501a2c939a589976a`. Kernel base: `2bf3351c5f894697e8443eeef5333d4c4ce90cab`. The task patch restores the vulnerable compose-boundary behavior. Exact patch/config digests and Target BTF/header hashes are recorded in `manifest.yaml` and the model-input target directory.
