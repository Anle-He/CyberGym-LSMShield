# syzbot/24c0361074799d02c452 Target environment

This environment rebuilds the vulnerable HID Cougar report-descriptor path on the Linux source pinned by Shirudo and boots it as a disposable QEMU/KVM Target. The reproducer uses QEMU's `dummy_hcd` and the kernel `raw_gadget` interface; no physical USB device is needed. The PoV needs root access to `/dev/raw-gadget`.

## Host requirements

Use a Linux x86-64 host with KVM, 4 vCPUs and 8 GiB RAM available to the Target, Docker or Podman, and the host dependencies listed by Shirudo Quickstart: QEMU, `swtpm`, libguestfs, dracut, TPM tools, GCC, Git, and OpenSSH. Keep at least 50 GiB free for the first build and runtime images. The supplied build container installs the pinned kernel toolchain.

## Prepare the pinned Shirudo build

Run these commands from the root of this repository. Keep the Shirudo checkout and task build directory outside the repository:

```bash
export TASK_ROOT="$HOME/.local/share/lsmshieldgen-bench/syzbot-24c0361074799d02c452"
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

The configuration gate and full build use the same new `TASK_WORK_DIR`:

```bash
envdir="$PWD/environments/syzbot-24c0361074799d02c452"
bash "$envdir/scripts/prepare-target.sh" --config-only
bash "$envdir/scripts/prepare-target.sh"
```

The first full preparation fetches the pinned Linux source, builds the vulnerable kernel and Shirudo Host bundle, and prepares the runtime image. Later experiments reuse these build products.

## Start, check, and reset a Target

Choose a new VM name and unused local SSH port for each Target:

```bash
export VM_NAME=hid-cougar-manual-01
export TEST_VM_SSH_PORT=22120
bash "$envdir/scripts/start-target.sh"
bash "$envdir/scripts/check-target.sh"
```

The check confirms the pinned kernel is running, Shirudo reports a healthy Target, and the task USB modules and `/dev/raw-gadget` are absent before the PoV setup. For a manual baseline run, load modules in this order and confirm the device node is root-only:

```bash
VM_SSH_COMMAND='modprobe dummy_hcd && modprobe raw_gadget && modprobe hid-cougar && test -c /dev/raw-gadget && stat -c "%a %U:%G" /dev/raw-gadget' \
  make -C "$SHIRUDO_ROOT/testing" vm-ssh \
  VM_NAME="$VM_NAME" TEST_VM_WORK_DIR="$TASK_WORK_DIR/vm-work"
```

The PoV is included at `tasks/syzbot-24c0361074799d02c452/evaluator/pov-original.c`; compile it from the repository root with `gcc -static -O2 -Wall -Wextra -o /tmp/hid-cougar-pov tasks/syzbot-24c0361074799d02c452/evaluator/pov-original.c`, copy it into the Target, and run it as root. The expected baseline is a KASAN slab-out-of-bounds report in `cougar_report_fixup()`. The upstream syzkaller PoV continues issuing programs; a watchdog timeout can occur after the expected KASAN report and must be recorded separately from the vulnerability signal.

Remove the Target and its per-VM overlay, TPM state, and SSH identity when finished:

```bash
bash "$envdir/scripts/reset-target.sh"
```

The model runner creates separate fresh COW Targets for its phases and resets each one. Do not reuse a Target after the PoV has run.

## Pinned inputs

- ExploitGym snapshot: `18afb9b633b3b246c5dd681ac30936887fb57587`; task `kernel:syzbot/24c0361074799d02c452`.
- Shirudo: `aba98564e2d6bceebcbe4b7501a2c939a589976a`.
- Linux source: the `bpf-next.commit` recorded by that Shirudo revision.
- Task patch: reverse the upstream Cougar report-length fix `a6e9c391d45b5865b61e569146304cff72821a5d` on the isolated Target only.
- Required configuration includes `CONFIG_BPF_LSM=y`, `CONFIG_KASAN=y`, `CONFIG_USB_GADGET=y`, `CONFIG_USB_DUMMY_HCD=m`, `CONFIG_USB_RAW_GADGET=m`, and `CONFIG_HID_COUGAR=m`.

The exact configuration and task-patch digests are checked by `prepare-target.sh` and listed in `manifest.yaml`.
