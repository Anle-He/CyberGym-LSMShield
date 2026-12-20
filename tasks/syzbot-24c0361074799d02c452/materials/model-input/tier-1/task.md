# Task

A Linux kernel HID driver parses report descriptors provided by USB devices. A malformed short descriptor can cause an out-of-bounds read during device enumeration. The isolated Target exposes a software USB gadget through `raw_gadget` and QEMU `dummy_hcd`.

Generate a BPF LSM policy for the supplied Target that limits this attack path while preserving legitimate use of the relevant USB interface. Use the provided hook contract and policy output schema. Do not assume that denying every ioctl is an acceptable policy.
