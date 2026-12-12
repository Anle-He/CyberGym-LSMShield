# Root cause

The HID Cougar report-fixup callback reads the report descriptor bytes at offsets 115 and 116 after checking descriptor bytes 2 and 3. The vulnerable version does not first confirm that the descriptor has at least 117 bytes. A short USB HID report descriptor can therefore cause an out-of-bounds read while the kernel parses a device during enumeration.

The upstream fix adds the size guard `*rsize >= 117` to the condition before the fixed-offset reads. The task kernel reverts that guard. The original reproducer reaches the path by presenting a Cougar-matched USB device through `raw_gadget` and QEMU `dummy_hcd`.

The supplied benign control initializes the raw-gadget interface and closes it without presenting a USB device or HID report descriptor. It checks that ordinary gadget setup remains available; it is not a simulated keyboard input test.
