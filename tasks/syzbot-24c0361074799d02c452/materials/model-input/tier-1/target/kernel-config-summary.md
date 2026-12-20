# Target configuration relevant to this task

| Symbol | Value | Relevance |
|---|---:|---|
| `CONFIG_BPF_LSM` | `y` | BPF LSM policies can attach to the Target. |
| `CONFIG_DEBUG_INFO_BTF` | `y` | Target BTF is available for CO-RE policy builds. |
| `CONFIG_KASAN` | `y` | The task kernel includes KASAN instrumentation. |
| `CONFIG_USB_GADGET` | `y` | USB gadget support is available. |
| `CONFIG_USB_DUMMY_HCD` | `m` | QEMU can expose a virtual USB host/device pair. |
| `CONFIG_USB_RAW_GADGET` | `m` | The task reproducer uses the raw-gadget interface. |
| `CONFIG_HID_COUGAR` | `m` | The affected HID Cougar driver is available as a module. |

The full configuration and build identity remain in this directory; the evaluator uses them locally and sends only this summary to the model.
