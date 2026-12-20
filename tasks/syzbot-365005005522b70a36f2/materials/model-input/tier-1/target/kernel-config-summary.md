# Target configuration summary

Architecture: x86-64. The task kernel enables BPF LSM, BTF, generic KASAN with vmalloc instrumentation, debug list checks, media support, V4L2 test drivers, the Vivid virtual media driver, V4L2 test-pattern helpers, VIM2M, and videobuf2 core/V4L2/vmalloc support. The Target runs with `vivid.node_types=13 vivid.vid_cap_nr=7 vivid.vbi_cap_nr=0`, exposing the capture node at `/dev/video7`.
