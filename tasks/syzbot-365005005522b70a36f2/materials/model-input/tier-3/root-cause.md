# Root cause context

The Vivid capture path validates the compose rectangle against the capture format in `vivid_vid_cap_s_selection()`. The upstream fix makes this validation unconditional rather than conditional on `has_compose_cap`. Without the fix, an oversized compose rectangle can flow into the capture test-pattern path and cause a vmalloc out-of-bounds write in `tpg_fill_plane_pattern()`. The reported stack continues through `tpg_fill_plane_buffer()` and the Vivid capture worker. The task kernel reverts the upstream validation change.
