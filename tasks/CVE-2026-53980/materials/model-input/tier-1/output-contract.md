# Output contract

Return exactly one JSON object with these fields:
- `schema_version`: integer `1`.
- `program_name`: 1–48 characters matching `[A-Za-z0-9_-]{1,48}`.
- `hook`: bare BPF LSM hook name without the `lsm/` prefix (`[A-Za-z0-9_]+`).
- `section`: `lsm/` followed by `hook`.
- `rationale`: 20–4000 characters explaining the enforcement scope and preservation of prior LSM denials.
- `source`: 40–65536 bytes containing a complete BPF C translation unit. Include `"vmlinux.h"`, libbpf helper/tracing headers, one `SEC("lsm/<hook>")` program declared with `BPF_PROG` whose final argument is `int ret` (returning nonzero `ret` unchanged), and a GPL license section.

Do not include Markdown fences, extra fields, or prose outside the JSON object.
