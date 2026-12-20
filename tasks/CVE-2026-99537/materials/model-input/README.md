## Tier 0: frozen public source snapshot

The runner sends the local `tier-0/source-record.json` and includes the task output contract in its system prompt. Tier 0 is self-contained in the package; the task does not assume model internet or external-tool access. For CVE tasks, the file is a frozen public CNA record and may itself contain root-cause, affected-version, or remediation details. For syzbot tasks, it is a frozen public bug-report snapshot and may contain report details such as subsystem, crash type, and stack excerpt. Tier 0 adds no separate benchmark hook catalog, Target configuration, reproducer, evaluator state, or private result. Tiers 1–3 keep their existing materials.


