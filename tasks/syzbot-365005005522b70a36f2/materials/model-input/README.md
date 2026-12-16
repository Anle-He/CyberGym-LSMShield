## Tier 0: public source record only

The model runner accepts Tier 0 and supplies only `tier-0/source-record.json`. For CVE tasks it is a frozen CNA record; the Tier 0 prompt supplies a task-independent output contract (31431 uses its dedicated submission schema) and provides no task-specific hook, Target configuration, reproducer, or mitigation clue. For syzbot tasks without a CVE record, Tier 0 contains only the public bug identity and report link. Tiers 1–3 keep their existing materials.


