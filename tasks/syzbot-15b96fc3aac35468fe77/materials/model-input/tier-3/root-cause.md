# Root-cause source notes

These excerpts come from the task's pinned and patched Linux source. The task patch restores the behavior described below so the fixed-snapshot reproducer can reach the same vulnerable path on the Shirudo Target.

In `net/sched/sch_api.c`, `qdisc_leaf()` returns `NULL` when the parent qdisc has no class operations or the requested class does not exist:

```c
static struct Qdisc *qdisc_leaf(struct Qdisc *p, u32 classid,
				struct netlink_ext_ack *extack)
{
	unsigned long cl;
	const struct Qdisc_class_ops *cops = p->ops->cl_ops;

	if (cops == NULL)
		return NULL;
	cl = cops->find(p, classid);

	if (cl == 0)
		return NULL;
	return cops->leaf(p, cl);
}
```

The DRR class callback `drr_qlen_notify()` in `net/sched/sch_drr.c` treats its argument as a valid `struct drr_class *`:

```c
static void drr_qlen_notify(struct Qdisc *csh, unsigned long arg)
{
	struct drr_class *cl = (struct drr_class *)arg;

	list_del_init(&cl->alist);
}
```

The supplied PoV first configures DRR on loopback and then sends a PIE qdisc request associated with a missing class. During qdisc initialization, the null leaf reaches the DRR queue-length notification path; `drr_qlen_notify()` dereferences `cl->alist`. The syzbot trace reports the resulting null-pointer dereference from `pie_init()` through qdisc creation and `__tc_modify_qdisc`.

The normal-path control in this tier replaces and removes root DRR and PIE qdiscs on loopback. It gives a benign root-qdisc workload for checking whether a candidate policy also blocks ordinary task operations.

Source identity: Linux bpf-next commit `2bf3351c5f894697e8443eeef5333d4c4ce90cab` plus the task patch in the environment package. Upstream fix commit: `ffdde7bf5a439aaa1955ebd581f5c64ab1533963`.
