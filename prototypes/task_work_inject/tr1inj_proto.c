// SPDX-License-Identifier: GPL-2.0-only
/*
 * First task_work injection prototype for trizygisk.
 *
 * No ptrace is used. The module maps one private page into the target mm,
 * queues a task_work callback on the target thread, redirects user PC to a
 * small AArch64 stub, and hides the injected VMA from UID 10000+ readers'
 * /proc/<pid>/maps, smaps and numa_maps views through kretprobes on
 * show_map()/show_smap()/show_numa_map(). The kprobe handlers do not touch
 * current: they use the seq_file opener's f_cred, so root keeps the raw
 * maps view.
 *
 * This is an experimental QEMU prototype. It resolves internal kernel
 * functions through kprobes and is not KMI-compliant as an unsigned GKI
 * external module.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/fs.h>
#include <linux/seq_file.h>
#include <linux/miscdevice.h>
#include <linux/slab.h>
#include <linux/list.h>
#include <linux/spinlock.h>
#include <linux/uaccess.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/gfp.h>
#include <linux/highmem.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/task.h>
#include <linux/pid.h>
#include <linux/task_work.h>
#include <linux/ptrace.h>
#include <linux/kprobes.h>
#include <linux/cred.h>
#include <linux/capability.h>
#include <linux/refcount.h>
#include <linux/wait.h>
#include <linux/kthread.h>
#include <linux/workqueue.h>
#include <linux/delay.h>
#include <asm/cacheflush.h>
#include <asm/processor.h>

#define PROTO_IOCTL_MAGIC 'T'
#define PROTO_IOC_INJECT _IOWR(PROTO_IOCTL_MAGIC, 1, struct tr1inj_req)

struct tr1inj_req {
	__u32 pid;
	__u32 reserved;
	__u64 marker_addr;
	__u64 magic;
	__u64 addr;
};

#define PAGE_OFF	0x000
#define DATA_OFF	0x800
#define SNAP_OFF	(DATA_OFF + 16)
#define PROTO_HIDE_MIN_UID	10000
#define PROTO_MAXACTIVE		1024

/*
 * AArch64 stub: x0 = DATA_OFF address in the injected page.
 * The kernel already returns all registers except x0 and pc from pt_regs.
 * Restore x0/x1/x2/x17 and return to saved pc through x16. x16 (IP0) is
 * the only register that stays clobbered because AArch64 needs a GPR for
 * the indirect branch. x17 (IP1) is restored from the saved pt_regs.
 */
static const u32 proto_shellcode[] = {
	0xf9408810, /* ldr x16, [x0, #272] (saved pc) */
	0xf9400001, /* ldr x1, [x0] (marker) */
	0xf9400402, /* ldr x2, [x0, #8] (magic) */
	0xf9000022, /* str x2, [x1] */
	0xf9400c01, /* ldr x1, [x0, #24] (saved x1) */
	0xf9401002, /* ldr x2, [x0, #32] (saved x2) */
	0xf9404c11, /* ldr x17, [x0, #152] (saved x17) */
	0xf9400800, /* ldr x0, [x0, #16] (saved x0) */
	0xd61f0200, /* br x16 */
};

typedef struct vm_area_struct *(*install_special_mapping_fn)(
	struct mm_struct *mm, unsigned long addr, unsigned long len,
	unsigned long vm_flags, const struct vm_special_mapping *spec);
typedef bool (*task_work_cancel_fn)(struct task_struct *task,
				    struct callback_head *cb);
typedef void (*kthread_unuse_mm_fn)(struct mm_struct *mm);

static install_special_mapping_fn install_special_mapping_p;
static task_work_cancel_fn task_work_cancel_p;
static kthread_unuse_mm_fn kthread_unuse_mm_p;

static LIST_HEAD(proto_maps);
static DEFINE_SPINLOCK(proto_maps_lock);
static DEFINE_MUTEX(proto_inject_lock);
static bool proto_force_tw_fail;
module_param_named(force_tw_fail, proto_force_tw_fail, bool, 0644);
MODULE_PARM_DESC(force_tw_fail, "force task_work_add failure (test only)");
static unsigned int proto_pre_lock_delay_ms;
module_param_named(pre_lock_delay_ms, proto_pre_lock_delay_ms, uint, 0644);
MODULE_PARM_DESC(pre_lock_delay_ms, "delay before mmap_write_lock (test only)");
static unsigned int proto_lock_hold_ms;
module_param_named(lock_hold_ms, proto_lock_hold_ms, uint, 0644);
MODULE_PARM_DESC(lock_hold_ms, "hold mmap_write_lock delay (test only)");
static unsigned int proto_post_unlock_delay_ms;
module_param_named(post_unlock_delay_ms, proto_post_unlock_delay_ms, uint, 0644);
MODULE_PARM_DESC(post_unlock_delay_ms, "delay before mmput (test only)");
static atomic_t proto_live_maps = ATOMIC_INIT(0);
static DECLARE_WAIT_QUEUE_HEAD(proto_maps_wq);

struct proto_map;

struct proto_work {
	struct callback_head cb;
	struct proto_map *map;
	unsigned long user_code;
	unsigned long user_data;
};

struct proto_map {
	struct list_head link;
	struct mm_struct *mm; /* mmgrab'd */
	struct task_struct *task; /* get_task_struct'd */
	u32 pid;
	unsigned long addr;
	struct page *page;
	struct page *pages[2];
	struct vm_special_mapping spec;
	refcount_t refs;
	bool listed;
	bool unmapped;
	struct proto_work work;
};

static unsigned long lookup_kallsyms_symbol(const char *name)
{
	struct kprobe kp;
	unsigned long addr;

	memset(&kp, 0, sizeof(kp));
	kp.symbol_name = name;
	if (register_kprobe(&kp) < 0)
		return 0;
	addr = (unsigned long)kp.addr;
	unregister_kprobe(&kp);
	return addr;
}

static void proto_map_release(struct proto_map *m)
{
	if (m->mm) {
		mmdrop(m->mm);
		m->mm = NULL;
	}
	if (m->task) {
		put_task_struct(m->task);
		m->task = NULL;
	}
	if (m->page) {
		__free_pages(m->page, 0);
		m->page = NULL;
	}
	kfree(m);
	module_put(THIS_MODULE);
	if (atomic_dec_and_test(&proto_live_maps))
		wake_up(&proto_maps_wq);
}

static void proto_map_put(struct proto_map *m)
{
	if (refcount_dec_and_test(&m->refs))
		proto_map_release(m);
}

static void proto_map_get(struct proto_map *m)
{
	refcount_inc(&m->refs);
}

/*
 * Called under the target mm's mmap_write_lock when the VMA disappears
 * (munmap, mremap failure, exec, exit) and from our own rollback path.
 * Drop the list ref and cancel a still-pending task_work callback so the
 * work ref is released too. The map itself is freed by the final put.
 */
static void proto_spec_close(const struct vm_special_mapping *sm,
			     struct vm_area_struct *vma)
{
	struct proto_map *m = container_of(sm, struct proto_map, spec);
	u32 pid = m->pid;
	unsigned long addr = m->addr;
	bool listed;

	(void)vma;
	spin_lock(&proto_maps_lock);
	m->unmapped = true;
	listed = m->listed;
	if (listed) {
		list_del_init(&m->link);
		m->listed = false;
	}
	spin_unlock(&proto_maps_lock);

	if (m->task && task_work_cancel_p &&
	    task_work_cancel_p(m->task, &m->work.cb))
		proto_map_put(m); /* work ref */
	if (listed)
		proto_map_put(m); /* list ref */
	pr_info("tr1inj_proto: released pid=%u addr=0x%lx\n", pid, addr);
}

static int proto_spec_mremap(const struct vm_special_mapping *sm,
			     struct vm_area_struct *new_vma)
{
	(void)sm;
	(void)new_vma;
	return -EINVAL;
}

static bool proto_vma_is_hidden(const struct vm_area_struct *vma)
{
	struct proto_map *m;
	bool hidden = false;

	if (!vma)
		return false;
	spin_lock(&proto_maps_lock);
	list_for_each_entry(m, &proto_maps, link) {
		if (m->mm == vma->vm_mm && m->addr == vma->vm_start) {
			hidden = true;
			break;
		}
	}
	spin_unlock(&proto_maps_lock);
	return hidden;
}

/*
 * The kprobe handler must not use current. The seq_file belongs to the file
 * that opened /proc/<pid>/maps, and file->f_cred is the opener's credential,
 * fixed for the file lifetime. Root opens with fsuid 0 and keeps the raw view;
 * only UID 10000+ openers lose the injected VMA record.
 */
struct seq_show_data {
	bool hide;
};

static bool proto_reader_hides(const struct seq_file *m)
{
	const struct file *file;
	const struct cred *cred;

	if (!m)
		return false;
	file = READ_ONCE(m->file);
	if (!file)
		return false;
	cred = READ_ONCE(file->f_cred);
	if (!cred)
		return false;
	return __kuid_val(cred->fsuid) >= PROTO_HIDE_MIN_UID;
}

static int seq_show_pre(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct seq_show_data *d = (struct seq_show_data *)ri->data;
	struct seq_file *m = (struct seq_file *)regs->regs[0];
	struct vm_area_struct *vma = (struct vm_area_struct *)regs->regs[1];

	d->hide = false;
	if (vma && proto_vma_is_hidden(vma) && proto_reader_hides(m))
		d->hide = true;
	return 0;
}

/* A positive return from ->show() makes seq_read_iter discard the record. */
static int seq_show_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct seq_show_data *d = (struct seq_show_data *)ri->data;

	if (d->hide)
		regs->regs[0] = 1;
	return 0;
}

static struct kretprobe proto_map_kp = {
	.entry_handler = seq_show_pre,
	.handler = seq_show_ret,
	.data_size = sizeof(struct seq_show_data),
	.maxactive = PROTO_MAXACTIVE,
	.kp.symbol_name = "show_map",
};

static struct kretprobe proto_smap_kp = {
	.entry_handler = seq_show_pre,
	.handler = seq_show_ret,
	.data_size = sizeof(struct seq_show_data),
	.maxactive = PROTO_MAXACTIVE,
	.kp.symbol_name = "show_smap",
};

static struct kretprobe proto_numa_kp = {
	.entry_handler = seq_show_pre,
	.handler = seq_show_ret,
	.data_size = sizeof(struct seq_show_data),
	.maxactive = PROTO_MAXACTIVE,
	.kp.symbol_name = "show_numa_map",
};
static bool proto_numa_registered;

static unsigned long proto_find_free_addr(struct mm_struct *mm,
					  unsigned long len)
{
	unsigned long cand = 0x1000000000UL; /* 64 GiB, below arm64 39-bit top */
	unsigned long end = TASK_SIZE;

	while (cand + len > cand && cand + len <= end) {
		struct vm_area_struct *vma = find_vma(mm, cand);

		if (!vma)
			return cand;
		if (vma->vm_start >= cand + len)
			return cand;
		if (vma->vm_end >= end)
			break;
		cand = PAGE_ALIGN(vma->vm_end);
	}
	return 0;
}

struct proto_rollback_ctx {
	struct work_struct work;
	struct mm_struct *mm;
	unsigned long addr;
	int ret;
};

/*
 * Unmap our VMA from a foreign mm with mmap bookkeeping in the right mm.
 * do_munmap() updates current->mm, so run vm_munmap() in a workqueue
 * worker that temporarily adopts the target mm.
 */
static void proto_rollback_work(struct work_struct *work)
{
	struct proto_rollback_ctx *ctx =
		container_of(work, struct proto_rollback_ctx, work);

	kthread_use_mm(ctx->mm);
	ctx->ret = vm_munmap(ctx->addr, PAGE_SIZE);
	kthread_unuse_mm_p(ctx->mm);
}

static int proto_rollback_map(struct mm_struct *mm, unsigned long addr)
{
	struct proto_rollback_ctx ctx;

	ctx.mm = mm;
	ctx.addr = addr;
	ctx.ret = 0;
	INIT_WORK(&ctx.work, proto_rollback_work);
	schedule_work(&ctx.work);
	flush_work(&ctx.work);
	return ctx.ret;
}

static void proto_work_cb(struct callback_head *cb)
{
	struct proto_work *w = container_of(cb, struct proto_work, cb);
	struct proto_map *m = w->map;
	bool unmapped;

	spin_lock(&proto_maps_lock);
	unmapped = m->unmapped;
	spin_unlock(&proto_maps_lock);

	/*
	 * An exec can replace the target mm after we queued this work.
	 * Only patch registers when the target still runs our mm.
	 */
	if (!unmapped && READ_ONCE(current->mm) == m->mm) {
		struct pt_regs *regs = task_pt_regs(current);
		void *base = page_address(m->page);

		/* Save the original user register state into the data page. */
		memcpy(base + SNAP_OFF, regs, sizeof(*regs));

		regs->regs[0] = w->user_data;
		regs->pc = w->user_code;
	} else {
		pr_info("tr1inj_proto: work skipped pid=%u mm_changed=%d unmapped=%d\n",
			m->pid, READ_ONCE(current->mm) != m->mm,
			unmapped);
	}
	proto_map_put(m); /* work ref */
}

static long proto_inject_locked(struct tr1inj_req *req)
{
	struct task_struct *task;
	const struct cred *cred;
	struct mm_struct *mm;
	struct proto_map *m, *it;
	struct vm_area_struct *vma;
	unsigned long addr;
	void *base;
	int ret = 0;
	bool dup = false, stale;

	if (req->pid <= 1 || !req->marker_addr || !req->magic)
		return -EINVAL;

	rcu_read_lock();
	task = find_task_by_vpid(req->pid);
	if (task)
		get_task_struct(task);
	rcu_read_unlock();
	if (!task)
		return -ESRCH;

	/* Only Android application UIDs may be targeted. Root and low-UID
	 * system processes are rejected before any mm or VMA work.
	 */
	cred = get_task_cred(task);
	if (!cred || __kuid_val(cred->euid) < PROTO_HIDE_MIN_UID) {
		if (cred)
			put_cred(cred);
		put_task_struct(task);
		return -EPERM;
	}
	put_cred(cred);

	mm = get_task_mm(task);
	if (!mm) {
		put_task_struct(task);
		return -EINVAL;
	}

	spin_lock(&proto_maps_lock);
	list_for_each_entry(it, &proto_maps, link) {
		if (it->task == task || it->mm == mm) {
			dup = true;
			break;
		}
	}
	spin_unlock(&proto_maps_lock);
	if (dup) {
		ret = -EBUSY;
		goto out_mm;
	}

	m = kzalloc(sizeof(*m), GFP_KERNEL);
	if (!m) {
		ret = -ENOMEM;
		goto out_mm;
	}
	if (!try_module_get(THIS_MODULE)) {
		kfree(m);
		m = NULL;
		ret = -ENODEV;
		goto out_mm;
	}
	atomic_inc(&proto_live_maps);
	refcount_set(&m->refs, 1);
	m->task = task;
	get_task_struct(task);
	m->pid = req->pid;

	m->page = alloc_page(GFP_KERNEL | __GFP_ZERO);
	if (!m->page) {
		ret = -ENOMEM;
		proto_map_put(m);
		m = NULL;
		goto out_mm;
	}

	base = page_address(m->page);
	memset(base, 0, PAGE_SIZE);
	memcpy(base + PAGE_OFF, proto_shellcode, sizeof(proto_shellcode));
	*(u64 *)(base + DATA_OFF + 0) = req->marker_addr;
	*(u64 *)(base + DATA_OFF + 8) = req->magic;
	flush_icache_range((unsigned long)base,
			   (unsigned long)base + sizeof(proto_shellcode));

	m->pages[0] = m->page;
	m->pages[1] = NULL;
	m->spec.name = NULL;
	m->spec.pages = m->pages;
	m->spec.close = proto_spec_close;
	m->spec.mremap = proto_spec_mremap;

	mmgrab(mm);
	m->mm = mm;

	if (proto_pre_lock_delay_ms)
		msleep(proto_pre_lock_delay_ms);
	mmap_write_lock(mm);
	/* Reject if an exec replaced or an exit detached target->mm. */
	task_lock(task);
	stale = (task->mm != mm);
	task_unlock(task);
	if (stale) {
		mmap_write_unlock(mm);
		pr_info("tr1inj_proto: stale mm pid=%u\n", req->pid);
		ret = -ESRCH;
		proto_map_put(m);
		m = NULL;
		goto out_mm;
	}
	if (proto_lock_hold_ms)
		msleep(proto_lock_hold_ms);
	addr = proto_find_free_addr(mm, PAGE_SIZE);
	if (!addr) {
		mmap_write_unlock(mm);
		ret = -ENOMEM;
		proto_map_put(m);
		m = NULL;
		goto out_mm;
	}
	vma = install_special_mapping_p(mm, addr, PAGE_SIZE,
		VM_READ | VM_WRITE | VM_EXEC |
		VM_MAYREAD | VM_MAYWRITE | VM_MAYEXEC |
		VM_DONTEXPAND | VM_DONTDUMP | VM_DONTCOPY,
		&m->spec);
	if (IS_ERR(vma)) {
		ret = PTR_ERR(vma);
		mmap_write_unlock(mm);
		proto_map_put(m);
		m = NULL;
		goto out_mm;
	}

	m->addr = addr;
	m->listed = true;
	proto_map_get(m); /* list ref */
	spin_lock(&proto_maps_lock);
	list_add_tail(&m->link, &proto_maps);
	spin_unlock(&proto_maps_lock);

	m->work.map = m;
	m->work.user_code = addr + PAGE_OFF;
	m->work.user_data = addr + DATA_OFF;
	init_task_work(&m->work.cb, proto_work_cb);
	proto_map_get(m); /* work ref */
	if (proto_force_tw_fail)
		ret = -ESRCH;
	else
		ret = task_work_add(task, &m->work.cb, TWA_SIGNAL);
	if (ret) {
		int rb;

		proto_map_put(m); /* work ref */
		mmap_write_unlock(mm);
		pr_warn("tr1inj_proto: task_work_add(pid=%u) failed: %d\n",
			req->pid, ret);
		rb = proto_rollback_map(mm, addr);
		if (rb)
			pr_warn("tr1inj_proto: rollback pid=%u failed: %d\n",
				req->pid, rb);
		proto_map_put(m); /* local ref, close hook drops list ref */
		m = NULL;
		goto out_mm;
	}
	mmap_write_unlock(mm);
	proto_map_put(m); /* local ref */
	m = NULL;

	req->addr = addr;
	pr_info("tr1inj_proto: injected pid=%u addr=0x%lx marker=0x%llx magic=0x%llx\n",
		req->pid, addr, req->marker_addr, req->magic);
	ret = 0;
	if (proto_post_unlock_delay_ms)
		msleep(proto_post_unlock_delay_ms);

out_mm:
	mmput(mm);
	put_task_struct(task);
	return ret;
}

static long proto_inject(struct tr1inj_req *req)
{
	long ret;

	mutex_lock(&proto_inject_lock);
	ret = proto_inject_locked(req);
	mutex_unlock(&proto_inject_lock);
	return ret;
}

static long proto_ioctl(struct file *f, unsigned int cmd, unsigned long arg)
{
	struct tr1inj_req req;
	void __user *ureq = (void __user *)arg;
	long ret;

	if (cmd != PROTO_IOC_INJECT)
		return -ENOTTY;
	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	memset(&req, 0, sizeof(req));
	if (get_user(req.pid, &((struct tr1inj_req __user *)ureq)->pid) ||
	    get_user(req.marker_addr,
		     &((struct tr1inj_req __user *)ureq)->marker_addr) ||
	    get_user(req.magic, &((struct tr1inj_req __user *)ureq)->magic))
		return -EFAULT;
	ret = proto_inject(&req);
	if (ret)
		return ret;
	if (put_user(req.addr, &((struct tr1inj_req __user *)ureq)->addr))
		return -EFAULT;
	return 0;
}

static int proto_open(struct inode *inode, struct file *filp)
{
	return nonseekable_open(inode, filp);
}

static const struct file_operations proto_fops = {
	.owner = THIS_MODULE,
	.open = proto_open,
	.unlocked_ioctl = proto_ioctl,
#ifdef CONFIG_COMPAT
	.compat_ioctl = proto_ioctl,
#endif
};

static struct miscdevice proto_dev = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "tr1inj",
	.fops = &proto_fops,
	.mode = 0600,
};

static int __init proto_init(void)
{
	int ret;

	install_special_mapping_p = (install_special_mapping_fn)
		lookup_kallsyms_symbol("_install_special_mapping");
	task_work_cancel_p = (task_work_cancel_fn)
		lookup_kallsyms_symbol("task_work_cancel");
	kthread_unuse_mm_p = (kthread_unuse_mm_fn)
		lookup_kallsyms_symbol("kthread_unuse_mm");
	if (!install_special_mapping_p || !task_work_cancel_p ||
	    !kthread_unuse_mm_p) {
		pr_err("tr1inj_proto: cannot resolve memory helpers\n");
		return -ENOENT;
	}

	proto_map_kp.kp.symbol_name = "show_map";
	ret = register_kretprobe(&proto_map_kp);
	if (ret) {
		pr_err("tr1inj_proto: register_kretprobe(show_map) failed: %d\n",
		       ret);
		return ret;
	}
	proto_smap_kp.kp.symbol_name = "show_smap";
	ret = register_kretprobe(&proto_smap_kp);
	if (ret) {
		unregister_kretprobe(&proto_map_kp);
		pr_err("tr1inj_proto: register_kretprobe(show_smap) failed: %d\n",
		       ret);
		return ret;
	}
	proto_numa_kp.kp.symbol_name = "show_numa_map";
	ret = register_kretprobe(&proto_numa_kp);
	if (ret) {
		pr_warn("tr1inj_proto: show_numa_map unavailable: %d\n", ret);
	} else {
		proto_numa_registered = true;
	}

	ret = misc_register(&proto_dev);
	if (ret) {
		if (proto_numa_registered)
			unregister_kretprobe(&proto_numa_kp);
		unregister_kretprobe(&proto_smap_kp);
		unregister_kretprobe(&proto_map_kp);
		return ret;
	}
	pr_info("tr1inj_proto: ready\n");
	return 0;
}

static void __exit proto_exit(void)
{
	misc_deregister(&proto_dev);
	if (proto_numa_registered)
		unregister_kretprobe(&proto_numa_kp);
	unregister_kretprobe(&proto_smap_kp);
	unregister_kretprobe(&proto_map_kp);

	/* Each live map pins the module, so no map may remain here. */
	wait_event(proto_maps_wq, atomic_read(&proto_live_maps) == 0);
	pr_info("tr1inj_proto: unloaded\n");
}

module_init(proto_init);
module_exit(proto_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("trizygisk");
MODULE_DESCRIPTION("task_work ptrace-less injection prototype (QEMU only)");
