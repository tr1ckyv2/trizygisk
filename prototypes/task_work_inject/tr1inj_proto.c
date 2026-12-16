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
#include <linux/percpu.h>
#include <linux/moduleparam.h>
#include <linux/string.h>
#include <linux/dcache.h>
#include <linux/limits.h>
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
static bool proto_debug;
module_param_named(debug, proto_debug, bool, 0644);
MODULE_PARM_DESC(debug, "enable verbose info logs (default: off)");

#define proto_info(fmt, ...) do { \
	if (READ_ONCE(proto_debug)) \
		pr_info(fmt, ##__VA_ARGS__); \
} while (0)
#define proto_dbg_warn(fmt, ...) do { \
	if (READ_ONCE(proto_debug)) \
		pr_warn(fmt, ##__VA_ARGS__); \
} while (0)
#ifdef TR1INJ_TESTING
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
#endif /* TR1INJ_TESTING */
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
	bool writable;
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
	proto_info("tr1inj_proto: released pid=%u addr=0x%lx\n", pid, addr);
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

	if (!vma || !atomic_read(&proto_live_maps))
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

static bool proto_file_hides(const struct file *file)
{
	const struct cred *cred;

	if (!file)
		return false;
	cred = READ_ONCE(file->f_cred);
	if (!cred)
		return false;
	return __kuid_val(cred->fsuid) >= PROTO_HIDE_MIN_UID;
}

static bool proto_reader_hides(const struct seq_file *m)
{
	if (!m)
		return false;
	return proto_file_hides(READ_ONCE(m->file));
}

static unsigned int proto_hidden_pages(struct mm_struct *mm)
{
	struct proto_map *m;
	unsigned int pages = 0;

	if (!mm || !atomic_read(&proto_live_maps))
		return 0;
	spin_lock(&proto_maps_lock);
	list_for_each_entry(m, &proto_maps, link) {
		if (m->mm == mm)
			pages++;
	}
	spin_unlock(&proto_maps_lock);
	return pages;
}

static unsigned int proto_hidden_data_pages(struct mm_struct *mm)
{
	struct proto_map *m;
	unsigned int pages = 0;

	if (!mm || !atomic_read(&proto_live_maps))
		return 0;
	spin_lock(&proto_maps_lock);
	list_for_each_entry(m, &proto_maps, link) {
		if (m->mm == mm && m->writable)
			pages++;
	}
	spin_unlock(&proto_maps_lock);
	return pages;
}

static int seq_show_pre(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct seq_show_data *d = (struct seq_show_data *)ri->data;
	struct seq_file *m = (struct seq_file *)regs->regs[0];
	struct vm_area_struct *vma = (struct vm_area_struct *)regs->regs[1];

	d->hide = false;
	/* Fast path: root and low-UID readers never touch the hidden list. */
	if (!m || !proto_reader_hides(m))
		return 0;
	if (vma && proto_vma_is_hidden(vma))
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

static DEFINE_PER_CPU(bool, proto_procmap_gate);
static DEFINE_PER_CPU(bool, proto_statm_gate);

struct proto_procmap_data {
	bool prev;
};

static int procmap_ioctl_pre(struct kretprobe_instance *ri,
			     struct pt_regs *regs)
{
	struct proto_procmap_data *d = (struct proto_procmap_data *)ri->data;
	struct file *file = (struct file *)regs->regs[0];
	unsigned int cmd = (unsigned int)regs->regs[1];

	d->prev = this_cpu_read(proto_procmap_gate);
	this_cpu_write(proto_procmap_gate,
		       cmd == PROCMAP_QUERY && proto_file_hides(file));
	return 0;
}

static int procmap_ioctl_ret(struct kretprobe_instance *ri,
			     struct pt_regs *regs)
{
	struct proto_procmap_data *d = (struct proto_procmap_data *)ri->data;

	(void)regs;
	this_cpu_write(proto_procmap_gate, d->prev);
	return 0;
}

static void query_vma_hide(struct pt_regs *regs, bool release_vma_lock)
{
	unsigned long ret = regs->regs[0];
	struct vm_area_struct *vma;

	if (!this_cpu_read(proto_procmap_gate))
		return;
	if (!ret || IS_ERR_VALUE(ret))
		return;
	vma = (struct vm_area_struct *)ret;
	if (!proto_vma_is_hidden(vma))
		return;
	/*
	 * lock_next_vma returns with the VMA read lock held. The normal
	 * caller records it in lock_ctx; when we replace the return value,
	 * we must drop that lock ourselves.
	 */
	if (release_vma_lock)
		vma_end_read(vma);
	regs->regs[0] = (unsigned long)ERR_PTR(-ENOENT);
}

static int query_vma_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	(void)ri;
	query_vma_hide(regs, false);
	return 0;
}

static int query_vma_locked_ret(struct kretprobe_instance *ri,
				struct pt_regs *regs)
{
	(void)ri;
	query_vma_hide(regs, true);
	return 0;
}

static struct kretprobe proto_procmap_kp = {
	.entry_handler = procmap_ioctl_pre,
	.handler = procmap_ioctl_ret,
	.data_size = sizeof(struct proto_procmap_data),
	.maxactive = PROTO_MAXACTIVE,
	.kp.symbol_name = "procfs_procmap_ioctl",
};

static struct kretprobe proto_query_kp = {
	.handler = query_vma_ret,
	.maxactive = PROTO_MAXACTIVE,
	.kp.symbol_name = "query_matching_vma",
};

static struct kretprobe proto_query_fallback_kp = {
	.handler = query_vma_locked_ret,
	.maxactive = PROTO_MAXACTIVE,
	.kp.symbol_name = "lock_next_vma",
};

struct proto_statm_gate_data {
	bool prev;
};

static int statm_gate_pre(struct kretprobe_instance *ri,
			  struct pt_regs *regs)
{
	struct proto_statm_gate_data *d =
		(struct proto_statm_gate_data *)ri->data;
	struct seq_file *m = (struct seq_file *)regs->regs[0];
	bool hide = proto_reader_hides(m);

	d->prev = this_cpu_read(proto_statm_gate);
	if (hide != d->prev)
		this_cpu_write(proto_statm_gate, hide);
	return 0;
}

static int statm_gate_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct proto_statm_gate_data *d =
		(struct proto_statm_gate_data *)ri->data;

	(void)regs;
	this_cpu_write(proto_statm_gate, d->prev);
	return 0;
}

struct proto_statm_data {
	unsigned long *data_ptr;
	unsigned int pages;
	unsigned int data_pages;
};

static int task_statm_pre(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct proto_statm_data *d = (struct proto_statm_data *)ri->data;
	struct mm_struct *mm = (struct mm_struct *)regs->regs[0];

	d->data_ptr = (unsigned long *)regs->regs[3];
	d->pages = 0;
	d->data_pages = 0;
	if (this_cpu_read(proto_statm_gate)) {
		d->pages = proto_hidden_pages(mm);
		d->data_pages = proto_hidden_data_pages(mm);
	}
	return 0;
}

static int task_statm_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct proto_statm_data *d = (struct proto_statm_data *)ri->data;

	if (d->pages) {
		unsigned long size = regs->regs[0];

		regs->regs[0] = size > d->pages ? size - d->pages : 0;
		if (d->data_ptr && d->data_pages) {
			unsigned long data = READ_ONCE(*d->data_ptr);

			WRITE_ONCE(*d->data_ptr,
				   data > d->data_pages ?
				   data - d->data_pages : 0);
		}
	}
	return 0;
}

static struct kretprobe proto_statm_gate_kp = {
	.entry_handler = statm_gate_pre,
	.handler = statm_gate_ret,
	.data_size = sizeof(struct proto_statm_gate_data),
	.maxactive = PROTO_MAXACTIVE,
	.kp.symbol_name = "proc_pid_statm",
};

static struct kretprobe proto_statm_kp = {
	.entry_handler = task_statm_pre,
	.handler = task_statm_ret,
	.data_size = sizeof(struct proto_statm_data),
	.maxactive = PROTO_MAXACTIVE,
	.kp.symbol_name = "task_statm",
};

static void proto_sub_field(char *buf, size_t start, size_t end,
			    const char *key, unsigned long sub_kb)
{
	size_t klen = strlen(key), i;

	for (i = start; i + klen <= end; i++) {
		size_t fstart, fend, p, q;
		unsigned long val = 0;
		char tmp[24];
		int len;

		if (memcmp(buf + i, key, klen) != 0)
			continue;
		fstart = i + klen;
		fend = fstart;
		while (fend < end && buf[fend] == ' ')
			fend++;
		p = fend;
		while (p < end && buf[p] >= '0' && buf[p] <= '9')
			p++;
		if (p == fend)
			return;
		for (q = fend; q < p; q++)
			val = val * 10 + (unsigned long)(buf[q] - '0');
		val = val > sub_kb ? val - sub_kb : 0;
		len = snprintf(tmp, sizeof(tmp), "%lu", val);
		if (len > 0 && (size_t)len <= p - fstart) {
			memset(buf + fstart, ' ', p - fstart);
			memcpy(buf + p - len, tmp, len);
		}
		return;
	}
}

struct proto_task_mem_data {
	struct seq_file *m;
	size_t start;
	unsigned int pages;
	unsigned int data_pages;
};

static int task_mem_pre(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct proto_task_mem_data *d =
		(struct proto_task_mem_data *)ri->data;
	struct seq_file *m = (struct seq_file *)regs->regs[0];
	struct mm_struct *mm = (struct mm_struct *)regs->regs[1];

	d->m = m;
	d->start = m ? m->count : 0;
	d->pages = 0;
	d->data_pages = 0;
	if (m && proto_reader_hides(m)) {
		d->pages = proto_hidden_pages(mm);
		d->data_pages = proto_hidden_data_pages(mm);
	}
	return 0;
}

static int task_mem_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct proto_task_mem_data *d =
		(struct proto_task_mem_data *)ri->data;
	unsigned long sub_kb, data_kb;

	(void)regs;
	if (!d->pages || !d->m || !d->m->buf || d->m->count < d->start)
		return 0;
	sub_kb = (unsigned long)d->pages << (PAGE_SHIFT - 10);
	data_kb = (unsigned long)d->data_pages << (PAGE_SHIFT - 10);
	proto_sub_field(d->m->buf, d->start, d->m->count, "VmSize:\t",
			sub_kb);
	if (data_kb)
		proto_sub_field(d->m->buf, d->start, d->m->count,
				"VmData:\t", data_kb);
	return 0;
}

static struct kretprobe proto_task_mem_kp = {
	.entry_handler = task_mem_pre,
	.handler = task_mem_ret,
	.data_size = sizeof(struct proto_task_mem_data),
	.maxactive = PROTO_MAXACTIVE,
	.kp.symbol_name = "task_mem",
};

static unsigned long proto_dentry_numeric_pid(const struct dentry *dentry)
{
	const char *name;
	unsigned int len, i;
	unsigned long v = 0;

	if (!dentry)
		return 0;
	name = dentry->d_name.name;
	len = dentry->d_name.len;
	if (!name || !len || len > 10)
		return 0;
	for (i = 0; i < len; i++) {
		if (name[i] < '0' || name[i] > '9')
			return 0;
		v = v * 10 + (unsigned long)(name[i] - '0');
	}
	return v;
}

static unsigned long proto_file_proc_pid(const struct file *file)
{
	const struct dentry *dentry;

	if (!file)
		return 0;
	dentry = file->f_path.dentry;
	if (!dentry || !dentry->d_parent)
		return 0;
	return proto_dentry_numeric_pid(dentry->d_parent);
}

static unsigned int proto_pid_hidden_pages(unsigned long pid)
{
	struct proto_map *m;
	unsigned int pages = 0;

	if (!pid || !atomic_read(&proto_live_maps))
		return 0;
	spin_lock(&proto_maps_lock);
	list_for_each_entry(m, &proto_maps, link) {
		if ((unsigned long)m->pid == pid)
			pages++;
	}
	spin_unlock(&proto_maps_lock);
	return pages;
}

static bool proto_pid_hidden_range(unsigned long pid, unsigned long *start,
				   unsigned long *end)
{
	struct proto_map *m;
	bool found = false;

	if (!pid || !atomic_read(&proto_live_maps))
		return false;
	spin_lock(&proto_maps_lock);
	list_for_each_entry(m, &proto_maps, link) {
		if ((unsigned long)m->pid == pid) {
			*start = m->addr;
			*end = m->addr + PAGE_SIZE;
			found = true;
			break;
		}
	}
	spin_unlock(&proto_maps_lock);
	return found;
}

static bool proto_task_hidden_range(const struct task_struct *task,
				    unsigned long *start,
				    unsigned long *end)
{
	struct proto_map *m;
	bool found = false;

	if (!task || !atomic_read(&proto_live_maps))
		return false;
	spin_lock(&proto_maps_lock);
	list_for_each_entry(m, &proto_maps, link) {
		if (m->task == task) {
			*start = m->addr;
			*end = m->addr + PAGE_SIZE;
			found = true;
			break;
		}
	}
	spin_unlock(&proto_maps_lock);
	return found;
}

/*
 * smaps_rollup sums every VMA in the target mm. Our special mapping page
 * contributes Size/Rss/Pss/Private_Clean/Referenced. Subtract the hidden
 * page count from those fields in the seq_file buffer.
 */
struct proto_rollup_data {
	struct seq_file *m;
	size_t start;
	unsigned int pages;
};

static int smaps_rollup_pre(struct kretprobe_instance *ri,
			    struct pt_regs *regs)
{
	struct proto_rollup_data *d = (struct proto_rollup_data *)ri->data;
	struct seq_file *m = (struct seq_file *)regs->regs[0];

	d->m = m;
	d->start = m ? m->count : 0;
	d->pages = 0;
	if (m && proto_reader_hides(m))
		d->pages = proto_pid_hidden_pages(proto_file_proc_pid(m->file));
	return 0;
}

static int smaps_rollup_ret(struct kretprobe_instance *ri,
			    struct pt_regs *regs)
{
	struct proto_rollup_data *d = (struct proto_rollup_data *)ri->data;
	unsigned long sub_kb;

	(void)regs;
	if (!d->pages || !d->m || !d->m->buf || d->m->count < d->start)
		return 0;
	sub_kb = (unsigned long)d->pages << (PAGE_SHIFT - 10);
	proto_sub_field(d->m->buf, d->start, d->m->count, "Size:", sub_kb);
	proto_sub_field(d->m->buf, d->start, d->m->count, "Rss:", sub_kb);
	proto_sub_field(d->m->buf, d->start, d->m->count, "Pss:", sub_kb);
	proto_sub_field(d->m->buf, d->start, d->m->count, "Private_Clean:",
			sub_kb);
	proto_sub_field(d->m->buf, d->start, d->m->count, "Referenced:",
			sub_kb);
	return 0;
}

static struct kretprobe proto_rollup_kp = {
	.entry_handler = smaps_rollup_pre,
	.handler = smaps_rollup_ret,
	.data_size = sizeof(struct proto_rollup_data),
	.maxactive = PROTO_MAXACTIVE,
	.kp.symbol_name = "show_smaps_rollup",
};

static bool proto_stat_pointer_field(int field)
{
	switch (field) {
	case 26: /* startcode */
	case 27: /* endcode */
	case 28: /* startstack */
	case 29: /* kstkesp */
	case 30: /* kstkeip */
	case 45: /* start_data */
	case 46: /* end_data */
	case 47: /* start_brk */
	case 48: /* arg_start */
	case 49: /* arg_end */
	case 50: /* env_start */
	case 51: /* env_end */
		return true;
	default:
		return false;
	}
}

static void proto_sanitize_stat(char *buf, size_t start, size_t end,
				unsigned long hs, unsigned long he)
{
	size_t i = start, close_pos = start;
	bool saw_close = false;
	int idx = 0;

	for (i = start; i < end; i++) {
		if (buf[i] == ')') {
			close_pos = i;
			saw_close = true;
		}
	}
	if (!saw_close)
		return;
	i = close_pos + 1;
	while (i < end) {
		size_t ts, te, q;
		unsigned long val = 0;
		bool digits = true;

		while (i < end && (buf[i] == ' ' || buf[i] == '\t'))
			i++;
		if (i >= end || buf[i] == '\n')
			break;
		ts = i;
		while (i < end && buf[i] != ' ' && buf[i] != '\t' &&
		       buf[i] != '\n')
			i++;
		te = i;
		if (proto_stat_pointer_field(idx + 3)) {
			for (q = ts; q < te; q++) {
				if (buf[q] < '0' || buf[q] > '9') {
					digits = false;
					break;
				}
				val = val * 10 + (unsigned long)(buf[q] - '0');
			}
			if (digits && val >= hs && val < he) {
				for (q = ts; q < te; q++) {
					if (buf[q] >= '0' && buf[q] <= '9')
						buf[q] = '0';
				}
			}
		}
		idx++;
	}
}

struct proto_stat_data {
	struct seq_file *m;
	size_t start;
	unsigned long hs;
	unsigned long he;
	bool hide;
};

static int do_task_stat_pre(struct kretprobe_instance *ri,
			    struct pt_regs *regs)
{
	struct proto_stat_data *d = (struct proto_stat_data *)ri->data;
	struct seq_file *m = (struct seq_file *)regs->regs[0];
	struct task_struct *task = (struct task_struct *)regs->regs[3];

	d->m = m;
	d->start = m ? m->count : 0;
	d->hide = false;
	if (m && task && proto_reader_hides(m) &&
	    proto_task_hidden_range(task, &d->hs, &d->he))
		d->hide = true;
	return 0;
}

static int do_task_stat_ret(struct kretprobe_instance *ri,
			    struct pt_regs *regs)
{
	struct proto_stat_data *d = (struct proto_stat_data *)ri->data;

	(void)regs;
	if (!d->hide || !d->m || !d->m->buf || d->m->count <= d->start)
		return 0;
	proto_sanitize_stat(d->m->buf, d->start, d->m->count, d->hs,
			    d->he);
	return 0;
}

static struct kretprobe proto_stat_kp = {
	.entry_handler = do_task_stat_pre,
	.handler = do_task_stat_ret,
	.data_size = sizeof(struct proto_stat_data),
	.maxactive = PROTO_MAXACTIVE,
	.kp.symbol_name = "do_task_stat",
};

static void proto_kprobe_noop_post(struct kprobe *p, struct pt_regs *regs,
				   unsigned long flags)
{
	(void)p;
	(void)regs;
	(void)flags;
}

/*
 * proc_map_files_readdir() emits each VMA with proc_fill_cache(). Skip that
 * call for our hidden range when the map_files opener is a UID 10000+ reader.
 */
static int map_files_fill_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct file *file = (struct file *)regs->regs[0];
	struct dentry *dentry;
	const char *name;
	unsigned int len;
	unsigned long pid, hs, he;
	char expected[40];
	int elen;

	(void)p;
	if (!proto_file_hides(file))
		return 0;
	dentry = file->f_path.dentry;
	if (!dentry || dentry->d_name.len != 9 ||
	    memcmp(dentry->d_name.name, "map_files", 9) != 0 ||
	    !dentry->d_parent)
		return 0;
	pid = proto_dentry_numeric_pid(dentry->d_parent);
	if (!proto_pid_hidden_range(pid, &hs, &he))
		return 0;
	name = (const char *)regs->regs[2];
	len = (unsigned int)regs->regs[3];
	if (!name)
		return 0;
	elen = snprintf(expected, sizeof(expected), "%lx-%lx", hs, he);
	if (elen <= 0 || len != (unsigned int)elen ||
	    memcmp(name, expected, len) != 0)
		return 0;
	/* Return true to readdir, skipping proc_fill_cache and its dir_emit. */
	regs->regs[0] = 1;
	regs->pc = regs->regs[30];
	return 1;
}

static struct kprobe proto_fill_cache_kp = {
	.pre_handler = map_files_fill_pre,
	.post_handler = proto_kprobe_noop_post,
	.symbol_name = "proc_fill_cache",
};

/*
 * A hidden reader's pagemap_read covering our VMA gets count=0, so the
 * function returns 0 without copying any entry to user memory.
 */
static int pagemap_read_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct file *file = (struct file *)regs->regs[0];
	unsigned long count = (unsigned long)regs->regs[2];
	loff_t *ppos = (loff_t *)regs->regs[3];
	unsigned long pid, hs, he, start, end, entries;
	u64 off;

	(void)p;
	if (!count || !ppos || !proto_file_hides(file))
		return 0;
	pid = proto_file_proc_pid(file);
	if (!pid || !proto_pid_hidden_range(pid, &hs, &he))
		return 0;
	if ((count & 7) || (count >> 3) > (ULONG_MAX / PAGE_SIZE))
		return 0;
	off = READ_ONCE(*ppos);
	if (off < 0 || (off & 7))
		return 0;
	if ((u64)(off >> 3) > (u64)(ULONG_MAX >> PAGE_SHIFT))
		return 0;
	start = (unsigned long)((u64)(off >> 3) << PAGE_SHIFT);
	entries = count >> 3;
	end = start + entries * PAGE_SIZE;
	if (end < start)
		return 0;
	if (start < he && end > hs)
		regs->regs[2] = 0;
	return 0;
}

static struct kprobe proto_pagemap_kp = {
	.pre_handler = pagemap_read_pre,
	.post_handler = proto_kprobe_noop_post,
	.symbol_name = "pagemap_read",
};

static bool proto_procmap_registered;
static bool proto_query_registered;
static bool proto_query_fallback_registered;
static bool proto_statm_gate_registered;
static bool proto_statm_registered;
static bool proto_task_mem_registered;
static bool proto_rollup_registered;
static bool proto_stat_registered;
static bool proto_fill_cache_registered;
static bool proto_pagemap_registered;

static unsigned int proto_probe_missed_total(void)
{
	unsigned int total = READ_ONCE(proto_map_kp.nmissed) +
			     READ_ONCE(proto_smap_kp.nmissed);

	if (proto_numa_registered)
		total += READ_ONCE(proto_numa_kp.nmissed);
	if (proto_procmap_registered)
		total += READ_ONCE(proto_procmap_kp.nmissed);
	if (proto_query_registered)
		total += READ_ONCE(proto_query_kp.nmissed);
	if (proto_query_fallback_registered)
		total += READ_ONCE(proto_query_fallback_kp.nmissed);
	if (proto_statm_gate_registered)
		total += READ_ONCE(proto_statm_gate_kp.nmissed);
	if (proto_statm_registered)
		total += READ_ONCE(proto_statm_kp.nmissed);
	if (proto_task_mem_registered)
		total += READ_ONCE(proto_task_mem_kp.nmissed);
	if (proto_rollup_registered)
		total += READ_ONCE(proto_rollup_kp.nmissed);
	if (proto_stat_registered)
		total += READ_ONCE(proto_stat_kp.nmissed);
	if (proto_fill_cache_registered)
		total += READ_ONCE(proto_fill_cache_kp.nmissed);
	if (proto_pagemap_registered)
		total += READ_ONCE(proto_pagemap_kp.nmissed);
	return total;
}

static int proto_lost_get(char *buffer, const struct kernel_param *kp)
{
	(void)kp;
	return snprintf(buffer, PAGE_SIZE, "%u\n",
			proto_probe_missed_total());
}

static const struct kernel_param_ops proto_lost_ops = {
	.get = proto_lost_get,
};
module_param_cb(hide_lost, &proto_lost_ops, NULL, 0444);

static void proto_unregister_probes(void)
{
	if (proto_pagemap_registered) {
		unregister_kprobe(&proto_pagemap_kp);
		proto_pagemap_registered = false;
	}
	if (proto_fill_cache_registered) {
		unregister_kprobe(&proto_fill_cache_kp);
		proto_fill_cache_registered = false;
	}
	if (proto_stat_registered) {
		unregister_kretprobe(&proto_stat_kp);
		proto_stat_registered = false;
	}
	if (proto_rollup_registered) {
		unregister_kretprobe(&proto_rollup_kp);
		proto_rollup_registered = false;
	}
	if (proto_task_mem_registered) {
		unregister_kretprobe(&proto_task_mem_kp);
		proto_task_mem_registered = false;
	}
	if (proto_statm_registered) {
		unregister_kretprobe(&proto_statm_kp);
		proto_statm_registered = false;
	}
	if (proto_statm_gate_registered) {
		unregister_kretprobe(&proto_statm_gate_kp);
		proto_statm_gate_registered = false;
	}
	if (proto_query_registered) {
		unregister_kretprobe(&proto_query_kp);
		proto_query_registered = false;
	}
	if (proto_query_fallback_registered) {
		unregister_kretprobe(&proto_query_fallback_kp);
		proto_query_fallback_registered = false;
	}
	if (proto_procmap_registered) {
		unregister_kretprobe(&proto_procmap_kp);
		proto_procmap_registered = false;
	}
	if (proto_numa_registered) {
		unregister_kretprobe(&proto_numa_kp);
		proto_numa_registered = false;
	}
	unregister_kretprobe(&proto_smap_kp);
	unregister_kretprobe(&proto_map_kp);
}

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
		proto_info("tr1inj_proto: work skipped pid=%u mm_changed=%d unmapped=%d\n",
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
	/* Publish the non-zero count before the map can appear on the list. */
	smp_mb__after_atomic();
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

#ifdef TR1INJ_TESTING
	if (proto_pre_lock_delay_ms)
		msleep(proto_pre_lock_delay_ms);
#endif
	mmap_write_lock(mm);
	/* Reject if an exec replaced or an exit detached target->mm. */
	task_lock(task);
	stale = (task->mm != mm);
	task_unlock(task);
	if (stale) {
		mmap_write_unlock(mm);
		proto_info("tr1inj_proto: stale mm pid=%u\n", req->pid);
		ret = -ESRCH;
		proto_map_put(m);
		m = NULL;
		goto out_mm;
	}
#ifdef TR1INJ_TESTING
	if (proto_lock_hold_ms)
		msleep(proto_lock_hold_ms);
#endif
	addr = proto_find_free_addr(mm, PAGE_SIZE);
	if (!addr) {
		mmap_write_unlock(mm);
		ret = -ENOMEM;
		proto_map_put(m);
		m = NULL;
		goto out_mm;
	}
	/*
	 * W^X: the stub page is filled above while it is only reachable
	 * through the kernel linear map (writable, NX). The user mapping is
	 * installed read+execute only, and VM_MAYWRITE stays clear so mprotect
	 * cannot make it writable later. arm64 set_memory_ro()/set_memory_x()
	 * are not exported and change_memory_common() rejects linear-map pages
	 * (requires a vmalloc VM_ALLOC area), so there is nothing to flip after
	 * the copy: the page is never mapped writable+executable at the same
	 * time.
	 */
	{
		const unsigned long vm_flags =
			VM_READ | VM_EXEC | VM_MAYREAD | VM_MAYEXEC |
			VM_DONTEXPAND | VM_DONTDUMP | VM_DONTCOPY;

		m->writable = !!(vm_flags & VM_WRITE);
		vma = install_special_mapping_p(mm, addr, PAGE_SIZE,
						vm_flags, &m->spec);
	}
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
#ifdef TR1INJ_TESTING
	if (proto_force_tw_fail)
		ret = -ESRCH;
	else
#endif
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
	proto_info("tr1inj_proto: injected pid=%u addr=0x%lx marker=0x%llx magic=0x%llx\n",
		   req->pid, addr, req->marker_addr, req->magic);
	ret = 0;
#ifdef TR1INJ_TESTING
	if (proto_post_unlock_delay_ms)
		msleep(proto_post_unlock_delay_ms);
#endif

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
		proto_dbg_warn("tr1inj_proto: show_numa_map unavailable: %d\n",
			       ret);
	} else {
		proto_numa_registered = true;
	}

	ret = register_kretprobe(&proto_procmap_kp);
	if (ret) {
		proto_dbg_warn("tr1inj_proto: procfs_procmap_ioctl unavailable: %d\n",
			       ret);
	} else {
		proto_procmap_registered = true;
		ret = register_kretprobe(&proto_query_kp);
		if (!ret) {
			proto_query_registered = true;
		} else {
			proto_dbg_warn("tr1inj_proto: query_matching_vma unavailable: %d, trying lock_next_vma\n",
				       ret);
			ret = register_kretprobe(&proto_query_fallback_kp);
			if (!ret) {
				proto_query_fallback_registered = true;
			} else {
				proto_dbg_warn("tr1inj_proto: lock_next_vma unavailable: %d\n",
					       ret);
				unregister_kretprobe(&proto_procmap_kp);
				proto_procmap_registered = false;
			}
		}
	}

	ret = register_kretprobe(&proto_statm_gate_kp);
	if (ret) {
		proto_dbg_warn("tr1inj_proto: proc_pid_statm unavailable: %d\n",
			       ret);
	} else {
		proto_statm_gate_registered = true;
		ret = register_kretprobe(&proto_statm_kp);
		if (ret) {
			proto_dbg_warn("tr1inj_proto: task_statm unavailable: %d\n",
				       ret);
			unregister_kretprobe(&proto_statm_gate_kp);
			proto_statm_gate_registered = false;
		} else {
			proto_statm_registered = true;
		}
	}

	ret = register_kretprobe(&proto_task_mem_kp);
	if (ret) {
		proto_dbg_warn("tr1inj_proto: task_mem unavailable: %d\n", ret);
	} else {
		proto_task_mem_registered = true;
	}

	ret = register_kretprobe(&proto_rollup_kp);
	if (ret) {
		proto_dbg_warn("tr1inj_proto: show_smaps_rollup unavailable: %d\n",
			       ret);
	} else {
		proto_rollup_registered = true;
	}

	ret = register_kretprobe(&proto_stat_kp);
	if (ret) {
		proto_dbg_warn("tr1inj_proto: do_task_stat unavailable: %d\n", ret);
	} else {
		proto_stat_registered = true;
	}

	ret = register_kprobe(&proto_fill_cache_kp);
	if (ret) {
		proto_dbg_warn("tr1inj_proto: proc_fill_cache unavailable: %d\n",
			       ret);
	} else {
		proto_fill_cache_registered = true;
	}

	ret = register_kprobe(&proto_pagemap_kp);
	if (ret) {
		proto_dbg_warn("tr1inj_proto: pagemap_read unavailable: %d\n", ret);
	} else {
		proto_pagemap_registered = true;
	}

	ret = misc_register(&proto_dev);
	if (ret) {
		proto_unregister_probes();
		return ret;
	}
	pr_info("tr1inj_proto: ready\n");
	return 0;
}

static void __exit proto_exit(void)
{
	unsigned int missed;

	misc_deregister(&proto_dev);
	missed = proto_probe_missed_total();
	proto_unregister_probes();

	/* Each live map pins the module, so no map may remain here. */
	wait_event(proto_maps_wq, atomic_read(&proto_live_maps) == 0);
	proto_info("tr1inj_proto: kretprobe missed=%u\n", missed);
	proto_info("tr1inj_proto: unloaded\n");
}

module_init(proto_init);
module_exit(proto_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("trizygisk");
MODULE_DESCRIPTION("task_work ptrace-less injection prototype (QEMU only)");
