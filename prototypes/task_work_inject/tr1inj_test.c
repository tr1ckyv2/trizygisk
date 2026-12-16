#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <time.h>
#include <unistd.h>
#include <ucontext.h>

#include "tr1inj_proc.h"
#include "tr1inj_scenario.h"

#define PROTO_IOCTL_MAGIC 'T'
#define MAGIC 0x5452314a4e4a4543ULL

struct tr1inj_req {
	uint32_t pid;
	uint32_t reserved;
	uint64_t marker_addr;
	uint64_t magic;
	uint64_t addr;
};

#define PROTO_IOC_INJECT _IOWR(PROTO_IOCTL_MAGIC, 1, struct tr1inj_req)

#define PROCMAP_QUERY_IOC _IOWR('f', 17, struct procmap_query)

struct procmap_query {
	uint64_t size;
	uint64_t query_flags;
	uint64_t query_addr;
	uint64_t vma_start;
	uint64_t vma_end;
	uint64_t vma_flags;
	uint64_t vma_page_size;
	uint64_t vma_offset;
	uint64_t inode;
	uint32_t dev_major;
	uint32_t dev_minor;
	uint32_t vma_name_size;
	uint32_t build_id_size;
	uint64_t vma_name_addr;
	uint64_t build_id_addr;
};

struct child_info {
	uint32_t pid;
	uint32_t reserved;
	uint64_t marker_addr;
};

_Static_assert(sizeof(struct child_info) == 16, "wire child_info size");
_Static_assert(offsetof(struct child_info, marker_addr) == 8,
	       "wire child_info marker offset");
_Static_assert(sizeof(struct tr1inj_req) == 32, "inject request size");
_Static_assert(PROTO_IOC_INJECT == 0xc0205401UL, "inject ioctl value");
_Static_assert(sizeof(struct tr1inj_child_args) == 32,
	       "Rust/C child args size");
_Static_assert(sizeof(struct tr1inj_procmap_result) == 40,
	       "Rust/C procmap result size");
_Static_assert(sizeof(struct rollup_vals) == 80, "Rust/C rollup size");
_Static_assert(sizeof(struct stat_vals) == 96, "Rust/C stat size");
_Static_assert(sizeof(int) == 4, "wire ack is 32-bit int");

static volatile uint64_t marker;

static void say(const char *fmt, ...)
{
	char buf[512];
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	if (n > 0) {
		if (n > (int)sizeof(buf))
			n = sizeof(buf);
		if (write(1, buf, (size_t)n) < 0)
			return;
	}
}

static uintptr_t crash_pc(const ucontext_t *uc)
{
#if defined(__aarch64__)
	return (uintptr_t)uc->uc_mcontext.pc;
#elif defined(__x86_64__)
	return (uintptr_t)uc->uc_mcontext.gregs[REG_RIP];
#else
	(void)uc;
	return 0;
#endif
}

static uintptr_t crash_sp(const ucontext_t *uc)
{
#if defined(__aarch64__)
	return (uintptr_t)uc->uc_mcontext.sp;
#elif defined(__x86_64__)
	return (uintptr_t)uc->uc_mcontext.gregs[REG_RSP];
#else
	(void)uc;
	return 0;
#endif
}

static void crash_handler(int sig, siginfo_t *si, void *ctx)
{
	ucontext_t *uc = ctx;

	dprintf(2, "CHILD signal=%d code=%d addr=%p pc=%p sp=%p marker=0x%llx\n",
		sig, si->si_code, si->si_addr, (void *)crash_pc(uc),
		(void *)crash_sp(uc), (unsigned long long)marker);
	_exit(99);
}

static void print_tracerpid(void)
{
	char line[512];
	int present = 0, err = 0, rc;

	rc = tr1inj_read_tracerpid("/proc/self/status", line, sizeof(line),
				   &present, &err);
	if (rc == -2) {
		say("CHILD status open errno=%d\n", err);
		return;
	}
	if (rc != 0) {
		say("CHILD status read failed\n");
		return;
	}
	if (present) {
		say("CHILD %s\n", line);
		return;
	}
	say("CHILD TracerPid missing\n");
}

static void dump_maps(const char *tag)
{
	int rc;

	say("MAPS %s BEGIN\n", tag);
	rc = tr1inj_dump_maps();
	if (rc != 0) {
		say("MAPS open errno=%d\n", rc);
		return;
	}
	say("MAPS %s END\n", tag);
}

long tr1inj_ioctl_inject(int fd, uint32_t pid, uint64_t marker_addr,
			 uint64_t magic, uint64_t *addr_out, int *err_out)
{
	struct tr1inj_req req;
	long r;

	memset(&req, 0, sizeof(req));
	req.pid = pid;
	req.marker_addr = marker_addr;
	req.magic = magic;
	errno = 0;
	r = ioctl(fd, PROTO_IOC_INJECT, &req);
	*err_out = errno;
	*addr_out = req.addr;
	return r;
}

int tr1inj_ioctl_procmap_query(pid_t pid, unsigned long addr,
			       struct tr1inj_procmap_result *out)
{
	struct procmap_query q;
	char path[64];
	int mfd;

	memset(out, 0, sizeof(*out));
	snprintf(path, sizeof(path), "/proc/%d/maps", (int)pid);
	mfd = open(path, O_RDONLY);
	if (mfd < 0) {
		out->open_err = errno;
		return -1;
	}
	memset(&q, 0, sizeof(q));
	q.size = sizeof(q);
	q.query_addr = addr;
	errno = 0;
	out->r = ioctl(mfd, PROCMAP_QUERY_IOC, &q);
	out->err = errno;
	close(mfd);
	out->start = q.vma_start;
	out->end = q.vma_end;
	out->flags = q.vma_flags;
	return 0;
}

void tr1inj_exec_child(void)
{
	say("CHILD exec-child uid=%d alive pid=%d\n", getuid(), getpid());
	sleep(4);
}

int tr1inj_child_main(const struct tr1inj_child_args *args)
{
	const int info_fd = args->info_fd;
	const int cmd_fd = args->cmd_fd;
	const int ack_fd = args->ack_fd;
	const int hold_mode = args->hold_mode;
	const int unmap_mode = args->unmap_mode;
	const int exec_mode = args->exec_mode;
	const int procpaths_mode = args->procpaths_mode;
	const int procpaths2_mode = args->procpaths2_mode;
	struct child_info info;
	int base_lines, base_rwxp, after_lines, after_rwxp;
	int base_smaps, base_smaps_rwxp, after_smaps, after_smaps_rwxp;
	int base_numa, after_numa;
	unsigned long base_statm_size = 0, base_statm_data = 0;
	unsigned long base_vmsize = 0, base_vmdata = 0;
	struct rollup_vals base_rollup;
	struct stat_vals base_stat;
	int i;

	if (setgid(10000) != 0 || setuid(10000) != 0) {
		say("CHILD setuid failed errno=%d\n", errno);
		return 2;
	}
	if (procpaths2_mode)
		prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);
	{
		struct sigaction sa;

		memset(&sa, 0, sizeof(sa));
		sa.sa_sigaction = crash_handler;
		sa.sa_flags = SA_SIGINFO;
		sigaction(SIGSEGV, &sa, NULL);
		sigaction(SIGBUS, &sa, NULL);
	}
	dump_maps("CHILD_BASELINE");
	if (tr1inj_maps_stats("/proc/self/maps", &base_lines, &base_rwxp) != 0 ||
	    tr1inj_maps_stats("/proc/self/smaps", &base_smaps,
			      &base_smaps_rwxp) != 0) {
		say("CHILD baseline maps failed\n");
		return 2;
	}
	base_numa = tr1inj_file_line_count("/proc/self/numa_maps");
	if (base_numa < 0)
		base_numa = 0;
	say("CHILD baseline uid=%d marker_addr=0x%llx lines=%d rwxp=%d smaps_lines=%d numa_lines=%d\n",
	    getuid(), (unsigned long long)&marker, base_lines, base_rwxp,
	    base_smaps, base_numa);
	if (procpaths_mode) {
		if (tr1inj_read_statm("/proc/self/statm", &base_statm_size,
				      &base_statm_data) != 0 ||
		    tr1inj_read_status_vm("/proc/self/status", &base_vmsize,
					  &base_vmdata) != 0) {
			say("CHILD procpaths baseline failed\n");
			return 2;
		}
	}
	if (procpaths2_mode) {
		if (tr1inj_read_rollup("/proc/self/smaps_rollup",
				       &base_rollup) != 0 ||
		    tr1inj_read_stat("/proc/self/stat", &base_stat) != 0) {
			say("CHILD procpaths2 baseline failed\n");
			return 2;
		}
	}

	info.pid = getpid();
	info.reserved = 0;
	info.marker_addr = (uint64_t)(uintptr_t)&marker;
	if (write(info_fd, &info, sizeof(info)) != sizeof(info)) {
		say("CHILD info pipe write failed\n");
		return 2;
	}
	close(info_fd);

	if (exec_mode == 2) {
		struct timespec ts = { .tv_sec = 0,
				       .tv_nsec = 300 * 1000 * 1000 };
		char *av[] = { "tr1inj_runner", "--exec-child", NULL };

		nanosleep(&ts, NULL);
		say("CHILD race execing pid=%d\n", getpid());
		execv("/tr1inj_runner", av);
		say("CHILD race exec failed errno=%d\n", errno);
		return 8;
	}

	for (i = 0; i < 150; i++) {
		struct timespec ts = { .tv_sec = 0,
				       .tv_nsec = 20 * 1000 * 1000 };

		nanosleep(&ts, NULL);
		if (marker == MAGIC)
			break;
	}
	if (marker != MAGIC) {
		say("CHILD timeout marker=0x%llx\n",
		    (unsigned long long)marker);
		return 3;
	}
	if (procpaths2_mode) {
		struct rollup_vals after_rollup;
		struct rollup_compare cmp;
		struct stat_vals after_stat;
		struct map_files_result mf;
		uint64_t addr = 0, pmval = 0;
		const uint64_t pminit = 0xAAAAAAAAAAAAAAAAULL;
		unsigned long hs, he;
		int numa_avail = 0, numa_hidden = 0, numa_present = 0, res;
		int in_hidden = 0, nrc;
		int r_ok, stat_ok, mf_ok, pm_ok, numa_ok = 1;
		int mrc, me, mprotect_ok;
		ssize_t pmn;
		char rel;

		if (read(cmd_fd, &addr, sizeof(addr)) != sizeof(addr)) {
			say("CHILD procpaths2 addr read failed\n");
			return 6;
		}
		hs = (unsigned long)addr;
		he = hs + 4096;
		if (tr1inj_read_rollup("/proc/self/smaps_rollup",
				       &after_rollup) != 0 ||
		    tr1inj_read_stat("/proc/self/stat", &after_stat) != 0) {
			say("CHILD procpaths2 read failed\n");
			return 6;
		}
		errno = 0;
		mrc = mprotect((void *)(uintptr_t)addr, 4096,
			       PROT_READ | PROT_WRITE | PROT_EXEC);
		me = errno;
		mprotect_ok = tr1inj_mprotect_denied_ok(mrc, me);
		memset(&cmp, 0, sizeof(cmp));
		tr1inj_compare_rollup_child(&base_rollup, &after_rollup, &cmp);
		r_ok = cmp.ok;
		stat_ok = tr1inj_stat_child_ok(&base_stat, &after_stat, hs, he,
					       &in_hidden);
		memset(&mf, 0, sizeof(mf));
		tr1inj_map_files_check("/proc/self/map_files", hs, he, &mf);
		mf_ok = tr1inj_map_files_ok(mf.has_hidden, mf.lookup_rc,
					    mf.lookup_errno);
		pmn = tr1inj_read_pagemap_one("/proc/self/pagemap", hs, &pmval,
					      pminit);
		pm_ok = tr1inj_pagemap_child_ok(pmn, pmval, pminit);
		nrc = tr1inj_numa_maps_check("/proc/self/numa_maps", hs,
					     &numa_present);
		if (nrc == 0) {
			numa_avail = 1;
			numa_hidden = numa_present;
		} else {
			numa_avail = 0;
			numa_hidden = 0;
		}
		numa_ok = tr1inj_numa_maps_child_ok(numa_avail, numa_hidden);
		say("CHILD procpaths2 rollup size_delta=%ld rss_delta=%ld pss_delta=%ld private_clean_delta=%ld referenced_delta=%ld shared_clean_delta=%ld private_dirty_delta=%ld ok=%d\n",
		    cmp.size_delta, cmp.rss_delta, cmp.pss_delta,
		    cmp.private_clean_delta, cmp.referenced_delta,
		    cmp.shared_clean_delta, cmp.private_dirty_delta, r_ok);
		say("CHILD procpaths2 stat startstack=0x%lx kstkesp=0x%lx kstkeip=0x%lx in_hidden=%d ok=%d\n",
		    base_stat.v[2], base_stat.v[3], base_stat.v[4],
		    in_hidden, stat_ok);
		say("CHILD procpaths2 map_files count=%d hidden_entry=%d lookup_rc=%d lookup_errno=%d ok=%d\n",
		    mf.count, mf.has_hidden, mf.lookup_rc, mf.lookup_errno,
		    mf_ok);
		say("CHILD procpaths2 pagemap n=%ld buf_untouched=%d ok=%d\n",
		    (long)pmn, pmval == pminit, pm_ok);
		say("CHILD procpaths2 mprotect_write rc=%d errno=%d denied=%d\n",
		    mrc, me, mprotect_ok);
		say("CHILD procpaths2 numa_maps avail=%d hidden_entry=%d\n",
		    numa_avail, numa_hidden);
		res = tr1inj_procpaths2_child_ok(r_ok, stat_ok, mf_ok, pm_ok,
						  numa_ok, mprotect_ok) ? 0 : 1;
		if (write(ack_fd, &res, sizeof(res)) != sizeof(res)) {
			say("CHILD procpaths2 ack write failed\n");
			return 6;
		}
		if (read(cmd_fd, &rel, 1) != 1)
			return 6;
		return res ? 9 : 0;
	}
	if (procpaths_mode) {
		unsigned long ssize = 0, sdata = 0, vsize = 0, vdata = 0;
		uint64_t addr = 0;
		struct tr1inj_procmap_result q;
		int qok, res;

		if (tr1inj_read_statm("/proc/self/statm", &ssize, &sdata) !=
			    0 ||
		    tr1inj_read_status_vm("/proc/self/status", &vsize, &vdata) !=
			    0) {
			say("CHILD procpaths read failed\n");
			return 6;
		}
		if (read(cmd_fd, &addr, sizeof(addr)) != sizeof(addr)) {
			say("CHILD procpaths addr read failed\n");
			return 6;
		}
		if (tr1inj_ioctl_procmap_query(getpid(), (unsigned long)addr,
					       &q) != 0) {
			say("CHILD procpaths maps open failed errno=%d\n",
			    q.open_err);
			return 6;
		}
		qok = tr1inj_procmap_query_child_ok(q.r, q.err);
		say("CHILD procpaths statm_size_delta=%ld statm_data_delta=%ld status_vmsize_delta=%ld status_vmdata_delta=%ld\n",
		    (long)(ssize - base_statm_size),
		    (long)(sdata - base_statm_data),
		    (long)(vsize - base_vmsize),
		    (long)(vdata - base_vmdata));
		say("CHILD procmap_query r=%ld errno=%d rejected=%d\n",
		    q.r, q.err, qok);
		res = tr1inj_procpaths_child_ok(base_statm_size, base_statm_data,
						ssize, sdata, base_vmsize,
						base_vmdata, vsize, vdata,
						qok) ? 0 : 1;
		if (write(ack_fd, &res, sizeof(res)) != sizeof(res)) {
			say("CHILD procpaths ack write failed\n");
			return 6;
		}
		return res ? 9 : 0;
	}
	say("CHILD marker observed value=0x%llx\n",
	    (unsigned long long)marker);
	print_tracerpid();
	after_numa = tr1inj_file_line_count("/proc/self/numa_maps");
	if (after_numa < 0)
		after_numa = 0;
	if (tr1inj_maps_stats("/proc/self/maps", &after_lines, &after_rwxp) ==
		    0 &&
	    tr1inj_maps_stats("/proc/self/smaps", &after_smaps,
			      &after_smaps_rwxp) == 0) {
		say("CHILD after uid=%d lines=%d rwxp=%d delta_lines=%d smaps_delta=%d numa_delta=%d\n",
		    getuid(), after_lines, after_rwxp,
		    after_lines - base_lines, after_smaps - base_smaps,
		    after_numa - base_numa);
	} else {
		say("CHILD after maps failed\n");
		return 4;
	}
	dump_maps("CHILD_AFTER");
	if (exec_mode) {
		char *av[] = { "tr1inj_runner", "--exec-child", NULL };

		say("CHILD execing pid=%d\n", getpid());
		execv("/tr1inj_runner", av);
		say("CHILD exec failed errno=%d\n", errno);
		return 8;
	}
	if (unmap_mode) {
		uint64_t addr = 0;
		int rc, e;

		if (read(cmd_fd, &addr, sizeof(addr)) != sizeof(addr)) {
			say("CHILD unmap addr read failed\n");
			return 6;
		}
		errno = 0;
		rc = munmap((void *)(uintptr_t)addr, 4096);
		e = errno;
		say("CHILD munmap addr=0x%llx rc=%d errno=%d\n",
		    (unsigned long long)addr, rc, e);
		if (write(ack_fd, &rc, sizeof(rc)) != sizeof(rc)) {
			say("CHILD unmap ack write failed\n");
			return 6;
		}
		say("CHILD unmap hold alive pid=%d\n", getpid());
		for (i = 0; i < 4; i++)
			sleep(1);
		return rc == 0 ? 0 : 7;
	}
	if (hold_mode) {
		say("CHILD hold alive pid=%d\n", getpid());
		for (i = 0; i < 3; i++)
			sleep(1);
		return 0;
	}
	usleep(300000);
	return tr1inj_maps_after_ok(base_lines, base_smaps, after_lines,
				    after_rwxp, after_smaps,
				    after_smaps_rwxp) ? 0 : 5;
}
