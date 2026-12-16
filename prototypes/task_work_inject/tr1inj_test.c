#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <ucontext.h>

#include "tr1inj_proc.h"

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
		write(1, buf, n);
	}
}

static void crash_handler(int sig, siginfo_t *si, void *ctx)
{
	ucontext_t *uc = ctx;
	dprintf(2, "CHILD signal=%d code=%d addr=%p pc=%p sp=%p marker=0x%llx\n",
		sig, si->si_code, si->si_addr,
		(void *)(uintptr_t)uc->uc_mcontext.pc,
		(void *)(uintptr_t)uc->uc_mcontext.sp,
		(unsigned long long)marker);
	_exit(99);
}

static int run_rust_wxcheck(pid_t pid, unsigned long addr)
{
	char pidbuf[32], addrbuf[32];
	pid_t c;
	int st;

	snprintf(pidbuf, sizeof(pidbuf), "%d", (int)pid);
	snprintf(addrbuf, sizeof(addrbuf), "%lx", addr);
	c = fork();
	if (c < 0)
		return -1;
	if (c == 0) {
		execl("/tr1inj_check", "tr1inj_check", "maps", pidbuf,
		      addrbuf, (char *)NULL);
		_exit(127);
	}
	if (waitpid(c, &st, 0) < 0)
		return -1;
	return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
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

static int child_main(int info_fd, int hold_mode, int unmap_mode,
		      int exec_mode, int procpaths_mode, int procpaths2_mode,
		      int cmd_fd, int ack_fd)
{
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
	if (tr1inj_maps_stats("/proc/self/maps", &base_lines, &base_rwxp) !=
			0 ||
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
		char *av[] = { "tr1inj_test", "--exec-child", NULL };

		nanosleep(&ts, NULL);
		say("CHILD race execing pid=%d\n", getpid());
		execv("/tr1inj_test", av);
		say("CHILD race exec failed errno=%d\n", errno);
		return 8;
	}

	for (i = 0; i < 150; i++) {
		struct timespec ts = { .tv_sec = 0, .tv_nsec = 20 * 1000 * 1000 };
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
		struct procmap_query q;
		int mfd, qok, res;
		long qr;
		int qe;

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
		memset(&q, 0, sizeof(q));
		q.size = sizeof(q);
		q.query_addr = addr;
		mfd = open("/proc/self/maps", O_RDONLY);
		if (mfd < 0) {
			say("CHILD procpaths maps open failed errno=%d\n", errno);
			return 6;
		}
		errno = 0;
		qr = ioctl(mfd, PROCMAP_QUERY_IOC, &q);
		qe = errno;
		close(mfd);
		qok = tr1inj_procmap_query_child_ok(qr, qe);
		say("CHILD procpaths statm_size_delta=%ld statm_data_delta=%ld status_vmsize_delta=%ld status_vmdata_delta=%ld\n",
		    (long)(ssize - base_statm_size),
		    (long)(sdata - base_statm_data),
		    (long)(vsize - base_vmsize),
		    (long)(vdata - base_vmdata));
		say("CHILD procmap_query r=%ld errno=%d rejected=%d\n",
		    qr, qe, qok);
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
		char *av[] = { "tr1inj_test", "--exec-child", NULL };

		say("CHILD execing pid=%d\n", getpid());
		execv("/tr1inj_test", av);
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

static int root_numa_report(pid_t pid, unsigned long injected)
{
	char path[64];
	int present = 0, rc;

	snprintf(path, sizeof(path), "/proc/%d/numa_maps", pid);
	rc = tr1inj_numa_maps_check(path, injected, &present);
	if (rc < 0)
		return -1;
	printf("ROOT numa_maps injected=0x%lx raw_present=%d hidden=%d\n",
	       (unsigned long)injected, present, !present);
	return present;
}

static int root_file_report(pid_t pid, unsigned long injected, const char *kind)
{
	char path[64];
	int present = 0, wx = 0, rx = 0, rc;

	snprintf(path, sizeof(path), "/proc/%d/%s", pid, kind);
	rc = tr1inj_root_file_check(path, injected, &present, &wx, &rx);
	if (rc < 0) {
		printf("ROOT %s read failed\n", kind);
		return rc;
	}
	printf("ROOT %s injected=0x%lx raw_present=%d wx=%d rx=%d hidden=%d\n",
	       kind, (unsigned long)injected, present, wx, rx, !present);
	return rc;
}

int main(int argc, char **argv)
{
	int fd, pfd[2], cmd[2], ack[2], status;
	int hold_mode = 0, unmap_mode = 0, failtw_mode = 0, exec_mode = 0;
	int race_mode = 0, procpaths_mode = 0, procpaths2_mode = 0;
	int raw_ok = 1;
	int child_rc = -1;
	unsigned long rb_size = 0, rb_data = 0, rb_vmsize = 0, rb_vmdata = 0;
	struct rollup_vals root_base_rollup, root_after_rollup;
	struct stat_vals root_base_stat, root_after_stat;
	pid_t pid;
	struct child_info info;
	struct tr1inj_req req;
	long r;

	setbuf(stdout, NULL);
	if (argc > 1 && !strcmp(argv[1], "--exec-child")) {
		printf("CHILD exec-child uid=%d alive pid=%d\n", getuid(), getpid());
		sleep(4);
		return 0;
	}
	if (argc > 1 && !strcmp(argv[1], "--hold"))
		hold_mode = 1;
	if (argc > 1 && !strcmp(argv[1], "--exec"))
		exec_mode = 1;
	if (argc > 1 && !strcmp(argv[1], "--execrace-stale"))
		race_mode = 1;
	if (argc > 1 && !strcmp(argv[1], "--execrace-cb"))
		race_mode = 2;
	if (argc > 1 && !strcmp(argv[1], "--unmap"))
		unmap_mode = 1;
	if (argc > 1 && !strcmp(argv[1], "--failtw"))
		failtw_mode = 1;
	if (argc > 1 && !strcmp(argv[1], "--procpaths"))
		procpaths_mode = 1;
	if (argc > 1 && !strcmp(argv[1], "--procpaths2"))
		procpaths2_mode = 1;
	{
		const char *env = getenv("TR1INJ_DEV_FD");
		char *end = NULL;
		long inherited = -1;

		if (env && *env) {
			errno = 0;
			inherited = strtol(env, &end, 10);
			if (errno != 0 || end == env || *end != '\0')
				inherited = -1;
		}
		if (inherited < 0 || inherited > 1000000) {
			printf("FAIL inherited /dev/tr1inj fd missing\n");
			return 1;
		}
		fd = (int)inherited;
	}
	if (pipe(pfd) != 0 || pipe(cmd) != 0 || pipe(ack) != 0) {
		printf("FAIL pipe errno=%d\n", errno);
		return 1;
	}
	pid = fork();
	if (pid < 0) {
		printf("FAIL fork errno=%d\n", errno);
		return 1;
	}
	if (pid == 0) {
		close(fd);
		close(pfd[0]);
		close(cmd[1]);
		close(ack[0]);
		_exit(child_main(pfd[1], hold_mode, unmap_mode,
				 race_mode ? 2 : exec_mode, procpaths_mode,
				 procpaths2_mode, cmd[0], ack[1]));
	}
	close(pfd[1]);
	close(cmd[0]);
	close(ack[1]);
	if (read(pfd[0], &info, sizeof(info)) != sizeof(info)) {
		printf("FAIL child info read\n");
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		return 1;
	}
	close(pfd[0]);
	printf("ROOT child pid=%u marker_addr=0x%llx\n", info.pid,
	       (unsigned long long)info.marker_addr);

	if (procpaths_mode) {
		char mpath[64];

		snprintf(mpath, sizeof(mpath), "/proc/%d/statm", pid);
		if (tr1inj_read_statm(mpath, &rb_size, &rb_data) != 0) {
			printf("FAIL root baseline statm\n");
			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
			return 1;
		}
		snprintf(mpath, sizeof(mpath), "/proc/%d/status", pid);
		if (tr1inj_read_status_vm(mpath, &rb_vmsize, &rb_vmdata) != 0) {
			printf("FAIL root baseline status\n");
			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
			return 1;
		}
	}
	if (procpaths2_mode) {
		char mpath[64];

		snprintf(mpath, sizeof(mpath), "/proc/%d/smaps_rollup", pid);
		if (tr1inj_read_rollup(mpath, &root_base_rollup) != 0) {
			printf("FAIL root baseline smaps_rollup\n");
			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
			return 1;
		}
		snprintf(mpath, sizeof(mpath), "/proc/%d/stat", pid);
		if (tr1inj_read_stat(mpath, &root_base_stat) != 0) {
			printf("FAIL root baseline stat\n");
			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
			return 1;
		}
	}

	memset(&req, 0, sizeof(req));
	req.pid = info.pid;
	req.marker_addr = info.marker_addr;
	req.magic = MAGIC;
	errno = 0;
	r = ioctl(fd, PROTO_IOC_INJECT, &req);
	printf("ROOT ioctl r=%ld errno=%d injected=0x%llx\n", r, errno,
	       (unsigned long long)req.addr);
	if (race_mode == 1) {
		char mpath[64];
		int lines = -1, rwxp = -1;

		close(fd);
		snprintf(mpath, sizeof(mpath), "/proc/%d/maps", pid);
		tr1inj_maps_stats(mpath, &lines, &rwxp);
		printf("ROOT execrace-stale r=%ld errno=%d rejected=%d maps_rwxp=%d\n",
		       r, errno, r != 0 && errno == ESRCH, rwxp);
		if (r == 0 || errno != ESRCH || rwxp != 0) {
			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
			return 1;
		}
		printf("ROOT execrace-stale leaving pid=%d alive for rmmod\n",
		       pid);
		return 0;
	}
	if (race_mode == 2) {
		char mpath[64];
		int lines = -1, rwxp = -1;

		close(fd);
		snprintf(mpath, sizeof(mpath), "/proc/%d/maps", pid);
		tr1inj_maps_stats(mpath, &lines, &rwxp);
		printf("ROOT execrace-cb r=%ld errno=%d injected=0x%llx maps_rwxp=%d\n",
		       r, errno, (unsigned long long)req.addr, rwxp);
		if (r != 0 || rwxp != 0) {
			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
			return 1;
		}
		printf("ROOT execrace-cb leaving pid=%d alive for rmmod\n",
		       pid);
		return 0;
	}
	if (failtw_mode) {
		char mpath[64];
		int lines = -1, rwxp = -1;

		close(fd);
		snprintf(mpath, sizeof(mpath), "/proc/%d/maps", pid);
		tr1inj_maps_stats(mpath, &lines, &rwxp);
		printf("ROOT failtw r=%ld errno=%d rejected=%d maps_rwxp=%d\n",
		       r, errno, r != 0 && errno == ESRCH, rwxp);
		if (r == 0 || errno != ESRCH || rwxp != 0) {
			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
			return 1;
		}
		printf("ROOT failtw leaving pid=%d alive for rmmod\n", pid);
		return 0;
	}
	if (r != 0) {
		close(fd);
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		return 1;
	}
	{
		struct tr1inj_req req2;
		long r2;

		memset(&req2, 0, sizeof(req2));
		req2.pid = info.pid;
		req2.marker_addr = info.marker_addr;
		req2.magic = MAGIC;
		errno = 0;
		r2 = ioctl(fd, PROTO_IOC_INJECT, &req2);
		printf("ROOT duplicate r=%ld errno=%d rejected=%d\n", r2, errno,
		       r2 != 0 && errno == EBUSY);
		if (r2 == 0 || errno != EBUSY) {
			close(fd);
			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
			return 1;
		}
	}
	if (procpaths2_mode) {
		uint64_t addr = (uint64_t)req.addr, pmval = 0;
		unsigned long hs = (unsigned long)addr, he = hs + 4096;
		struct rollup_compare rcmp;
		struct map_files_result mf;
		char mpath[64];
		int numa_avail = 0, numa_present = 0;
		int raw_r, raw_stat, raw_pm, ok_ret, wx_rc, mf_ok, numa_ok;
		int nrc;
		ssize_t pmn;
		char rel = 1;

		if (write(cmd[1], &addr, sizeof(addr)) != sizeof(addr)) {
			printf("FAIL procpaths2 addr write errno=%d\n", errno);
			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
			return 1;
		}
		if (read(ack[0], &child_rc, sizeof(child_rc)) !=
		    sizeof(child_rc)) {
			printf("FAIL procpaths2 ack read\n");
			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
			return 1;
		}
		wx_rc = run_rust_wxcheck(pid, hs);
		snprintf(mpath, sizeof(mpath), "/proc/%d/smaps_rollup", pid);
		if (tr1inj_read_rollup(mpath, &root_after_rollup) != 0) {
			printf("FAIL root smaps_rollup read\n");
			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
			return 1;
		}
		snprintf(mpath, sizeof(mpath), "/proc/%d/stat", pid);
		if (tr1inj_read_stat(mpath, &root_after_stat) != 0) {
			printf("FAIL root stat read\n");
			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
			return 1;
		}
		snprintf(mpath, sizeof(mpath), "/proc/%d/map_files", pid);
		memset(&mf, 0, sizeof(mf));
		tr1inj_map_files_check(mpath, hs, he, &mf);
		snprintf(mpath, sizeof(mpath), "/proc/%d/pagemap", pid);
		pmn = tr1inj_read_pagemap_one(mpath, hs, &pmval, 0);
		snprintf(mpath, sizeof(mpath), "/proc/%d/numa_maps", pid);
		nrc = tr1inj_numa_maps_check(mpath, hs, &numa_present);
		if (nrc == 0)
			numa_avail = 1;
		else
			numa_present = 0;
		if (write(cmd[1], &rel, 1) != 1) {
			printf("FAIL procpaths2 release write\n");
			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
			return 1;
		}
		close(cmd[1]);
		close(ack[0]);
		close(fd);
		memset(&rcmp, 0, sizeof(rcmp));
		tr1inj_compare_rollup_root(&root_base_rollup,
					   &root_after_rollup, &rcmp);
		raw_r = rcmp.ok;
		raw_stat = tr1inj_stat_equal(&root_base_stat, &root_after_stat);
		raw_pm = tr1inj_pagemap_root_visible(pmn, pmval);
		printf("ROOT procpaths2 rollup rss_delta=%ld pss_delta=%ld private_clean_delta=%ld referenced_delta=%ld shared_clean_delta=%ld private_dirty_delta=%ld raw_visible=%d\n",
		       rcmp.rss_delta, rcmp.pss_delta, rcmp.private_clean_delta,
		       rcmp.referenced_delta, rcmp.shared_clean_delta,
		       rcmp.private_dirty_delta, raw_r);
		printf("ROOT procpaths2 stat startstack=0x%lx kstkesp=0x%lx kstkeip=0x%lx raw_visible=%d\n",
		       root_after_stat.v[2], root_after_stat.v[3],
		       root_after_stat.v[4], raw_stat);
		printf("ROOT procpaths2 map_files count=%d hidden_entry=%d lookup_rc=%d lookup_errno=%d raw_note=special_mapping_no_vm_file\n",
		       mf.count, mf.has_hidden, mf.lookup_rc, mf.lookup_errno);
		printf("ROOT procpaths2 pagemap n=%ld entry=0x%llx raw_visible=%d\n",
		       (long)pmn, (unsigned long long)pmval, raw_pm);
		printf("ROOT procpaths2 numa_maps avail=%d raw_present=%d\n",
		       numa_avail, numa_present);
		printf("ROOT procpaths2 rust_wx rc=%d ok=%d\n",
		       wx_rc, wx_rc == 0);
		printf("ROOT hide_lost=@RUNNER@\n");
		if (waitpid(pid, &status, 0) < 0) {
			printf("FAIL waitpid errno=%d\n", errno);
			return 1;
		}
		printf("ROOT procpaths2 child_rc=%d exited=%d code=%d\n",
		       child_rc, WIFEXITED(status),
		       WIFEXITED(status) ? WEXITSTATUS(status) : -1);
		mf_ok = tr1inj_map_files_ok(mf.has_hidden, mf.lookup_rc,
					    mf.lookup_errno);
		numa_ok = tr1inj_numa_maps_root_ok(numa_avail, numa_present);
		ok_ret = tr1inj_procpaths2_root_ok(
			child_rc, WIFEXITED(status),
			WIFEXITED(status) ? WEXITSTATUS(status) : -1,
			raw_r, raw_stat, raw_pm, mf_ok, numa_ok, wx_rc);
		return ok_ret ? 0 : 1;
	}
	if (procpaths_mode) {
		uint64_t addr = (uint64_t)req.addr;
		unsigned long asize = 0, adata = 0, avmsize = 0, avmdata = 0;
		struct procmap_query q;
		char mpath[64];
		int mfd, qok, raw_statm, raw_status;
		long qr;
		int qe;

		if (write(cmd[1], &addr, sizeof(addr)) != sizeof(addr)) {
			printf("FAIL procpaths addr write errno=%d\n", errno);
			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
			return 1;
		}
		snprintf(mpath, sizeof(mpath), "/proc/%d/statm", pid);
		tr1inj_read_statm(mpath, &asize, &adata);
		snprintf(mpath, sizeof(mpath), "/proc/%d/status", pid);
		tr1inj_read_status_vm(mpath, &avmsize, &avmdata);
		memset(&q, 0, sizeof(q));
		q.size = sizeof(q);
		q.query_addr = addr;
		snprintf(mpath, sizeof(mpath), "/proc/%d/maps", pid);
		mfd = open(mpath, O_RDONLY);
		if (mfd < 0) {
			printf("FAIL root procmap_query open errno=%d\n", errno);
			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
			return 1;
		}
		errno = 0;
		qr = ioctl(mfd, PROCMAP_QUERY_IOC, &q);
		qe = errno;
		close(mfd);
		qok = tr1inj_procmap_query_root_ok(qr, q.vma_start, q.vma_end,
						   q.vma_flags, addr);
		if (read(ack[0], &child_rc, sizeof(child_rc)) !=
		    sizeof(child_rc)) {
			printf("FAIL procpaths ack read\n");
			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
			return 1;
		}
		close(cmd[1]);
		close(ack[0]);
		close(fd);
		raw_statm = tr1inj_statm_root_visible(rb_size, rb_data, asize,
						      adata);
		raw_status = tr1inj_status_root_visible(rb_vmsize, rb_vmdata,
							avmsize, avmdata);
		printf("ROOT statm size_delta=%ld data_delta=%ld raw_visible=%d\n",
		       (long)(asize - rb_size), (long)(adata - rb_data),
		       raw_statm);
		printf("ROOT status VmSize_delta=%ld VmData_delta=%ld raw_visible=%d\n",
		       (long)(avmsize - rb_vmsize),
		       (long)(avmdata - rb_vmdata), raw_status);
		printf("ROOT procmap_query r=%ld errno=%d start=0x%llx end=0x%llx flags=0x%llx raw_visible=%d\n",
		       qr, qe, (unsigned long long)q.vma_start,
		       (unsigned long long)q.vma_end,
		       (unsigned long long)q.vma_flags, qok);
		printf("ROOT hide_lost=@RUNNER@\n");
		if (waitpid(pid, &status, 0) < 0) {
			printf("FAIL waitpid errno=%d\n", errno);
			return 1;
		}
		printf("ROOT procpaths child_rc=%d exited=%d code=%d\n",
		       child_rc, WIFEXITED(status),
		       WIFEXITED(status) ? WEXITSTATUS(status) : -1);
		return tr1inj_procpaths_root_ok(rb_size, rb_data, asize, adata,
						 rb_vmsize, rb_vmdata, avmsize,
						 avmdata, qok) ? 0 : 1;
	}
	close(fd);
	usleep(100000);
	if (root_file_report(pid, (unsigned long)req.addr, "maps") != 1 ||
	    root_file_report(pid, (unsigned long)req.addr, "smaps") != 1) {
		printf("ROOT raw maps visibility check failed\n");
		raw_ok = 0;
	}
	if (root_numa_report(pid, (unsigned long)req.addr) < 0)
		printf("ROOT numa_maps unavailable\n");
	if (exec_mode) {
		usleep(500000);
		printf("ROOT exec leaving pid=%d alive for rmmod\n", pid);
		return 0;
	}
	if (unmap_mode) {
		uint64_t addr = (uint64_t)req.addr;
		int rc = -1;

		if (write(cmd[1], &addr, sizeof(addr)) != sizeof(addr)) {
			printf("FAIL unmap addr write errno=%d\n", errno);
			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
			return 1;
		}
		if (read(ack[0], &rc, sizeof(rc)) != sizeof(rc)) {
			printf("FAIL unmap ack read\n");
			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
			return 1;
		}
		close(cmd[1]);
		close(ack[0]);
		printf("ROOT unmap ack pid=%d addr=0x%llx rc=%d leaving alive for rmmod\n",
		       pid, (unsigned long long)addr, rc);
		return rc == 0 ? 0 : 1;
	}
	if (hold_mode) {
		printf("ROOT hold leaving pid=%d alive for rmmod\n", pid);
		return 0;
	}
	if (waitpid(pid, &status, 0) < 0) {
		printf("FAIL waitpid errno=%d\n", errno);
		return 1;
	}
	printf("ROOT child status=%d exited=%d code=%d\n", status,
	       WIFEXITED(status), WIFEXITED(status) ? WEXITSTATUS(status) : -1);
	return (raw_ok && WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : 1;
}
