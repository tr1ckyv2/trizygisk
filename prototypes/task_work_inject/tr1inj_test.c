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
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <ucontext.h>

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
#define PROCMAP_VMA_READABLE 0x01
#define PROCMAP_VMA_WRITABLE 0x02
#define PROCMAP_VMA_EXECUTABLE 0x04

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

static int write_param(const char *name, const char *val)
{
	char path[128];
	int fd, len = (int)strlen(val);

	snprintf(path, sizeof(path),
		 "/sys/module/tr1inj_proto/parameters/%s", name);
	fd = open(path, O_WRONLY);
	if (fd < 0) {
		printf("FAIL param %s open errno=%d\n", name, errno);
		return -1;
	}
	if (write(fd, val, len) != len) {
		printf("FAIL param %s write errno=%d\n", name, errno);
		close(fd);
		return -1;
	}
	close(fd);
	return 0;
}

static void reset_race_params(void)
{
	write_param("pre_lock_delay_ms", "0");
	write_param("lock_hold_ms", "0");
	write_param("post_unlock_delay_ms", "0");
}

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

static char *read_all(const char *path, int *len_out)
{
	size_t cap = 65536, len = 0;
	char *buf;
	int fd;

	fd = open(path, O_RDONLY);
	if (fd < 0)
		return NULL;
	buf = malloc(cap + 1);
	if (!buf) {
		close(fd);
		return NULL;
	}
	for (;;) {
		ssize_t n;

		if (len == cap) {
			size_t ncap = cap * 2;
			char *nb = realloc(buf, ncap + 1);

			if (!nb) {
				free(buf);
				close(fd);
				return NULL;
			}
			buf = nb;
			cap = ncap;
		}
		n = read(fd, buf + len, cap - len);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			free(buf);
			close(fd);
			return NULL;
		}
		if (n == 0)
			break;
		len += (size_t)n;
	}
	close(fd);
	buf[len] = 0;
	*len_out = (int)len;
	return buf;
}

static int statm_vals(const char *path, unsigned long *size,
		      unsigned long *data)
{
	char buf[512];
	int fd, n;
	unsigned long a, b, c, d, e, f, g;

	fd = open(path, O_RDONLY);
	if (fd < 0)
		return -1;
	n = (int)read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return -1;
	buf[n] = 0;
	if (sscanf(buf, "%lu %lu %lu %lu %lu %lu %lu",
		   &a, &b, &c, &d, &e, &f, &g) != 7)
		return -1;
	*size = a;
	*data = f;
	return 0;
}

static int status_vm(const char *path, unsigned long *vmsize,
		     unsigned long *vmdata)
{
	char buf[4096];
	int fd, n, got = 0;
	char *p;

	fd = open(path, O_RDONLY);
	if (fd < 0)
		return -1;
	n = (int)read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return -1;
	buf[n] = 0;
	for (p = buf; p && *p; ) {
		char *nl = strchr(p, '\n');

		if (nl)
			*nl = 0;
		if (!strncmp(p, "VmSize:", 7)) {
			*vmsize = strtoul(p + 7, NULL, 10);
			got |= 1;
		} else if (!strncmp(p, "VmData:", 7)) {
			*vmdata = strtoul(p + 7, NULL, 10);
			got |= 2;
		}
		p = nl ? nl + 1 : NULL;
	}
	return got == 3 ? 0 : -1;
}

static int read_lost(void)
{
	char buf[64];
	int fd, n;

	fd = open("/sys/module/tr1inj_proto/parameters/hide_lost",
		  O_RDONLY);
	if (fd < 0)
		return -1;
	n = (int)read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return -1;
	buf[n] = 0;
	return (int)strtoul(buf, NULL, 10);
}

static int file_line_count(const char *path)
{
	int n, lines = 0;
	char *buf, *p, *end;

	buf = read_all(path, &n);
	if (!buf || n <= 0) {
		free(buf);
		return -1;
	}
	p = buf;
	end = buf + n;
	while (p < end) {
		char *nl = memchr(p, '\n', end - p);
		if (!nl)
			break;
		lines++;
		p = nl + 1;
	}
	free(buf);
	return lines;
}

static int maps_stats(const char *path, int *lines_out, int *rwxp_out)
{
	int n, lines = 0, rwxp = 0;
	char *p, *end, *buf;

	buf = read_all(path, &n);
	if (!buf || n <= 0) {
		free(buf);
		return -1;
	}
	p = buf;
	end = buf + n;
	while (p < end) {
		char *nl = memchr(p, '\n', end - p);
		if (!nl)
			nl = end;
		if (p[0] && memchr(p, '-', nl - p)) {
			char *dash = memchr(p, '-', nl - p);
			lines++;
			if (nl - dash > 4 && dash[1] == 'r' && dash[2] == 'w' &&
			    dash[3] == 'x')
				rwxp++;
		}
		p = nl + 1;
	}
	free(buf);
	*lines_out = lines;
	*rwxp_out = rwxp;
	return 0;
}

static void print_tracerpid(void)
{
	char buf[4096];
	int fd, n;

	fd = open("/proc/self/status", O_RDONLY);
	if (fd < 0) {
		say("CHILD status open errno=%d\n", errno);
		return;
	}
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0) {
		say("CHILD status read failed\n");
		return;
	}
	buf[n] = 0;
	for (char *p = buf; p && *p; ) {
		char *nl = strchr(p, '\n');
		if (!strncmp(p, "TracerPid:", 10)) {
			if (nl)
				*nl = 0;
			say("CHILD %s\n", p);
			return;
		}
		p = nl ? nl + 1 : NULL;
	}
	say("CHILD TracerPid missing\n");
}

static void dump_maps(const char *tag)
{
	int fd = open("/proc/self/maps", O_RDONLY);
	char buf[4096];
	int n;

	say("MAPS %s BEGIN\n", tag);
	if (fd < 0) {
		say("MAPS open errno=%d\n", errno);
		return;
	}
	while ((n = read(fd, buf, sizeof(buf))) > 0)
		write(1, buf, n);
	close(fd);
	say("MAPS %s END\n", tag);
}

static int child_main(int info_fd, int hold_mode, int unmap_mode,
		      int exec_mode, int procpaths_mode, int cmd_fd, int ack_fd)
{
	struct child_info info;
	int base_lines, base_rwxp, after_lines, after_rwxp;
	int base_smaps, base_smaps_rwxp, after_smaps, after_smaps_rwxp;
	int base_numa, after_numa;
	unsigned long base_statm_size = 0, base_statm_data = 0;
	unsigned long base_vmsize = 0, base_vmdata = 0;
	int i;

	if (setgid(10000) != 0 || setuid(10000) != 0) {
		say("CHILD setuid failed errno=%d\n", errno);
		return 2;
	}
	{
		struct sigaction sa;
		memset(&sa, 0, sizeof(sa));
		sa.sa_sigaction = crash_handler;
		sa.sa_flags = SA_SIGINFO;
		sigaction(SIGSEGV, &sa, NULL);
		sigaction(SIGBUS, &sa, NULL);
	}
	dump_maps("CHILD_BASELINE");
	if (maps_stats("/proc/self/maps", &base_lines, &base_rwxp) != 0 ||
	    maps_stats("/proc/self/smaps", &base_smaps, &base_smaps_rwxp) != 0) {
		say("CHILD baseline maps failed\n");
		return 2;
	}
	base_numa = file_line_count("/proc/self/numa_maps");
	if (base_numa < 0)
		base_numa = 0;
	say("CHILD baseline uid=%d marker_addr=0x%llx lines=%d rwxp=%d smaps_lines=%d numa_lines=%d\n",
	    getuid(), (unsigned long long)&marker, base_lines, base_rwxp,
	    base_smaps, base_numa);
	if (procpaths_mode) {
		if (statm_vals("/proc/self/statm", &base_statm_size,
			       &base_statm_data) != 0 ||
		    status_vm("/proc/self/status", &base_vmsize,
			      &base_vmdata) != 0) {
			say("CHILD procpaths baseline failed\n");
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
	if (procpaths_mode) {
		unsigned long ssize = 0, sdata = 0, vsize = 0, vdata = 0;
		uint64_t addr = 0;
		struct procmap_query q;
		int mfd, qok, res;
		long qr;
		int qe;

		if (statm_vals("/proc/self/statm", &ssize, &sdata) != 0 ||
		    status_vm("/proc/self/status", &vsize, &vdata) != 0) {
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
		qok = (qr == -1 && qe == ENOENT);
		say("CHILD procpaths statm_size_delta=%ld statm_data_delta=%ld status_vmsize_delta=%ld status_vmdata_delta=%ld\n",
		    (long)(ssize - base_statm_size),
		    (long)(sdata - base_statm_data),
		    (long)(vsize - base_vmsize),
		    (long)(vdata - base_vmdata));
		say("CHILD procmap_query r=%ld errno=%d rejected=%d\n",
		    qr, qe, qok);
		res = (ssize == base_statm_size &&
		       sdata == base_statm_data &&
		       vsize == base_vmsize && vdata == base_vmdata &&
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
	after_numa = file_line_count("/proc/self/numa_maps");
	if (after_numa < 0)
		after_numa = 0;
	if (maps_stats("/proc/self/maps", &after_lines, &after_rwxp) == 0 &&
	    maps_stats("/proc/self/smaps", &after_smaps, &after_smaps_rwxp) == 0) {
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
	return (after_lines == base_lines && after_rwxp == 0 &&
		after_smaps == base_smaps && after_smaps_rwxp == 0) ? 0 : 5;
}

static int root_numa_check(pid_t pid, unsigned long injected)
{
	char path[64];
	char *buf;
	int n, found = 0;

	snprintf(path, sizeof(path), "/proc/%d/numa_maps", pid);
	buf = read_all(path, &n);
	if (!buf || n <= 0) {
		free(buf);
		return -1;
	}
	for (char *line = buf; line && *line; ) {
		char *nl = strchr(line, '\n');
		unsigned long start = 0;

		if (nl)
			*nl = 0;
		if (sscanf(line, "%lx", &start) == 1 && start == injected)
			found = 1;
		line = nl ? nl + 1 : NULL;
	}
	free(buf);
	printf("ROOT numa_maps injected=0x%lx raw_present=%d hidden=%d\n",
	       (unsigned long)injected, found, !found);
	return found;
}

static int root_file_check(pid_t pid, unsigned long injected, const char *kind)
{
	char path[64];
	char *buf;
	int n, found_range = 0, rwxp = 0;

	snprintf(path, sizeof(path), "/proc/%d/%s", pid, kind);
	buf = read_all(path, &n);
	if (!buf || n <= 0) {
		printf("ROOT %s read failed\n", kind);
		free(buf);
		return -1;
	}
	for (char *line = buf; line && *line; ) {
		char *nl = strchr(line, '\n');
		unsigned long start = 0, end = 0;

		if (nl)
			*nl = 0;
		if (sscanf(line, "%lx-%lx", &start, &end) == 2 &&
		    start == injected && strstr(line, "rwxp")) {
			found_range = 1;
			rwxp++;
		}
		line = nl ? nl + 1 : NULL;
	}
	free(buf);
	printf("ROOT %s injected=0x%lx raw_present=%d rwxp=%d hidden=%d\n",
	       kind, (unsigned long)injected, found_range, rwxp,
	       !found_range);
	return found_range;
}

int main(int argc, char **argv)
{
	int fd, pfd[2], cmd[2], ack[2], status;
	int hold_mode = 0, unmap_mode = 0, failtw_mode = 0, exec_mode = 0;
	int race_mode = 0, procpaths_mode = 0;
	int child_rc = -1;
	unsigned long rb_size = 0, rb_data = 0, rb_vmsize = 0, rb_vmdata = 0;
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
	fd = open("/dev/tr1inj", O_RDONLY);
	if (fd < 0) {
		printf("FAIL open /dev/tr1inj errno=%d (%s)\n", errno,
		       strerror(errno));
		return 1;
	}
	memset(&req, 0, sizeof(req));
	req.pid = getpid();
	req.marker_addr = (uint64_t)(uintptr_t)&marker;
	req.magic = MAGIC;
	errno = 0;
	r = ioctl(fd, PROTO_IOC_INJECT, &req);
	printf("ROOT low_uid_target r=%ld errno=%d rejected=%d\n", r, errno,
	       r != 0 && errno == EPERM);
	if (r == 0 || errno != EPERM) {
		close(fd);
		return 1;
	}
	if (race_mode) {
		if (write_param("pre_lock_delay_ms",
				race_mode == 1 ? "900" : "0") != 0 ||
		    write_param("lock_hold_ms",
				race_mode == 2 ? "900" : "0") != 0 ||
		    write_param("post_unlock_delay_ms",
				race_mode == 2 ? "900" : "0") != 0)
			return 1;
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
				 cmd[0], ack[1]));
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
		if (statm_vals(mpath, &rb_size, &rb_data) != 0) {
			printf("FAIL root baseline statm\n");
			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
			return 1;
		}
		snprintf(mpath, sizeof(mpath), "/proc/%d/status", pid);
		if (status_vm(mpath, &rb_vmsize, &rb_vmdata) != 0) {
			printf("FAIL root baseline status\n");
			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
			return 1;
		}
	}

	if (failtw_mode) {
		int pfdw = open("/sys/module/tr1inj_proto/parameters/force_tw_fail",
				O_WRONLY);

		if (pfdw < 0) {
			printf("FAIL force_tw_fail open errno=%d\n", errno);
			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
			return 1;
		}
		if (write(pfdw, "1", 1) != 1) {
			printf("FAIL force_tw_fail write errno=%d\n", errno);
			close(pfdw);
			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
			return 1;
		}
		close(pfdw);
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
		maps_stats(mpath, &lines, &rwxp);
		reset_race_params();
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
		maps_stats(mpath, &lines, &rwxp);
		reset_race_params();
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
		maps_stats(mpath, &lines, &rwxp);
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
	if (procpaths_mode) {
		uint64_t addr = (uint64_t)req.addr;
		unsigned long asize = 0, adata = 0, avmsize = 0, avmdata = 0;
		struct procmap_query q;
		char mpath[64];
		int mfd, qok, lost;
		long qr;
		int qe;

		if (write(cmd[1], &addr, sizeof(addr)) != sizeof(addr)) {
			printf("FAIL procpaths addr write errno=%d\n", errno);
			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
			return 1;
		}
		snprintf(mpath, sizeof(mpath), "/proc/%d/statm", pid);
		statm_vals(mpath, &asize, &adata);
		snprintf(mpath, sizeof(mpath), "/proc/%d/status", pid);
		status_vm(mpath, &avmsize, &avmdata);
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
		qok = (qr == 0 && q.vma_start == addr &&
		       q.vma_end == addr + 4096 &&
		       (q.vma_flags & (PROCMAP_VMA_READABLE |
				       PROCMAP_VMA_WRITABLE |
				       PROCMAP_VMA_EXECUTABLE)) ==
				       (PROCMAP_VMA_READABLE |
					PROCMAP_VMA_WRITABLE |
					PROCMAP_VMA_EXECUTABLE));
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
		printf("ROOT statm size_delta=%ld data_delta=%ld raw_visible=%d\n",
		       (long)(asize - rb_size), (long)(adata - rb_data),
		       asize == rb_size + 1 && adata == rb_data + 1);
		printf("ROOT status VmSize_delta=%ld VmData_delta=%ld raw_visible=%d\n",
		       (long)(avmsize - rb_vmsize),
		       (long)(avmdata - rb_vmdata),
		       avmsize == rb_vmsize + (4096 / 1024) &&
		       avmdata == rb_vmdata + (4096 / 1024));
		printf("ROOT procmap_query r=%ld errno=%d start=0x%llx end=0x%llx flags=0x%llx raw_visible=%d\n",
		       qr, qe, (unsigned long long)q.vma_start,
		       (unsigned long long)q.vma_end,
		       (unsigned long long)q.vma_flags, qok);
		lost = read_lost();
		printf("ROOT hide_lost=%d lost_ok=%d\n", lost, lost == 0);
		if (waitpid(pid, &status, 0) < 0) {
			printf("FAIL waitpid errno=%d\n", errno);
			return 1;
		}
		printf("ROOT procpaths child_rc=%d exited=%d code=%d\n",
		       child_rc, WIFEXITED(status),
		       WIFEXITED(status) ? WEXITSTATUS(status) : -1);
		return (child_rc == 0 && WIFEXITED(status) &&
			WEXITSTATUS(status) == 0 &&
			asize == rb_size + 1 && adata == rb_data + 1 &&
			avmsize == rb_vmsize + (4096 / 1024) &&
			avmdata == rb_vmdata + (4096 / 1024) && qok &&
			lost == 0) ? 0 : 1;
	}
	close(fd);
	usleep(100000);
	if (root_file_check(pid, (unsigned long)req.addr, "maps") != 1 ||
	    root_file_check(pid, (unsigned long)req.addr, "smaps") != 1)
		printf("ROOT raw maps visibility check failed\n");
	if (root_numa_check(pid, (unsigned long)req.addr) < 0)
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
	return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : 1;
}
