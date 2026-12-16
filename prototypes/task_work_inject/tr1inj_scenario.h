/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef TR1INJ_SCENARIO_H
#define TR1INJ_SCENARIO_H

#include <stdint.h>
#include <sys/types.h>

struct tr1inj_child_args {
	int info_fd;
	int cmd_fd;
	int ack_fd;
	int hold_mode;
	int unmap_mode;
	int exec_mode;
	int procpaths_mode;
	int procpaths2_mode;
};

struct tr1inj_procmap_result {
	long r;
	int err;
	int open_err;
	unsigned long start;
	unsigned long end;
	unsigned long flags;
};

long tr1inj_ioctl_inject(int fd, uint32_t pid, uint64_t marker_addr,
			 uint64_t magic, uint64_t *addr_out, int *err_out);
int tr1inj_ioctl_procmap_query(pid_t pid, unsigned long addr,
			       struct tr1inj_procmap_result *out);
int tr1inj_child_main(const struct tr1inj_child_args *args);
void tr1inj_exec_child(void);

#endif
