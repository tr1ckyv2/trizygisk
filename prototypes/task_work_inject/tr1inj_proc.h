/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef TR1INJ_PROC_H
#define TR1INJ_PROC_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

struct rollup_vals {
	unsigned long size, rss, pss, pss_dirty;
	unsigned long shared_clean, shared_dirty;
	unsigned long private_clean, private_dirty, referenced;
	int has_size;
};

struct stat_vals {
	unsigned long v[12];
};

struct rollup_compare {
	long size_delta, rss_delta, pss_delta;
	long private_clean_delta, referenced_delta;
	long shared_clean_delta, private_dirty_delta;
	int ok;
};

struct map_files_result {
	int count;
	int has_hidden;
	int lookup_rc;
	int lookup_errno;
};

int tr1inj_read_statm(const char *path, unsigned long *size,
		      unsigned long *data);
int tr1inj_read_status_vm(const char *path, unsigned long *vmsize,
			  unsigned long *vmdata);
int tr1inj_read_tracerpid(const char *path, char *out, size_t capacity,
			  int *present, int *out_errno);
int tr1inj_dump_maps(void);
int tr1inj_read_rollup(const char *path, struct rollup_vals *out);
int tr1inj_compare_rollup_child(const struct rollup_vals *base,
				const struct rollup_vals *after,
				struct rollup_compare *out);
int tr1inj_compare_rollup_root(const struct rollup_vals *base,
			       const struct rollup_vals *after,
			       struct rollup_compare *out);
int tr1inj_read_stat(const char *path, struct stat_vals *out);
int tr1inj_stat_equal(const struct stat_vals *base,
		      const struct stat_vals *after);
int tr1inj_stat_child_ok(const struct stat_vals *base,
			 const struct stat_vals *after,
			 unsigned long hs, unsigned long he,
			 int *in_range);
int tr1inj_map_files_check(const char *dirpath, unsigned long hs,
			   unsigned long he, struct map_files_result *out);
ssize_t tr1inj_read_pagemap_one(const char *path, unsigned long addr,
				uint64_t *val, uint64_t fill);
int tr1inj_maps_stats(const char *path, int *lines, int *rwxp);
int tr1inj_file_line_count(const char *path);
int tr1inj_numa_maps_check(const char *path, unsigned long addr,
			   int *present);
int tr1inj_root_file_check(const char *path, unsigned long injected,
			   int *present, int *wx, int *rx);
int tr1inj_statm_root_visible(unsigned long base_size,
			      unsigned long base_data, unsigned long size,
			      unsigned long data);
int tr1inj_status_root_visible(unsigned long base_vmsize,
			       unsigned long base_vmdata,
			       unsigned long vmsize, unsigned long vmdata);
int tr1inj_map_files_ok(int has_hidden, int lookup_rc, int lookup_errno);
int tr1inj_pagemap_child_ok(ssize_t n, uint64_t val, uint64_t fill);
int tr1inj_pagemap_root_visible(ssize_t n, uint64_t val);
int tr1inj_numa_maps_child_ok(int avail, int hidden);
int tr1inj_numa_maps_root_ok(int avail, int present);
int tr1inj_procmap_query_root_ok(long qr, unsigned long start,
				 unsigned long end, unsigned long flags,
				 unsigned long addr);
int tr1inj_procmap_query_child_ok(long qr, int errnum);
int tr1inj_mprotect_denied_ok(int rc, int errnum);
int tr1inj_maps_after_ok(int base_lines, int base_smaps, int after_lines,
			 int after_rwxp, int after_smaps, int after_smaps_rwxp);
int tr1inj_procpaths_child_ok(unsigned long base_size,
			      unsigned long base_data, unsigned long size,
			      unsigned long data, unsigned long base_vmsize,
			      unsigned long base_vmdata, unsigned long vmsize,
			      unsigned long vmdata, int qok);
int tr1inj_procpaths_root_ok(unsigned long base_size,
			     unsigned long base_data, unsigned long size,
			     unsigned long data, unsigned long base_vmsize,
			     unsigned long base_vmdata, unsigned long vmsize,
			     unsigned long vmdata, int qok);
int tr1inj_procpaths2_child_ok(int r_ok, int stat_ok, int mf_ok, int pm_ok,
			       int numa_ok, int mprotect_ok);
int tr1inj_procpaths2_root_ok(int child_rc, int exited, int code, int raw_r,
			      int raw_stat, int raw_pm, int mf_ok,
			      int numa_ok, int wx_rc);

#endif
