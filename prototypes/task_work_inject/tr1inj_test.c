/* SPDX-License-Identifier: GPL-2.0-only */
#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <ucontext.h>
#include <unistd.h>

#include "tr1inj_scenario.h"

/*
 * Crash context is the only C helper left: ucontext_t field names and
 * register layouts differ between x86_64 and aarch64, and this runs only in
 * the fatal signal path.
 */
static volatile const uint64_t *crash_marker;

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
	uint64_t marker = crash_marker ? *crash_marker : 0;

	dprintf(2, "CHILD signal=%d code=%d addr=%p pc=%p sp=%p marker=0x%llx\n",
		sig, si->si_code, si->si_addr, (void *)crash_pc(uc),
		(void *)crash_sp(uc), (unsigned long long)marker);
	_exit(99);
}

void tr1inj_install_crash_handler(const uint64_t *marker)
{
	struct sigaction sa;

	crash_marker = marker;
	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = crash_handler;
	sa.sa_flags = SA_SIGINFO;
	sigaction(SIGSEGV, &sa, NULL);
	sigaction(SIGBUS, &sa, NULL);
}
