# SPDX-License-Identifier: GPL-2.0-only

KDIR ?= /path/to/gki/kernel/build
ARCH ?= arm64
LLVM ?= 1
PYTHON ?= python3
KMI_WHITELIST ?=
KMI_WHITELIST_WARN_ONLY ?=

ifeq ($(wildcard $(KDIR)/Makefile),)
$(error KDIR=$(KDIR) is not a kernel build tree; set KDIR to the prepared android16-6.12 GKI build directory)
endif

export LLVM

KMI_CHECK_ARGS := --module "$(CURDIR)/kernel_lkm.ko" --kdir "$(KDIR)" --arch "$(ARCH)"
ifneq ($(strip $(KMI_WHITELIST)),)
KMI_CHECK_ARGS += --whitelist "$(strip $(KMI_WHITELIST))"
endif
ifeq ($(KMI_WHITELIST_WARN_ONLY),1)
KMI_CHECK_ARGS += --warn-only
endif

.PHONY: all modules modules_install check-kmi clean rust-analyzer

all: modules

modules:
	$(MAKE) -C $(KDIR) ARCH=$(ARCH) LLVM=$(LLVM) M=$(CURDIR) modules
	$(MAKE) --no-print-directory check-kmi

check-kmi:
	$(PYTHON) $(CURDIR)/check_kmi_whitelist.py $(KMI_CHECK_ARGS)

modules_install: modules
	$(MAKE) -C $(KDIR) ARCH=$(ARCH) LLVM=$(LLVM) M=$(CURDIR) modules_install

rust-analyzer:
	$(MAKE) -C $(KDIR) ARCH=$(ARCH) LLVM=$(LLVM) M=$(CURDIR) rust-analyzer

clean:
	$(MAKE) -C $(KDIR) ARCH=$(ARCH) LLVM=$(LLVM) M=$(CURDIR) clean
