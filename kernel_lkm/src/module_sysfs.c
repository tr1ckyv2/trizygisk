// SPDX-License-Identifier: GPL-2.0-only
/*
 * Retire kernel_lkm's own /sys/module entries while the module stays loaded.
 * Adapted from Kasumi Next's kasumi_module_sysfs.c, itself based on
 * KernelSU's sysfs removal scheme.
 *
 * The module's section/notes allocations stay alive until module exit so
 * late MODULE_STATE_LIVE notifiers can still inspect them safely.
 */
#include <linux/kobject.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/sysfs.h>

#ifdef CONFIG_SYSFS
struct kernel_lkm_module_param_attrs {
	unsigned int num;
	struct attribute_group grp;
};

#if defined(CONFIG_KALLSYMS) && !defined(KERNEL_LKM_MODULE_NOTES_USE_GROUP)
struct kernel_lkm_module_notes_attrs {
	struct kobject *dir;
};
#endif

static void kernel_lkm_module_param_attrs_remove(struct module *mod)
{
	struct kernel_lkm_module_param_attrs *attrs = (void *)mod->mkobj.mp;

	if (!attrs)
		return;
	sysfs_remove_group(&mod->mkobj.kobj, &attrs->grp);
	kfree(attrs->grp.attrs);
	kfree(attrs);
	mod->mkobj.mp = NULL;
}

#ifdef CONFIG_KALLSYMS
static bool kernel_lkm_notes_attrs_detached;
static bool kernel_lkm_sect_attrs_detached;

static void kernel_lkm_module_notes_attrs_detach(struct module *mod)
{
#ifdef KERNEL_LKM_MODULE_NOTES_USE_GROUP
	struct attribute_group *grp = (void *)mod->notes_attrs;

	if (!grp)
		return;
	sysfs_remove_group(&mod->mkobj.kobj, grp);
#else
	struct kernel_lkm_module_notes_attrs *attrs = (void *)mod->notes_attrs;

	if (!attrs)
		return;
	if (attrs->dir) {
		kobject_del(attrs->dir);
		kobject_put(attrs->dir);
		attrs->dir = NULL;
	}
#endif
	kernel_lkm_notes_attrs_detached = true;
}

static void kernel_lkm_module_notes_attrs_free(struct module *mod)
{
	if (!kernel_lkm_notes_attrs_detached)
		return;
	kernel_lkm_notes_attrs_detached = false;
	if (!mod->notes_attrs)
		return;
#ifdef KERNEL_LKM_MODULE_NOTES_USE_GROUP
	{
		struct attribute_group *grp = (void *)mod->notes_attrs;

		kfree(grp->bin_attrs);
	}
#endif
	kfree(mod->notes_attrs);
	mod->notes_attrs = NULL;
}

static void kernel_lkm_module_sect_attrs_detach(struct module *mod)
{
	struct attribute_group *grp = (void *)mod->sect_attrs;

	if (!grp)
		return;
	sysfs_remove_group(&mod->mkobj.kobj, grp);
	kernel_lkm_sect_attrs_detached = true;
}

static void kernel_lkm_module_sect_attrs_free(struct module *mod)
{
	struct attribute_group *grp;
	unsigned int i;

	if (!kernel_lkm_sect_attrs_detached)
		return;
	kernel_lkm_sect_attrs_detached = false;
	grp = (void *)mod->sect_attrs;
	if (!grp)
		return;
	if (grp->bin_attrs) {
		for (i = 0; grp->bin_attrs[i]; i++)
			kfree(grp->bin_attrs[i]->attr.name);
#ifdef KERNEL_LKM_MODULE_SECT_SEPARATE_BIN_ATTRS
		kfree(grp->bin_attrs);
#endif
	}
	kfree(mod->sect_attrs);
	mod->sect_attrs = NULL;
}
#endif
#endif

void kernel_lkm_sysfs_hide(void)
{
#ifdef CONFIG_SYSFS
	struct module *mod = THIS_MODULE;
	struct module_attribute *attr;

	/* Init and exit are serialized by the module loader. Keep the original
	 * kobject reference so mod_kobject_put() still completes at unload.
	 */
	if (!mod->mkobj.kobj.state_in_sysfs)
		return;

	for (attr = mod->modinfo_attrs; attr->attr.name; attr++) {
		sysfs_remove_file(&mod->mkobj.kobj, &attr->attr);
		if (attr->free)
			attr->free(mod);
	}
	/* Keep the loader-owned array as an empty, terminated list. */
	mod->modinfo_attrs[0].attr.name = NULL;
	kernel_lkm_module_param_attrs_remove(mod);
#ifdef CONFIG_KALLSYMS
	kernel_lkm_module_notes_attrs_detach(mod);
	kernel_lkm_module_sect_attrs_detach(mod);
#endif
	kobject_del(&mod->mkobj.kobj);
#endif
}

void kernel_lkm_sysfs_exit(void)
{
#if defined(CONFIG_SYSFS) && defined(CONFIG_KALLSYMS)
	struct module *mod = THIS_MODULE;

	kernel_lkm_module_notes_attrs_free(mod);
	kernel_lkm_module_sect_attrs_free(mod);
#endif
}
