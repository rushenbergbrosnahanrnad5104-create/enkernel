/*
 * probe.c — 判断目标内核到底导出了哪些符号。
 *
 * 这个模块只做一件事：引用一个外部内核符号，然后**在 init 里立刻返回错误**，
 * 于是它会自动卸载、不留下任何状态、不挂任何钩子。用 insmod 的结果就能区分：
 *
 *   insmod 成功但 dmesg 有 "probe: ..."   → 该符号可被模块解析（已导出）
 *   insmod 失败 "Unknown symbol ... (err -2)" → 内核没有导出它
 *
 * 用法（CI 里会编两个变体）：
 *   -DPROBE_KSYM     探测 kallsyms_lookup_name
 *   -DPROBE_OVERRIDE 探测 override_creds
 *   -DPROBE_KREAD    探测 kernel_read
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/errno.h>
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/kallsyms.h>

static int __init probe_init(void)
{
#ifdef PROBE_KSYM
    unsigned long addr = kallsyms_lookup_name("memblock");

    pr_info("probe[ksym]: kallsyms_lookup_name OK, memblock=%px\n", (void *)addr);
    return -EINVAL;
#elif defined(PROBE_OVERRIDE)
    const struct cred *c = override_creds(NULL);

    pr_info("probe[ovr]: override_creds OK -> %px\n", (void *)c);
    return -EINVAL;
#elif defined(PROBE_KREAD)
    struct file *f = NULL;
    loff_t pos = 0;
    char b[8];

    pr_info("probe[kread]: kernel_read OK -> %d\n", (int)kernel_read(f, b, 0, &pos));
    return -EINVAL;
#else
    pr_info("probe: no symbol selected\n");
    return -EINVAL;
#endif
}

static void __exit probe_exit(void) {}

module_init(probe_init);
module_exit(probe_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("dfm symbol export probe");
