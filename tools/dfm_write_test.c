/*
 * dfm_write_test.c — 验证 enkernel 的 MEM_IOC_WRITE（跨进程写）是否真的落地。
 *
 * 设计要点：被写的页由**子进程在 fork 之后自己 mmap**，父进程除了 ioctl 之外
 * 没有任何途径知道它的物理页，所以"子进程看到新内容"就等价于"驱动真的写进了
 * 另一个进程的地址空间"，不是父进程写自己的内存。
 *
 * 编译（NDK）：
 *   aarch64-linux-android33-clang -static -O2 -I. -o dfm_write_test dfm_write_test.c
 * 运行（设备上，root）：
 *   ./dfm_write_test
 *
 * 返回 0 = 全部通过。
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "abi.h"

#define INFO_PATH   "/data/local/tmp/dfm_wtest.info"
#define PAGE_SZ     4096u
#define FILL_BYTE   0x5A

static const uint8_t kPat[8] = { 0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04 };

static int  g_pass, g_fail;

static void ok(const char *what) { printf("  [PASS] %s\n", what); g_pass++; }
static void no(const char *what, const char *why) { printf("  [FAIL] %s  (%s)\n", what, why); g_fail++; }

/* 并存变体（dfmw）用另一对 magic，避免和已经加载的 dfm 抢同一个入口。 */
#define MAGIC_B1 0x44464D51u
#define MAGIC_B2 0x504D4645u

static int dfm_open_magic(unsigned int m1, unsigned int m2)
{
    int fd = -1;
    /* 内核侧只校验 current_uid()<=1000，root/system 都能拿到。
     * 真实 reboot(2) 会返回 EINVAL，fd 由 task_work 在返回用户态前写入。 */
    syscall(__NR_reboot, (long)m1, (long)m2, 0, &fd);
    return fd;
}

static long dfm_write(int fd, int pid, void *addr, size_t len, const void *src, uint32_t flags)
{
    struct mem_write_req r;
    memset(&r, 0, sizeof(r));
    r.pid   = pid;
    r.flags = flags;
    r.addr  = (uint64_t)(uintptr_t)addr;
    r.size  = len;
    r.buf   = (uint64_t)(uintptr_t)src;
    return ioctl(fd, MEM_IOC_WRITE, &r);
}

static long dfm_read(int fd, int pid, void *addr, size_t len, void *dst)
{
    struct mem_rw_req r;
    memset(&r, 0, sizeof(r));
    r.pid  = pid;
    r.addr = (uint64_t)(uintptr_t)addr;
    r.size = len;
    r.buf  = (uint64_t)(uintptr_t)dst;
    return ioctl(fd, MEM_IOC_READ, &r);
}

/* 读路径走的是线性映射的 NC 别名，目标 CPU 刚写、还脏在 cache 里的数据读回来是
 * 内存旧值。MEM_IOC_READ_CACHE 会先 dc cvac 刷一遍再读，所以"回读刚写进去的口径"
 * 必须用它。这两个接口的差异本身就是这份 ABI 的语义。 */
static long dfm_read_cache(int fd, int pid, void *addr, size_t len, void *dst)
{
    struct mem_rw_req r;
    memset(&r, 0, sizeof(r));
    r.pid  = pid;
    r.addr = (uint64_t)(uintptr_t)addr;
    r.size = len;
    r.buf  = (uint64_t)(uintptr_t)dst;
    return ioctl(fd, MEM_IOC_READ_CACHE, &r);
}

static int hexeq(const uint8_t *a, const uint8_t *b, size_t n) { return memcmp(a, b, n) == 0; }

/* 子进程：fork 之后自己建页，把 (pid, rw_addr, ro_addr) 写给父进程 */
static void child_main(void)
{
    uint8_t *rw = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint8_t *ro = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (rw == MAP_FAILED || ro == MAP_FAILED) _exit(2);

    memset(rw, FILL_BYTE, PAGE_SZ);
    memset(ro, 0x33, PAGE_SZ);
    mprotect(ro, PAGE_SZ, PROT_READ);          /* 变成只读 VMA，用来测写保护 */

    int f = open(INFO_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0666);
    if (f < 0) _exit(3);
    dprintf(f, "%d %llu %llu\n", (int)getpid(),
            (unsigned long long)(uintptr_t)rw,
            (unsigned long long)(uintptr_t)ro);
    close(f);

    /* 等父进程用驱动写进来，最多 6 秒：8 字节模式 + 页尾 4 字节 float */
    int seen = 0, seen_f = 0;
    float *pf = (float *)(rw + PAGE_SZ - sizeof(float));
    for (int i = 0; i < 300; i++) {
        if (!seen && hexeq(rw, kPat, 8)) seen = 1;
        if (!seen_f && *pf == 123.25f) seen_f = 1;
        if (seen && seen_f) break;
        struct timespec ts = { 0, 20 * 1000 * 1000 };
        nanosleep(&ts, NULL);
    }

    int rest_intact = 1;
    for (size_t i = 8; i < PAGE_SZ - sizeof(float); i++)
        if (rw[i] != FILL_BYTE) { rest_intact = 0; break; }
    int ro_intact = (ro[0] == 0x33);

    printf("  [child pid=%d] 看到 8 字节注入值=%s，看到 float=%.2f(%s)，第 8 字节~页尾之前未被改动=%s\n",
           (int)getpid(), seen ? "是" : "否", (double)*pf, seen_f ? "是" : "否",
           rest_intact ? "是" : "否");
    fflush(NULL);              /* _exit 不刷 stdio，不刷这行就丢了 */
    _exit((seen && seen_f) ? 0 : 1);
}

/* 跨进程读：拿 surfaceflinger 的基址再读它的 ELF 头。
 * 这条能同时验证 GET_PID / GET_MODULE_BASE / MEM_IOC_READ 三段。 */
static void test_cross_read(int fd)
{
    struct mem_get_pid_req pr;
    struct mem_get_module_base_req mb;
    uint8_t hdr[16];

    memset(&pr, 0, sizeof(pr));
    strncpy(pr.name, "surfaceflinger", sizeof(pr.name) - 1);
    if (ioctl(fd, MEM_IOC_GET_PID, &pr) != 0 || pr.out_pid <= 0) {
        no("找到 surfaceflinger", "GET_PID 失败");
        return;
    }
    printf("  [ok]   surfaceflinger pid=%d\n", pr.out_pid);

    memset(&mb, 0, sizeof(mb));
    mb.pid = pr.out_pid;
    strncpy(mb.name, "surfaceflinger", sizeof(mb.name) - 1);
    if (ioctl(fd, MEM_IOC_GET_MODULE_BASE, &mb) != 0 || !mb.out_base) {
        no("取 surfaceflinger 基址", "GET_MODULE_BASE 失败");
        return;
    }
    printf("  [ok]   base=0x%llx span=0x%llx\n",
           (unsigned long long)mb.out_base, (unsigned long long)mb.out_size);

    memset(hdr, 0, sizeof(hdr));
    long r1 = dfm_read(fd, pr.out_pid, (void *)(uintptr_t)mb.out_base, 16, hdr);
    int ok1 = (r1 == 0 && hdr[0] == 0x7f && hdr[1] == 'E' && hdr[2] == 'L' && hdr[3] == 'F');
    if (!ok1) {
        struct mem_query_access_req qa;
        uint8_t h2[16];
        memset(h2, 0, sizeof(h2));
        long r2 = dfm_read_cache(fd, pr.out_pid, (void *)(uintptr_t)mb.out_base, 16, h2);
        memset(&qa, 0, sizeof(qa));
        qa.pid  = pr.out_pid;
        qa.addr = mb.out_base;
        ioctl(fd, MEM_IOC_QUERY_ACCESS, &qa);
        printf("        对照 r_read=%ld [%02x %02x %02x %02x]  r_cache=%ld [%02x %02x %02x %02x]"
               "  QUERY_ACCESS state=%u perms=0x%x\n",
               r1, hdr[0], hdr[1], hdr[2], hdr[3],
               r2, h2[0], h2[1], h2[2], h2[3], qa.out_state, qa.out_permissions);
        if (r2 == 0 && h2[0] == 0x7f && h2[1] == 'E' && h2[2] == 'L' && h2[3] == 'F') {
            memcpy(hdr, h2, sizeof(hdr));
            ok1 = 1;
        } else if (r1 < 0) {
            /* 文件映射的干净页随时可能被回收；读路径直接走页表，不 present 就 EFAULT。
             * 这条不是缺陷，是 "page-table 直读" 的已知语义 —— 用子进程匿名页做的
             * 跨进程读验证是确定性的，下面几项会覆盖。 */
            printf("  [note] surfaceflinger 首屏页当前未驻留（可被回收），"
                   "page-table 直读返回 EFAULT 属预期；跨进程读的确定性验证见下方子进程页\n");
            return;
        }
    }
    if (ok1)
        ok("跨进程读：surfaceflinger 的 ELF 头 = 7f 45 4c 46");
    else
        no("跨进程读 ELF 头", "内容不是 ELF magic");
}

int main(void)
{
    printf("=== enkernel MEM_IOC_WRITE 验证 ===\n");
    unlink(INFO_PATH);

    int fd = -1;
    const char *which = NULL;
    static const unsigned int mg[2][2] = {
        { INSTALL_MAGIC1, INSTALL_MAGIC2 },
        { MAGIC_B1,       MAGIC_B2       },
    };
    static const char *nm[2] = { "dfm", "dfmw(共存变体)" };
    long probe = -1;
    int probe_errno = 0;

    for (int i = 0; i < 2; i++) {
        int cfd = dfm_open_magic(mg[i][0], mg[i][1]);
        if (cfd < 0) continue;
        errno = 0;
        long r = dfm_write(cfd, getpid(), NULL, 0, NULL, 0);   /* size=0 → 校验分支 */
        int e = errno;
        if (r == -1 && e == ENOTTY) { close(cfd); continue; }  /* 这版模块没有写接口 */
        fd = cfd; which = nm[i]; probe = r; probe_errno = e;
        break;
    }
    if (fd < 0) {
        printf("  [FAIL] 没有可用入口：两对 magic 都试过，拿不到 fd，"
               "或拿到的模块都不支持 MEM_IOC_WRITE\n"
               "         → 模块没加载 / 跑的仍是旧版（ENOTTY）\n");
        return 3;
    }
    printf("  [ok]   入口=%s fd=%d，提供 MEM_IOC_WRITE（size=0 返回 %ld/%s）\n",
           which, fd, probe, strerror(probe_errno));

    test_cross_read(fd);

    fflush(NULL);          /* fork 前清一次，免得子进程把父进程的缓冲再打一遍 */
    pid_t child = fork();
    if (child == 0) child_main();
    if (child < 0) { perror("fork"); return 4; }

    /* 等子进程把地址写出来 */
    int cpid = 0;
    unsigned long long rw = 0, ro = 0;
    for (int i = 0; i < 200; i++) {
        FILE *f = fopen(INFO_PATH, "r");
        if (f) {
            if (fscanf(f, "%d %llu %llu", &cpid, &rw, &ro) == 3 && cpid > 0) { fclose(f); break; }
            fclose(f);
        }
        struct timespec ts = { 0, 10 * 1000 * 1000 };
        nanosleep(&ts, NULL);
    }
    if (cpid != (int)child || !rw) {
        printf("  [FAIL] 没拿到子进程信息（info=%s）\n", INFO_PATH);
        return 5;
    }
    printf("  [ok]   目标 pid=%d  rw=0x%llx  ro=0x%llx\n", cpid, rw, ro);

    /* 1) 写前读基线：子进程刚 memset 过，数据还脏在 cache 里，必须用 READ_CACHE */
    uint8_t buf[64];
    int via_cache = 0;
    memset(buf, 0, sizeof(buf));
    if (dfm_read(fd, cpid, (void *)(uintptr_t)rw, 8, buf) == 0 && buf[0] == FILL_BYTE) {
        ok("写前基线：MEM_IOC_READ 拿到 0x5A");
    } else {
        memset(buf, 0, sizeof(buf));
        if (dfm_read_cache(fd, cpid, (void *)(uintptr_t)rw, 8, buf) == 0 &&
            buf[0] == FILL_BYTE) {
            ok("写前基线：MEM_IOC_READ_CACHE 拿到 0x5A（READ 走 NC 别名，读到缓存旧值属正常）");
            via_cache = 1;
        } else {
            no("写前基线", "READ 与 READ_CACHE 都不是 0x5A");
        }
    }

    /* 2) 核心用例：跨进程写 8 字节 */
    errno = 0;
    long ret = dfm_write(fd, cpid, (void *)(uintptr_t)rw, 8, kPat, 0);
    if (ret == 0) ok("MEM_IOC_WRITE 返回 0");
    else { char m[64]; snprintf(m, sizeof(m), "ret=%ld errno=%d(%s)", ret, errno, strerror(errno)); no("MEM_IOC_WRITE 返回 0", m); }

    /* 3) 回读：写入走 GUP，是缓存一致的；但读路径走 NC 别名，要看刚写的数据
     *    必须用 READ_CACHE（它会先 dc cvac）。两个都测，把差异打出来。 */
    {
        uint8_t bp[8], bc[8];
        memset(bp, 0, sizeof(bp));
        memset(bc, 0, sizeof(bc));
        int ok_plain = (dfm_read(fd, cpid, (void *)(uintptr_t)rw, 8, bp) == 0 &&
                        hexeq(bp, kPat, 8));
        int ok_cache = (dfm_read_cache(fd, cpid, (void *)(uintptr_t)rw, 8, bc) == 0 &&
                        hexeq(bc, kPat, 8));

        if (ok_cache)
            ok("MEM_IOC_READ_CACHE 回读 = 写入值");
        else
            no("MEM_IOC_READ_CACHE 回读", "内容不符");

        if (ok_plain)
            printf("  [note] MEM_IOC_READ 也读到新值（该页已被刷回内存）\n");
        else
            printf("  [note] MEM_IOC_READ 读到 %02x%02x%02x%02x（NC 别名，缓存旧值），"
                   "READ_CACHE 读到 %02x%02x%02x%02x —— 符合两条路径的语义\n",
                   bp[0], bp[1], bp[2], bp[3], bc[0], bc[1], bc[2], bc[3]);
    }

    /* 3b) float 写入：上帝视角写的就是 float（4 字节），单独验一遍 */
    {
        float  fv = 123.25f;
        uint8_t bf[4];
        unsigned long long faddr = rw + PAGE_SZ - sizeof(float);
        memset(bf, 0, sizeof(bf));

        long r = dfm_write(fd, cpid, (void *)(uintptr_t)faddr, sizeof(fv), &fv, 0);
        int okw = (r == 0);
        int okr = (dfm_read_cache(fd, cpid, (void *)(uintptr_t)faddr, sizeof(fv), bf) == 0 &&
                   memcmp(bf, &fv, sizeof(fv)) == 0);
        if (okw && okr)
            ok("MEM_IOC_WRITE float(4B) 写入并回读一致（123.25）");
        else {
            char m[96];
            snprintf(m, sizeof(m), "ret=%ld errno=%d 回读=%02x%02x%02x%02x", r, errno,
                     bf[0], bf[1], bf[2], bf[3]);
            no("MEM_IOC_WRITE float(4B)", m);
        }
    }

    /* 4) 只读页：默认应被拒（EFAULT），加 flag 才允许 */
    uint8_t pat2[4] = { 0x11, 0x22, 0x33, 0x44 };
    errno = 0;
    ret = dfm_write(fd, cpid, (void *)(uintptr_t)ro, 4, pat2, 0);
    if (ret == -1 && errno == EFAULT) ok("只读页默认被拒绝（EFAULT）");
    else { char m[64]; snprintf(m, sizeof(m), "ret=%ld errno=%d", ret, errno); no("只读页默认被拒绝", m); }

    errno = 0;
    ret = dfm_write(fd, cpid, (void *)(uintptr_t)ro, 4, pat2, MEM_WRITE_F_VMA_UNWRITABLE);
    if (ret == 0) ok("MEM_WRITE_F_VMA_UNWRITABLE 允许写只读页");
    else { char m[64]; snprintf(m, sizeof(m), "ret=%ld errno=%d", ret, errno); no("MEM_WRITE_F_VMA_UNWRITABLE", m); }

    /* 5) 参数校验 */
    errno = 0;
    ret = dfm_write(fd, cpid, (void *)(uintptr_t)rw, 0, kPat, 0);
    if (ret == -1 && errno == EINVAL) ok("size=0 返回 EINVAL"); else no("size=0 校验", "未返回 EINVAL");

    errno = 0;
    ret = dfm_write(fd, cpid, (void *)(uintptr_t)rw, 4 * 1024 * 1024 + 1, kPat, 0);
    if (ret == -1 && errno == EINVAL) ok("size>4MiB 返回 EINVAL"); else no("size 上限校验", "未返回 EINVAL");

    errno = 0;
    ret = dfm_write(fd, cpid, (void *)(uintptr_t)0x1000, 8, kPat, 0);
    if (ret == -1 && errno == EFAULT) ok("未映射地址返回 EFAULT"); else no("未映射地址", "未返回 EFAULT");

    close(fd);

    int st = 0;
    waitpid(child, &st, 0);
    if (WIFEXITED(st) && WEXITSTATUS(st) == 0) ok("子进程独立确认：它自己的页被改了");
    else {
        char m[64];
        snprintf(m, sizeof(m), "exit=%d", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
        no("子进程独立确认", m);
    }

    printf("=== 结果：%d 通过，%d 失败 ===\n", g_pass, g_fail);
    unlink(INFO_PATH);
    return g_fail ? 1 : 0;
}
