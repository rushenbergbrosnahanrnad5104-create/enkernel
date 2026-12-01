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

    /* 等父进程用驱动写进来，最多 6 秒 */
    int seen = 0;
    for (int i = 0; i < 300; i++) {
        if (hexeq(rw, kPat, 8)) { seen = 1; break; }
        struct timespec ts = { 0, 20 * 1000 * 1000 };
        nanosleep(&ts, NULL);
    }

    int rest_intact = 1;
    for (size_t i = 8; i < PAGE_SZ; i++)
        if (rw[i] != FILL_BYTE) { rest_intact = 0; break; }
    int ro_intact = (ro[0] == 0x33);

    printf("  [child pid=%d] 看到注入值=%s 第8字节之后未被改动=%s 只读页未被改=%s\n",
           (int)getpid(), seen ? "是" : "否", rest_intact ? "是" : "否",
           ro_intact ? "是" : "否");
    _exit(seen ? 0 : 1);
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

    /* 1) 写前读基线 */
    uint8_t buf[64];
    memset(buf, 0, sizeof(buf));
    if (dfm_read(fd, cpid, (void *)(uintptr_t)rw, 8, buf) == 0 &&
        buf[0] == FILL_BYTE && buf[7] == FILL_BYTE)
        ok("写前基线：目标页是 0x5A");
    else
        no("写前基线", "MEM_IOC_READ 拿到的不是 0x5A");

    /* 2) 核心用例：跨进程写 8 字节 */
    errno = 0;
    long ret = dfm_write(fd, cpid, (void *)(uintptr_t)rw, 8, kPat, 0);
    if (ret == 0) ok("MEM_IOC_WRITE 返回 0");
    else { char m[64]; snprintf(m, sizeof(m), "ret=%ld errno=%d(%s)", ret, errno, strerror(errno)); no("MEM_IOC_WRITE 返回 0", m); }

    /* 3) 用读接口回验 */
    memset(buf, 0, sizeof(buf));
    if (dfm_read(fd, cpid, (void *)(uintptr_t)rw, 8, buf) == 0 && hexeq(buf, kPat, 8))
        ok("MEM_IOC_READ 回读 = 写入值");
    else
        no("MEM_IOC_READ 回读", "内容不符");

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
