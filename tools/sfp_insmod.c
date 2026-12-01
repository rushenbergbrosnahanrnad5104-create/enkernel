/*
 * sfp_insmod.c — 独立命令行版"补符号后加载"。
 *
 * 逻辑与 sf_release/jni/src/sf_parasite/sf_kmod_loader.cpp 一致（同一套做法）：
 *   1. 临时把 kptr_restrict 置 0，读 /proc/kallsyms 建 名字→地址 表，再还原；
 *   2. 遍历 ko 的 .symtab，把 SHN_UNDEF 符号改成 SHN_ABS + 内核绝对地址；
 *   3. syscall(__NR_init_module)。
 *
 * 厂商内核不导出这批符号，裸 insmod 会报 Unknown symbol；本工具绕开内核的
 * __ksymtab 查找，所以能加载与内核"同 KMI 但非同树"编出来的模块。
 *
 * 编译：aarch64-linux-android33-clang -static -O2 -o sfp_insmod sfp_insmod.c
 * 用法：./sfp_insmod /data/local/tmp/xxx.ko
 */
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef __NR_init_module
#if defined(__aarch64__)
#define __NR_init_module 105
#else
#error "__NR_init_module undefined"
#endif
#endif

struct sym {
    char name[192];
    uint64_t addr;
};
static struct sym *g_syms;
static size_t g_nsyms, g_cap;

static int sym_cmp(const void *a, const void *b) {
    return strcmp(((const struct sym *)a)->name, ((const struct sym *)b)->name);
}

static void sym_add(const char *name, uint64_t addr) {
    if (strlen(name) >= sizeof(g_syms[0].name)) return;
    if (g_nsyms == g_cap) {
        size_t ncap = g_cap ? g_cap * 2 : 65536;
        struct sym *n = realloc(g_syms, ncap * sizeof(*n));
        if (!n) return;
        g_syms = n;
        g_cap = ncap;
    }
    strcpy(g_syms[g_nsyms].name, name);
    g_syms[g_nsyms].addr = addr;
    g_nsyms++;
}

static const struct sym *sym_find(const char *name) {
    struct sym key;
    if (strlen(name) >= sizeof(key.name)) return NULL;
    strcpy(key.name, name);
    return bsearch(&key, g_syms, g_nsyms, sizeof(*g_syms), sym_cmp);
}

/* 部分内核给符号加后缀（foo.cold 之类），退化成长前缀匹配 */
static const struct sym *sym_find_prefix(const char *name) {
    size_t len = strlen(name);
    if (!len) return NULL;
    for (size_t i = 0; i < g_nsyms; i++)
        if (strncmp(g_syms[i].name, name, len) == 0) return &g_syms[i];
    return NULL;
}

static int load_kallsyms(void) {
    char old[8] = {0};
    int have_old = 0;
    int fd = open("/proc/sys/kernel/kptr_restrict", O_RDWR);
    if (fd >= 0) {
        ssize_t n = read(fd, old, sizeof(old) - 1);
        if (n > 0) { old[n] = 0; have_old = 1; }
        lseek(fd, 0, SEEK_SET);
        if (write(fd, "0", 1) < 0) perror("kptr_restrict");
    }
    FILE *f = fopen("/proc/kallsyms", "r");
    if (!f) { if (fd >= 0) close(fd); return -1; }
    char line[512], name[256], type;
    unsigned long long addr;
    while (fgets(line, sizeof(line), f)) {
        if (sscanf(line, "%llx %c %255s", &addr, &type, name) == 3) {
            if (addr) sym_add(name, (uint64_t)addr);   /* 0 地址是隐藏的，跳过 */
        }
    }
    fclose(f);
    if (fd >= 0) {
        lseek(fd, 0, SEEK_SET);
        if (have_old && old[0]) write(fd, old, strlen(old));
        close(fd);
    }
    qsort(g_syms, g_nsyms, sizeof(*g_syms), sym_cmp);
    return g_nsyms ? 0 : -1;
}

static int patch_symbols(uint8_t *data, size_t size, int *patched, int *unresolved) {
    *patched = *unresolved = 0;
    if (!data || size < sizeof(Elf64_Ehdr)) return -1;
    Elf64_Ehdr *eh = (Elf64_Ehdr *)data;
    if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0) return -1;
    if (eh->e_ident[EI_CLASS] != ELFCLASS64 || eh->e_machine != EM_AARCH64) return -1;
    if (eh->e_shentsize != sizeof(Elf64_Shdr) || !eh->e_shnum ||
        eh->e_shoff + (uint64_t)eh->e_shnum * sizeof(Elf64_Shdr) > size ||
        eh->e_shstrndx >= eh->e_shnum) return -1;

    Elf64_Shdr *sh = (Elf64_Shdr *)(data + eh->e_shoff);
    const Elf64_Shdr *shstr = &sh[eh->e_shstrndx];
    if (shstr->sh_offset + shstr->sh_size > size) return -1;
    const char *shstrs = (const char *)(data + shstr->sh_offset);

    Elf64_Shdr *symtab = NULL;
    for (int i = 0; i < eh->e_shnum; i++) {
        if (sh[i].sh_name < shstr->sh_size && !strcmp(shstrs + sh[i].sh_name, ".symtab")) {
            symtab = &sh[i];
            break;
        }
    }
    if (!symtab || symtab->sh_link >= eh->e_shnum) return -1;
    Elf64_Shdr *strtab = &sh[symtab->sh_link];
    if (symtab->sh_offset + symtab->sh_size > size ||
        strtab->sh_offset + strtab->sh_size > size) return -1;

    const char *strs = (const char *)(data + strtab->sh_offset);
    size_t n = symtab->sh_size / sizeof(Elf64_Sym);
    Elf64_Sym *ts = (Elf64_Sym *)(data + symtab->sh_offset);

    for (size_t i = 1; i < n; i++) {
        Elf64_Sym *s = &ts[i];
        if (s->st_shndx != SHN_UNDEF || !s->st_name || s->st_name >= strtab->sh_size) continue;
        const char *nm = strs + s->st_name;
        if (!nm[0]) continue;
        const struct sym *hit = sym_find(nm);
        if (!hit) hit = sym_find_prefix(nm);
        if (!hit || !hit->addr) { (*unresolved)++; continue; }
        s->st_value = hit->addr;
        s->st_shndx = SHN_ABS;
        (*patched)++;
    }
    return 0;
}

static uint8_t *read_file(const char *path, size_t *out) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0) { close(fd); return NULL; }
    uint8_t *b = malloc((size_t)st.st_size);
    if (!b) { close(fd); return NULL; }
    ssize_t got = read(fd, b, (size_t)st.st_size);
    close(fd);
    if (got != st.st_size) { free(b); return NULL; }
    *out = (size_t)st.st_size;
    return b;
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s <module.ko>\n", argv[0]); return 2; }

    size_t size = 0;
    uint8_t *mod = read_file(argv[1], &size);
    if (!mod) { fprintf(stderr, "read %s failed\n", argv[1]); return 2; }
    printf("[1] ko=%s size=%zu\n", argv[1], size);

    if (load_kallsyms() != 0) { fprintf(stderr, "kallsyms unavailable\n"); return 3; }
    printf("[2] kallsyms symbols=%zu\n", g_nsyms);

    int patched = 0, unresolved = 0;
    if (patch_symbols(mod, size, &patched, &unresolved) != 0) {
        fprintf(stderr, "ELF patch failed\n");
        return 4;
    }
    printf("[3] patched=%d unresolved=%d\n", patched, unresolved);
    if (unresolved) printf("    (warning: %d symbols left undefined -> init_module will likely fail)\n", unresolved);

    errno = 0;
    long ret = syscall(__NR_init_module, mod, (unsigned long)size, "");
    if (ret < 0) {
        int e = errno;
        fprintf(stderr, "[4] init_module failed errno=%d (%s)\n", e, strerror(e));
        if (e == EEXIST) printf("    already loaded\n");
        return 5;
    }
    printf("[4] init_module OK\n");
    return 0;
}
