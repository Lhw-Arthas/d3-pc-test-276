// NSO loading, relocation, and symbol resolution.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "rt.h"

Module g_modules[4];
int g_nmodules;

enum { DT_NULL = 0, DT_PLTRELSZ = 2, DT_HASH = 4, DT_STRTAB = 5, DT_SYMTAB = 6, DT_RELA = 7, DT_RELASZ = 8,
       DT_STRSZ = 10, DT_JMPREL = 23, DT_INIT_ARRAY = 25, DT_FINI_ARRAY = 26, DT_INIT_ARRAYSZ = 27, DT_FINI_ARRAYSZ = 28 };
enum { R_ABS64 = 257, R_GLOB_DAT = 1025, R_JUMP_SLOT = 1026, R_RELATIVE = 1027 };

typedef struct { uint32_t name; uint8_t info, other; uint16_t shndx; uint64_t value, size; } Elf64Sym;
typedef struct { uint64_t off, info; int64_t addend; } Elf64Rela;

size_t rt_lz4_decompress(const uint8_t *src, size_t srclen, uint8_t *dst, size_t dstlen) {  // (LZ4 block; also shader_prep.c)
    const uint8_t *s = src, *se = src + srclen;
    uint8_t *d = dst, *de = dst + dstlen;
    while (s < se) {
        uint8_t tok = *s++;
        size_t lit = tok >> 4;
        if (lit == 15) {
            uint8_t b;
            do {
                if (s >= se || lit > SIZE_MAX - 255) return SIZE_MAX;
                b = *s++;
                if (lit > SIZE_MAX - b) return SIZE_MAX;
                lit += b;
            } while (b == 255);
        }
        if (lit > (size_t)(se - s) || lit > (size_t)(de - d)) return SIZE_MAX;
        memcpy(d, s, lit);
        d += lit; s += lit;
        if (s >= se) break;  // A final literal-only sequence is valid LZ4 block data.
        if ((size_t)(se - s) < 2) return SIZE_MAX;
        size_t off = s[0] | ((size_t)s[1] << 8);
        s += 2;
        size_t ml = tok & 15;
        if (ml == 15) {
            uint8_t b;
            do {
                if (s >= se || ml > SIZE_MAX - 255) return SIZE_MAX;
                b = *s++;
                if (ml > SIZE_MAX - b) return SIZE_MAX;
                ml += b;
            } while (b == 255);
        }
        if (ml > SIZE_MAX - 4) return SIZE_MAX;
        ml += 4;
        if (!off || off > (size_t)(d - dst) || ml > (size_t)(de - d)) return SIZE_MAX;
        uint8_t *m = d - off;
        while (ml--) *d++ = *m++;
    }
    return (size_t)(d - dst);
}

static uint8_t *read_file(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long end = ftell(f);
    if (end < 0 || fseek(f, 0, SEEK_SET) != 0) { fclose(f); return NULL; }
    size_t n = (size_t)end;
    uint8_t *p = malloc(n ? n : 1);
    if (!p) { fclose(f); return NULL; }
    if (fread(p, 1, n, f) != n || ferror(f)) { free(p); fclose(f); return NULL; }
    fclose(f);
    *len = n;
    return p;
}

static void load_nso(Module *m, const char *path, uint64_t base) {
    size_t len;
    uint8_t *raw = read_file(path, &len);
    if (!raw || len < 0x100 || memcmp(raw, "NSO0", 4)) FATAL("cannot load %s: invalid or truncated NSO\n", path);
    uint32_t flags = *(uint32_t *)(raw + 0xC);
    if ((flags & 0x80u) && (flags & 0x7u)) FATAL("%s: unsupported ZBIC/Zstandard NSO compression\n", path);
    uint32_t seg[3][3];  // file_off, mem_off, size
    for (int i = 0; i < 3; i++) memcpy(seg[i], raw + 0x10 + i * 0x10, 12);
    uint32_t bss = *(uint32_t *)(raw + 0x3C);
    uint64_t data_end = (uint64_t)seg[2][1] + seg[2][2] + bss;
    uint64_t size = (data_end + 0x3FFF) & ~0x3FFFull;
    uint64_t module_limit = base == MAIN_BASE ? SDK_BASE : base == SDK_BASE ? HLE_BASE : GUEST_LO;
    if (base < GUEST_LO || base >= GUEST_HI || module_limit <= base || size > module_limit - base)
        FATAL("%s module image exceeds its reserved guest range\n", path);
    for (int i = 0; i < 3; i++)
        if ((uint64_t)seg[i][1] + seg[i][2] > size) FATAL("%s segment %d out of module bounds\n", path, i);
    plat_commit(base, size);  // inside the guest window: zero-filled, read/write
    for (int i = 0; i < 3; i++) {
        uint32_t csize = *(uint32_t *)(raw + 0x60 + i * 4);
        uint32_t file_size = flags & (1 << i) ? csize : seg[i][2];
        if (seg[i][0] > len || file_size > len - seg[i][0]) FATAL("%s segment %d out of file bounds\n", path, i);
        uint8_t *dst = (uint8_t *)base + seg[i][1];
        if (flags & (1 << i)) {
            size_t got = rt_lz4_decompress(raw + seg[i][0], csize, dst, seg[i][2]);
            if (got != seg[i][2]) FATAL("lz4 %s seg %d: %zu != %u\n", path, i, got, seg[i][2]);
        } else {
            memcpy(dst, raw + seg[i][0], seg[i][2]);
        }
    }
    free(raw);
    m->base = base;
    m->size = size;
    m->text_off = seg[0][1]; m->text_size = seg[0][2];
    m->ro_off = seg[1][1];   m->ro_size = seg[1][2];
    m->data_off = seg[2][1];   m->data_size = (uint64_t)seg[2][2] + bss;

    if (size < 0x1c) FATAL("%s module image is too small for MOD0\n", path);
    uint32_t mod0 = *(uint32_t *)(base + 4);
    if (mod0 > size - 0x1c || (mod0 & 3) || memcmp((const void *)(base + mod0), "MOD0", 4))
        FATAL("%s has an unaligned or invalid MOD0 offset/magic\n", path);
    int32_t dynamic_off = *(int32_t *)(base + mod0 + 4);
    if ((int64_t)dynamic_off < -(int64_t)mod0 || (int64_t)dynamic_off > (int64_t)(size - mod0 - 16))
        FATAL("%s has an out-of-range MOD0 dynamic offset\n", path);
    uint64_t dynamic_off_u = (uint64_t)((int64_t)mod0 + dynamic_off);
    if (dynamic_off_u & 7) FATAL("%s has an unaligned MOD0 dynamic table\n", path);
    m->dynamic = base + dynamic_off_u;
    m->dynamic_end = base + size;
    bool dynamic_terminated = false;
    for (uint64_t da = m->dynamic; da <= m->dynamic_end - 16; da += 16) {
        uint64_t *d = (uint64_t *)(uintptr_t)da;
        if (d[0] == DT_NULL) { dynamic_terminated = true; break; }
        switch (d[0]) {
        case DT_SYMTAB:
            if (d[1] >= size || (d[1] & (sizeof(uint64_t) - 1)))
                FATAL("%s symbol table offset is unaligned or out of module bounds\n", path);
            m->symtab = base + d[1]; break;
        case DT_STRTAB:
            if (d[1] >= size) FATAL("%s string table offset is out of module bounds\n", path);
            m->strtab = base + d[1]; break;
        case DT_STRSZ:
            if (d[1] > size) FATAL("%s string table size is out of module bounds\n", path);
            m->strsz = d[1]; break;
        case DT_HASH:
            if (d[1] > size || (d[1] & (sizeof(uint32_t) - 1)) || size - d[1] < 8)
                FATAL("%s hash table header is unaligned or out of module bounds\n", path);
            m->nsyms = *(uint32_t *)(base + d[1] + 4); break;
        case 12:  // DT_INIT
            if (d[1] && (d[1] >= size || (d[1] & 3))) FATAL("%s DT_INIT is unaligned or out of module bounds\n", path);
            m->init = d[1] ? base + d[1] : 0; break;
        case 13:  // DT_FINI
            if (d[1] && (d[1] >= size || (d[1] & 3))) FATAL("%s DT_FINI is unaligned or out of module bounds\n", path);
            m->fini = d[1] ? base + d[1] : 0; break;
        case DT_INIT_ARRAY:
            if (d[1] >= size || (d[1] & (sizeof(uint64_t) - 1)))
                FATAL("%s init array offset is unaligned or out of module bounds\n", path);
            m->init_array = base + d[1]; break;
        case DT_INIT_ARRAYSZ: m->init_array_sz = d[1]; break;
        case DT_FINI_ARRAY:
            if (d[1] >= size || (d[1] & (sizeof(uint64_t) - 1)))
                FATAL("%s fini array offset is unaligned or out of module bounds\n", path);
            m->fini_array = base + d[1]; break;
        case DT_FINI_ARRAYSZ: m->fini_array_sz = d[1]; break;
        }
    }
    if (!dynamic_terminated) FATAL("%s dynamic table has no DT_NULL within module\n", path);
    if (!m->symtab || !m->strtab || !m->strsz || !m->nsyms)
        FATAL("%s dynamic table is missing required symbol/string metadata\n", path);
    uint64_t sym_off = m->symtab - base, str_off = m->strtab - base;
    if (sym_off > size || m->nsyms > (size - sym_off) / sizeof(Elf64Sym) ||
        str_off > size || m->strsz > size - str_off)
        FATAL("%s symbol or string table exceeds module bounds\n", path);
    if (m->init_array_sz % sizeof(uint64_t) || m->fini_array_sz % sizeof(uint64_t))
        FATAL("%s init/fini array size is not pointer-aligned\n", path);
    if (m->init_array_sz &&
        (m->init_array <= base || m->init_array - base > size || m->init_array_sz > size - (m->init_array - base)))
        FATAL("%s init array exceeds module bounds\n", path);
    if (m->fini_array_sz &&
        (m->fini_array <= base || m->fini_array - base > size || m->fini_array_sz > size - (m->fini_array - base)))
        FATAL("%s fini array exceeds module bounds\n", path);
    LOG("loaded %-5s at %llx size %llx syms %llu\n", m->name, base, size, m->nsyms);
}

static Elf64Sym *sym(Module *m, uint64_t i) { return (Elf64Sym *)m->symtab + i; }
static const char *symname(Module *m, Elf64Sym *s) {
    if (s->name >= m->strsz) return NULL;
    const char *name = (const char *)(uintptr_t)(m->strtab + s->name);
    return memchr(name, 0, (size_t)(m->strsz - s->name)) ? name : NULL;
}

uint64_t loader_find_symbol(const char *name) {
    for (int mi = 0; mi < g_nmodules; mi++) {
        Module *m = &g_modules[mi];
        for (uint64_t i = 1; i < m->nsyms; i++) {
            Elf64Sym *s = sym(m, i);
            const char *sn = symname(m, s);
            if (sn && s->shndx && s->value < m->size && !strcmp(sn, name)) return m->base + s->value;
        }
    }
    return 0;
}

const char *loader_symbol_at(uint64_t addr, uint64_t *offset) {
    const char *best = NULL;
    uint64_t best_addr = 0;
    for (int mi = 0; mi < g_nmodules; mi++) {
        Module *m = &g_modules[mi];
        if (addr < m->base || addr >= m->base + m->size) continue;
        for (uint64_t i = 1; i < m->nsyms; i++) {
            Elf64Sym *s = sym(m, i);
            uint64_t a = m->base + s->value;
            const char *sn = symname(m, s);
            if (sn && s->shndx && s->value < m->size && (s->info & 0xF) == 2 && a <= addr && a > best_addr) {
                best = sn;
                best_addr = a;
            }
        }
    }
    if (offset) *offset = addr - best_addr;
    return best;
}

static uint64_t resolve(Module *m, uint32_t symidx) {
    if (symidx >= m->nsyms) FATAL("%s relocation symbol index %u exceeds %llu symbols\n", m->name, symidx,
                                 (unsigned long long)m->nsyms);
    Elf64Sym *s = sym(m, symidx);
    const char *name = symname(m, s);
    if (!name) FATAL("%s symbol %u has an invalid name offset\n", m->name, symidx);
    if (s->shndx) {
        if (s->value >= m->size) FATAL("%s defined symbol %u is out of module bounds\n", m->name, symidx);
        return m->base + s->value;
    }
    HostFn impl = hle_lookup_impl(name);
    if (impl) return hle_register(name, impl);  // host implementation wins over the guest SDK's
    uint64_t a = loader_find_symbol(name);
    if (a) return a;
    if ((s->info >> 4) == 2) return 0;  // weak undefined
    return hle_register(name, NULL);
}

static void relocate(Module *m) {
    uint64_t rela_off = 0, relasz = 0, jmprel_off = 0, pltsz = 0;
    for (uint64_t da = m->dynamic; da <= m->dynamic_end - 16; da += 16) {
        uint64_t *d = (uint64_t *)(uintptr_t)da;
        if (d[0] == DT_NULL) break;
        if (d[0] == DT_RELA) rela_off = d[1];
        if (d[0] == DT_RELASZ) relasz = d[1];
        if (d[0] == DT_JMPREL) jmprel_off = d[1];
        if (d[0] == DT_PLTRELSZ) pltsz = d[1];
    }
    if (rela_off % sizeof(uint64_t) || jmprel_off % sizeof(uint64_t) ||
        rela_off > m->size || relasz > m->size - rela_off || relasz % sizeof(Elf64Rela) ||
        jmprel_off > m->size || pltsz > m->size - jmprel_off || pltsz % sizeof(Elf64Rela))
        FATAL("%s relocation table exceeds module bounds or has an invalid size\n", m->name);
    uint64_t rela = m->base + rela_off, jmprel = m->base + jmprel_off;
    int unresolved = 0;
    for (int pass = 0; pass < 2; pass++) {
        Elf64Rela *r = (Elf64Rela *)(pass ? jmprel : rela);
        uint64_t n = (pass ? pltsz : relasz) / sizeof(Elf64Rela);
        for (uint64_t i = 0; i < n; i++) {
            if ((r[i].off & (sizeof(uint64_t) - 1)) || r[i].off > m->size || m->size - r[i].off < sizeof(uint64_t))
                FATAL("%s relocation target at %#llx is unaligned or out of module bounds\n", m->name,
                      (unsigned long long)r[i].off);
            uint64_t *where = (uint64_t *)(uintptr_t)(m->base + r[i].off);
            uint32_t type = (uint32_t)r[i].info, si = r[i].info >> 32;
            switch (type) {
            case R_RELATIVE:
                if (r[i].addend < 0 || (uint64_t)r[i].addend > m->size)
                    FATAL("%s relative relocation value %#llx is out of module bounds\n", m->name,
                          (unsigned long long)r[i].addend);
                *where = m->base + (uint64_t)r[i].addend;
                break;
            case R_ABS64:
            case R_GLOB_DAT:
            case R_JUMP_SLOT: {
                uint64_t s = resolve(m, si);
                *where = s ? s + r[i].addend : 0;
                if (s >= HLE_BASE && s < HLE_BASE + HLE_SIZE) unresolved++;
                break;
            }
            default: FATAL("%s: reloc type %u\n", m->name, type);
            }
        }
    }
    LOG("relocated %-5s (%d imports bound to host stubs)\n", m->name, unresolved);
}

void loader_load(const char *exefs) {
    char path[1024];
    static const struct { const char *name; uint64_t base; } mods[] = {{"main", MAIN_BASE}, {"sdk", SDK_BASE}};
    for (unsigned i = 0; i < 2; i++) {
        Module *m = &g_modules[g_nmodules++];
        m->name = mods[i].name;
        snprintf(path, sizeof path, "%s/%s", exefs, m->name);
        load_nso(m, path, mods[i].base);
    }
    for (int i = 0; i < g_nmodules; i++) relocate(&g_modules[i]);
}
