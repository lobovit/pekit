/*
 * PE parsing primitives for PeKit Native.
 *
 * All multi-byte reads are explicit little-endian loads from the mapped
 * image; no structure is ever overlaid directly on the file buffer, which
 * keeps alignment and bounds handling portable.
 */
#include "pekit.h"

#include <errno.h>
#include <math.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <windows.h>
#endif

/* ------------------------------------------------------------------------- */
/* Small helpers                                                             */
/* ------------------------------------------------------------------------- */

/*
 * On Windows the C runtime's narrow fopen uses the active ANSI code page.
 * Converting the command-line path back to UTF-16 lets the tool open files
 * whose names are not representable in the ANSI code page.
 */
FILE *pk_fopen(const char *path, const char *mode)
{
#if defined(_WIN32)
    wchar_t *wpath = NULL;
    wchar_t *wmode = NULL;
    int path_len;
    int mode_len;
    FILE *f = NULL;

    path_len = MultiByteToWideChar(CP_ACP, 0, path, -1, NULL, 0);
    mode_len = MultiByteToWideChar(CP_ACP, 0, mode, -1, NULL, 0);
    if (path_len > 0 && mode_len > 0) {
        wpath = (wchar_t *)malloc((size_t)path_len * sizeof(wchar_t));
        wmode = (wchar_t *)malloc((size_t)mode_len * sizeof(wchar_t));
        if (wpath != NULL && wmode != NULL &&
            MultiByteToWideChar(CP_ACP, 0, path, -1, wpath, path_len) > 0 &&
            MultiByteToWideChar(CP_ACP, 0, mode, -1, wmode, mode_len) > 0) {
            f = _wfopen(wpath, wmode);
        }
        free(wpath);
        free(wmode);
        if (f != NULL)
            return f;
    }
    /* Fall back to the runtime's narrow path resolution. */
    return fopen(path, mode);
#else
    return fopen(path, mode);
#endif
}

static char *pk_strdup(const char *s)
{
    size_t n;
    char *p;
    if (s == NULL)
        return NULL;
    n = strlen(s);
    p = (char *)malloc(n + 1u);
    if (p != NULL)
        memcpy(p, s, n + 1u);
    return p;
}

static void set_error(char *err, size_t errlen, const char *fmt, ...)
{
    va_list ap;
    if (err == NULL || errlen == 0)
        return;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
    err[errlen - 1u] = '\0';
}

static void pe_warn(PeFile *pe, const char *fmt, ...)
{
    size_t used = strlen(pe->warning);
    va_list ap;
    if (used >= sizeof(pe->warning) - 2u)
        return;
    if (used != 0) {
        pe->warning[used++] = ';';
        pe->warning[used++] = ' ';
        pe->warning[used] = '\0';
    }
    va_start(ap, fmt);
    vsnprintf(pe->warning + used, sizeof(pe->warning) - used, fmt, ap);
    va_end(ap);
    pe->warning[sizeof(pe->warning) - 1u] = '\0';
}

static int need(const PeFile *pe, size_t off, size_t len)
{
    return off <= pe->size && len <= pe->size - off;
}

static int get_u16(const PeFile *pe, size_t off, uint16_t *out)
{
    if (!need(pe, off, 2u))
        return 0;
    *out = (uint16_t)((uint16_t)pe->data[off] |
                      ((uint16_t)pe->data[off + 1u] << 8));
    return 1;
}

static int get_u32(const PeFile *pe, size_t off, uint32_t *out)
{
    if (!need(pe, off, 4u))
        return 0;
    *out = (uint32_t)pe->data[off] |
           ((uint32_t)pe->data[off + 1u] << 8) |
           ((uint32_t)pe->data[off + 2u] << 16) |
           ((uint32_t)pe->data[off + 3u] << 24);
    return 1;
}

static int get_u64(const PeFile *pe, size_t off, uint64_t *out)
{
    uint32_t lo;
    uint32_t hi;
    if (!get_u32(pe, off, &lo) || !get_u32(pe, off + 4u, &hi))
        return 0;
    *out = (uint64_t)lo | ((uint64_t)hi << 32);
    return 1;
}

static int opt_has(const PeFile *pe, size_t rel, size_t len)
{
    if (rel > pe->size_of_optional_header)
        return 0;
    if (len > (size_t)pe->size_of_optional_header - rel)
        return 0;
    if (rel > SIZE_MAX - pe->optional_offset)
        return 0;
    return need(pe, pe->optional_offset + rel, len);
}

static uint16_t opt_u16(const PeFile *pe, size_t rel)
{
    uint16_t v = 0;
    if (opt_has(pe, rel, 2u))
        (void)get_u16(pe, pe->optional_offset + rel, &v);
    return v;
}

static uint32_t opt_u32(const PeFile *pe, size_t rel)
{
    uint32_t v = 0;
    if (opt_has(pe, rel, 4u))
        (void)get_u32(pe, pe->optional_offset + rel, &v);
    return v;
}

static uint64_t opt_u64(const PeFile *pe, size_t rel)
{
    uint64_t v = 0;
    if (opt_has(pe, rel, 8u))
        (void)get_u64(pe, pe->optional_offset + rel, &v);
    return v;
}

/* ------------------------------------------------------------------------- */
/* File loading                                                              */
/* ------------------------------------------------------------------------- */

static int read_whole_file(const char *path, uint8_t **out, size_t *out_len,
                           char *err, size_t errlen)
{
    FILE *f;
    uint8_t *buf;
    size_t cap = 1u << 16;
    size_t len = 0;

    *out = NULL;
    *out_len = 0;
    f = pk_fopen(path, "rb");
    if (f == NULL) {
        set_error(err, errlen, "cannot open '%s': %s", path, strerror(errno));
        return 0;
    }
    buf = (uint8_t *)malloc(cap);
    if (buf == NULL) {
        fclose(f);
        set_error(err, errlen, "out of memory while reading '%s'", path);
        return 0;
    }
    for (;;) {
        size_t n;
        if (len == cap) {
            uint8_t *nb;
            if (cap > (SIZE_MAX / 2u)) {
                free(buf);
                fclose(f);
                set_error(err, errlen, "file '%s' is too large", path);
                return 0;
            }
            cap *= 2u;
            nb = (uint8_t *)realloc(buf, cap);
            if (nb == NULL) {
                free(buf);
                fclose(f);
                set_error(err, errlen, "out of memory while reading '%s'", path);
                return 0;
            }
            buf = nb;
        }
        n = fread(buf + len, 1u, cap - len, f);
        len += n;
        if (n == 0) {
            if (ferror(f)) {
                free(buf);
                fclose(f);
                set_error(err, errlen, "error reading '%s': %s", path,
                          strerror(errno));
                return 0;
            }
            break;
        }
    }
    fclose(f);
    if (len == 0) {
        free(buf);
        set_error(err, errlen, "'%s' is empty", path);
        return 0;
    }
    *out = buf;
    *out_len = len;
    return 1;
}

void pe_free(PeFile *pe)
{
    if (pe == NULL)
        return;
    free(pe->path);
    free(pe->data);
    free(pe->sections);
    pe_imports_free(&pe->imports);
    pe_imports_free(&pe->delay_imports);
    pe_exports_free(&pe->exports);
    pe_relocs_free(&pe->relocs);
    pe_rich_free(&pe->rich);
    memset(pe, 0, sizeof(*pe));
}

/* ------------------------------------------------------------------------- */
/* Header parsing                                                            */
/* ------------------------------------------------------------------------- */

static int parse_headers(PeFile *pe, char *err, size_t errlen)
{
    uint32_t lfanew;
    uint32_t sig;
    uint16_t magic;
    uint32_t dirs_base;
    uint32_t i;
    size_t section_table;
    size_t section_bytes;
    uint64_t layout_end;

    if (!need(pe, 0u, 0x40u)) {
        set_error(err, errlen, "file is too small for a DOS header");
        return 0;
    }
    (void)get_u16(pe, 0x00u, &pe->dos_magic);
    (void)get_u16(pe, 0x02u, &pe->dos_cblp);
    (void)get_u16(pe, 0x04u, &pe->dos_cp);
    (void)get_u16(pe, 0x06u, &pe->dos_crlc);
    (void)get_u16(pe, 0x08u, &pe->dos_cparhdr);
    (void)get_u16(pe, 0x0au, &pe->dos_minalloc);
    (void)get_u16(pe, 0x0cu, &pe->dos_maxalloc);
    (void)get_u16(pe, 0x0eu, &pe->dos_ss);
    (void)get_u16(pe, 0x10u, &pe->dos_sp);
    (void)get_u16(pe, 0x12u, &pe->dos_csum);
    (void)get_u16(pe, 0x14u, &pe->dos_ip);
    (void)get_u16(pe, 0x16u, &pe->dos_cs);
    (void)get_u16(pe, 0x18u, &pe->dos_lfarlc);
    (void)get_u16(pe, 0x1au, &pe->dos_ovno);
    for (i = 0; i < 4u; ++i)
        (void)get_u16(pe, 0x1cu + (size_t)i * 2u, &pe->dos_res[i]);
    (void)get_u16(pe, 0x24u, &pe->dos_oemid);
    (void)get_u16(pe, 0x26u, &pe->dos_oeminfo);
    for (i = 0; i < 10u; ++i)
        (void)get_u16(pe, 0x28u + (size_t)i * 2u, &pe->dos_res2[i]);
    if (!get_u32(pe, 0x3cu, &lfanew)) {
        set_error(err, errlen, "file is too small for e_lfanew");
        return 0;
    }
    pe->dos_lfanew = lfanew;

    if (pe->dos_magic != 0x5a4du) {
        set_error(err, errlen, "not a PE file: missing MZ signature");
        return 0;
    }
    if (lfanew < 0x40u || (uint64_t)lfanew > (uint64_t)pe->size ||
        (uint64_t)pe->size - lfanew < 24u) {
        set_error(err, errlen, "invalid e_lfanew 0x%08X", lfanew);
        return 0;
    }
    pe->nt_offset = lfanew;
    if (!get_u32(pe, pe->nt_offset, &sig)) {
        set_error(err, errlen, "cannot read NT signature");
        return 0;
    }
    pe->signature = sig;
    if (sig != 0x00004550u) {
        set_error(err, errlen, "not a PE file: missing PE signature");
        return 0;
    }
    (void)get_u16(pe, pe->nt_offset + 4u, &pe->machine);
    (void)get_u16(pe, pe->nt_offset + 6u, &pe->number_of_sections);
    (void)get_u32(pe, pe->nt_offset + 8u, &pe->timestamp);
    (void)get_u32(pe, pe->nt_offset + 12u, &pe->pointer_to_symbol_table);
    (void)get_u32(pe, pe->nt_offset + 16u, &pe->number_of_symbols);
    (void)get_u16(pe, pe->nt_offset + 20u, &pe->size_of_optional_header);
    (void)get_u16(pe, pe->nt_offset + 22u, &pe->file_characteristics);

    if (pe->number_of_sections > PK_MAX_SECTIONS) {
        set_error(err, errlen, "too many sections (%u)", pe->number_of_sections);
        return 0;
    }
    if (pe->size_of_optional_header < 2u) {
        set_error(err, errlen, "missing optional header");
        return 0;
    }
    pe->optional_offset = pe->nt_offset + 24u;
    if (!need(pe, pe->optional_offset, pe->size_of_optional_header)) {
        set_error(err, errlen, "optional header extends past end of file");
        return 0;
    }
    if (!get_u16(pe, pe->optional_offset, &magic)) {
        set_error(err, errlen, "cannot read optional header magic");
        return 0;
    }
    pe->optional_magic = magic;
    if (magic == 0x20bu) {
        pe->is_pe64 = 1;
    } else if (magic == 0x10bu) {
        pe->is_pe64 = 0;
    } else {
        set_error(err, errlen, "unsupported optional header magic 0x%04X",
                  magic);
        return 0;
    }

    pe->major_linker = (uint8_t)opt_u16(pe, 2u);
    pe->minor_linker = (uint8_t)opt_u16(pe, 3u);
    pe->size_of_code = opt_u32(pe, 4u);
    pe->size_of_initialized_data = opt_u32(pe, 8u);
    pe->size_of_uninitialized_data = opt_u32(pe, 12u);
    pe->address_of_entry_point = opt_u32(pe, 16u);
    pe->base_of_code = opt_u32(pe, 20u);
    if (pe->is_pe64) {
        pe->image_base = opt_u64(pe, 24u);
        pe->section_alignment = opt_u32(pe, 32u);
        pe->file_alignment = opt_u32(pe, 36u);
        pe->size_of_image = opt_u32(pe, 56u);
        pe->size_of_headers = opt_u32(pe, 60u);
        pe->checksum = opt_u32(pe, 64u);
        pe->subsystem = opt_u16(pe, 68u);
        pe->dll_characteristics = opt_u16(pe, 70u);
        pe->size_of_stack_reserve = opt_u64(pe, 72u);
        pe->size_of_stack_commit = opt_u64(pe, 80u);
        pe->size_of_heap_reserve = opt_u64(pe, 88u);
        pe->size_of_heap_commit = opt_u64(pe, 96u);
        pe->loader_flags = opt_u32(pe, 104u);
        pe->number_of_rva_and_sizes = opt_u32(pe, 108u);
        dirs_base = 112u;
    } else {
        pe->base_of_data = opt_u32(pe, 24u);
        pe->image_base = opt_u32(pe, 28u);
        pe->section_alignment = opt_u32(pe, 32u);
        pe->file_alignment = opt_u32(pe, 36u);
        pe->size_of_image = opt_u32(pe, 56u);
        pe->size_of_headers = opt_u32(pe, 60u);
        pe->checksum = opt_u32(pe, 64u);
        pe->subsystem = opt_u16(pe, 68u);
        pe->dll_characteristics = opt_u16(pe, 70u);
        pe->size_of_stack_reserve = opt_u32(pe, 72u);
        pe->size_of_stack_commit = opt_u32(pe, 76u);
        pe->size_of_heap_reserve = opt_u32(pe, 80u);
        pe->size_of_heap_commit = opt_u32(pe, 84u);
        pe->loader_flags = opt_u32(pe, 88u);
        pe->number_of_rva_and_sizes = opt_u32(pe, 92u);
        dirs_base = 96u;
    }
    pe->major_os = opt_u16(pe, 40u);
    pe->minor_os = opt_u16(pe, 42u);
    pe->major_image = opt_u16(pe, 44u);
    pe->minor_image = opt_u16(pe, 46u);
    pe->major_subsystem = opt_u16(pe, 48u);
    pe->minor_subsystem = opt_u16(pe, 50u);
    pe->win32_version = opt_u32(pe, 52u);
    pe->checksum_offset = pe->optional_offset + 64u;

    pe->dir_count = 0;
    for (i = 0; i < PK_MAX_DIRS; ++i) {
        uint32_t va;
        uint32_t size;
        size_t rel = (size_t)dirs_base + (size_t)i * 8u;
        if (i >= pe->number_of_rva_and_sizes)
            break;
        if (!opt_has(pe, rel, 8u))
            break;
        va = opt_u32(pe, rel);
        size = opt_u32(pe, rel + 4u);
        pe->dirs[i].virtual_address = va;
        pe->dirs[i].size = size;
        pe->dir_count = i + 1u;
    }
    if (pe->number_of_rva_and_sizes > PK_MAX_DIRS)
        pe_warn(pe, "NumberOfRvaAndSizes is %u (only 16 supported)",
                pe->number_of_rva_and_sizes);

    section_table = pe->optional_offset + pe->size_of_optional_header;
    if (section_table > pe->size && pe->number_of_sections != 0u) {
        set_error(err, errlen, "section table starts past end of file");
        return 0;
    }
    section_bytes = (size_t)pe->number_of_sections * 40u;
    if (section_bytes > pe->size - section_table) {
        set_error(err, errlen, "section table extends past end of file");
        return 0;
    }
    if (pe->number_of_sections != 0u) {
        pe->sections = (PeSection *)calloc(pe->number_of_sections,
                                           sizeof(PeSection));
        if (pe->sections == NULL) {
            set_error(err, errlen, "out of memory for section headers");
            return 0;
        }
    }
    pe->sections_count = pe->number_of_sections;
    for (i = 0; i < pe->number_of_sections; ++i) {
        PeSection *s = &pe->sections[i];
        size_t off = section_table + (size_t)i * 40u;
        unsigned j;
        for (j = 0; j < 8u; ++j) {
            uint8_t c = pe->data[off + j];
            if (c == 0)
                break;
            s->name[j] = (c >= 0x20u && c < 0x7fu) ? (char)c : '.';
        }
        s->name[j] = '\0';
        (void)get_u32(pe, off + 8u, &s->virtual_size);
        (void)get_u32(pe, off + 12u, &s->virtual_address);
        (void)get_u32(pe, off + 16u, &s->size_of_raw_data);
        (void)get_u32(pe, off + 20u, &s->pointer_to_raw_data);
        (void)get_u32(pe, off + 24u, &s->pointer_to_relocations);
        (void)get_u32(pe, off + 28u, &s->pointer_to_linenumbers);
        (void)get_u16(pe, off + 32u, &s->number_of_relocations);
        (void)get_u16(pe, off + 34u, &s->number_of_linenumbers);
        (void)get_u32(pe, off + 36u, &s->characteristics);
        if (s->size_of_raw_data != 0u &&
            (uint64_t)s->pointer_to_raw_data + s->size_of_raw_data <=
                (uint64_t)pe->size) {
            s->entropy = pe_entropy(pe->data + s->pointer_to_raw_data,
                                    s->size_of_raw_data);
        }
    }

    /* Long section names ("/nnn") live in the COFF string table. */
    if (pe->pointer_to_symbol_table != 0u &&
        (uint64_t)pe->pointer_to_symbol_table + 4u <= (uint64_t)pe->size) {
        uint32_t strtab_size = 0;
        size_t strtab = pe->pointer_to_symbol_table +
                        (size_t)pe->number_of_symbols * 18u;
        if (get_u32(pe, pe->pointer_to_symbol_table, &strtab_size) &&
            strtab_size >= 4u &&
            (uint64_t)strtab + strtab_size <= (uint64_t)pe->size) {
            for (i = 0; i < pe->sections_count; ++i) {
                PeSection *s = &pe->sections[i];
                char *end = NULL;
                unsigned long idx;
                if (s->name[0] != '/' || s->name[1] == '\0')
                    continue;
                idx = strtoul(s->name + 1, &end, 10);
                if (end == NULL || *end != '\0')
                    continue;
                if (idx < strtab_size) {
                    size_t pos = strtab + idx;
                    size_t limit = strtab + strtab_size;
                    size_t n = 0;
                    if (pos < limit) {
                        while (pos + n < limit && pe->data[pos + n] != 0 &&
                               n < sizeof(s->name) - 1u) {
                            s->name[n] = (char)pe->data[pos + n];
                            ++n;
                        }
                        s->name[n] = '\0';
                    }
                }
            }
        }
    }

    /* File layout and overlay. */
    layout_end = 0;
    if ((uint64_t)pe->size_of_headers <= (uint64_t)pe->size)
        layout_end = pe->size_of_headers;
    for (i = 0; i < pe->sections_count; ++i) {
        uint64_t end = (uint64_t)pe->sections[i].pointer_to_raw_data +
                       pe->sections[i].size_of_raw_data;
        if (end <= (uint64_t)pe->size && end > layout_end)
            layout_end = end;
    }
    if (pe->pointer_to_symbol_table != 0u && pe->number_of_symbols != 0u) {
        uint64_t sym_end = (uint64_t)pe->pointer_to_symbol_table +
                           (uint64_t)pe->number_of_symbols * 18u;
        if (sym_end + 4u <= (uint64_t)pe->size) {
            uint32_t strtab_size = 0;
            if (get_u32(pe, (size_t)sym_end, &strtab_size) &&
                (uint64_t)strtab_size + sym_end <= (uint64_t)pe->size &&
                (uint64_t)strtab_size + sym_end > layout_end)
                layout_end = (uint64_t)strtab_size + sym_end;
        }
    }
    if (pe->dir_count > 4u && pe->dirs[4].virtual_address != 0u &&
        pe->dirs[4].size != 0u) {
        uint64_t end = (uint64_t)pe->dirs[4].virtual_address + pe->dirs[4].size;
        if (end <= (uint64_t)pe->size && end > layout_end)
            layout_end = end;
    }
    if (layout_end < (uint64_t)pe->size) {
        pe->has_overlay = 1;
        pe->overlay_offset = layout_end;
        pe->overlay_size = (uint64_t)pe->size - layout_end;
    }

    return 1;
}

/* ------------------------------------------------------------------------- */
/* RVA / string helpers                                                      */
/* ------------------------------------------------------------------------- */

int pe_rva_to_offset(const PeFile *pe, uint32_t rva, size_t size, size_t *offset)
{
    uint32_t i;
    if (pe == NULL || offset == NULL)
        return 0;
    if ((uint64_t)rva < pe->size_of_headers) {
        if (need(pe, rva, size)) {
            *offset = rva;
            return 1;
        }
    }
    for (i = 0; i < pe->sections_count; ++i) {
        const PeSection *s = &pe->sections[i];
        uint64_t delta;
        uint64_t off;
        if ((uint64_t)rva < s->virtual_address)
            continue;
        delta = (uint64_t)rva - s->virtual_address;
        if (delta >= s->size_of_raw_data)
            continue;
        if (size > (size_t)(s->size_of_raw_data - delta))
            continue;
        off = (uint64_t)s->pointer_to_raw_data + delta;
        if (off <= (uint64_t)SIZE_MAX && need(pe, (size_t)off, size)) {
            *offset = (size_t)off;
            return 1;
        }
    }
    return 0;
}

int pe_read_cstring(const PeFile *pe, uint32_t rva, char *dst, size_t dstlen)
{
    size_t off;
    size_t i;
    int found = 0;
    if (pe == NULL || dst == NULL || dstlen == 0u)
        return 0;
    if (!pe_rva_to_offset(pe, rva, 1u, &off))
        return 0;
    for (i = 0; i < dstlen - 1u && off + i < pe->size; ++i) {
        uint8_t c = pe->data[off + i];
        dst[i] = (char)c;
        if (c == 0) {
            found = 1;
            break;
        }
    }
    dst[i] = '\0';
    return found;
}

static uint32_t va_to_rva(const PeFile *pe, uint64_t va)
{
    if (va >= pe->image_base && va - pe->image_base <= 0xffffffffu)
        return (uint32_t)(va - pe->image_base);
    return 0xffffffffu;
}

/* ------------------------------------------------------------------------- */
/* Entropy and checksum                                                      */
/* ------------------------------------------------------------------------- */

double pe_entropy(const uint8_t *data, size_t size)
{
    uint64_t counts[256];
    double h = 0.0;
    size_t i;
    if (data == NULL || size == 0u)
        return 0.0;
    memset(counts, 0, sizeof(counts));
    for (i = 0; i < size; ++i)
        ++counts[data[i]];
    for (i = 0; i < 256u; ++i) {
        if (counts[i] != 0u) {
            double p = (double)counts[i] / (double)size;
            h -= p * (log(p) / log(2.0));
        }
    }
    return h;
}

uint32_t pe_calculate_checksum(const PeFile *pe)
{
    uint64_t sum = 0;
    size_t i;
    if (pe == NULL || pe->data == NULL)
        return 0;
    for (i = 0; i < pe->size; i += 2u) {
        uint16_t word;
        if (i == pe->checksum_offset || i == pe->checksum_offset + 2u)
            continue;
        word = (uint16_t)pe->data[i];
        if (i + 1u < pe->size)
            word = (uint16_t)(word | ((uint16_t)pe->data[i + 1u] << 8));
        sum += word;
        sum = (sum & 0xffffu) + (sum >> 16);
    }
    sum = (sum & 0xffffu) + (sum >> 16);
    sum += (uint64_t)pe->size;
    return (uint32_t)sum;
}

/* ------------------------------------------------------------------------- */
/* Imports                                                                   */
/* ------------------------------------------------------------------------- */

static int import_add_dll(PeImportTable *table, size_t *capacity,
                          PeImportDll **out)
{
    if (table->count == *capacity) {
        size_t newcap = (*capacity == 0u) ? 8u : *capacity * 2u;
        PeImportDll *p;
        if (newcap > PK_MAX_IMPORT_DLLS)
            newcap = PK_MAX_IMPORT_DLLS;
        if (newcap <= *capacity)
            return 0;
        p = (PeImportDll *)realloc(table->dlls, newcap * sizeof(PeImportDll));
        if (p == NULL)
            return 0;
        memset(p + *capacity, 0, (newcap - *capacity) * sizeof(PeImportDll));
        table->dlls = p;
        *capacity = newcap;
    }
    *out = &table->dlls[table->count++];
    memset(*out, 0, sizeof(**out));
    return 1;
}

static int import_add_func(PeImportDll *dll, size_t *capacity, PeImportFunc *fn)
{
    if (dll->func_count == *capacity) {
        size_t newcap = (*capacity == 0u) ? 8u : *capacity * 2u;
        PeImportFunc *p;
        if (newcap > 200000u)
            newcap = 200000u;
        if (newcap <= *capacity)
            return 0;
        p = (PeImportFunc *)realloc(dll->funcs, newcap * sizeof(PeImportFunc));
        if (p == NULL)
            return 0;
        dll->funcs = p;
        *capacity = newcap;
    }
    dll->funcs[dll->func_count++] = *fn;
    return 1;
}

static int import_read_by_name(PeFile *pe, uint32_t rva, PeImportFunc *fn)
{
    size_t off;
    uint16_t hint = 0;
    char name[PK_MAX_STRING];
    if (rva > UINT32_MAX - 2u)
        return 0;
    if (!pe_rva_to_offset(pe, rva, 2u, &off))
        return 0;
    (void)get_u16(pe, off, &hint);
    memset(name, 0, sizeof(name));
    (void)pe_read_cstring(pe, rva + 2u, name, sizeof(name));
    if (name[0] == '\0')
        return 0;
    fn->hint = hint;
    fn->name = pk_strdup(name);
    if (fn->name == NULL)
        return 0;
    return 1;
}

static int import_parse_thunks(PeFile *pe, uint32_t thunk_rva, int is64,
                               PeImportDll *dll)
{
    size_t cap = 0;
    size_t i;
    size_t tsize = is64 ? 8u : 4u;
    if (thunk_rva == 0u)
        return 1;
    for (i = 0; i < 200000u; ++i) {
        uint64_t trva = (uint64_t)thunk_rva + (uint64_t)i * tsize;
        uint64_t entry = 0;
        size_t off;
        PeImportFunc fn;
        if (trva > 0xffffffffu)
            break;
        if (!pe_rva_to_offset(pe, (uint32_t)trva, tsize, &off))
            break;
        if (is64)
            (void)get_u64(pe, off, &entry);
        else {
            uint32_t v = 0;
            (void)get_u32(pe, off, &v);
            entry = v;
        }
        if (entry == 0u)
            break;
        memset(&fn, 0, sizeof(fn));
        fn.thunk = entry;
        if (is64 ? ((entry & 0x8000000000000000ull) != 0u)
                 : ((entry & 0x80000000u) != 0u)) {
            fn.ordinal = (uint32_t)(entry & 0xffffu);
        } else {
            uint32_t name_rva = (uint32_t)(entry & 0x7fffffffu);
            if (!import_read_by_name(pe, name_rva, &fn)) {
                fn.name = pk_strdup("(invalid)");
                dll->error = 1;
            }
        }
        if (!import_add_func(dll, &cap, &fn)) {
            free(fn.name);
            break;
        }
    }
    return 1;
}

static int table_error(PeImportTable *table, const char *fmt, ...)
{
    va_list ap;
    if (table->error)
        return 0;
    table->error = 1;
    va_start(ap, fmt);
    vsnprintf(table->error_msg, sizeof(table->error_msg), fmt, ap);
    va_end(ap);
    table->error_msg[sizeof(table->error_msg) - 1u] = '\0';
    return 0;
}

static int parse_import_table(PeFile *pe, uint32_t dir_rva, uint32_t dir_size,
                              int delay, PeImportTable *table)
{
    size_t desc_size = delay ? 32u : 20u;
    size_t max_desc;
    size_t cap = 0;
    size_t i;

    table->present = (dir_rva != 0u);
    if (dir_rva == 0u)
        return 1;
    max_desc = (dir_size >= desc_size) ? (size_t)(dir_size / desc_size) : 4096u;
    if (max_desc > PK_MAX_IMPORT_DLLS)
        max_desc = PK_MAX_IMPORT_DLLS;
    if (max_desc == 0u)
        max_desc = 1u;

    for (i = 0; i < max_desc; ++i) {
        uint64_t drva = (uint64_t)dir_rva + (uint64_t)i * desc_size;
        size_t off;
        uint32_t name_rva;
        uint32_t timestamp;
        uint32_t thunk_rva;
        uint32_t forwarder = 0;
        PeImportDll *dll;
        char name[PK_MAX_STRING];

        if (drva > 0xffffffffu)
            break;
        if (!pe_rva_to_offset(pe, (uint32_t)drva, desc_size, &off))
            break;
        if (delay) {
            uint32_t attrs;
            uint32_t int_rva;
            uint32_t iat_rva;
            (void)get_u32(pe, off, &attrs);
            (void)get_u32(pe, off + 4u, &name_rva);
            (void)get_u32(pe, off + 12u, &iat_rva);
            (void)get_u32(pe, off + 16u, &int_rva);
            (void)get_u32(pe, off + 28u, &timestamp);
            if (name_rva == 0u && int_rva == 0u && iat_rva == 0u)
                break;
            if ((attrs & 1u) == 0u) {
                name_rva = (name_rva == 0u) ? 0u : va_to_rva(pe, name_rva);
                int_rva = (int_rva == 0u) ? 0u : va_to_rva(pe, int_rva);
            }
            thunk_rva = int_rva;
            if (name_rva == 0xffffffffu || int_rva == 0xffffffffu)
                table_error(table, "invalid delay-import virtual address");
        } else {
            uint32_t oft;
            uint32_t first_thunk;
            (void)get_u32(pe, off, &oft);
            (void)get_u32(pe, off + 4u, &timestamp);
            (void)get_u32(pe, off + 8u, &forwarder);
            (void)get_u32(pe, off + 12u, &name_rva);
            (void)get_u32(pe, off + 16u, &first_thunk);
            if (oft == 0u && name_rva == 0u && first_thunk == 0u)
                break;
            thunk_rva = (oft != 0u) ? oft : first_thunk;
        }

        if (name_rva == 0u) {
            table_error(table, "import descriptor has no DLL name");
            break;
        }
        memset(name, 0, sizeof(name));
        if (!pe_read_cstring(pe, name_rva, name, sizeof(name)) ||
            name[0] == '\0') {
            snprintf(name, sizeof(name), "(invalid RVA 0x%08X)", name_rva);
            table_error(table, "cannot read import DLL name at 0x%08X",
                        name_rva);
        }
        if (!import_add_dll(table, &cap, &dll)) {
            table_error(table, "out of memory for import table");
            break;
        }
        dll->name = pk_strdup(name);
        if (dll->name == NULL) {
            table_error(table, "out of memory for import DLL name");
            break;
        }
        dll->timestamp = timestamp;
        dll->forwarder_chain = forwarder;
        dll->is_delay = delay;
        (void)import_parse_thunks(pe, thunk_rva, pe->is_pe64, dll);
        table->total_funcs += dll->func_count;
        if (table->total_funcs > PK_MAX_IMPORT_FUNCS)
            break;
    }
    if (table->count != 0u)
        table->present = 1;
    return 1;
}

int pe_parse_imports(PeFile *pe, int delay)
{
    PeImportTable *table = delay ? &pe->delay_imports : &pe->imports;
    uint32_t index = delay ? 13u : 1u;
    if (index >= pe->dir_count)
        return 1;
    return parse_import_table(pe, pe->dirs[index].virtual_address,
                              pe->dirs[index].size, delay, table);
}

void pe_imports_free(PeImportTable *table)
{
    size_t i;
    if (table == NULL)
        return;
    for (i = 0; i < table->count; ++i) {
        size_t j;
        free(table->dlls[i].name);
        for (j = 0; j < table->dlls[i].func_count; ++j)
            free(table->dlls[i].funcs[j].name);
        free(table->dlls[i].funcs);
    }
    free(table->dlls);
    memset(table, 0, sizeof(*table));
}

/* ------------------------------------------------------------------------- */
/* Exports                                                                   */
/* ------------------------------------------------------------------------- */

static void export_add_name(PeExportSymbol *symbol, const char *name,
                            uint32_t *count)
{
    PeExportName *node = (PeExportName *)malloc(sizeof(PeExportName));
    if (node == NULL)
        return;
    node->name = pk_strdup(name);
    if (node->name == NULL) {
        free(node);
        return;
    }
    node->next = symbol->names;
    symbol->names = node;
    ++*count;
}

int pe_parse_exports(PeFile *pe)
{
    PeExports *e = &pe->exports;
    size_t off;
    uint32_t funcs_rva = 0;
    uint32_t names_rva = 0;
    uint32_t ords_rva = 0;
    uint32_t i;
    uint32_t nfunc = 0;
    char dllname[PK_MAX_STRING];

    if (pe->dir_count <= 0u || pe->dirs[0].virtual_address == 0u)
        return 1;
    e->present = 1;
    e->directory_rva = pe->dirs[0].virtual_address;
    e->directory_size = pe->dirs[0].size;
    if (!pe_rva_to_offset(pe, e->directory_rva, 40u, &off)) {
        e->error = 1;
        snprintf(e->error_msg, sizeof(e->error_msg),
                 "export directory RVA 0x%08X is not mapped",
                 e->directory_rva);
        return 1;
    }
    (void)get_u32(pe, off + 4u, &e->timestamp);
    {
        uint16_t major = 0;
        uint16_t minor = 0;
        (void)get_u16(pe, off + 8u, &major);
        (void)get_u16(pe, off + 10u, &minor);
        e->version_major = major;
        e->version_minor = minor;
    }
    (void)get_u32(pe, off + 16u, &e->ordinal_base);
    (void)get_u32(pe, off + 20u, &nfunc);
    (void)get_u32(pe, off + 24u, &e->number_of_names);
    (void)get_u32(pe, off + 28u, &funcs_rva);
    (void)get_u32(pe, off + 32u, &names_rva);
    (void)get_u32(pe, off + 36u, &ords_rva);
    e->number_of_functions = nfunc;
    memset(dllname, 0, sizeof(dllname));
    {
        uint32_t name_rva = 0;
        (void)get_u32(pe, off + 12u, &name_rva);
        if (name_rva != 0u) {
            (void)pe_read_cstring(pe, name_rva, dllname, sizeof(dllname));
        }
    }
    e->dll_name = pk_strdup(dllname[0] ? dllname : "(unnamed)");
    if (e->dll_name == NULL) {
        e->error = 1;
        snprintf(e->error_msg, sizeof(e->error_msg),
                 "out of memory for export DLL name");
        return 1;
    }

    if (nfunc > PK_MAX_EXPORT_FUNCS) {
        e->truncated = 1;
        nfunc = PK_MAX_EXPORT_FUNCS;
    }
    e->symbol_count = nfunc;
    if (nfunc != 0u) {
        e->symbols = (PeExportSymbol *)calloc(nfunc, sizeof(PeExportSymbol));
        if (e->symbols == NULL) {
            e->error = 1;
            snprintf(e->error_msg, sizeof(e->error_msg),
                     "out of memory for %u export symbols",
                     e->number_of_functions);
            return 1;
        }
        for (i = 0; i < nfunc; ++i) {
            size_t foff;
            uint32_t rva = 0;
            uint64_t frva = (uint64_t)funcs_rva + (uint64_t)i * 4u;
            if (frva > 0xffffffffu ||
                !pe_rva_to_offset(pe, (uint32_t)frva, 4u, &foff)) {
                e->truncated = 1;
                break;
            }
            (void)get_u32(pe, foff, &rva);
            e->symbols[i].rva = rva;
        }
    }
    {
        uint32_t nnames = e->number_of_names;
        if (nnames > PK_MAX_EXPORT_NAMES) {
            e->truncated = 1;
            nnames = PK_MAX_EXPORT_NAMES;
        }
        for (i = 0; i < nnames; ++i) {
            size_t noff;
            size_t ooff;
            uint32_t name_rva = 0;
            uint16_t ord = 0;
            char name[PK_MAX_STRING];
            uint64_t nrva = (uint64_t)names_rva + (uint64_t)i * 4u;
            uint64_t orva = (uint64_t)ords_rva + (uint64_t)i * 2u;
            if (nrva > 0xffffffffu || orva > 0xffffffffu ||
                !pe_rva_to_offset(pe, (uint32_t)nrva, 4u, &noff) ||
                !pe_rva_to_offset(pe, (uint32_t)orva, 2u, &ooff)) {
                e->truncated = 1;
                break;
            }
            (void)get_u32(pe, noff, &name_rva);
            (void)get_u16(pe, ooff, &ord);
            if (ord >= e->symbol_count || name_rva == 0u)
                continue;
            memset(name, 0, sizeof(name));
            if (!pe_read_cstring(pe, name_rva, name, sizeof(name)) ||
                name[0] == '\0')
                continue;
            export_add_name(&e->symbols[ord], name, &e->parsed_names);
        }
    }
    return 1;
}

void pe_exports_free(PeExports *exports)
{
    uint32_t i;
    if (exports == NULL)
        return;
    if (exports->symbols != NULL) {
        for (i = 0; i < exports->symbol_count; ++i) {
            PeExportName *n = exports->symbols[i].names;
            while (n != NULL) {
                PeExportName *next = n->next;
                free(n->name);
                free(n);
                n = next;
            }
        }
        free(exports->symbols);
    }
    free(exports->dll_name);
    memset(exports, 0, sizeof(*exports));
}

/* ------------------------------------------------------------------------- */
/* Base relocations                                                          */
/* ------------------------------------------------------------------------- */

static uint32_t rol32_pe(uint32_t v, unsigned count)
{
    count &= 31u;
    if (count == 0u)
        return v;
    return (v << count) | (v >> (32u - count));
}

int pe_parse_relocations(PeFile *pe)
{
    PeRelocs *r = &pe->relocs;
    uint32_t rva;
    uint32_t size;
    uint32_t pos;
    size_t cap = 0;

    if (pe->dir_count <= 5u || pe->dirs[5].virtual_address == 0u)
        return 1;
    r->present = 1;
    rva = pe->dirs[5].virtual_address;
    size = pe->dirs[5].size;
    pos = 0;
    while (pos + 8u <= size) {
        size_t off;
        uint32_t page = 0;
        uint32_t block_size = 0;
        PeRelocBlock *block;
        uint32_t count;
        uint32_t j;

        {
            uint64_t brva = (uint64_t)rva + pos;
            if (brva + 8u > 0xffffffffu ||
                !pe_rva_to_offset(pe, (uint32_t)brva, 8u, &off))
                break;
        }
        (void)get_u32(pe, off, &page);
        (void)get_u32(pe, off + 4u, &block_size);
        if (block_size < 8u || (block_size & 1u) != 0u)
            break;
        if (block_size > size - pos)
            block_size = size - pos;
        count = (block_size - 8u) / 2u;
        if (r->total_entries + count > PK_MAX_RELOC_ENTRIES) {
            r->truncated = 1;
            count = (uint32_t)(PK_MAX_RELOC_ENTRIES - r->total_entries);
        }
        if (r->count == cap) {
            size_t newcap = (cap == 0u) ? 8u : cap * 2u;
            PeRelocBlock *p = (PeRelocBlock *)realloc(
                r->blocks, newcap * sizeof(PeRelocBlock));
            if (p == NULL)
                break;
            memset(p + cap, 0, (newcap - cap) * sizeof(PeRelocBlock));
            r->blocks = p;
            cap = newcap;
        }
        block = &r->blocks[r->count];
        memset(block, 0, sizeof(*block));
        block->page_rva = page;
        block->block_size = block_size;
        block->entry_count = count;
        if (count != 0u) {
            block->entries = (uint16_t *)calloc(count, sizeof(uint16_t));
            if (block->entries == NULL) {
                block->entry_count = 0;
                break;
            }
        }
        ++r->count;
        for (j = 0; j < count; ++j) {
            size_t eoff;
            uint16_t entry = 0;
            unsigned type;
            uint64_t erva = (uint64_t)rva + pos + 8u + (uint64_t)j * 2u;
            if (erva > 0xffffffffu ||
                !pe_rva_to_offset(pe, (uint32_t)erva, 2u, &eoff))
                break;
            (void)get_u16(pe, eoff, &entry);
            block->entries[j] = entry;
            type = (unsigned)(entry >> 12);
            if (type < 16u) {
                ++block->type_counts[type];
                ++r->total_types[type];
            }
            ++r->total_entries;
        }
        pos += block_size;
        if (r->truncated)
            break;
    }
    return 1;
}

void pe_relocs_free(PeRelocs *relocs)
{
    size_t i;
    if (relocs == NULL)
        return;
    for (i = 0; i < relocs->count; ++i)
        free(relocs->blocks[i].entries);
    free(relocs->blocks);
    memset(relocs, 0, sizeof(*relocs));
}

/* ------------------------------------------------------------------------- */
/* Rich header                                                               */
/* ------------------------------------------------------------------------- */

static int find_rich(PeFile *pe)
{
    size_t end = pe->dos_lfanew;
    size_t p;
    if (end > pe->size)
        end = pe->size;
    for (p = 0x40u; p + 8u <= end; ++p) {
        uint32_t key;
        uint32_t encoded_dans;
        size_t d;
        size_t dans = 0;
        size_t records_start;
        size_t records_count;
        size_t i;
        uint32_t checksum = 0;
        PeRich *r = &pe->rich;

        if (pe->data[p] != 'R' || pe->data[p + 1u] != 'i' ||
            pe->data[p + 2u] != 'c' || pe->data[p + 3u] != 'h')
            continue;
        (void)get_u32(pe, p + 4u, &key);
        encoded_dans = 0x536e6144u ^ key;
        for (d = 0x40u; d + 4u <= p; d += 4u) {
            uint32_t v = 0;
            (void)get_u32(pe, d, &v);
            if (v == encoded_dans)
                dans = d;
        }
        if (dans == 0u || dans + 16u > p)
            continue;
        records_start = dans + 16u;
        if ((p - records_start) % 8u != 0u)
            continue;
        records_count = (p - records_start) / 8u;
        if (records_count > 4096u)
            continue;

        r->present = 1;
        r->key = key;
        r->file_offset = p;
        r->record_count = records_count;
        if (records_count != 0u) {
            r->records = (PeRichRecord *)calloc(records_count,
                                                sizeof(PeRichRecord));
            if (r->records == NULL) {
                r->present = 0;
                return 0;
            }
        }
        /*
         * The Rich checksum covers the DOS header and stub (without the
         * e_lfanew field), the offset of the DanS marker, and every decoded
         * @comp.id rotated by its occurrence count.
         */
        checksum = (uint32_t)dans;
        for (i = 0; i < dans; ++i) {
            if (i >= 0x3cu && i < 0x40u)
                continue;
            checksum += rol32_pe(pe->data[i], (unsigned)(i % 32u));
        }
        for (i = 0; i < records_count; ++i) {
            size_t off = records_start + i * 8u;
            uint32_t comp = 0;
            uint32_t count = 0;
            (void)get_u32(pe, off, &comp);
            (void)get_u32(pe, off + 4u, &count);
            comp ^= key;
            count ^= key;
            r->records[i].comp_id = comp;
            r->records[i].count = count;
            checksum += rol32_pe(comp, count);
        }
        r->calculated_checksum = checksum;
        r->valid = (checksum == key);
        return 1;
    }
    return 0;
}

int pe_parse_rich(PeFile *pe)
{
    return find_rich(pe);
}

void pe_rich_free(PeRich *rich)
{
    if (rich == NULL)
        return;
    free(rich->records);
    memset(rich, 0, sizeof(*rich));
}

/* ------------------------------------------------------------------------- */
/* Resources                                                                 */
/* ------------------------------------------------------------------------- */

size_t pk_utf16le_to_utf8(const uint8_t *src, size_t units,
                          char *dst, size_t dstlen)
{
    size_t i;
    size_t o = 0;
    if (dstlen == 0u)
        return 0;
    for (i = 0; i < units; ++i) {
        uint32_t cp = (uint32_t)src[i * 2u] |
                      ((uint32_t)src[i * 2u + 1u] << 8);
        unsigned need_bytes;
        if (cp >= 0xd800u && cp <= 0xdbffu && i + 1u < units) {
            uint32_t low = (uint32_t)src[(i + 1u) * 2u] |
                           ((uint32_t)src[(i + 1u) * 2u + 1u] << 8);
            if (low >= 0xdc00u && low <= 0xdfffu) {
                cp = 0x10000u + ((cp - 0xd800u) << 10) + (low - 0xdc00u);
                ++i;
            } else {
                cp = 0xfffdu;
            }
        } else if (cp >= 0xd800u && cp <= 0xdfffu) {
            cp = 0xfffdu;
        }
        if (cp < 0x80u)
            need_bytes = 1u;
        else if (cp < 0x800u)
            need_bytes = 2u;
        else if (cp < 0x10000u)
            need_bytes = 3u;
        else
            need_bytes = 4u;
        if (o + need_bytes >= dstlen)
            break;
        if (need_bytes == 1u) {
            dst[o++] = (char)cp;
        } else if (need_bytes == 2u) {
            dst[o++] = (char)(0xc0u | (cp >> 6));
            dst[o++] = (char)(0x80u | (cp & 0x3fu));
        } else if (need_bytes == 3u) {
            dst[o++] = (char)(0xe0u | (cp >> 12));
            dst[o++] = (char)(0x80u | ((cp >> 6) & 0x3fu));
            dst[o++] = (char)(0x80u | (cp & 0x3fu));
        } else {
            dst[o++] = (char)(0xf0u | (cp >> 18));
            dst[o++] = (char)(0x80u | ((cp >> 12) & 0x3fu));
            dst[o++] = (char)(0x80u | ((cp >> 6) & 0x3fu));
            dst[o++] = (char)(0x80u | (cp & 0x3fu));
        }
    }
    dst[o] = '\0';
    return o;
}

typedef struct ResourceWalk {
    PeFile *pe;
    PeResourceCallback cb;
    void *user;
    size_t base_off;
    uint32_t base_rva;
    size_t count;
} ResourceWalk;

static int resource_name(ResourceWalk *rw, uint32_t field, char *out,
                         size_t outlen, uint32_t *id)
{
    PeFile *pe = rw->pe;
    if ((field & 0x80000000u) != 0u) {
        uint32_t rel = field & 0x7fffffffu;
        uint64_t srva = (uint64_t)rw->base_rva + rel;
        size_t off;
        uint16_t len = 0;
        if (srva + 2u > 0xffffffffu)
            return 0;
        if (!pe_rva_to_offset(pe, (uint32_t)srva, 2u, &off))
            return 0;
        (void)get_u16(pe, off, &len);
        if (len > 512u)
            len = 512u;
        if (!pe_rva_to_offset(pe, (uint32_t)(srva + 2u), (size_t)len * 2u,
                              &off))
            return 0;
        (void)pk_utf16le_to_utf8(pe->data + off, len, out, outlen);
        if (id != NULL)
            *id = 0xffffffffu;
    } else {
        snprintf(out, outlen, "%u", field);
        if (id != NULL)
            *id = field;
    }
    return 1;
}

static int walk_resource_dir(ResourceWalk *rw, uint32_t rel, int depth,
                             const char *parent_path, uint32_t type_id,
                             const char *type_str, uint32_t name_id,
                             const char *name_str, uint32_t lang_id,
                             const char *lang_str, char *err, size_t errlen)
{
    PeFile *pe = rw->pe;
    uint64_t drva = (uint64_t)rw->base_rva + rel;
    size_t dir_off;
    uint16_t named = 0;
    uint16_t ids = 0;
    uint32_t total;
    uint32_t i;

    if (drva + 16u > 0xffffffffu) {
        set_error(err, errlen, "resource directory offset overflow");
        return 0;
    }
    if (!pe_rva_to_offset(pe, (uint32_t)drva, 16u, &dir_off)) {
        set_error(err, errlen, "resource directory at RVA 0x%08X is unmapped",
                  (uint32_t)drva);
        return 0;
    }
    (void)get_u16(pe, dir_off + 12u, &named);
    (void)get_u16(pe, dir_off + 14u, &ids);
    total = (uint32_t)named + (uint32_t)ids;
    if (total > 4096u)
        total = 4096u;
    for (i = 0; i < total; ++i) {
        size_t entry_off;
        uint32_t name_field;
        uint32_t offset_field;
        char comp[256];
        char path[768];
        uint32_t comp_id = 0xffffffffu;
        uint32_t next_type = type_id;
        uint32_t next_name = name_id;
        uint32_t next_lang = lang_id;
        char next_type_str[128];
        char next_name_str[128];
        char next_lang_str[64];
        memset(next_type_str, 0, sizeof(next_type_str));
        memset(next_name_str, 0, sizeof(next_name_str));
        memset(next_lang_str, 0, sizeof(next_lang_str));
        if (type_str != NULL)
            snprintf(next_type_str, sizeof(next_type_str), "%s", type_str);
        if (name_str != NULL)
            snprintf(next_name_str, sizeof(next_name_str), "%s", name_str);
        if (lang_str != NULL)
            snprintf(next_lang_str, sizeof(next_lang_str), "%s", lang_str);

        {
            uint64_t entry_rva = drva + 16u + (uint64_t)i * 8u;
            if (entry_rva + 8u > 0xffffffffu) {
                set_error(err, errlen, "resource entry RVA overflow");
                return 0;
            }
            if (!pe_rva_to_offset(pe, (uint32_t)entry_rva, 8u, &entry_off)) {
                set_error(err, errlen, "resource entry %u is unmapped", i);
                return 0;
            }
        }
        (void)get_u32(pe, entry_off, &name_field);
        (void)get_u32(pe, entry_off + 4u, &offset_field);
        memset(comp, 0, sizeof(comp));
        if (!resource_name(rw, name_field, comp, sizeof(comp), &comp_id)) {
            snprintf(comp, sizeof(comp), "(invalid)");
            comp_id = 0xffffffffu;
        }
        if (parent_path != NULL && parent_path[0] != '\0')
            snprintf(path, sizeof(path), "%s/%s", parent_path, comp);
        else
            snprintf(path, sizeof(path), "%s", comp);

        if (depth == 1) {
            next_type = comp_id;
            snprintf(next_type_str, sizeof(next_type_str), "%.127s", comp);
        } else if (depth == 2) {
            next_name = comp_id;
            snprintf(next_name_str, sizeof(next_name_str), "%.127s", comp);
        } else if (depth == 3) {
            next_lang = comp_id;
            snprintf(next_lang_str, sizeof(next_lang_str), "%.63s", comp);
        }

        if ((offset_field & 0x80000000u) != 0u) {
            uint32_t subrel = offset_field & 0x7fffffffu;
            if (depth >= PK_MAX_RESOURCE_DEPTH) {
                set_error(err, errlen, "resource directory nesting too deep");
                return 0;
            }
            if (!walk_resource_dir(rw, subrel, depth + 1, path, next_type,
                                   next_type_str, next_name, next_name_str,
                                   next_lang, next_lang_str, err, errlen))
                return 0;
        } else {
            uint64_t data_entry_rva = (uint64_t)rw->base_rva + offset_field;
            size_t data_off;
            uint32_t data_rva;
            uint32_t data_size;
            uint32_t codepage;
            uint32_t reserved;
            size_t file_offset = 0;
            PeResourceInfo info;

            if (data_entry_rva + 16u > 0xffffffffu) {
                set_error(err, errlen, "resource data entry overflow");
                return 0;
            }
            if (!pe_rva_to_offset(pe, (uint32_t)data_entry_rva, 16u,
                                  &data_off))
                continue;
            (void)get_u32(pe, data_off, &data_rva);
            (void)get_u32(pe, data_off + 4u, &data_size);
            (void)get_u32(pe, data_off + 8u, &codepage);
            (void)get_u32(pe, data_off + 12u, &reserved);
            (void)reserved;
            if ((data_size == 0u) ||
                !pe_rva_to_offset(pe, data_rva, data_size, &file_offset)) {
                if (!pe_rva_to_offset(pe, data_rva, 1u, &file_offset))
                    file_offset = 0;
            }
            memset(&info, 0, sizeof(info));
            info.depth = depth;
            snprintf(info.path, sizeof(info.path), "%s", path);
            info.type_id = next_type;
            info.name_id = next_name;
            info.lang_id = next_lang;
            snprintf(info.type_str, sizeof(info.type_str), "%s", next_type_str);
            snprintf(info.name_str, sizeof(info.name_str), "%s", next_name_str);
            snprintf(info.lang_str, sizeof(info.lang_str), "%s", next_lang_str);
            info.data_rva = data_rva;
            info.data_size = data_size;
            info.codepage = codepage;
            info.file_offset = file_offset;
            ++rw->count;
            if (rw->cb != NULL)
                rw->cb(&info, rw->user);
            if (rw->count >= PK_MAX_RESOURCE_ENTRIES)
                return 1;
        }
    }
    return 1;
}

int pe_walk_resources(PeFile *pe, PeResourceCallback cb, void *user,
                      char *err, size_t errlen)
{
    ResourceWalk rw;
    if (pe == NULL || pe->dir_count <= 2u ||
        pe->dirs[2].virtual_address == 0u)
        return 0;
    memset(&rw, 0, sizeof(rw));
    rw.pe = pe;
    rw.cb = cb;
    rw.user = user;
    rw.base_rva = pe->dirs[2].virtual_address;
    if (!pe_rva_to_offset(pe, rw.base_rva, 16u, &rw.base_off)) {
        set_error(err, errlen, "resource directory RVA 0x%08X is unmapped",
                  rw.base_rva);
        return 0;
    }
    return walk_resource_dir(&rw, 0u, 1, "", 0xffffffffu, "", 0xffffffffu, "",
                             0xffffffffu, "", err, errlen);
}

typedef struct FindResourceCtx {
    uint32_t type_id;
    PeResourceData data;
    size_t file_offset;
    int found;
} FindResourceCtx;

static void find_resource_cb(const PeResourceInfo *info, void *user)
{
    FindResourceCtx *fr = (FindResourceCtx *)user;
    if (!fr->found && info->type_id == fr->type_id) {
        fr->data.size = info->data_size;
        fr->data.rva = info->data_rva;
        fr->data.codepage = info->codepage;
        fr->file_offset = info->file_offset;
        fr->found = 1;
    }
}

int pe_find_resource(PeFile *pe, uint32_t type_id, PeResourceData *out)
{
    FindResourceCtx fr;
    char err[256];
    size_t offset;
    memset(&fr, 0, sizeof(fr));
    fr.type_id = type_id;
    err[0] = '\0';
    if (!pe_walk_resources(pe, find_resource_cb, &fr, err, sizeof(err)))
        return 0;
    if (!fr.found)
        return 0;
    offset = fr.file_offset;
    if (fr.data.size == 0u || offset > pe->size ||
        fr.data.size > pe->size - offset)
        return 0;
    out->data = pe->data + offset;
    out->size = fr.data.size;
    out->rva = fr.data.rva;
    out->codepage = fr.data.codepage;
    return 1;
}

/* ------------------------------------------------------------------------- */
/* Public entry point                                                        */
/* ------------------------------------------------------------------------- */

int pe_load(const char *path, PeFile *pe, char *err, size_t errlen)
{
    if (pe == NULL || path == NULL) {
        set_error(err, errlen, "invalid arguments");
        return 0;
    }
    memset(pe, 0, sizeof(*pe));
    pe->path = pk_strdup(path);
    if (pe->path == NULL) {
        set_error(err, errlen, "out of memory");
        return 0;
    }
    if (!read_whole_file(path, &pe->data, &pe->size, err, errlen)) {
        pe_free(pe);
        return 0;
    }
    if (!parse_headers(pe, err, errlen)) {
        pe_free(pe);
        return 0;
    }
    (void)pe_parse_rich(pe);
    (void)pe_parse_imports(pe, 0);
    (void)pe_parse_imports(pe, 1);
    (void)pe_parse_exports(pe);
    (void)pe_parse_relocations(pe);
    return 1;
}
