/*
 * Human-readable PE report writer.
 *
 * The output intentionally mirrors the sections exposed by the original
 * PeKit web application (headers, sections, rich header, exports, imports,
 * resources, version info, manifest and scanner-style layout), and adds the
 * remaining data directories so that the report is a complete picture of the
 * image.
 */
#include "hash.h"
#include "pekit.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ------------------------------------------------------------------------- */
/* Formatting helpers                                                        */
/* ------------------------------------------------------------------------- */

static void PK_PRINTF(2, 3) out(FILE *f, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
}

static void heading(FILE *f, const char *title) {
    out(f,
        "\n\n"
        "================================================================================\n"
        " %s\n"
        "================================================================================\n",
        title);
}

static void subheading(FILE *f, const char *title) {
    out(f, "\n  -- %s --\n", title);
}

static void row_str(FILE *f, const char *key, const char *value) {
    fprintf(f, "  %-34s %s\n", key, value != NULL ? value : "(null)");
}

static void row_size(FILE *f, const char *key, uint64_t value) {
    fprintf(f, "  %-34s %llu (0x%llX)\n", key, (unsigned long long)value,
            (unsigned long long)value);
}

static void row_u32(FILE *f, const char *key, uint32_t value) {
    fprintf(f, "  %-34s %u\n", key, value);
}

static void row_hex32(FILE *f, const char *key, uint32_t value) {
    fprintf(f, "  %-34s 0x%08X\n", key, value);
}

static void row_hex64(FILE *f, const char *key, uint64_t value) {
    fprintf(f, "  %-34s 0x%016llX\n", key, (unsigned long long)value);
}

static void row_hexdec(FILE *f, const char *key, uint32_t value) {
    fprintf(f, "  %-34s 0x%08X (%u)\n", key, value, value);
}

static void print_escaped(FILE *f, const char *s) {
    const unsigned char *p = (const unsigned char *)s;
    if (s == NULL) {
        fputs("(null)", f);
        return;
    }
    while (*p != 0u) {
        switch (*p) {
            case '\\':
                fputs("\\\\", f);
                break;
            case '"':
                fputs("\\\"", f);
                break;
            case '\n':
                fputs("\\n", f);
                break;
            case '\r':
                fputs("\\r", f);
                break;
            case '\t':
                fputs("\\t", f);
                break;
            default:
                if (*p >= 0x20u && *p != 0x7fu)
                    fputc(*p, f);
                else
                    fprintf(f, "\\x%02X", *p);
                break;
        }
        ++p;
    }
}

static void row_escaped(FILE *f, const char *key, const char *value) {
    fprintf(f, "  %-34s ", key);
    print_escaped(f, value);
    fputc('\n', f);
}

static void timestamp_string(uint32_t ts, char *buf, size_t buflen) {
    time_t t;
    struct tm tmv;
    if (ts == 0u) {
        snprintf(buf, buflen, "(none / zero)");
        return;
    }
    t = (time_t)ts;
#if defined(_WIN32)
    if (gmtime_s(&tmv, &t) != 0) {
#else
    if (gmtime_r(&t, &tmv) == NULL) {
#endif
        snprintf(buf, buflen, "(invalid timestamp)");
        return;
    }
    if (strftime(buf, buflen, "%Y-%m-%d %H:%M:%S UTC", &tmv) == 0u)
        snprintf(buf, buflen, "(timestamp)");
}

static void row_time(FILE *f, const char *key, uint32_t ts) {
    char buf[64];
    timestamp_string(ts, buf, sizeof(buf));
    fprintf(f, "  %-34s 0x%08X  %s\n", key, ts, buf);
}

static void hexdump(FILE *f, const uint8_t *data, size_t size, size_t maxbytes,
                    const char *indent) {
    size_t shown = size < maxbytes ? size : maxbytes;
    size_t off;
    if (data == NULL) {
        out(f, "%s(data unavailable)\n", indent);
        return;
    }
    for (off = 0; off < shown; off += 16u) {
        size_t i;
        out(f, "%s%08llX  ", indent, (unsigned long long)off);
        for (i = 0; i < 16u; ++i) {
            if (off + i < shown)
                out(f, "%02X ", data[off + i]);
            else
                out(f, "   ");
        }
        out(f, " ");
        for (i = 0; i < 16u && off + i < shown; ++i) {
            unsigned char c = data[off + i];
            out(f, "%c", (c >= 0x20u && c < 0x7fu) ? c : '.');
        }
        out(f, "\n");
    }
    if (shown < size)
        out(f, "%s... (%llu more bytes)\n", indent, (unsigned long long)(size - shown));
}

typedef struct FlagName {
    uint32_t bit;
    const char *name;
} FlagName;

static int print_flags(FILE *f, uint32_t value, const FlagName *flags, size_t count,
                       const char *indent) {
    size_t i;
    int any = 0;
    for (i = 0; i < count; ++i) {
        if ((value & flags[i].bit) != 0u) {
            out(f, "%s%s\n", indent, flags[i].name);
            any = 1;
        }
    }
    if (!any)
        out(f, "%s(none)\n", indent);
    return any;
}

static void print_version_dword(FILE *f, const char *key, uint32_t ms, uint32_t ls) {
    fprintf(f, "  %-34s %u.%u.%u.%u\n", key, (unsigned)(ms >> 16), (unsigned)(ms & 0xffffu),
            (unsigned)(ls >> 16), (unsigned)(ls & 0xffffu));
}

/* ------------------------------------------------------------------------- */
/* Name tables                                                               */
/* ------------------------------------------------------------------------- */

static const char *machine_name(uint16_t machine) {
    switch (machine) {
        case 0x014cu:
            return "Intel 386";
        case 0x0162u:
            return "MIPS R3000";
        case 0x0166u:
            return "MIPS R4000";
        case 0x0168u:
            return "MIPS R10000";
        case 0x0169u:
            return "MIPS WCE v2";
        case 0x0184u:
            return "Alpha";
        case 0x01a2u:
            return "Hitachi SH3";
        case 0x01a3u:
            return "Hitachi SH3 DSP";
        case 0x01a6u:
            return "Hitachi SH4";
        case 0x01a8u:
            return "Hitachi SH5";
        case 0x01c0u:
            return "ARM";
        case 0x01c2u:
            return "Thumb";
        case 0x01c4u:
            return "ARM Thumb-2 (ARMNT)";
        case 0x01d3u:
            return "Matsushita AM33";
        case 0x01f0u:
            return "PowerPC";
        case 0x01f1u:
            return "PowerPC FP";
        case 0x0200u:
            return "Itanium";
        case 0x0266u:
            return "MIPS16";
        case 0x0284u:
            return "Alpha64";
        case 0x0366u:
            return "MIPS with FPU";
        case 0x0466u:
            return "MIPS16 with FPU";
        case 0x0503u:
            return "RISC-V 32-bit";
        case 0x0512u:
            return "RISC-V 64-bit";
        case 0x0513u:
            return "RISC-V 128-bit";
        case 0x0623u:
            return "LoongArch 32-bit";
        case 0x0626u:
            return "LoongArch 64-bit";
        case 0x5032u:
            return "RISC-V 32-bit";
        case 0x5064u:
            return "RISC-V 64-bit";
        case 0x5128u:
            return "RISC-V 128-bit";
        case 0x6232u:
            return "LoongArch 32-bit";
        case 0x6264u:
            return "LoongArch 64-bit";
        case 0x8664u:
            return "x86-64 (AMD64)";
        case 0x9041u:
            return "Mitsubishi M32R";
        case 0xaa64u:
            return "ARM64";
        case 0x0ebcu:
            return "EFI Byte Code";
        default:
            return "Unknown machine";
    }
}

static const char *subsystem_name(uint16_t subsystem) {
    switch (subsystem) {
        case 0u:
            return "Unknown";
        case 1u:
            return "Native";
        case 2u:
            return "Windows GUI";
        case 3u:
            return "Windows Console";
        case 5u:
            return "OS/2 Console";
        case 7u:
            return "POSIX Console";
        case 8u:
            return "Native Windows";
        case 9u:
            return "Windows CE GUI";
        case 10u:
            return "EFI Application";
        case 11u:
            return "EFI Boot Service Driver";
        case 12u:
            return "EFI Runtime Driver";
        case 13u:
            return "EFI ROM";
        case 14u:
            return "Xbox";
        case 16u:
            return "Windows Boot Application";
        default:
            return "Unknown subsystem";
    }
}

static const char *directory_name(unsigned index) {
    static const char *names[16] = {"Export Table",
                                    "Import Table",
                                    "Resource Table",
                                    "Exception Table",
                                    "Security / Certificate Table",
                                    "Base Relocation Table",
                                    "Debug Directory",
                                    "Architecture",
                                    "Global Pointer",
                                    "TLS Directory",
                                    "Load Configuration",
                                    "Bound Import",
                                    "Import Address Table",
                                    "Delay Import Descriptor",
                                    "CLR Runtime Header",
                                    "Reserved"};
    return index < 16u ? names[index] : "Unknown";
}

static const char *debug_type_name(uint32_t type) {
    switch (type) {
        case 0u:
            return "Unknown";
        case 1u:
            return "COFF";
        case 2u:
            return "CodeView";
        case 3u:
            return "FPO";
        case 4u:
            return "Misc";
        case 5u:
            return "Exception";
        case 6u:
            return "Fixup";
        case 7u:
            return "OMAP to source";
        case 8u:
            return "OMAP from source";
        case 9u:
            return "Borland";
        case 10u:
            return "Reserved10";
        case 11u:
            return "CLSID";
        case 12u:
            return "VC Feature";
        case 13u:
            return "POGO";
        case 14u:
            return "ILTCG";
        case 15u:
            return "MPX";
        case 16u:
            return "Reproducible";
        case 17u:
            return "Extended DLL characteristics";
        case 20u:
            return "PDB checksum";
        default:
            return "Unknown debug type";
    }
}

static const char *reloc_type_name(unsigned type) {
    switch (type) {
        case 0u:
            return "ABSOLUTE";
        case 1u:
            return "HIGH";
        case 2u:
            return "LOW";
        case 3u:
            return "HIGHLOW";
        case 4u:
            return "HIGHADJ";
        case 5u:
            return "MIPS_JMPADDR/ARM_MOV32/RISCV_HIGH20";
        case 6u:
            return "RESERVED";
        case 7u:
            return "THUMB_MOV32/RISCV_LOW12I";
        case 8u:
            return "RISCV_LOW12S/LOONGARCH32_MARK_LA";
        case 9u:
            return "MIPS_JMPADDR16";
        case 10u:
            return "DIR64";
        case 11u:
            return "HIGH3ADJ";
        default:
            return "UNKNOWN";
    }
}

static const char *resource_type_name(uint32_t type) {
    switch (type) {
        case 1u:
            return "CURSOR";
        case 2u:
            return "BITMAP";
        case 3u:
            return "ICON";
        case 4u:
            return "MENU";
        case 5u:
            return "DIALOG";
        case 6u:
            return "STRING";
        case 7u:
            return "FONTDIR";
        case 8u:
            return "FONT";
        case 9u:
            return "ACCELERATOR";
        case 10u:
            return "RCDATA";
        case 11u:
            return "MESSAGETABLE";
        case 12u:
            return "GROUP_CURSOR";
        case 14u:
            return "GROUP_ICON";
        case 16u:
            return "VERSION";
        case 17u:
            return "DLGINCLUDE";
        case 19u:
            return "PLUGPLAY";
        case 20u:
            return "VXD";
        case 21u:
            return "ANICURSOR";
        case 22u:
            return "ANIICON";
        case 23u:
            return "HTML";
        case 24u:
            return "MANIFEST";
        default:
            return "UNKNOWN";
    }
}

static const char *language_name(uint32_t id, char *buf, size_t buflen) {
    switch (id) {
        case 0x0000u:
            return "Language neutral";
        case 0x0401u:
            return "Arabic (Saudi Arabia)";
        case 0x0404u:
            return "Chinese (Traditional)";
        case 0x0804u:
            return "Chinese (Simplified)";
        case 0x0405u:
            return "Czech";
        case 0x0406u:
            return "Danish";
        case 0x0407u:
            return "German (Germany)";
        case 0x0408u:
            return "Greek";
        case 0x0409u:
            return "English (United States)";
        case 0x0809u:
            return "English (United Kingdom)";
        case 0x0c09u:
            return "English (Australia)";
        case 0x1009u:
            return "English (Canada)";
        case 0x040au:
            return "Spanish (Traditional)";
        case 0x0c0au:
            return "Spanish (Modern)";
        case 0x040bu:
            return "Finnish";
        case 0x040cu:
            return "French (France)";
        case 0x0c0cu:
            return "French (Canada)";
        case 0x040du:
            return "Hebrew";
        case 0x040eu:
            return "Hungarian";
        case 0x040fu:
            return "Icelandic";
        case 0x0410u:
            return "Italian (Italy)";
        case 0x0411u:
            return "Japanese";
        case 0x0412u:
            return "Korean";
        case 0x0413u:
            return "Dutch (Netherlands)";
        case 0x0414u:
            return "Norwegian (Bokmal)";
        case 0x0415u:
            return "Polish";
        case 0x0416u:
            return "Portuguese (Brazil)";
        case 0x0816u:
            return "Portuguese (Portugal)";
        case 0x0418u:
            return "Romanian";
        case 0x0419u:
            return "Russian";
        case 0x041au:
            return "Croatian";
        case 0x041bu:
            return "Slovak";
        case 0x041du:
            return "Swedish";
        case 0x041eu:
            return "Thai";
        case 0x041fu:
            return "Turkish";
        case 0x0421u:
            return "Indonesian";
        case 0x0422u:
            return "Ukrainian";
        case 0x0424u:
            return "Slovenian";
        case 0x0425u:
            return "Estonian";
        case 0x0426u:
            return "Latvian";
        case 0x0427u:
            return "Lithuanian";
        case 0x042au:
            return "Vietnamese";
        case 0x0436u:
            return "Afrikaans";
        case 0x0439u:
            return "Hindi";
        default:
            snprintf(buf, buflen, "Language 0x%04X", id);
            return buf;
    }
}

/* ------------------------------------------------------------------------- */
/* Layout helpers                                                            */
/* ------------------------------------------------------------------------- */

static const PeSection *section_for_rva(const PeFile *pe, uint32_t rva) {
    uint32_t i;
    for (i = 0; i < pe->sections_count; ++i) {
        const PeSection *s = &pe->sections[i];
        uint64_t size = s->virtual_size;
        if (s->size_of_raw_data > size)
            size = s->size_of_raw_data;
        if ((uint64_t)rva >= s->virtual_address &&
            (uint64_t)rva < (uint64_t)s->virtual_address + size)
            return s;
    }
    return NULL;
}

static const char *section_name_for_rva(const PeFile *pe, uint32_t rva) {
    const PeSection *s = section_for_rva(pe, rva);
    return s != NULL ? s->name : "(none)";
}

static void row_rva(FILE *f, const char *key, const PeFile *pe, uint32_t rva) {
    size_t off;
    if (pe_rva_to_offset(pe, rva, 1u, &off))
        fprintf(f, "  %-34s 0x%08X  (file 0x%08llX, %s)\n", key, rva, (unsigned long long)off,
                section_name_for_rva(pe, rva));
    else
        fprintf(f, "  %-34s 0x%08X  (not mapped to file data)\n", key, rva);
}

static void row_va(FILE *f, const char *key, const PeFile *pe, uint64_t va) {
    if (va >= pe->image_base && va - pe->image_base <= 0xffffffffu)
        fprintf(f, "  %-34s 0x%016llX  (RVA 0x%08X, %s)\n", key, (unsigned long long)va,
                (uint32_t)(va - pe->image_base),
                section_name_for_rva(pe, (uint32_t)(va - pe->image_base)));
    else
        fprintf(f, "  %-34s 0x%016llX  (outside image)\n", key, (unsigned long long)va);
}

/* ------------------------------------------------------------------------- */
/* DOS header / stub                                                         */
/* ------------------------------------------------------------------------- */

static void report_dos_header(PeFile *pe, FILE *f) {
    uint32_t i;
    heading(f, "[02] DOS HEADER");
    row_hex32(f, "e_magic", pe->dos_magic);
    row_hex32(f, "e_cblp", pe->dos_cblp);
    row_hex32(f, "e_cp", pe->dos_cp);
    row_hex32(f, "e_crlc", pe->dos_crlc);
    row_hex32(f, "e_cparhdr", pe->dos_cparhdr);
    row_hex32(f, "e_minalloc", pe->dos_minalloc);
    row_hex32(f, "e_maxalloc", pe->dos_maxalloc);
    row_hex32(f, "e_ss", pe->dos_ss);
    row_hex32(f, "e_sp", pe->dos_sp);
    row_hex32(f, "e_csum", pe->dos_csum);
    row_hex32(f, "e_ip", pe->dos_ip);
    row_hex32(f, "e_cs", pe->dos_cs);
    row_hex32(f, "e_lfarlc", pe->dos_lfarlc);
    row_hex32(f, "e_ovno", pe->dos_ovno);
    for (i = 0; i < 4u; ++i) {
        char key[32];
        snprintf(key, sizeof(key), "e_res[%u]", i);
        row_hex32(f, key, pe->dos_res[i]);
    }
    row_hex32(f, "e_oemid", pe->dos_oemid);
    row_hex32(f, "e_oeminfo", pe->dos_oeminfo);
    for (i = 0; i < 10u; ++i) {
        char key[32];
        snprintf(key, sizeof(key), "e_res2[%u]", i);
        row_hex32(f, key, pe->dos_res2[i]);
    }
    row_hex32(f, "e_lfanew", pe->dos_lfanew);
    fprintf(f, "  %-34s file offset 0x%08X\n", "NT headers at", pe->dos_lfanew);

    subheading(f, "DOS stub");
    if (pe->dos_lfanew > 0x40u && (uint64_t)pe->dos_lfanew <= pe->size) {
        size_t start = 0x40u;
        size_t end = pe->dos_lfanew;
        size_t i2 = start;
        int printed = 0;
        row_size(f, "DOS stub size", (uint64_t)(end - start));
        hexdump(f, pe->data + start, end - start, 64u, "    ");
        out(f, "    Embedded strings:\n");
        while (i2 < end) {
            size_t begin;
            while (i2 < end && (pe->data[i2] < 0x20u || pe->data[i2] >= 0x7fu))
                ++i2;
            begin = i2;
            while (i2 < end && pe->data[i2] >= 0x20u && pe->data[i2] < 0x7fu)
                ++i2;
            if (i2 - begin >= 4u) {
                char tmp[256];
                size_t n = i2 - begin;
                if (n > sizeof(tmp) - 1u)
                    n = sizeof(tmp) - 1u;
                memcpy(tmp, pe->data + begin, n);
                tmp[n] = '\0';
                out(f, "      0x%08llX  ", (unsigned long long)begin);
                print_escaped(f, tmp);
                out(f, "\n");
                printed = 1;
            }
        }
        if (!printed)
            out(f, "      (none)\n");
    } else {
        out(f, "  The DOS stub is empty or e_lfanew is invalid.\n");
    }
}

/* ------------------------------------------------------------------------- */
/* NT headers                                                               */
/* ------------------------------------------------------------------------- */

static const FlagName file_characteristics_flags[] = {
    {0x0001u, "IMAGE_FILE_RELOCS_STRIPPED"},
    {0x0002u, "IMAGE_FILE_EXECUTABLE_IMAGE"},
    {0x0004u, "IMAGE_FILE_LINE_NUMS_STRIPPED"},
    {0x0008u, "IMAGE_FILE_LOCAL_SYMS_STRIPPED"},
    {0x0010u, "IMAGE_FILE_AGGRESSIVE_WS_TRIM"},
    {0x0020u, "IMAGE_FILE_LARGE_ADDRESS_AWARE"},
    {0x0080u, "IMAGE_FILE_BYTES_REVERSED_LO"},
    {0x0100u, "IMAGE_FILE_32BIT_MACHINE"},
    {0x0200u, "IMAGE_FILE_DEBUG_STRIPPED"},
    {0x0400u, "IMAGE_FILE_REMOVABLE_RUN_FROM_SWAP"},
    {0x0800u, "IMAGE_FILE_NET_RUN_FROM_SWAP"},
    {0x1000u, "IMAGE_FILE_SYSTEM"},
    {0x2000u, "IMAGE_FILE_DLL"},
    {0x4000u, "IMAGE_FILE_UP_SYSTEM_ONLY"},
    {0x8000u, "IMAGE_FILE_BYTES_REVERSED_HI"}};

static const FlagName dll_characteristics_flags[] = {
    {0x0020u, "IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA"},
    {0x0040u, "IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE"},
    {0x0080u, "IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY"},
    {0x0100u, "IMAGE_DLLCHARACTERISTICS_NX_COMPAT"},
    {0x0200u, "IMAGE_DLLCHARACTERISTICS_NO_ISOLATION"},
    {0x0400u, "IMAGE_DLLCHARACTERISTICS_NO_SEH"},
    {0x0800u, "IMAGE_DLLCHARACTERISTICS_NO_BIND"},
    {0x1000u, "IMAGE_DLLCHARACTERISTICS_APPCONTAINER"},
    {0x2000u, "IMAGE_DLLCHARACTERISTICS_WDM_DRIVER"},
    {0x4000u, "IMAGE_DLLCHARACTERISTICS_GUARD_CF"},
    {0x8000u, "IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE"}};

static void report_nt_headers(PeFile *pe, FILE *f) {
    uint32_t i;
    heading(f, "[03] NT HEADERS");
    row_hex32(f, "Signature", pe->signature);

    subheading(f, "File Header");
    row_hex32(f, "Machine", pe->machine);
    fprintf(f, "  %-34s %s\n", "Machine name", machine_name(pe->machine));
    row_u32(f, "NumberOfSections", pe->number_of_sections);
    row_time(f, "TimeDateStamp", pe->timestamp);
    row_hexdec(f, "PointerToSymbolTable", pe->pointer_to_symbol_table);
    row_u32(f, "NumberOfSymbols", pe->number_of_symbols);
    row_hexdec(f, "SizeOfOptionalHeader", pe->size_of_optional_header);
    row_hex32(f, "Characteristics", pe->file_characteristics);
    out(f, "  Decoded characteristics:\n");
    (void)print_flags(f, pe->file_characteristics, file_characteristics_flags,
                      sizeof(file_characteristics_flags) / sizeof(file_characteristics_flags[0]),
                      "    ");

    subheading(f, "Optional Header");
    row_hex32(f, "Magic", pe->optional_magic);
    row_str(f, "Format", pe->is_pe64 ? "PE32+ (64-bit)" : "PE32 (32-bit)");
    fprintf(f, "  %-34s %u.%u\n", "Linker version", pe->major_linker, pe->minor_linker);
    row_hexdec(f, "SizeOfCode", pe->size_of_code);
    row_hexdec(f, "SizeOfInitializedData", pe->size_of_initialized_data);
    row_hexdec(f, "SizeOfUninitializedData", pe->size_of_uninitialized_data);
    row_rva(f, "AddressOfEntryPoint", pe, pe->address_of_entry_point);
    row_rva(f, "BaseOfCode", pe, pe->base_of_code);
    if (!pe->is_pe64)
        row_rva(f, "BaseOfData", pe, pe->base_of_data);
    row_hex64(f, "ImageBase", pe->image_base);
    row_hexdec(f, "SectionAlignment", pe->section_alignment);
    row_hexdec(f, "FileAlignment", pe->file_alignment);
    fprintf(f, "  %-34s %u.%u\n", "Operating system version", pe->major_os, pe->minor_os);
    fprintf(f, "  %-34s %u.%u\n", "Image version", pe->major_image, pe->minor_image);
    fprintf(f, "  %-34s %u.%u\n", "Subsystem version", pe->major_subsystem, pe->minor_subsystem);
    row_hex32(f, "Win32VersionValue", pe->win32_version);
    row_hexdec(f, "SizeOfImage", pe->size_of_image);
    row_hexdec(f, "SizeOfHeaders", pe->size_of_headers);
    row_hex32(f, "CheckSum", pe->checksum);
    row_hexdec(f, "Subsystem", pe->subsystem);
    fprintf(f, "  %-34s %s\n", "Subsystem name", subsystem_name(pe->subsystem));
    row_hex32(f, "DllCharacteristics", pe->dll_characteristics);
    out(f, "  Decoded DLL characteristics:\n");
    (void)print_flags(f, pe->dll_characteristics, dll_characteristics_flags,
                      sizeof(dll_characteristics_flags) / sizeof(dll_characteristics_flags[0]),
                      "    ");
    row_hex64(f, "SizeOfStackReserve", pe->size_of_stack_reserve);
    row_hex64(f, "SizeOfStackCommit", pe->size_of_stack_commit);
    row_hex64(f, "SizeOfHeapReserve", pe->size_of_heap_reserve);
    row_hex64(f, "SizeOfHeapCommit", pe->size_of_heap_commit);
    row_hex32(f, "LoaderFlags", pe->loader_flags);
    row_u32(f, "NumberOfRvaAndSizes", pe->number_of_rva_and_sizes);

    subheading(f, "Data Directories");
    out(f, "  %-3s %-34s %-10s %-10s %-10s %s\n", "#", "Name", "RVA", "Size", "File off",
        "Section");
    for (i = 0; i < pe->dir_count; ++i) {
        uint32_t va = pe->dirs[i].virtual_address;
        uint32_t size = pe->dirs[i].size;
        size_t off = 0;
        int mapped;
        if (i == 4u)
            mapped = (uint64_t)va + size <= (uint64_t)pe->size;
        else
            mapped = pe_rva_to_offset(pe, va, size, &off);
        if (i == 4u && mapped)
            off = va;
        out(f, "  %-3u %-34s 0x%08X 0x%08X ", i, directory_name(i), va, size);
        if (va == 0u && size == 0u)
            out(f, "%-10s %s\n", "-", "-");
        else if (mapped)
            out(f, "0x%08llX %s\n", (unsigned long long)off,
                i == 4u ? "(file offset)" : section_name_for_rva(pe, va));
        else
            out(f, "%-10s %s\n", "unmapped",
                i == 4u ? "(security directory)" : section_name_for_rva(pe, va));
    }
    if (pe->number_of_rva_and_sizes > pe->dir_count)
        out(f,
            "  (%u additional directories were declared but are not "
            "present in the optional header)\n",
            pe->number_of_rva_and_sizes - pe->dir_count);
}

/* ------------------------------------------------------------------------- */
/* Sections                                                                  */
/* ------------------------------------------------------------------------- */

static const FlagName section_flags[] = {{0x00000008u, "IMAGE_SCN_TYPE_NO_PAD"},
                                         {0x00000020u, "IMAGE_SCN_CNT_CODE"},
                                         {0x00000040u, "IMAGE_SCN_CNT_INITIALIZED_DATA"},
                                         {0x00000080u, "IMAGE_SCN_CNT_UNINITIALIZED_DATA"},
                                         {0x00000100u, "IMAGE_SCN_LNK_OTHER"},
                                         {0x00000200u, "IMAGE_SCN_LNK_INFO"},
                                         {0x00000800u, "IMAGE_SCN_LNK_REMOVE"},
                                         {0x00001000u, "IMAGE_SCN_LNK_COMDAT"},
                                         {0x00008000u, "IMAGE_SCN_GPREL"},
                                         {0x00020000u, "IMAGE_SCN_MEM_PURGEABLE"},
                                         {0x00040000u, "IMAGE_SCN_MEM_LOCKED"},
                                         {0x00080000u, "IMAGE_SCN_MEM_PRELOAD"},
                                         {0x01000000u, "IMAGE_SCN_LNK_NRELOC_OVFL"},
                                         {0x02000000u, "IMAGE_SCN_MEM_DISCARDABLE"},
                                         {0x04000000u, "IMAGE_SCN_MEM_NOT_CACHED"},
                                         {0x08000000u, "IMAGE_SCN_MEM_NOT_PAGED"},
                                         {0x10000000u, "IMAGE_SCN_MEM_SHARED"},
                                         {0x20000000u, "IMAGE_SCN_MEM_EXECUTE"},
                                         {0x40000000u, "IMAGE_SCN_MEM_READ"},
                                         {0x80000000u, "IMAGE_SCN_MEM_WRITE"}};

static const char *section_alignment_name(uint32_t characteristics) {
    switch (characteristics & 0x00f00000u) {
        case 0x00100000u:
            return "IMAGE_SCN_ALIGN_1BYTES";
        case 0x00200000u:
            return "IMAGE_SCN_ALIGN_2BYTES";
        case 0x00300000u:
            return "IMAGE_SCN_ALIGN_4BYTES";
        case 0x00400000u:
            return "IMAGE_SCN_ALIGN_8BYTES";
        case 0x00500000u:
            return "IMAGE_SCN_ALIGN_16BYTES";
        case 0x00600000u:
            return "IMAGE_SCN_ALIGN_32BYTES";
        case 0x00700000u:
            return "IMAGE_SCN_ALIGN_64BYTES";
        case 0x00800000u:
            return "IMAGE_SCN_ALIGN_128BYTES";
        case 0x00900000u:
            return "IMAGE_SCN_ALIGN_256BYTES";
        case 0x00a00000u:
            return "IMAGE_SCN_ALIGN_512BYTES";
        case 0x00b00000u:
            return "IMAGE_SCN_ALIGN_1024BYTES";
        case 0x00c00000u:
            return "IMAGE_SCN_ALIGN_2048BYTES";
        case 0x00d00000u:
            return "IMAGE_SCN_ALIGN_4096BYTES";
        case 0x00e00000u:
            return "IMAGE_SCN_ALIGN_8192BYTES";
        default:
            return NULL;
    }
}

static void report_sections(PeFile *pe, FILE *f, const ReportOptions *opt) {
    uint32_t i;
    heading(f, "[04] SECTION HEADERS");
    if (pe->sections_count == 0u) {
        out(f, "  There are no sections.\n");
        return;
    }
    out(f, "  %-2s %-12s %-10s %-10s %-10s %-10s %-10s %s\n", "#", "Name", "Virtual", "VirtSize",
        "RawPtr", "RawSize", "Chars", "Entropy");
    for (i = 0; i < pe->sections_count; ++i) {
        const PeSection *s = &pe->sections[i];
        out(f, "  %-2u %-12s 0x%08X 0x%08X 0x%08X 0x%08X 0x%08X %.4f\n", i, s->name,
            s->virtual_address, s->virtual_size, s->pointer_to_raw_data, s->size_of_raw_data,
            s->characteristics, s->entropy);
    }

    subheading(f, "Section details");
    for (i = 0; i < pe->sections_count; ++i) {
        const PeSection *s = &pe->sections[i];
        const char *align = section_alignment_name(s->characteristics);
        out(f, "\n  [%u] %s\n", i, s->name);
        row_hex64(f, "    VirtualAddress", s->virtual_address);
        row_hex64(f, "    VirtualSize", s->virtual_size);
        row_hex64(f, "    PointerToRawData", s->pointer_to_raw_data);
        row_hex64(f, "    SizeOfRawData", s->size_of_raw_data);
        row_hex64(f, "    PointerToRelocations", s->pointer_to_relocations);
        row_hex64(f, "    PointerToLinenumbers", s->pointer_to_linenumbers);
        row_u32(f, "    NumberOfRelocations", s->number_of_relocations);
        row_u32(f, "    NumberOfLinenumbers", s->number_of_linenumbers);
        row_hex32(f, "    Characteristics", s->characteristics);
        out(f, "      Flags:\n");
        (void)print_flags(f, s->characteristics, section_flags,
                          sizeof(section_flags) / sizeof(section_flags[0]), "        ");
        if (align != NULL)
            out(f, "        %s\n", align);
        out(f, "      Entropy: %.6f bits/byte\n", s->entropy);
        if (opt->include_section_hashes && s->size_of_raw_data != 0u &&
            (uint64_t)s->pointer_to_raw_data + s->size_of_raw_data <= (uint64_t)pe->size) {
            uint8_t md5[16];
            uint8_t sha256[32];
            char md5hex[33];
            char shahex[65];
            pk_md5(pe->data + s->pointer_to_raw_data, s->size_of_raw_data, md5);
            pk_sha256(pe->data + s->pointer_to_raw_data, s->size_of_raw_data, sha256);
            pk_hex(md5, sizeof(md5), md5hex);
            pk_hex(sha256, sizeof(sha256), shahex);
            out(f, "      MD5:    %s\n", md5hex);
            out(f, "      SHA256: %s\n", shahex);
        }
    }

    subheading(f, "Section layout (virtual address space)");
    out(f, "  SizeOfImage: 0x%08X (%u bytes)\n", pe->size_of_image, pe->size_of_image);
    for (i = 0; i < pe->sections_count; ++i) {
        const PeSection *s = &pe->sections[i];
        uint64_t start = s->virtual_address;
        uint64_t size = s->virtual_size != 0u ? s->virtual_size : s->size_of_raw_data;
        double pct =
            pe->size_of_image != 0u ? (100.0 * (double)size / (double)pe->size_of_image) : 0.0;
        int bar = (int)((pct / 100.0) * 48.0);
        int j;
        if (size == 0u)
            continue;
        out(f, "  %-12s 0x%08llX - 0x%08llX  %6.2f%%  [", s->name, (unsigned long long)start,
            (unsigned long long)(start + size), pct);
        if (bar < 0)
            bar = 0;
        if (bar > 48)
            bar = 48;
        for (j = 0; j < 48; ++j)
            out(f, "%c", j < bar ? '#' : '.');
        out(f, "]\n");
    }
}

/* ------------------------------------------------------------------------- */
/* Rich header                                                               */
/* ------------------------------------------------------------------------- */

static void report_rich(PeFile *pe, FILE *f) {
    size_t i;
    heading(f, "[05] RICH HEADER");
    if (!pe->rich.present) {
        out(f, "  There is no Rich header.\n");
        return;
    }
    row_hex32(f, "XOR key", pe->rich.key);
    row_hex32(f, "Calculated checksum", pe->rich.calculated_checksum);
    row_str(f, "Checksum matches key", pe->rich.valid ? "yes" : "no");
    if (pe->rich.record_count == 0u) {
        out(f, "  No Rich records.\n");
        return;
    }
    out(f, "\n  %-4s %-10s %-10s %-10s\n", "#", "Product", "Build", "Count");
    for (i = 0; i < pe->rich.record_count; ++i) {
        const PeRichRecord *r = &pe->rich.records[i];
        out(f, "  %-4llu 0x%08X %-10u %-10u\n", (unsigned long long)i, r->comp_id >> 16,
            (unsigned)(r->comp_id & 0xffffu), r->count);
    }
    out(f, "\n  (Product and Build are the high and low 16 bits of the "
           "Rich comp.id.)\n");
}

/* ------------------------------------------------------------------------- */
/* Exports                                                                   */
/* ------------------------------------------------------------------------- */

static void report_exports(PeFile *pe, FILE *f, const ReportOptions *opt) {
    const PeExports *e = &pe->exports;
    uint32_t i;
    int printed = 0;
    heading(f, "[06] EXPORTS");
    if (!e->present) {
        out(f, "  There are no exports.\n");
        return;
    }
    if (e->error) {
        out(f, "  Error reading exports: %s\n", e->error_msg);
        return;
    }
    row_str(f, "DllName", e->dll_name != NULL ? e->dll_name : "(unnamed)");
    row_time(f, "TimeDateStamp", e->timestamp);
    fprintf(f, "  %-34s %u.%u\n", "Version", e->version_major, e->version_minor);
    row_u32(f, "OrdinalBase", e->ordinal_base);
    row_u32(f, "NumberOfFunctions", e->number_of_functions);
    row_u32(f, "NumberOfNames", e->number_of_names);
    row_u32(f, "Parsed names", e->parsed_names);
    row_rva(f, "Export directory", pe, e->directory_rva);
    row_hexdec(f, "Export directory size", e->directory_size);
    if (e->truncated)
        out(f, "  Note: the export tables were truncated while parsing.\n");

    subheading(f, "Symbols");
    out(f, "  %-10s %-12s %-10s %s\n", "Ordinal", "RVA", "Type",
        "Name / "
        "Forwarder");
    for (i = 0; i < e->symbol_count; ++i) {
        const PeExportSymbol *sym = &e->symbols[i];
        PeExportName *name = sym->names;
        uint32_t ordinal = e->ordinal_base + i;
        int forwarder = 0;
        char fwd[PK_MAX_STRING];
        if (sym->rva == 0u && name == NULL)
            continue;
        if (printed >= opt->max_list) {
            out(f, "  ... (more symbols not shown)\n");
            break;
        }
        memset(fwd, 0, sizeof(fwd));
        if (e->directory_size != 0u && sym->rva >= e->directory_rva &&
            (uint64_t)sym->rva < (uint64_t)e->directory_rva + e->directory_size) {
            forwarder = pe_read_cstring(pe, sym->rva, fwd, sizeof(fwd));
        }
        if (name != NULL) {
            while (name != NULL) {
                out(f, "  %-10u 0x%08X %-10s ", ordinal, sym->rva, "function");
                print_escaped(f, name->name);
                out(f, "\n");
                name = name->next;
            }
        } else if (!forwarder) {
            out(f, "  %-10u 0x%08X %-10s (unnamed)\n", ordinal, sym->rva, "function");
        }
        if (forwarder) {
            out(f, "  %-10u 0x%08X %-10s -> ", ordinal, sym->rva, "forward");
            print_escaped(f, fwd);
            out(f, "\n");
        }
        ++printed;
    }
    if (printed == 0)
        out(f, "  (no named or non-empty export slots)\n");
}

/* ------------------------------------------------------------------------- */
/* Imports                                                                   */
/* ------------------------------------------------------------------------- */

static char *build_imphash_input(PeFile *pe) {
    size_t cap = 256;
    size_t len = 0;
    char *buf = (char *)malloc(cap);
    size_t i;
    int first = 1;
    if (buf == NULL)
        return NULL;
    buf[0] = '\0';
    for (i = 0; i < pe->imports.count; ++i) {
        const PeImportDll *dll = &pe->imports.dlls[i];
        const char *base = dll->name != NULL ? dll->name : "";
        size_t base_len = strlen(base);
        size_t j;
        char *lower;
        if (base_len != 0u) {
            size_t dot = base_len;
            while (dot > 0u && base[dot - 1u] != '.')
                --dot;
            if (dot > 0u)
                base_len = dot - 1u;
        }
        lower = (char *)malloc(base_len + 1u);
        if (lower == NULL) {
            free(buf);
            return NULL;
        }
        for (j = 0; j < base_len; ++j)
            lower[j] = (char)tolower((unsigned char)base[j]);
        lower[base_len] = '\0';
        for (j = 0; j < dll->func_count; ++j) {
            const PeImportFunc *fn = &dll->funcs[j];
            char ordinal[32];
            const char *fn_name;
            size_t fn_len;
            size_t need_len;
            size_t k;
            char *fn_lower;
            if (fn->name != NULL)
                fn_name = fn->name;
            else {
                snprintf(ordinal, sizeof(ordinal), "ord%u", fn->ordinal);
                fn_name = ordinal;
            }
            fn_len = strlen(fn_name);
            need_len = len + base_len + fn_len + 3u;
            if (need_len > cap) {
                char *nb;
                while (cap < need_len) {
                    if (cap > (SIZE_MAX / 2u)) {
                        free(lower);
                        free(buf);
                        return NULL;
                    }
                    cap *= 2u;
                }
                nb = (char *)realloc(buf, cap);
                if (nb == NULL) {
                    free(lower);
                    free(buf);
                    return NULL;
                }
                buf = nb;
            }
            fn_lower = (char *)malloc(fn_len + 1u);
            if (fn_lower == NULL) {
                free(lower);
                free(buf);
                return NULL;
            }
            for (k = 0; k < fn_len; ++k)
                fn_lower[k] = (char)tolower((unsigned char)fn_name[k]);
            fn_lower[fn_len] = '\0';
            if (!first)
                buf[len++] = ',';
            memcpy(buf + len, lower, base_len);
            len += base_len;
            buf[len++] = '.';
            memcpy(buf + len, fn_lower, fn_len);
            len += fn_len;
            buf[len] = '\0';
            first = 0;
            free(fn_lower);
        }
        free(lower);
    }
    return buf;
}

static void report_import_table(PeFile *pe, FILE *f, const ReportOptions *opt,
                                const PeImportTable *table, int delay) {
    size_t i;
    heading(f, delay ? "[08] DELAY IMPORTS" : "[07] IMPORTS");
    if (!table->present) {
        out(f, delay ? "  There are no delay imports.\n" : "  There are no imports.\n");
        return;
    }
    if (table->error)
        out(f, "  Warning: %s\n", table->error_msg);
    out(f, "  Imported DLLs: %llu\n", (unsigned long long)table->count);
    out(f, "  Imported functions: %llu\n", (unsigned long long)table->total_funcs);
    for (i = 0; i < table->count; ++i) {
        const PeImportDll *dll = &table->dlls[i];
        size_t j;
        subheading(f, dll->name != NULL ? dll->name : "(unnamed DLL)");
        row_time(f, "  TimeDateStamp", dll->timestamp);
        row_hex32(f, "  ForwarderChain", dll->forwarder_chain);
        row_u32(f, "  NumberOfImports", (uint32_t)dll->func_count);
        if (dll->error)
            out(f, "  Some entries could not be decoded.\n");
        if (dll->func_count == 0u)
            continue;
        out(f, "  %-8s %-8s %s\n", "Hint", "Ordinal", "Name");
        for (j = 0; j < dll->func_count; ++j) {
            const PeImportFunc *fn = &dll->funcs[j];
            if (j >= (size_t)opt->max_list) {
                out(f, "  ... (%llu more imports)\n", (unsigned long long)(dll->func_count - j));
                break;
            }
            if (fn->name != NULL) {
                out(f, "  0x%04X   %-8s ", fn->hint, "-");
                print_escaped(f, fn->name);
                out(f, "\n");
            } else {
                out(f, "  %-8s %-8u (by ordinal)\n", "-", fn->ordinal);
            }
        }
    }
    if (!delay) {
        char *input = build_imphash_input(pe);
        if (input != NULL && input[0] != '\0') {
            uint8_t digest[16];
            char hex[33];
            pk_md5(input, strlen(input), digest);
            pk_hex(digest, sizeof(digest), hex);
            subheading(f, "Fingerprint");
            row_str(f, "imphash (MD5)", hex);
        }
        free(input);
    }
}

static void report_bound_imports(PeFile *pe, FILE *f) {
    uint32_t rva;
    uint32_t size;
    size_t pos = 0;
    int count = 0;
    heading(f, "[09] BOUND IMPORTS");
    if (pe->dir_count <= 11u || pe->dirs[11].virtual_address == 0u) {
        out(f, "  There are no bound imports.\n");
        return;
    }
    rva = pe->dirs[11].virtual_address;
    size = pe->dirs[11].size;
    if (size == 0u) {
        out(f, "  The bound import directory is present but empty.\n");
        return;
    }
    while (pos + 8u <= size && count < 1024) {
        size_t off;
        uint32_t ts;
        uint16_t name_off;
        uint16_t refs;
        char name[PK_MAX_STRING];
        uint32_t j;
        if ((uint64_t)rva + pos + 8u > 0xffffffffu ||
            !pe_rva_to_offset(pe, (uint32_t)((uint64_t)rva + pos), 8u, &off))
            break;
        /* Read fields manually to keep strict bounds. */
        ts = (uint32_t)pe->data[off] | ((uint32_t)pe->data[off + 1u] << 8) |
             ((uint32_t)pe->data[off + 2u] << 16) | ((uint32_t)pe->data[off + 3u] << 24);
        name_off = (uint16_t)((uint16_t)pe->data[off + 4u] | ((uint16_t)pe->data[off + 5u] << 8));
        refs = (uint16_t)((uint16_t)pe->data[off + 6u] | ((uint16_t)pe->data[off + 7u] << 8));
        if (ts == 0u && name_off == 0u && refs == 0u)
            break;
        memset(name, 0, sizeof(name));
        if (name_off < size && (uint64_t)rva + name_off <= 0xffffffffu)
            (void)pe_read_cstring(pe, rva + name_off, name, sizeof(name));
        out(f, "\n  Module: ");
        print_escaped(f, name[0] ? name : "(invalid name)");
        out(f, "\n");
        row_time(f, "    TimeDateStamp", ts);
        row_u32(f, "    Forwarder references", refs);
        pos += 8u;
        for (j = 0; j < refs && j < 1024u && pos + 8u <= size; ++j) {
            uint32_t fts;
            uint16_t fname_off;
            size_t foff;
            char fname[PK_MAX_STRING];
            if ((uint64_t)rva + pos + 8u > 0xffffffffu ||
                !pe_rva_to_offset(pe, (uint32_t)((uint64_t)rva + pos), 8u, &foff))
                break;
            fts = (uint32_t)pe->data[foff] | ((uint32_t)pe->data[foff + 1u] << 8) |
                  ((uint32_t)pe->data[foff + 2u] << 16) | ((uint32_t)pe->data[foff + 3u] << 24);
            fname_off =
                (uint16_t)((uint16_t)pe->data[foff + 4u] | ((uint16_t)pe->data[foff + 5u] << 8));
            memset(fname, 0, sizeof(fname));
            if (fname_off < size && (uint64_t)rva + fname_off <= 0xffffffffu)
                (void)pe_read_cstring(pe, rva + fname_off, fname, sizeof(fname));
            out(f, "      Forwarder: ");
            print_escaped(f, fname[0] ? fname : "(invalid name)");
            out(f, "  (timestamp 0x%08X)\n", fts);
            pos += 8u;
        }
        ++count;
    }
    if (count == 0)
        out(f, "  No bound import descriptors were decoded.\n");
}

/* ------------------------------------------------------------------------- */
/* Relocations                                                               */
/* ------------------------------------------------------------------------- */

static void report_relocations(PeFile *pe, FILE *f, const ReportOptions *opt) {
    size_t i;
    unsigned t;
    uint64_t printed = 0;
    heading(f, "[10] BASE RELOCATIONS");
    if (!pe->relocs.present) {
        out(f, "  There are no base relocations.\n");
        return;
    }
    out(f, "  Blocks: %llu\n", (unsigned long long)pe->relocs.count);
    out(f, "  Entries: %llu\n", (unsigned long long)pe->relocs.total_entries);
    out(f, "\n  Summary by type:\n");
    for (t = 0; t < 16u; ++t) {
        if (pe->relocs.total_types[t] != 0u)
            out(f, "    %-40s %u\n", reloc_type_name(t), pe->relocs.total_types[t]);
    }
    out(f, "\n  Blocks:\n");
    out(f, "  %-10s %-10s %-10s %s\n", "Page RVA", "Block size", "Entries", "Types");
    for (i = 0; i < pe->relocs.count; ++i) {
        const PeRelocBlock *b = &pe->relocs.blocks[i];
        out(f, "  0x%08X 0x%08X %-10u ", b->page_rva, b->block_size, b->entry_count);
        for (t = 0; t < 16u; ++t) {
            if (b->type_counts[t] != 0u)
                out(f, "%s=%u ", reloc_type_name(t), b->type_counts[t]);
        }
        out(f, "\n");
    }
    if (opt->max_list <= 0)
        return;
    out(f, "\n  First relocation entries:\n");
    out(f, "  %-10s %-8s %-10s %s\n", "Page", "Type", "Offset", "Target VA");
    for (i = 0; i < pe->relocs.count && printed < (uint64_t)opt->max_list; ++i) {
        const PeRelocBlock *b = &pe->relocs.blocks[i];
        uint32_t j;
        for (j = 0; j < b->entry_count && printed < (uint64_t)opt->max_list; ++j) {
            unsigned type = b->entries[j] >> 12;
            uint32_t off = b->entries[j] & 0xfffu;
            out(f, "  0x%08X %-8s 0x%03X      0x%08X\n", b->page_rva, reloc_type_name(type), off,
                b->page_rva + off);
            ++printed;
        }
    }
    if (printed < pe->relocs.total_entries)
        out(f, "  ... (%llu more entries)\n",
            (unsigned long long)(pe->relocs.total_entries - printed));
    if (pe->relocs.truncated)
        out(f, "  Note: the relocation table was truncated while parsing.\n");
}

/* ------------------------------------------------------------------------- */
/* TLS                                                                       */
/* ------------------------------------------------------------------------- */

static void report_tls(PeFile *pe, FILE *f) {
    uint32_t rva;
    uint32_t size;
    size_t off;
    uint64_t start = 0;
    uint64_t end = 0;
    uint64_t index = 0;
    uint64_t callbacks = 0;
    uint32_t zero_fill = 0;
    uint32_t characteristics = 0;
    uint32_t i;
    heading(f, "[11] TLS DIRECTORY");
    if (pe->dir_count <= 9u || pe->dirs[9].virtual_address == 0u) {
        out(f, "  There is no TLS directory.\n");
        return;
    }
    rva = pe->dirs[9].virtual_address;
    size = pe->dirs[9].size;
    if (!pe_rva_to_offset(pe, rva, pe->is_pe64 ? 40u : 24u, &off)) {
        out(f, "  TLS directory RVA 0x%08X is not mapped.\n", rva);
        return;
    }
    if (pe->is_pe64) {
        (void)pe_rva_to_offset(pe, rva, 1u, &off);
        start = (uint64_t)pe->data[off] | ((uint64_t)pe->data[off + 1u] << 8) |
                ((uint64_t)pe->data[off + 2u] << 16) | ((uint64_t)pe->data[off + 3u] << 24);
        start |=
            (uint64_t)((uint32_t)pe->data[off + 4u] | ((uint32_t)pe->data[off + 5u] << 8) |
                       ((uint32_t)pe->data[off + 6u] << 16) | ((uint32_t)pe->data[off + 7u] << 24))
            << 32;
        end = (uint64_t)pe->data[off + 8u] | ((uint64_t)pe->data[off + 9u] << 8) |
              ((uint64_t)pe->data[off + 10u] << 16) | ((uint64_t)pe->data[off + 11u] << 24);
        end |= (uint64_t)((uint32_t)pe->data[off + 12u] | ((uint32_t)pe->data[off + 13u] << 8) |
                          ((uint32_t)pe->data[off + 14u] << 16) |
                          ((uint32_t)pe->data[off + 15u] << 24))
               << 32;
        index = (uint64_t)pe->data[off + 16u] | ((uint64_t)pe->data[off + 17u] << 8) |
                ((uint64_t)pe->data[off + 18u] << 16) | ((uint64_t)pe->data[off + 19u] << 24);
        index |= (uint64_t)((uint32_t)pe->data[off + 20u] | ((uint32_t)pe->data[off + 21u] << 8) |
                            ((uint32_t)pe->data[off + 22u] << 16) |
                            ((uint32_t)pe->data[off + 23u] << 24))
                 << 32;
        callbacks = (uint64_t)pe->data[off + 24u] | ((uint64_t)pe->data[off + 25u] << 8) |
                    ((uint64_t)pe->data[off + 26u] << 16) | ((uint64_t)pe->data[off + 27u] << 24);
        callbacks |=
            (uint64_t)((uint32_t)pe->data[off + 28u] | ((uint32_t)pe->data[off + 29u] << 8) |
                       ((uint32_t)pe->data[off + 30u] << 16) |
                       ((uint32_t)pe->data[off + 31u] << 24))
            << 32;
        zero_fill = (uint32_t)pe->data[off + 32u] | ((uint32_t)pe->data[off + 33u] << 8) |
                    ((uint32_t)pe->data[off + 34u] << 16) | ((uint32_t)pe->data[off + 35u] << 24);
        characteristics = (uint32_t)pe->data[off + 36u] | ((uint32_t)pe->data[off + 37u] << 8) |
                          ((uint32_t)pe->data[off + 38u] << 16) |
                          ((uint32_t)pe->data[off + 39u] << 24);
    } else {
        start = (uint32_t)pe->data[off] | ((uint32_t)pe->data[off + 1u] << 8) |
                ((uint32_t)pe->data[off + 2u] << 16) | ((uint32_t)pe->data[off + 3u] << 24);
        end = (uint32_t)pe->data[off + 4u] | ((uint32_t)pe->data[off + 5u] << 8) |
              ((uint32_t)pe->data[off + 6u] << 16) | ((uint32_t)pe->data[off + 7u] << 24);
        index = (uint32_t)pe->data[off + 8u] | ((uint32_t)pe->data[off + 9u] << 8) |
                ((uint32_t)pe->data[off + 10u] << 16) | ((uint32_t)pe->data[off + 11u] << 24);
        callbacks = (uint32_t)pe->data[off + 12u] | ((uint32_t)pe->data[off + 13u] << 8) |
                    ((uint32_t)pe->data[off + 14u] << 16) | ((uint32_t)pe->data[off + 15u] << 24);
        zero_fill = (uint32_t)pe->data[off + 16u] | ((uint32_t)pe->data[off + 17u] << 8) |
                    ((uint32_t)pe->data[off + 18u] << 16) | ((uint32_t)pe->data[off + 19u] << 24);
        characteristics = (uint32_t)pe->data[off + 20u] | ((uint32_t)pe->data[off + 21u] << 8) |
                          ((uint32_t)pe->data[off + 22u] << 16) |
                          ((uint32_t)pe->data[off + 23u] << 24);
    }
    row_hexdec(f, "Directory RVA", rva);
    row_hexdec(f, "Directory size", size);
    row_va(f, "StartAddressOfRawData", pe, start);
    row_va(f, "EndAddressOfRawData", pe, end);
    row_va(f, "AddressOfIndex", pe, index);
    row_va(f, "AddressOfCallBacks", pe, callbacks);
    row_hex32(f, "SizeOfZeroFill", zero_fill);
    row_hex32(f, "Characteristics", characteristics);
    if (callbacks != 0u && callbacks >= pe->image_base &&
        callbacks - pe->image_base <= 0xffffffffu) {
        uint32_t crva = (uint32_t)(callbacks - pe->image_base);
        out(f, "\n  TLS callbacks:\n");
        for (i = 0; i < 64u; ++i) {
            size_t coff;
            uint64_t cb = 0;
            uint64_t crva_i = (uint64_t)crva + ((uint64_t)i * (pe->is_pe64 ? 8u : 4u));
            if (crva_i > 0xffffffffu ||
                !pe_rva_to_offset(pe, (uint32_t)crva_i, pe->is_pe64 ? 8u : 4u, &coff))
                break;
            if (pe->is_pe64)
                cb = (uint64_t)pe->data[coff] | ((uint64_t)pe->data[coff + 1u] << 8) |
                     ((uint64_t)pe->data[coff + 2u] << 16) | ((uint64_t)pe->data[coff + 3u] << 24) |
                     ((uint64_t)pe->data[coff + 4u] << 32) | ((uint64_t)pe->data[coff + 5u] << 40) |
                     ((uint64_t)pe->data[coff + 6u] << 48) | ((uint64_t)pe->data[coff + 7u] << 56);
            else
                cb = (uint32_t)pe->data[coff] | ((uint32_t)pe->data[coff + 1u] << 8) |
                     ((uint32_t)pe->data[coff + 2u] << 16) | ((uint32_t)pe->data[coff + 3u] << 24);
            if (cb == 0u)
                break;
            out(f, "    [%u] ", i);
            row_va(f, "callback", pe, cb);
        }
    }
    if (end > start) {
        uint64_t len = end - start;
        uint32_t srva = (uint32_t)(start - pe->image_base);
        size_t soff;
        out(f, "\n  TLS raw data (%llu bytes):\n", (unsigned long long)len);
        if (start >= pe->image_base && start - pe->image_base <= 0xffffffffu &&
            len <= 0xffffffffu && pe_rva_to_offset(pe, srva, (size_t)len, &soff))
            hexdump(f, pe->data + soff, (size_t)len, 128u, "    ");
        else
            out(f, "    (not mapped to file data)\n");
    }
}

/* ------------------------------------------------------------------------- */
/* Load configuration                                                        */
/* ------------------------------------------------------------------------- */

static int lc_u32(PeFile *pe, uint32_t base_rva, uint32_t dir_size, size_t rel, uint32_t *outv) {
    size_t off;
    uint64_t rva = (uint64_t)base_rva + (uint64_t)rel;
    if (rel + 4u > dir_size || rva + 4u > 0xffffffffu)
        return 0;
    if (!pe_rva_to_offset(pe, (uint32_t)rva, 4u, &off))
        return 0;
    *outv = (uint32_t)pe->data[off] | ((uint32_t)pe->data[off + 1u] << 8) |
            ((uint32_t)pe->data[off + 2u] << 16) | ((uint32_t)pe->data[off + 3u] << 24);
    return 1;
}

static int lc_u16(PeFile *pe, uint32_t base_rva, uint32_t dir_size, size_t rel, uint16_t *outv) {
    size_t off;
    uint64_t rva = (uint64_t)base_rva + (uint64_t)rel;
    if (rel + 2u > dir_size || rva + 2u > 0xffffffffu)
        return 0;
    if (!pe_rva_to_offset(pe, (uint32_t)rva, 2u, &off))
        return 0;
    *outv = (uint16_t)((uint16_t)pe->data[off] | ((uint16_t)pe->data[off + 1u] << 8));
    return 1;
}

static int lc_u64(PeFile *pe, uint32_t base_rva, uint32_t dir_size, size_t rel, uint64_t *outv) {
    size_t off;
    uint32_t lo;
    uint32_t hi;
    uint64_t rva = (uint64_t)base_rva + (uint64_t)rel;
    if (rel + 8u > dir_size || rva + 8u > 0xffffffffu)
        return 0;
    if (!pe_rva_to_offset(pe, (uint32_t)rva, 8u, &off))
        return 0;
    lo = (uint32_t)pe->data[off] | ((uint32_t)pe->data[off + 1u] << 8) |
         ((uint32_t)pe->data[off + 2u] << 16) | ((uint32_t)pe->data[off + 3u] << 24);
    hi = (uint32_t)pe->data[off + 4u] | ((uint32_t)pe->data[off + 5u] << 8) |
         ((uint32_t)pe->data[off + 6u] << 16) | ((uint32_t)pe->data[off + 7u] << 24);
    *outv = (uint64_t)lo | ((uint64_t)hi << 32);
    return 1;
}

static void lc_field32(FILE *f, PeFile *pe, uint32_t base_rva, uint32_t dir_size, const char *name,
                       size_t rel) {
    uint32_t v;
    if (lc_u32(pe, base_rva, dir_size, rel, &v))
        row_hexdec(f, name, v);
}

static void lc_field16(FILE *f, PeFile *pe, uint32_t base_rva, uint32_t dir_size, const char *name,
                       size_t rel) {
    uint16_t v;
    if (lc_u16(pe, base_rva, dir_size, rel, &v))
        row_hexdec(f, name, v);
}

static void lc_field64(FILE *f, PeFile *pe, uint32_t base_rva, uint32_t dir_size, const char *name,
                       size_t rel) {
    uint64_t v;
    if (lc_u64(pe, base_rva, dir_size, rel, &v))
        row_hex64(f, name, v);
}

static void lc_va(FILE *f, PeFile *pe, uint32_t base_rva, uint32_t dir_size, const char *name,
                  size_t rel, int is64) {
    uint64_t v = 0;
    if (is64) {
        if (!lc_u64(pe, base_rva, dir_size, rel, &v))
            return;
    } else {
        uint32_t v32 = 0;
        if (!lc_u32(pe, base_rva, dir_size, rel, &v32))
            return;
        v = v32;
    }
    row_va(f, name, pe, v);
}

static int is_va(uint64_t v, uint64_t image_base) {
    return v >= image_base && v - image_base <= 0xffffffffu;
}

static void report_load_config(PeFile *pe, FILE *f) {
    uint32_t rva;
    uint32_t size;
    uint32_t v32;
    uint64_t v64;
    size_t off;
    int is64 = pe->is_pe64;
    heading(f, "[12] LOAD CONFIGURATION");
    if (pe->dir_count <= 10u || pe->dirs[10].virtual_address == 0u) {
        out(f, "  There is no load configuration directory.\n");
        return;
    }
    rva = pe->dirs[10].virtual_address;
    size = pe->dirs[10].size;
    if (!pe_rva_to_offset(pe, rva, 4u, &off)) {
        out(f, "  Load configuration RVA 0x%08X is not mapped.\n", rva);
        return;
    }
    row_hexdec(f, "Directory RVA", rva);
    row_hexdec(f, "Directory size", size);
    lc_field32(f, pe, rva, size, "Size", 0u);
    lc_field32(f, pe, rva, size, "TimeDateStamp", 4u);
    if (lc_u32(pe, rva, size, 8u, &v32))
        fprintf(f, "  %-34s %u.%u\n", "Version", v32 & 0xffffu, v32 >> 16);
    lc_field32(f, pe, rva, size, "GlobalFlagsClear", 12u);
    lc_field32(f, pe, rva, size, "GlobalFlagsSet", 16u);
    lc_field32(f, pe, rva, size, "CriticalSectionDefaultTimeout", 20u);

    if (is64) {
        lc_field64(f, pe, rva, size, "DeCommitFreeBlockThreshold", 24u);
        lc_field64(f, pe, rva, size, "DeCommitTotalFreeThreshold", 32u);
        lc_va(f, pe, rva, size, "LockPrefixTable", 40u, 1);
        lc_field64(f, pe, rva, size, "MaximumAllocationSize", 48u);
        lc_field64(f, pe, rva, size, "VirtualMemoryThreshold", 56u);
        lc_field64(f, pe, rva, size, "ProcessAffinityMask", 64u);
        lc_field32(f, pe, rva, size, "ProcessHeapFlags", 72u);
        lc_field16(f, pe, rva, size, "CSDVersion", 76u);
        lc_field16(f, pe, rva, size, "DependentLoadFlags", 78u);
        lc_va(f, pe, rva, size, "EditList", 80u, 1);
        lc_va(f, pe, rva, size, "SecurityCookie", 88u, 1);
        lc_va(f, pe, rva, size, "SEHandlerTable", 96u, 1);
        lc_field64(f, pe, rva, size, "SEHandlerCount", 104u);
        lc_va(f, pe, rva, size, "GuardCFCheckFunctionPointer", 112u, 1);
        lc_va(f, pe, rva, size, "GuardCFDispatchFunctionPointer", 120u, 1);
        lc_va(f, pe, rva, size, "GuardCFFunctionTable", 128u, 1);
        lc_field64(f, pe, rva, size, "GuardCFFunctionCount", 136u);
        lc_field32(f, pe, rva, size, "GuardFlags", 144u);
        lc_field16(f, pe, rva, size, "CodeIntegrity.Flags", 148u);
        lc_field16(f, pe, rva, size, "CodeIntegrity.Catalog", 150u);
        lc_field32(f, pe, rva, size, "CodeIntegrity.CatalogOffset", 152u);
        lc_va(f, pe, rva, size, "GuardAddressTakenIatEntryTable", 160u, 1);
        lc_field64(f, pe, rva, size, "GuardAddressTakenIatEntryCount", 168u);
        lc_va(f, pe, rva, size, "GuardLongJumpTargetTable", 176u, 1);
        lc_field64(f, pe, rva, size, "GuardLongJumpTargetCount", 184u);
        lc_va(f, pe, rva, size, "DynamicValueRelocTable", 192u, 1);
        lc_va(f, pe, rva, size, "CHPEMetadataPointer", 200u, 1);
        lc_va(f, pe, rva, size, "GuardRFFailureRoutine", 208u, 1);
        lc_va(f, pe, rva, size, "GuardRFFailureRoutineFunctionPointer", 216u, 1);
        lc_field32(f, pe, rva, size, "DynamicValueRelocTableOffset", 224u);
        lc_field16(f, pe, rva, size, "DynamicValueRelocTableSection", 228u);
        lc_va(f, pe, rva, size, "GuardRFVerifyStackPointerFunctionPointer", 232u, 1);
        lc_field32(f, pe, rva, size, "HotPatchTableOffset", 240u);
        lc_va(f, pe, rva, size, "EnclaveConfigurationPointer", 248u, 1);
        lc_va(f, pe, rva, size, "VolatileMetadataPointer", 256u, 1);
        lc_va(f, pe, rva, size, "GuardEHContinuationTable", 264u, 1);
        lc_field64(f, pe, rva, size, "GuardEHContinuationCount", 272u);
        lc_va(f, pe, rva, size, "GuardXFGCheckFunctionPointer", 280u, 1);
        lc_va(f, pe, rva, size, "GuardXFGDispatchFunctionPointer", 288u, 1);
        lc_va(f, pe, rva, size, "GuardXFGTableDispatchFunctionPointer", 296u, 1);
        lc_va(f, pe, rva, size, "CastGuardOsDeterminedFailureMode", 304u, 1);
        lc_va(f, pe, rva, size, "GuardMemcpyFunctionPointer", 312u, 1);
    } else {
        lc_field32(f, pe, rva, size, "DeCommitFreeBlockThreshold", 24u);
        lc_field32(f, pe, rva, size, "DeCommitTotalFreeThreshold", 28u);
        lc_va(f, pe, rva, size, "LockPrefixTable", 32u, 0);
        lc_field32(f, pe, rva, size, "MaximumAllocationSize", 36u);
        lc_field32(f, pe, rva, size, "VirtualMemoryThreshold", 40u);
        lc_field32(f, pe, rva, size, "ProcessAffinityMask", 44u);
        lc_field32(f, pe, rva, size, "ProcessHeapFlags", 48u);
        lc_field16(f, pe, rva, size, "CSDVersion", 52u);
        lc_field16(f, pe, rva, size, "DependentLoadFlags", 54u);
        lc_va(f, pe, rva, size, "EditList", 56u, 0);
        lc_va(f, pe, rva, size, "SecurityCookie", 60u, 0);
        lc_va(f, pe, rva, size, "SEHandlerTable", 64u, 0);
        lc_field32(f, pe, rva, size, "SEHandlerCount", 68u);
        lc_va(f, pe, rva, size, "GuardCFCheckFunctionPointer", 72u, 0);
        lc_va(f, pe, rva, size, "GuardCFDispatchFunctionPointer", 76u, 0);
        lc_va(f, pe, rva, size, "GuardCFFunctionTable", 80u, 0);
        lc_field32(f, pe, rva, size, "GuardCFFunctionCount", 84u);
        lc_field32(f, pe, rva, size, "GuardFlags", 88u);
        lc_field16(f, pe, rva, size, "CodeIntegrity.Flags", 92u);
        lc_field16(f, pe, rva, size, "CodeIntegrity.Catalog", 94u);
        lc_field32(f, pe, rva, size, "CodeIntegrity.CatalogOffset", 96u);
        lc_va(f, pe, rva, size, "GuardAddressTakenIatEntryTable", 104u, 0);
        lc_field32(f, pe, rva, size, "GuardAddressTakenIatEntryCount", 108u);
        lc_va(f, pe, rva, size, "GuardLongJumpTargetTable", 112u, 0);
        lc_field32(f, pe, rva, size, "GuardLongJumpTargetCount", 116u);
        lc_va(f, pe, rva, size, "DynamicValueRelocTable", 120u, 0);
        lc_va(f, pe, rva, size, "CHPEMetadataPointer", 124u, 0);
        lc_va(f, pe, rva, size, "GuardRFFailureRoutine", 128u, 0);
        lc_va(f, pe, rva, size, "GuardRFFailureRoutineFunctionPointer", 132u, 0);
        lc_field32(f, pe, rva, size, "DynamicValueRelocTableOffset", 136u);
        lc_field16(f, pe, rva, size, "DynamicValueRelocTableSection", 140u);
        lc_va(f, pe, rva, size, "GuardRFVerifyStackPointerFunctionPointer", 144u, 0);
        lc_field32(f, pe, rva, size, "HotPatchTableOffset", 148u);
        lc_va(f, pe, rva, size, "EnclaveConfigurationPointer", 156u, 0);
        lc_va(f, pe, rva, size, "VolatileMetadataPointer", 160u, 0);
        lc_va(f, pe, rva, size, "GuardEHContinuationTable", 164u, 0);
        lc_field32(f, pe, rva, size, "GuardEHContinuationCount", 168u);
        lc_va(f, pe, rva, size, "GuardXFGCheckFunctionPointer", 172u, 0);
        lc_va(f, pe, rva, size, "GuardXFGDispatchFunctionPointer", 176u, 0);
        lc_va(f, pe, rva, size, "GuardXFGTableDispatchFunctionPointer", 180u, 0);
        lc_va(f, pe, rva, size, "CastGuardOsDeterminedFailureMode", 184u, 0);
        lc_va(f, pe, rva, size, "GuardMemcpyFunctionPointer", 188u, 0);
    }
    if (lc_u32(pe, rva, size, is64 ? 144u : 88u, &v32)) {
        subheading(f, "Guard flags");
        row_hex32(f, "GuardFlags", v32);
        if ((v32 & 0x00000100u) != 0u)
            out(f, "    CF_INSTRUMENTED\n");
        if ((v32 & 0x00000200u) != 0u)
            out(f, "    CFW_INSTRUMENTED\n");
        if ((v32 & 0x00000400u) != 0u)
            out(f, "    CF_FUNCTION_TABLE_PRESENT\n");
        if ((v32 & 0x00000800u) != 0u)
            out(f, "    SECURITY_COOKIE_UNUSED\n");
        if ((v32 & 0x00001000u) != 0u)
            out(f, "    PROTECT_DELAYLOAD_IAT\n");
        if ((v32 & 0x00002000u) != 0u)
            out(f, "    DELAYLOAD_IAT_IN_ITS_OWN_SECTION\n");
        if ((v32 & 0x00004000u) != 0u)
            out(f, "    CF_EXPORT_SUPPRESSION_INFO_PRESENT\n");
        if ((v32 & 0x00008000u) != 0u)
            out(f, "    CF_ENABLE_EXPORT_SUPPRESSION\n");
        if ((v32 & 0x00010000u) != 0u)
            out(f, "    CF_LONGJUMP_TABLE_PRESENT\n");
        if ((v32 & 0x00100000u) != 0u)
            out(f, "    RF_INSTRUMENTED\n");
        if ((v32 & 0x00400000u) != 0u)
            out(f, "    RF_ENABLE\n");
        if ((v32 & 0x00800000u) != 0u)
            out(f, "    RF_STRICT\n");
        if ((v32 & 0x01000000u) != 0u)
            out(f, "    RETPOLINE_PRESENT\n");
        if ((v32 & 0x04000000u) != 0u)
            out(f, "    EH_CONTINUATION_TABLE_PRESENT\n");
        if ((v32 & 0x08000000u) != 0u)
            out(f, "    XFG_ENABLED\n");
        if ((v32 & 0x10000000u) != 0u)
            out(f, "    CASTGUARD_PRESENT\n");
        if ((v32 & 0x20000000u) != 0u)
            out(f, "    MEMCPY_PRESENT\n");
    }
    if (is64) {
        if (lc_u64(pe, rva, size, 88u, &v64) && is_va(v64, pe->image_base))
            out(f, "  SecurityCookie points inside the image (RVA 0x%08X).\n",
                (uint32_t)(v64 - pe->image_base));
    } else {
        if (lc_u32(pe, rva, size, 60u, &v32) && is_va(v32, pe->image_base))
            out(f, "  SecurityCookie points inside the image (RVA 0x%08X).\n",
                (uint32_t)(v32 - pe->image_base));
    }
}

/* ------------------------------------------------------------------------- */
/* Exception and debug directories                                           */
/* ------------------------------------------------------------------------- */

static void report_unwind_info(PeFile *pe, FILE *f, uint32_t rva) {
    size_t off;
    uint8_t version;
    uint8_t flags;
    uint8_t prolog;
    uint8_t codes;
    if (!pe_rva_to_offset(pe, rva, 4u, &off))
        return;
    version = pe->data[off] & 7u;
    flags = pe->data[off] >> 3;
    prolog = pe->data[off + 1u];
    codes = pe->data[off + 2u];
    out(f, "      Unwind: version=%u flags=0x%02X prolog=%u codes=%u", version, flags, prolog,
        codes);
    if ((flags & 4u) != 0u) {
        size_t hoff;
        uint32_t handler_rva = 0;
        size_t handler_off = (((size_t)codes * 2u) + 3u) & ~(size_t)3u;
        uint64_t hrva = (uint64_t)rva + 4u + handler_off;
        if (hrva + 4u <= 0xffffffffu && pe_rva_to_offset(pe, (uint32_t)hrva, 4u, &hoff)) {
            handler_rva = (uint32_t)pe->data[hoff] | ((uint32_t)pe->data[hoff + 1u] << 8) |
                          ((uint32_t)pe->data[hoff + 2u] << 16) |
                          ((uint32_t)pe->data[hoff + 3u] << 24);
            out(f, " handler=0x%08X", handler_rva);
        }
    }
    if ((flags & 8u) != 0u)
        out(f, " chained=yes");
    out(f, "\n");
}

static void report_exceptions(PeFile *pe, FILE *f, const ReportOptions *opt) {
    uint32_t rva;
    uint32_t size;
    uint32_t entry_size;
    uint32_t count;
    uint32_t i;
    uint32_t shown = 0;
    heading(f, "[13] EXCEPTION TABLE");
    if (pe->dir_count <= 3u || pe->dirs[3].virtual_address == 0u) {
        out(f, "  There is no exception directory.\n");
        if (pe->machine == 0x014cu)
            out(f, "  (x86 PE images normally use SEH and have no pdata "
                   "table.)\n");
        return;
    }
    rva = pe->dirs[3].virtual_address;
    size = pe->dirs[3].size;
    if (pe->machine == 0x8664u)
        entry_size = 12u;
    else if (pe->machine == 0xaa64u || pe->machine == 0x01c0u || pe->machine == 0x01c4u)
        entry_size = 8u;
    else
        entry_size = 12u;
    count = entry_size != 0u ? size / entry_size : 0u;
    out(f, "  Directory RVA: 0x%08X\n", rva);
    out(f, "  Directory size: 0x%08X\n", size);
    out(f, "  Entry size: %u\n", entry_size);
    out(f, "  Entries: %u\n", count);
    if (count == 0u)
        return;
    out(f, "\n  %-6s %-10s %-10s %s\n", "#", "Begin", "End", "Unwind");
    for (i = 0; i < count; ++i) {
        size_t off;
        uint32_t begin = 0;
        uint32_t end = 0;
        uint32_t unwind = 0;
        uint32_t j;
        if (shown >= (uint32_t)opt->max_list) {
            out(f, "  ... (%u more entries)\n", count - i);
            break;
        }
        if ((uint64_t)rva + ((uint64_t)i * entry_size) + entry_size > 0xffffffffu ||
            !pe_rva_to_offset(pe, (uint32_t)((uint64_t)rva + ((uint64_t)i * entry_size)),
                              entry_size, &off))
            break;
        for (j = 0; j < 4u; ++j) {
            begin |= (uint32_t)pe->data[off + j] << (8u * j);
            if (entry_size >= 8u)
                end |= (uint32_t)pe->data[off + 4u + j] << (8u * j);
        }
        if (entry_size >= 12u)
            for (j = 0; j < 4u; ++j)
                unwind |= (uint32_t)pe->data[off + 8u + j] << (8u * j);
        else
            unwind = end;
        out(f, "  %-6u 0x%08X 0x%08X 0x%08X\n", i, begin, end, unwind);
        if (i < 16u && unwind != 0u)
            report_unwind_info(pe, f, unwind);
        ++shown;
    }
}

static void format_guid(const uint8_t *g, char *buf, size_t buflen) {
    snprintf(buf, buflen, "%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X",
             (unsigned)(g[0] | (g[1] << 8) | (g[2] << 16) | ((uint32_t)g[3] << 24)),
             (unsigned)(g[4] | (g[5] << 8)), (unsigned)(g[6] | (g[7] << 8)), g[8], g[9], g[10],
             g[11], g[12], g[13], g[14], g[15]);
}

static void report_debug(PeFile *pe, FILE *f, const ReportOptions *opt) {
    uint32_t rva;
    uint32_t size;
    uint32_t count;
    uint32_t i;
    heading(f, "[14] DEBUG DIRECTORY");
    if (pe->dir_count <= 6u || pe->dirs[6].virtual_address == 0u) {
        out(f, "  There is no debug directory.\n");
        return;
    }
    rva = pe->dirs[6].virtual_address;
    size = pe->dirs[6].size;
    count = size / 28u;
    out(f, "  Directory RVA: 0x%08X\n", rva);
    out(f, "  Directory size: 0x%08X\n", size);
    out(f, "  Entries: %u\n", count);
    for (i = 0; i < count && i < (uint32_t)opt->max_list; ++i) {
        size_t off;
        uint32_t characteristics;
        uint32_t ts;
        uint16_t major;
        uint16_t minor;
        uint32_t type;
        uint32_t data_size;
        uint32_t data_rva;
        uint32_t data_ptr;
        size_t data_off = 0;
        if ((uint64_t)rva + ((uint64_t)i * 28u) + 28u > 0xffffffffu ||
            !pe_rva_to_offset(pe, (uint32_t)((uint64_t)rva + ((uint64_t)i * 28u)), 28u, &off))
            break;
        characteristics = (uint32_t)pe->data[off] | ((uint32_t)pe->data[off + 1u] << 8) |
                          ((uint32_t)pe->data[off + 2u] << 16) |
                          ((uint32_t)pe->data[off + 3u] << 24);
        ts = (uint32_t)pe->data[off + 4u] | ((uint32_t)pe->data[off + 5u] << 8) |
             ((uint32_t)pe->data[off + 6u] << 16) | ((uint32_t)pe->data[off + 7u] << 24);
        major = (uint16_t)((uint16_t)pe->data[off + 8u] | ((uint16_t)pe->data[off + 9u] << 8));
        minor = (uint16_t)((uint16_t)pe->data[off + 10u] | ((uint16_t)pe->data[off + 11u] << 8));
        type = (uint32_t)pe->data[off + 12u] | ((uint32_t)pe->data[off + 13u] << 8) |
               ((uint32_t)pe->data[off + 14u] << 16) | ((uint32_t)pe->data[off + 15u] << 24);
        data_size = (uint32_t)pe->data[off + 16u] | ((uint32_t)pe->data[off + 17u] << 8) |
                    ((uint32_t)pe->data[off + 18u] << 16) | ((uint32_t)pe->data[off + 19u] << 24);
        data_rva = (uint32_t)pe->data[off + 20u] | ((uint32_t)pe->data[off + 21u] << 8) |
                   ((uint32_t)pe->data[off + 22u] << 16) | ((uint32_t)pe->data[off + 23u] << 24);
        data_ptr = (uint32_t)pe->data[off + 24u] | ((uint32_t)pe->data[off + 25u] << 8) |
                   ((uint32_t)pe->data[off + 26u] << 16) | ((uint32_t)pe->data[off + 27u] << 24);

        subheading(f, "Debug entry");
        row_u32(f, "  Index", i);
        row_hex32(f, "  Characteristics", characteristics);
        row_time(f, "  TimeDateStamp", ts);
        fprintf(f, "  %-34s %u.%u\n", "  Version", major, minor);
        row_hex32(f, "  Type", type);
        fprintf(f, "  %-34s %s\n", "  Type name", debug_type_name(type));
        row_hexdec(f, "  SizeOfData", data_size);
        row_rva(f, "  AddressOfRawData", pe, data_rva);
        row_hex32(f, "  PointerToRawData", data_ptr);
        if (data_ptr != 0u && (uint64_t)data_ptr + data_size <= (uint64_t)pe->size)
            data_off = data_ptr;
        else if (data_rva != 0u)
            (void)pe_rva_to_offset(pe, data_rva, data_size, &data_off);
        if (type == 2u && data_off != 0u && data_size >= 4u) {
            const uint8_t *d = pe->data + data_off;
            if (memcmp(d, "RSDS", 4u) == 0 && data_size >= 24u) {
                char guid[64];
                uint32_t age = (uint32_t)d[20] | ((uint32_t)d[21] << 8) | ((uint32_t)d[22] << 16) |
                               ((uint32_t)d[23] << 24);
                char path[PK_MAX_STRING];
                size_t n = data_size - 24u;
                format_guid(d + 4u, guid, sizeof(guid));
                if (n > sizeof(path) - 1u)
                    n = sizeof(path) - 1u;
                memcpy(path, d + 24u, n);
                path[n] = '\0';
                row_str(f, "  CodeView signature", "RSDS");
                row_str(f, "  GUID", guid);
                row_u32(f, "  Age", age);
                row_escaped(f, "  PDB path", path);
                hexdump(f, d, data_size, 64u, "      ");
            } else if (memcmp(d, "NB10", 4u) == 0 && data_size >= 16u) {
                uint32_t sig_off = (uint32_t)d[4] | ((uint32_t)d[5] << 8) | ((uint32_t)d[6] << 16) |
                                   ((uint32_t)d[7] << 24);
                uint32_t sig_ts = (uint32_t)d[8] | ((uint32_t)d[9] << 8) | ((uint32_t)d[10] << 16) |
                                  ((uint32_t)d[11] << 24);
                uint32_t age = (uint32_t)d[12] | ((uint32_t)d[13] << 8) | ((uint32_t)d[14] << 16) |
                               ((uint32_t)d[15] << 24);
                char path[PK_MAX_STRING];
                size_t n = data_size - 16u;
                if (n > sizeof(path) - 1u)
                    n = sizeof(path) - 1u;
                memcpy(path, d + 16u, n);
                path[n] = '\0';
                row_str(f, "  CodeView signature", "NB10");
                row_hex32(f, "  Offset", sig_off);
                row_time(f, "  Timestamp", sig_ts);
                row_u32(f, "  Age", age);
                row_escaped(f, "  PDB path", path);
            } else {
                hexdump(f, d, data_size, 96u, "      ");
            }
        } else if (data_off != 0u) {
            hexdump(f, pe->data + data_off, data_size, 64u, "      ");
        }
    }
    if (count > (uint32_t)opt->max_list)
        out(f, "  ... (%u more entries)\n", count - (uint32_t)opt->max_list);
}

/* ------------------------------------------------------------------------- */
/* CLR and certificates                                                      */
/* ------------------------------------------------------------------------- */

static void report_clr(PeFile *pe, FILE *f) {
    uint32_t rva;
    uint32_t size;
    size_t off;
    uint32_t cb;
    uint16_t major;
    uint16_t minor;
    uint32_t flags;
    uint32_t entry;

    heading(f, "[15] CLR RUNTIME HEADER");
    if (pe->dir_count <= 14u || pe->dirs[14].virtual_address == 0u) {
        out(f, "  The image has no CLR runtime header (not a .NET "
               "assembly).\n");
        return;
    }
    rva = pe->dirs[14].virtual_address;
    size = pe->dirs[14].size;
    if (!pe_rva_to_offset(pe, rva, 72u, &off)) {
        out(f,
            "  CLR header RVA 0x%08X is not mapped (or is shorter than "
            "the 72-byte COR20 header).\n",
            rva);
        return;
    }
    cb = (uint32_t)pe->data[off] | ((uint32_t)pe->data[off + 1u] << 8) |
         ((uint32_t)pe->data[off + 2u] << 16) | ((uint32_t)pe->data[off + 3u] << 24);
    major = (uint16_t)((uint16_t)pe->data[off + 4u] | ((uint16_t)pe->data[off + 5u] << 8));
    minor = (uint16_t)((uint16_t)pe->data[off + 6u] | ((uint16_t)pe->data[off + 7u] << 8));
    flags = (uint32_t)pe->data[off + 16u] | ((uint32_t)pe->data[off + 17u] << 8) |
            ((uint32_t)pe->data[off + 18u] << 16) | ((uint32_t)pe->data[off + 19u] << 24);
    entry = (uint32_t)pe->data[off + 20u] | ((uint32_t)pe->data[off + 21u] << 8) |
            ((uint32_t)pe->data[off + 22u] << 16) | ((uint32_t)pe->data[off + 23u] << 24);

    row_hexdec(f, "Directory RVA", rva);
    row_hexdec(f, "Directory size", size);
    row_hexdec(f, "cb", cb);
    fprintf(f, "  %-34s %u.%u\n", "Runtime version", major, minor);
    row_hex32(f, "Flags", flags);
    if ((flags & 0x00000001u) != 0u)
        out(f, "    COMIMAGE_FLAGS_ILONLY\n");
    if ((flags & 0x00000002u) != 0u)
        out(f, "    COMIMAGE_FLAGS_32BITREQUIRED\n");
    if ((flags & 0x00000008u) != 0u)
        out(f, "    COMIMAGE_FLAGS_STRONGNAMESIGNED\n");
    if ((flags & 0x00000010u) != 0u)
        out(f, "    COMIMAGE_FLAGS_NATIVE_ENTRYPOINT\n");
    if ((flags & 0x00010000u) != 0u)
        out(f, "    COMIMAGE_FLAGS_TRACKDEBUGDATA\n");
    if ((flags & 0x00020000u) != 0u)
        out(f, "    COMIMAGE_FLAGS_32BITPREFERRED\n");
    row_hex32(f, "EntryPointToken", entry);
    {
        uint32_t meta_rva;
        uint32_t meta_size;
        size_t moff;
        meta_rva = (uint32_t)pe->data[off + 8u] | ((uint32_t)pe->data[off + 9u] << 8) |
                   ((uint32_t)pe->data[off + 10u] << 16) | ((uint32_t)pe->data[off + 11u] << 24);
        meta_size = (uint32_t)pe->data[off + 12u] | ((uint32_t)pe->data[off + 13u] << 8) |
                    ((uint32_t)pe->data[off + 14u] << 16) | ((uint32_t)pe->data[off + 15u] << 24);
        row_rva(f, "MetaData RVA", pe, meta_rva);
        row_hexdec(f, "MetaData Size", meta_size);
        if (meta_rva != 0u && pe_rva_to_offset(pe, meta_rva, 16u, &moff)) {
            uint32_t sig = (uint32_t)pe->data[moff] | ((uint32_t)pe->data[moff + 1u] << 8) |
                           ((uint32_t)pe->data[moff + 2u] << 16) |
                           ((uint32_t)pe->data[moff + 3u] << 24);
            if (sig == 0x424a5342u) {
                uint32_t vlen =
                    (uint32_t)pe->data[moff + 12u] | ((uint32_t)pe->data[moff + 13u] << 8) |
                    ((uint32_t)pe->data[moff + 14u] << 16) | ((uint32_t)pe->data[moff + 15u] << 24);
                size_t vavail = pe->size - moff - 16u;
                char version[256];
                size_t n = vlen < vavail ? vlen : vavail;
                if (n > sizeof(version) - 1u)
                    n = sizeof(version) - 1u;
                memcpy(version, pe->data + moff + 16u, n);
                version[n] = '\0';
                row_str(f, "Metadata signature", "BSJB");
                row_escaped(f, "Metadata version", version);
            }
        }
    }
}

static void report_certificates(PeFile *pe, FILE *f) {
    uint32_t offset;
    uint32_t size;
    uint64_t pos = 0;
    int count = 0;
    heading(f, "[16] CERTIFICATES / AUTHENTICODE");
    if (pe->dir_count <= 4u || pe->dirs[4].virtual_address == 0u || pe->dirs[4].size == 0u) {
        out(f, "  The image is not signed (empty certificate table).\n");
        return;
    }
    offset = pe->dirs[4].virtual_address;
    size = pe->dirs[4].size;
    out(f, "  Certificate table file offset: 0x%08X\n", offset);
    out(f, "  Certificate table size: 0x%08X\n", size);
    while (pos + 8u <= size && pos + 8u <= pe->size && offset + pos + 8u <= pe->size) {
        size_t off = (size_t)offset + (size_t)pos;
        uint32_t length = (uint32_t)pe->data[off] | ((uint32_t)pe->data[off + 1u] << 8) |
                          ((uint32_t)pe->data[off + 2u] << 16) |
                          ((uint32_t)pe->data[off + 3u] << 24);
        uint16_t revision =
            (uint16_t)((uint16_t)pe->data[off + 4u] | ((uint16_t)pe->data[off + 5u] << 8));
        uint16_t type =
            (uint16_t)((uint16_t)pe->data[off + 6u] | ((uint16_t)pe->data[off + 7u] << 8));
        uint64_t advance;
        if (length < 8u)
            break;
        if ((uint64_t)offset + pos + length > (uint64_t)pe->size)
            break;
        subheading(f, "WIN_CERTIFICATE");
        row_u32(f, "  Index", (uint32_t)count);
        row_hexdec(f, "  dwLength", length);
        row_hex32(f, "  wRevision", revision);
        row_hex32(f, "  wCertificateType", type);
        switch (type) {
            case 1u:
                row_str(f, "  Type name", "WIN_CERT_TYPE_X509");
                break;
            case 2u:
                row_str(f, "  Type name", "WIN_CERT_TYPE_PKCS_SIGNED_DATA");
                break;
            case 3u:
                row_str(f, "  Type name", "WIN_CERT_TYPE_RESERVED_1");
                break;
            case 4u:
                row_str(f, "  Type name", "WIN_CERT_TYPE_TS_STACK_SIGNED");
                break;
            default:
                row_str(f, "  Type name", "Unknown");
                break;
        }
        if (length > 8u)
            hexdump(f, pe->data + off + 8u, length - 8u, 32u, "      ");
        advance = ((uint64_t)length + 7u) & ~(uint64_t)7u;
        if (advance == 0u)
            break;
        pos += advance;
        ++count;
    }
    if (count == 0)
        out(f, "  No WIN_CERTIFICATE entries could be decoded.\n");
}

/* ------------------------------------------------------------------------- */
/* Resources                                                                 */
/* ------------------------------------------------------------------------- */

typedef struct ResourceReport {
    PeFile *pe;
    FILE *out;
    const ReportOptions *opt;
    size_t entries;
    uint64_t bytes;
    uint32_t type_counts[32];
    size_t printed;
} ResourceReport;

static void resource_report_cb(const PeResourceInfo *info, void *user) {
    ResourceReport *rr = (ResourceReport *)user;
    char langbuf[64];
    const char *type;
    if (info->type_id < 32u)
        ++rr->type_counts[info->type_id];
    ++rr->entries;
    rr->bytes += info->data_size;
    if (rr->printed >= (size_t)rr->opt->max_list) {
        ++rr->printed;
        return;
    }
    ++rr->printed;
    type = info->type_id != 0xffffffffu ? resource_type_name(info->type_id) : info->type_str;
    (void)rr->pe;
    out(rr->out, "\n  [%llu] %s\n", (unsigned long long)(rr->entries - 1u), info->path);
    row_str(rr->out, "    Type", type);
    if (info->type_id == 0xffffffffu)
        row_str(rr->out, "    Type string", info->type_str);
    else
        row_u32(rr->out, "    Type ID", info->type_id);
    if (info->name_id == 0xffffffffu)
        row_str(rr->out, "    Name string", info->name_str);
    else
        row_u32(rr->out, "    Name ID", info->name_id);
    if (info->lang_id != 0xffffffffu) {
        row_hex32(rr->out, "    Language", info->lang_id);
        row_str(rr->out, "    Language name",
                language_name(info->lang_id, langbuf, sizeof(langbuf)));
    } else if (info->lang_str[0] != '\0') {
        row_str(rr->out, "    Language string", info->lang_str);
    }
    row_rva(rr->out, "    Data RVA", rr->pe, info->data_rva);
    if (info->file_offset != 0u)
        row_size(rr->out, "    File offset", info->file_offset);
    else
        row_str(rr->out, "    File offset", "(unmapped)");
    row_size(rr->out, "    Size", info->data_size);
    row_hex32(rr->out, "    CodePage", info->codepage);
}

static void report_resources(PeFile *pe, FILE *f, const ReportOptions *opt) {
    ResourceReport rr;
    char err[256];
    uint32_t t;
    heading(f, "[17] RESOURCES");
    if (pe->dir_count <= 2u || pe->dirs[2].virtual_address == 0u) {
        out(f, "  There are no resources.\n");
        return;
    }
    memset(&rr, 0, sizeof(rr));
    rr.pe = pe;
    rr.out = f;
    rr.opt = opt;
    err[0] = '\0';
    if (!pe_walk_resources(pe, resource_report_cb, &rr, err, sizeof(err))) {
        out(f, "  Error walking the resource tree: %s\n", err[0] != '\0' ? err : "(unknown error)");
        return;
    }
    out(f, "\n  Resource entries: %llu\n", (unsigned long long)rr.entries);
    out(f, "  Total resource bytes: %llu\n", (unsigned long long)rr.bytes);
    if (rr.printed > (size_t)opt->max_list)
        out(f, "  ... (%llu entries not shown)\n",
            (unsigned long long)(rr.printed - (size_t)opt->max_list));
    subheading(f, "Resource types");
    for (t = 0; t < 32u; ++t) {
        if (rr.type_counts[t] != 0u)
            out(f, "  %-24s %u\n", resource_type_name(t), rr.type_counts[t]);
    }
    if (rr.entries == 0u)
        out(f, "  (the resource directory is present but contains no data "
               "entries)\n");
}

/* ------------------------------------------------------------------------- */
/* Version information                                                       */
/* ------------------------------------------------------------------------- */

static int vb_u16(const uint8_t *b, size_t n, size_t off, uint16_t *v) {
    if (off + 2u > n)
        return 0;
    *v = (uint16_t)((uint16_t)b[off] | ((uint16_t)b[off + 1u] << 8));
    return 1;
}

static int vb_u32(const uint8_t *b, size_t n, size_t off, uint32_t *v) {
    if (off + 4u > n)
        return 0;
    *v = (uint32_t)b[off] | ((uint32_t)b[off + 1u] << 8) | ((uint32_t)b[off + 2u] << 16) |
         ((uint32_t)b[off + 3u] << 24);
    return 1;
}

static size_t align4(size_t v) {
    return (v + 3u) & ~(size_t)3u;
}

static void version_print_text(FILE *f, const uint8_t *data, size_t size, size_t off,
                               size_t units) {
    char stackbuf[1024];
    char *buf = stackbuf;
    size_t cap = sizeof(stackbuf);
    size_t textlen;
    if (units == 0u)
        return;
    while (units > 0u && off + ((units - 1u) * 2u) + 1u < size &&
           data[off + ((units - 1u) * 2u)] == 0u && data[off + ((units - 1u) * 2u) + 1u] == 0u)
        --units;
    if (units > 500u) {
        cap = (units * 4u) + 1u;
        buf = (char *)malloc(cap);
        if (buf == NULL)
            return;
    }
    textlen = pk_utf16le_to_utf8(data + off, units, buf, cap);
    (void)textlen;
    print_escaped(f, buf);
    if (buf != stackbuf)
        free(buf);
}

typedef enum VersionKind {
    VK_OTHER,
    VK_ROOT,
    VK_STRING_FILE_INFO,
    VK_STRING_TABLE,
    VK_STRING,
    VK_VAR_FILE_INFO,
    VK_TRANSLATION
} VersionKind;

static void version_parse_block(FILE *f, const uint8_t *data, size_t size, size_t off, int depth,
                                VersionKind parent, int *printed_any) {
    uint16_t length;
    uint16_t value_length;
    uint16_t value_type;
    size_t key_off;
    size_t key_units = 0;
    size_t key_end;
    size_t value_off;
    size_t value_end;
    size_t child_off;
    size_t block_end;
    char key[512];
    VersionKind kind = VK_OTHER;

    if (depth > 8 || off + 6u > size)
        return;
    if (!vb_u16(data, size, off, &length) || !vb_u16(data, size, off + 2u, &value_length) ||
        !vb_u16(data, size, off + 4u, &value_type))
        return;
    if (length < 6u || off + length > size)
        return;
    block_end = off + length;
    key_off = off + 6u;
    while (key_off + (key_units * 2u) + 1u < size && key_units < 255u) {
        uint16_t c = (uint16_t)((uint16_t)data[key_off + (key_units * 2u)] |
                                ((uint16_t)data[key_off + (key_units * 2u) + 1u] << 8));
        if (c == 0u)
            break;
        ++key_units;
    }
    if (key_off + (key_units * 2u) + 1u >= size || key_off + (key_units * 2u) + 1u >= block_end)
        return;
    key_end = key_off + ((key_units + 1u) * 2u);
    value_off = align4(key_end);
    if (value_off > block_end)
        return;
    if (value_type == 1u) {
        uint64_t vlen = (uint64_t)value_length * 2u;
        value_end = vlen <= block_end - value_off ? value_off + (size_t)vlen : block_end;
    } else {
        value_end = value_length <= block_end - value_off ? value_off + value_length : block_end;
    }
    (void)pk_utf16le_to_utf8(data + key_off, key_units, key, sizeof(key));

    if (key_units == 15u && memcmp(key, "VS_VERSION_INFO", 15u) == 0)
        kind = VK_ROOT;
    else if (key_units == 14u && memcmp(key, "StringFileInfo", 14u) == 0)
        kind = VK_STRING_FILE_INFO;
    else if (key_units == 11u && memcmp(key, "VarFileInfo", 11u) == 0)
        kind = VK_VAR_FILE_INFO;
    else if (parent == VK_STRING_FILE_INFO)
        kind = VK_STRING_TABLE;
    else if (parent == VK_STRING_TABLE)
        kind = VK_STRING;
    else if (parent == VK_VAR_FILE_INFO && key_units == 11u && memcmp(key, "Translation", 11u) == 0)
        kind = VK_TRANSLATION;

    if (kind == VK_ROOT) {
        uint32_t sig;
        uint32_t ms;
        uint32_t ls;
        uint32_t flags;
        uint32_t os;
        uint32_t ftype;
        uint32_t subtype;
        subheading(f, "Fixed file information");
        if (value_length >= 52u && vb_u32(data, size, value_off, &sig) && sig == 0xFEEF04BDu) {
            row_hex32(f, "  Signature", sig);
            if (vb_u32(data, size, value_off + 8u, &ms) && vb_u32(data, size, value_off + 12u, &ls))
                print_version_dword(f, "  FileVersion", ms, ls);
            if (vb_u32(data, size, value_off + 16u, &ms) &&
                vb_u32(data, size, value_off + 20u, &ls))
                print_version_dword(f, "  ProductVersion", ms, ls);
            if (vb_u32(data, size, value_off + 28u, &flags)) {
                row_hex32(f, "  FileFlags", flags);
                if ((flags & 0x1u) != 0u)
                    out(f, "    VS_FF_DEBUG\n");
                if ((flags & 0x2u) != 0u)
                    out(f, "    VS_FF_PRERELEASE\n");
                if ((flags & 0x4u) != 0u)
                    out(f, "    VS_FF_PATCHED\n");
                if ((flags & 0x8u) != 0u)
                    out(f, "    VS_FF_PRIVATEBUILD\n");
                if ((flags & 0x10u) != 0u)
                    out(f, "    VS_FF_INFOINFERRED\n");
                if ((flags & 0x20u) != 0u)
                    out(f, "    VS_FF_SPECIALBUILD\n");
            }
            if (vb_u32(data, size, value_off + 32u, &os))
                row_hex32(f, "  FileOS", os);
            if (vb_u32(data, size, value_off + 36u, &ftype))
                row_hex32(f, "  FileType", ftype);
            if (vb_u32(data, size, value_off + 40u, &subtype))
                row_hex32(f, "  FileSubtype", subtype);
        } else {
            out(f, "  VS_FIXEDFILEINFO is missing or invalid.\n");
        }
        *printed_any = 1;
    } else if (kind == VK_STRING_FILE_INFO) {
        subheading(f, "StringFileInfo");
    } else if (kind == VK_VAR_FILE_INFO) {
        subheading(f, "VarFileInfo");
    } else if (kind == VK_STRING_TABLE) {
        unsigned lang = 0;
        unsigned cp = 0;
        size_t i;
        for (i = 0; i < key_units && i < 4u; ++i) {
            int v = isdigit((unsigned char)key[i]) ? key[i] - '0'
                                                   : (tolower((unsigned char)key[i]) - 'a' + 10);
            lang = (lang << 4) | (unsigned)v;
        }
        for (i = 4; i < key_units && i < 8u; ++i) {
            int v = isdigit((unsigned char)key[i]) ? key[i] - '0'
                                                   : (tolower((unsigned char)key[i]) - 'a' + 10);
            cp = (cp << 4) | (unsigned)v;
        }
        subheading(f, "String table");
        fprintf(f, "  %-34s %s\n", "Key", key);
        fprintf(f, "  %-34s 0x%04X\n", "Language", lang);
        fprintf(f, "  %-34s 0x%04X\n", "Code page", cp);
    } else if (kind == VK_STRING) {
        out(f, "  %-24s ", key);
        version_print_text(f, data, size, value_off, value_length);
        out(f, "\n");
        *printed_any = 1;
    } else if (kind == VK_TRANSLATION) {
        size_t i;
        out(f, "  Translations:\n");
        for (i = 0; i + 4u <= value_length && value_off + i + 4u <= block_end; i += 4u) {
            uint32_t lang =
                (uint32_t)data[value_off + i] | ((uint32_t)data[value_off + i + 1u] << 8);
            uint32_t cp =
                (uint32_t)data[value_off + i + 2u] | ((uint32_t)data[value_off + i + 3u] << 8);
            char lbuf[64];
            out(f, "    Language 0x%04X (%s), code page 0x%04X\n", lang,
                language_name(lang, lbuf, sizeof(lbuf)), cp);
        }
        *printed_any = 1;
    } else {
        out(f, "  %-24s ", key);
        if (value_type == 1u)
            version_print_text(f, data, size, value_off, value_length);
        else
            out(f, "(%u binary bytes)", value_length);
        out(f, "\n");
    }

    child_off = align4(value_end);
    while (child_off + 6u <= block_end) {
        uint16_t child_len;
        if (!vb_u16(data, size, child_off, &child_len) || child_len == 0u)
            break;
        if (child_off + child_len > block_end)
            break;
        version_parse_block(f, data, size, child_off, depth + 1, kind, printed_any);
        {
            size_t next = align4(child_off + child_len);
            if (next <= child_off)
                break;
            child_off = next;
        }
    }
}

static void report_version_info(PeFile *pe, FILE *f) {
    PeResourceData res;
    int printed = 0;
    heading(f, "[18] VERSION INFO");
    if (!pe_find_resource(pe, 16u, &res)) {
        out(f, "  There is no version information resource.\n");
        return;
    }
    out(f, "  Resource RVA: 0x%08X, size: %llu bytes\n", res.rva, (unsigned long long)res.size);
    version_parse_block(f, res.data, res.size, 0u, 0, VK_OTHER, &printed);
    if (!printed)
        out(f, "  No printable version fields were found.\n");
}

/* ------------------------------------------------------------------------- */
/* Manifest                                                                  */
/* ------------------------------------------------------------------------- */

static void report_manifest(PeFile *pe, FILE *f) {
    PeResourceData res;
    const char *text = NULL;
    char *converted = NULL;
    size_t textlen = 0;
    size_t limit = (size_t)512u * 1024u;
    int utf16 = 0;
    heading(f, "[19] MANIFEST");
    if (!pe_find_resource(pe, 24u, &res)) {
        out(f, "  There is no manifest resource.\n");
        return;
    }
    row_hexdec(f, "Resource RVA", res.rva);
    row_size(f, "Resource size", res.size);
    row_hex32(f, "CodePage", res.codepage);
    if (res.size >= 2u && res.data[0] == 0xffu && res.data[1] == 0xfeu) {
        utf16 = 1;
        textlen = (res.size - 2u) / 2u;
        converted = (char *)malloc((textlen * 4u) + 1u);
        if (converted != NULL)
            (void)pk_utf16le_to_utf8(res.data + 2u, textlen, converted, (textlen * 4u) + 1u);
        text = converted;
        textlen = converted != NULL ? strlen(converted) : 0u;
    } else if (res.size >= 4u && res.data[1] == 0u && res.data[3] == 0u) {
        utf16 = 1;
        textlen = res.size / 2u;
        converted = (char *)malloc((textlen * 4u) + 1u);
        if (converted != NULL)
            (void)pk_utf16le_to_utf8(res.data, textlen, converted, (textlen * 4u) + 1u);
        text = converted;
        textlen = converted != NULL ? strlen(converted) : 0u;
    } else {
        text = (const char *)res.data;
        textlen = res.size;
        if (textlen >= 3u && (unsigned char)text[0] == 0xefu && (unsigned char)text[1] == 0xbbu &&
            (unsigned char)text[2] == 0xbfu) {
            text += 3;
            textlen -= 3u;
        }
    }
    out(f, "  Encoding: %s\n", utf16 ? "UTF-16LE" : "UTF-8 / ASCII");
    if (text == NULL) {
        out(f, "  (unable to decode the manifest)\n");
        return;
    }
    if (textlen > limit) {
        textlen = limit;
        out(f, "  (manifest truncated to %llu bytes)\n", (unsigned long long)limit);
    }
    out(f, "\n");
    {
        size_t i;
        for (i = 0; i < textlen; ++i) {
            char c = text[i];
            if (c == '\r')
                continue;
            fputc(c, f);
        }
        if (textlen != 0u && text[textlen - 1u] != '\n')
            fputc('\n', f);
    }
    free(converted);
}

/* ------------------------------------------------------------------------- */
/* Summary, hashes, layout, anomalies                                        */
/* ------------------------------------------------------------------------- */

static void report_summary(PeFile *pe, FILE *f, const ReportOptions *opt) {
    uint32_t i;
    uint32_t present_dirs = 0;
    uint32_t computed;
    uint32_t entry_sec = 0;
    heading(f, "[01] SUMMARY");
    row_str(f, "Target", pe->path);
    row_size(f, "File size", pe->size);
    row_str(f, "Format", pe->is_pe64 ? "PE32+ (64-bit)" : "PE32 (32-bit)");
    row_str(f, "File type", (pe->file_characteristics & 0x2000u) != 0u ? "DLL" : "executable");
    fprintf(f, "  %-34s 0x%04X (%s)\n", "Machine", pe->machine, machine_name(pe->machine));
    fprintf(f, "  %-34s 0x%04X (%s)\n", "Subsystem", pe->subsystem, subsystem_name(pe->subsystem));
    row_hex64(f, "ImageBase", pe->image_base);
    row_rva(f, "EntryPoint", pe, pe->address_of_entry_point);
    row_hexdec(f, "SizeOfImage", pe->size_of_image);
    row_hexdec(f, "SizeOfHeaders", pe->size_of_headers);
    row_u32(f, "Sections", pe->sections_count);
    for (i = 0; i < pe->dir_count; ++i) {
        if (pe->dirs[i].virtual_address != 0u || pe->dirs[i].size != 0u)
            ++present_dirs;
    }
    row_u32(f, "Data directories in use", present_dirs);
    row_u32(f, "Imported DLLs", (uint32_t)pe->imports.count);
    row_u32(f, "Imported functions", (uint32_t)pe->imports.total_funcs);
    row_u32(f, "Delay-imported DLLs", (uint32_t)pe->delay_imports.count);
    row_u32(f, "Delay-imported functions", (uint32_t)pe->delay_imports.total_funcs);
    if (pe->exports.present && !pe->exports.error)
        row_u32(f, "Export symbols", pe->exports.number_of_functions);
    else
        row_str(f, "Export symbols", "none");
    row_str(f, "Rich header", pe->rich.present ? "present" : "absent");
    if (pe->rich.present)
        row_str(f, "Rich checksum", pe->rich.valid ? "valid" : "INVALID");
    if (pe->has_overlay)
        row_size(f, "Overlay", pe->overlay_size);
    else
        row_str(f, "Overlay", "none");
    computed = pe_calculate_checksum(pe);
    row_hex32(f, "Stored PE checksum", pe->checksum);
    row_hex32(f, "Calculated PE checksum", computed);
    row_str(f, "PE checksum", pe->checksum == computed ? "valid" : "invalid");
    if (pe->dir_count > 4u && pe->dirs[4].size != 0u)
        row_str(f, "Authenticode signature", "present");
    else
        row_str(f, "Authenticode signature", "absent");
    if (pe->dir_count > 14u && pe->dirs[14].virtual_address != 0u)
        row_str(f, "CLR / .NET", "present");
    else
        row_str(f, "CLR / .NET", "absent");
    for (i = 0; i < pe->sections_count; ++i) {
        if (pe->sections[i].virtual_address <= pe->address_of_entry_point &&
            (uint64_t)pe->address_of_entry_point < (uint64_t)pe->sections[i].virtual_address +
                                                       (pe->sections[i].virtual_size != 0u
                                                            ? pe->sections[i].virtual_size
                                                            : pe->sections[i].size_of_raw_data)) {
            entry_sec = i + 1u;
            break;
        }
    }
    if (entry_sec != 0u)
        row_str(f, "Entry point section", pe->sections[entry_sec - 1u].name);
    else
        row_str(f, "Entry point section", "(none)");
    if (opt->include_hashes) {
        uint8_t md5[16];
        uint8_t sha1[20];
        uint8_t sha256[32];
        char md5hex[33];
        char sha1hex[41];
        char sha256hex[65];
        pk_md5(pe->data, pe->size, md5);
        pk_sha1(pe->data, pe->size, sha1);
        pk_sha256(pe->data, pe->size, sha256);
        pk_hex(md5, sizeof(md5), md5hex);
        pk_hex(sha1, sizeof(sha1), sha1hex);
        pk_hex(sha256, sizeof(sha256), sha256hex);
        subheading(f, "File hashes");
        row_str(f, "MD5", md5hex);
        row_str(f, "SHA-1", sha1hex);
        row_str(f, "SHA-256", sha256hex);
    }
    subheading(f, "File entropy");
    fprintf(f, "  %-34s %.6f bits/byte\n", "Whole file", pe_entropy(pe->data, pe->size));
}

static void report_anomalies(PeFile *pe, FILE *f) {
    int count = 0;
    uint32_t i;
    uint32_t computed = pe_calculate_checksum(pe);
    heading(f, "[20] STRUCTURAL OBSERVATIONS");
#define ANOMALY(...)                                                                               \
    do {                                                                                           \
        out(f, "  - ");                                                                            \
        out(f, __VA_ARGS__);                                                                       \
        out(f, "\n");                                                                              \
        ++count;                                                                                   \
    } while (0)
    if (pe->number_of_sections == 0u)
        ANOMALY("The image declares zero sections.");
    if (pe->section_alignment == 0u)
        ANOMALY("SectionAlignment is zero.");
    if (pe->file_alignment == 0u)
        ANOMALY("FileAlignment is zero.");
    if (pe->section_alignment != 0u && (pe->size_of_image % pe->section_alignment) != 0u)
        ANOMALY("SizeOfImage (0x%08X) is not aligned to SectionAlignment "
                "(0x%08X).",
                pe->size_of_image, pe->section_alignment);
    if (pe->size_of_headers > pe->size)
        ANOMALY("SizeOfHeaders (0x%08X) is larger than the file.", pe->size_of_headers);
    if (pe->checksum == 0u)
        ANOMALY("The PE checksum field is not set (0).");
    else if (pe->checksum != computed)
        ANOMALY("The stored PE checksum (0x%08X) does not match the "
                "calculated checksum (0x%08X).",
                pe->checksum, computed);
    if (pe->rich.present && !pe->rich.valid)
        ANOMALY("The Rich header checksum does not match its XOR key.");
    if (pe->has_overlay)
        ANOMALY("The file contains %llu bytes of overlay data after the "
                "last section.",
                (unsigned long long)pe->overlay_size);
    if (pe->imports.error)
        ANOMALY("Import table: %s", pe->imports.error_msg);
    if (pe->delay_imports.error)
        ANOMALY("Delay import table: %s", pe->delay_imports.error_msg);
    if (pe->exports.present && pe->exports.error)
        ANOMALY("Export table: %s", pe->exports.error_msg);
    if (pe->warning[0] != '\0')
        ANOMALY("Parser warning: %s", pe->warning);
    for (i = 0; i < pe->sections_count; ++i) {
        const PeSection *s = &pe->sections[i];
        uint64_t raw_end = (uint64_t)s->pointer_to_raw_data + s->size_of_raw_data;
        uint64_t virt_end = (uint64_t)s->virtual_address +
                            (s->virtual_size != 0u ? s->virtual_size : s->size_of_raw_data);
        if (s->size_of_raw_data != 0u && raw_end > (uint64_t)pe->size)
            ANOMALY("Section '%s' raw data (0x%08X + 0x%08X) extends past "
                    "the end of the file.",
                    s->name, s->pointer_to_raw_data, s->size_of_raw_data);
        if (pe->size_of_image != 0u && virt_end > (uint64_t)pe->size_of_image)
            ANOMALY("Section '%s' virtual range (0x%08X + 0x%08X) extends "
                    "past SizeOfImage.",
                    s->name, s->virtual_address, s->virtual_size);
        if ((s->characteristics & 0x20000000u) != 0u && (s->characteristics & 0x80000000u) != 0u &&
            (s->characteristics & 0x40000000u) != 0u)
            ANOMALY("Section '%s' is both writable and executable (RWX).", s->name);
        if (s->entropy > 7.2)
            ANOMALY("Section '%s' has very high entropy (%.2f), which often "
                    "indicates packing or encryption.",
                    s->name, s->entropy);
        if (s->virtual_size == 0u && s->size_of_raw_data == 0u)
            ANOMALY("Section '%s' is empty.", s->name);
    }
    if (pe->address_of_entry_point != 0u) {
        const PeSection *s = section_for_rva(pe, pe->address_of_entry_point);
        if (s == NULL)
            ANOMALY("The entry point RVA 0x%08X is not inside any section.",
                    pe->address_of_entry_point);
        else if ((s->characteristics & 0x20000000u) == 0u)
            ANOMALY("The entry point lies in '%s', which is not marked "
                    "executable.",
                    s->name);
    }
    if (pe->dir_count > 4u && pe->dirs[4].virtual_address != 0u &&
        (uint64_t)pe->dirs[4].virtual_address + pe->dirs[4].size > (uint64_t)pe->size)
        ANOMALY("The certificate table lies outside the file.");
    if (pe->dir_count > 11u && pe->dirs[11].virtual_address != 0u && pe->dirs[11].size == 0u)
        ANOMALY("The bound import directory is present but has zero size.");
    if (count == 0)
        out(f, "  No obvious structural anomalies were detected.\n");
#undef ANOMALY
}

static void report_overlay(PeFile *pe, FILE *f, const ReportOptions *opt) {
    heading(f, "[21] OVERLAY / APPENDED DATA");
    if (!pe->has_overlay) {
        out(f, "  There is no overlay data.\n");
        return;
    }
    row_size(f, "Offset", pe->overlay_offset);
    row_size(f, "Size", pe->overlay_size);
    fprintf(f, "  %-34s %.6f bits/byte\n", "Entropy",
            pe_entropy(pe->data + pe->overlay_offset, (size_t)pe->overlay_size));
    if (opt->include_hashes && pe->overlay_size != 0u) {
        uint8_t md5[16];
        uint8_t sha256[32];
        char md5hex[33];
        char shahex[65];
        pk_md5(pe->data + pe->overlay_offset, (size_t)pe->overlay_size, md5);
        pk_sha256(pe->data + pe->overlay_offset, (size_t)pe->overlay_size, sha256);
        pk_hex(md5, sizeof(md5), md5hex);
        pk_hex(sha256, sizeof(sha256), shahex);
        row_str(f, "MD5", md5hex);
        row_str(f, "SHA-256", shahex);
    }
    out(f, "\n  First bytes:\n");
    hexdump(f, pe->data + pe->overlay_offset, (size_t)pe->overlay_size, 128u, "    ");
}

/* ------------------------------------------------------------------------- */
/* Public report entry point                                                 */
/* ------------------------------------------------------------------------- */

int report_write(PeFile *pe, FILE *outfile, const ReportOptions *options) {
    ReportOptions opt;
    char generated[64];
    time_t now;

    if (pe == NULL || outfile == NULL)
        return 0;
    if (options != NULL) {
        opt = *options;
    } else {
        memset(&opt, 0, sizeof(opt));
        opt.include_hashes = 1;
        opt.include_section_hashes = 1;
    }
    if (opt.max_list <= 0)
        opt.max_list = 2000;

    now = time(NULL);
    {
        struct tm tmv;
#if defined(_WIN32)
        if (gmtime_s(&tmv, &now) == 0) {
#else
        if (gmtime_r(&now, &tmv) != NULL) {
#endif
            strftime(generated, sizeof(generated), "%Y-%m-%d %H:%M:%S UTC", &tmv);
        } else {
            snprintf(generated, sizeof(generated), "(unknown time)");
        }
    }

    out(outfile,
        "================================================================================\n"
        " PeKit Native - Portable Executable Report\n"
        "================================================================================\n");
    row_str(outfile, "Generated", generated);
    row_str(outfile, "Target", pe->path);
    row_size(outfile, "Size", pe->size);

    report_summary(pe, outfile, &opt);
    report_dos_header(pe, outfile);
    report_nt_headers(pe, outfile);
    report_sections(pe, outfile, &opt);
    report_rich(pe, outfile);
    report_exports(pe, outfile, &opt);
    report_import_table(pe, outfile, &opt, &pe->imports, 0);
    report_import_table(pe, outfile, &opt, &pe->delay_imports, 1);
    report_bound_imports(pe, outfile);
    report_relocations(pe, outfile, &opt);
    report_tls(pe, outfile);
    report_load_config(pe, outfile);
    report_exceptions(pe, outfile, &opt);
    report_debug(pe, outfile, &opt);
    report_clr(pe, outfile);
    report_certificates(pe, outfile);
    report_resources(pe, outfile, &opt);
    report_version_info(pe, outfile);
    report_manifest(pe, outfile);
    report_anomalies(pe, outfile);
    report_overlay(pe, outfile, &opt);

    out(outfile, "\n\nEnd of report.\n");
    return ferror(outfile) ? 0 : 1;
}
