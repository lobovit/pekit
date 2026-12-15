/*
 * PeKit Native - Portable Executable report generator.
 *
 * A dependency-free C implementation of the PE inspection performed by the
 * original PeKit web application, extended with the remaining PE directories
 * and a few structural sanity checks.
 *
 * Licensed under the MIT License, see LICENSE.
 */
#ifndef PEKIT_H
#define PEKIT_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define PK_MAX_SECTIONS 1024u
#define PK_MAX_DIRS 16u
#define PK_MAX_IMPORT_DLLS 8192u
#define PK_MAX_IMPORT_FUNCS 1000000u
#define PK_MAX_EXPORT_FUNCS 1000000u
#define PK_MAX_EXPORT_NAMES 1000000u
#define PK_MAX_RELOC_ENTRIES 4000000u
#define PK_MAX_RELOC_BLOCKS 65536u
#define PK_MAX_RESOURCE_ENTRIES 100000u
#define PK_MAX_RESOURCE_DEPTH 8
#define PK_MAX_STRING 4096u

#if defined(__GNUC__) || defined(__clang__)
#define PK_PRINTF(fmt_index, arg_index) __attribute__((format(printf, fmt_index, arg_index)))
#else
#define PK_PRINTF(fmt_index, arg_index)
#endif

typedef struct PeDataDir {
    uint32_t virtual_address;
    uint32_t size;
} PeDataDir;

typedef struct PeSection {
    char name[9];
    uint32_t virtual_size;
    uint32_t virtual_address;
    uint32_t size_of_raw_data;
    uint32_t pointer_to_raw_data;
    uint32_t pointer_to_relocations;
    uint32_t pointer_to_linenumbers;
    uint16_t number_of_relocations;
    uint16_t number_of_linenumbers;
    uint32_t characteristics;
    double entropy;
} PeSection;

typedef struct PeImportFunc {
    uint16_t hint;
    uint32_t ordinal;
    char *name; /* NULL when imported by ordinal */
    uint64_t thunk;
} PeImportFunc;

typedef struct PeImportDll {
    char *name;
    uint32_t timestamp;
    uint32_t forwarder_chain;
    PeImportFunc *funcs;
    size_t func_count;
    int is_delay;
    int error;
} PeImportDll;

typedef struct PeImportTable {
    int present;
    int error;
    char error_msg[256];
    PeImportDll *dlls;
    size_t count;
    size_t total_funcs;
} PeImportTable;

typedef struct PeExportName {
    char *name;
    struct PeExportName *next;
} PeExportName;

typedef struct PeExportSymbol {
    uint32_t rva;
    PeExportName *names;
} PeExportSymbol;

typedef struct PeExports {
    int present;
    int truncated;
    int error;
    char error_msg[256];
    char *dll_name;
    uint32_t timestamp;
    uint32_t version_major;
    uint32_t version_minor;
    uint32_t ordinal_base;
    uint32_t number_of_functions;
    uint32_t number_of_names;
    uint32_t symbol_count;
    uint32_t parsed_names;
    uint32_t directory_rva;
    uint32_t directory_size;
    PeExportSymbol *symbols;
} PeExports;

typedef struct PeRelocBlock {
    uint32_t page_rva;
    uint32_t block_size;
    uint16_t *entries;
    uint32_t entry_count;
    uint32_t type_counts[16];
} PeRelocBlock;

typedef struct PeRelocs {
    int present;
    int truncated;
    PeRelocBlock *blocks;
    size_t count;
    uint64_t total_entries;
    uint32_t total_types[16];
} PeRelocs;

typedef struct PeRichRecord {
    uint32_t comp_id;
    uint32_t count;
} PeRichRecord;

typedef struct PeRich {
    int present;
    int valid;
    uint32_t key;
    uint32_t calculated_checksum;
    PeRichRecord *records;
    size_t record_count;
    size_t file_offset;
} PeRich;

typedef struct PeResourceInfo {
    int depth;
    char path[768];
    uint32_t type_id; /* 0xFFFFFFFF when the type is a string */
    uint32_t name_id; /* 0xFFFFFFFF when the name is a string */
    uint32_t lang_id; /* 0xFFFFFFFF for other levels */
    char type_str[128];
    char name_str[128];
    char lang_str[64];
    uint32_t data_rva;
    uint32_t data_size;
    uint32_t codepage;
    size_t file_offset;
} PeResourceInfo;

typedef void (*PeResourceCallback)(const PeResourceInfo *info, void *user);

typedef struct PeResourceData {
    const uint8_t *data;
    size_t size;
    uint32_t rva;
    uint32_t codepage;
} PeResourceData;

typedef struct PeFile {
    char *path;
    uint8_t *data;
    size_t size;

    /* DOS header */
    uint16_t dos_magic;
    uint16_t dos_cblp;
    uint16_t dos_cp;
    uint16_t dos_crlc;
    uint16_t dos_cparhdr;
    uint16_t dos_minalloc;
    uint16_t dos_maxalloc;
    uint16_t dos_ss;
    uint16_t dos_sp;
    uint16_t dos_csum;
    uint16_t dos_ip;
    uint16_t dos_cs;
    uint16_t dos_lfarlc;
    uint16_t dos_ovno;
    uint16_t dos_res[4];
    uint16_t dos_oemid;
    uint16_t dos_oeminfo;
    uint16_t dos_res2[10];
    uint32_t dos_lfanew;

    /* NT headers */
    size_t nt_offset;
    uint32_t signature;
    uint16_t machine;
    uint16_t number_of_sections;
    uint32_t timestamp;
    uint32_t pointer_to_symbol_table;
    uint32_t number_of_symbols;
    uint16_t size_of_optional_header;
    uint16_t file_characteristics;

    int is_pe64;
    uint16_t optional_magic;
    uint8_t major_linker;
    uint8_t minor_linker;
    uint32_t size_of_code;
    uint32_t size_of_initialized_data;
    uint32_t size_of_uninitialized_data;
    uint32_t address_of_entry_point;
    uint32_t base_of_code;
    uint32_t base_of_data;
    uint64_t image_base;
    uint32_t section_alignment;
    uint32_t file_alignment;
    uint16_t major_os;
    uint16_t minor_os;
    uint16_t major_image;
    uint16_t minor_image;
    uint16_t major_subsystem;
    uint16_t minor_subsystem;
    uint32_t win32_version;
    uint32_t size_of_image;
    uint32_t size_of_headers;
    uint32_t checksum;
    uint16_t subsystem;
    uint16_t dll_characteristics;
    uint64_t size_of_stack_reserve;
    uint64_t size_of_stack_commit;
    uint64_t size_of_heap_reserve;
    uint64_t size_of_heap_commit;
    uint32_t loader_flags;
    uint32_t number_of_rva_and_sizes;
    size_t optional_offset;
    size_t checksum_offset;

    PeDataDir dirs[PK_MAX_DIRS];
    uint32_t dir_count;

    PeSection *sections;
    uint32_t sections_count;

    /* Parsed tables (best effort) */
    PeImportTable imports;
    PeImportTable delay_imports;
    PeExports exports;
    PeRelocs relocs;
    PeRich rich;

    /* Layout */
    int has_overlay;
    uint64_t overlay_offset;
    uint64_t overlay_size;

    /* Non-fatal parser diagnostics */
    char warning[512];
} PeFile;

typedef struct ReportOptions {
    int include_hashes;
    int include_section_hashes;
    int verbose;
    int max_list; /* maximum rows printed for potentially huge lists */
} ReportOptions;

FILE *pk_fopen(const char *path, const char *mode);
int pe_load(const char *path, PeFile *pe, char *err, size_t errlen);
void pe_free(PeFile *pe);

int pe_rva_to_offset(const PeFile *pe, uint32_t rva, size_t size, size_t *offset);
int pe_read_cstring(const PeFile *pe, uint32_t rva, char *dst, size_t dstlen);
size_t pk_utf16le_to_utf8(const uint8_t *src, size_t units, char *dst, size_t dstlen);

int pe_walk_resources(PeFile *pe, PeResourceCallback cb, void *user, char *err, size_t errlen);
int pe_find_resource(PeFile *pe, uint32_t type_id, PeResourceData *out);

double pe_entropy(const uint8_t *data, size_t size);
uint32_t pe_calculate_checksum(const PeFile *pe);

int pe_parse_imports(PeFile *pe, int delay);
int pe_parse_exports(PeFile *pe);
int pe_parse_relocations(PeFile *pe);
int pe_parse_rich(PeFile *pe);

void pe_imports_free(PeImportTable *table);
void pe_exports_free(PeExports *exports);
void pe_relocs_free(PeRelocs *relocs);
void pe_rich_free(PeRich *rich);

int report_write(PeFile *pe, FILE *out, const ReportOptions *options);

#endif /* PEKIT_H */
