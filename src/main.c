/*
 * PeKit Native command line front end.
 */
#include "pekit.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void usage(FILE *f, const char *program)
{
    fprintf(f,
            "PeKit Native - Portable Executable report generator\n"
            "\n"
            "Usage:\n"
            "  %s --target <file> [--report <file>] [options]\n"
            "\n"
            "Options:\n"
            "  -t, --target <file>       PE image to inspect (required)\n"
            "  -r, --report <file>       write the report to <file>\n"
            "                            (default: standard output; use '-' for stdout)\n"
            "      --no-hashes           skip MD5/SHA-1/SHA-256 file hashes\n"
            "      --no-section-hashes   skip per-section hashes\n"
            "      --max-list <n>        maximum rows per large list (default 2000)\n"
            "  -v, --verbose             accepted for compatibility; currently a no-op\n"
            "  -h, --help                show this help\n"
            "\n"
            "Examples:\n"
            "  %s --target sample.exe --report report.txt\n"
            "  %s -t sample.dll -r -\n"
            "\n",
            program, program, program);
}

static const char *option_value(int argc, char **argv, int *index,
                                const char *arg, const char *long_name)
{
    size_t n = strlen(long_name);
    if (strncmp(arg, long_name, n) == 0 && arg[n] == '=') {
        return arg + n + 1u;
    }
    if (*index + 1 >= argc) {
        fprintf(stderr, "pekit: option '%s' requires a value\n", long_name);
        return NULL;
    }
    ++*index;
    return argv[*index];
}

int main(int argc, char **argv)
{
    const char *target = NULL;
    const char *report_path = NULL;
    int no_hashes = 0;
    int no_section_hashes = 0;
    int max_list = 2000;
    int i;
    PeFile pe;
    ReportOptions options;
    char err[512];
    FILE *outfile = stdout;
    int ok;

    for (i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            usage(stdout, argv[0]);
            return 0;
        } else if (strcmp(arg, "-t") == 0 || strcmp(arg, "--target") == 0 ||
                   strncmp(arg, "--target=", 9u) == 0) {
            target = (arg[0] == '-' && arg[1] == 't' && arg[2] == '\0')
                         ? option_value(argc, argv, &i, arg, "--target")
                         : ((strncmp(arg, "--target=", 9u) == 0)
                                ? arg + 9u
                                : option_value(argc, argv, &i, arg,
                                               "--target"));
            if (target == NULL)
                return 2;
        } else if (strcmp(arg, "-r") == 0 || strcmp(arg, "--report") == 0 ||
                   strncmp(arg, "--report=", 9u) == 0) {
            report_path = (arg[0] == '-' && arg[1] == 'r' && arg[2] == '\0')
                              ? option_value(argc, argv, &i, arg, "--report")
                              : ((strncmp(arg, "--report=", 9u) == 0)
                                     ? arg + 9u
                                     : option_value(argc, argv, &i, arg,
                                                    "--report"));
            if (report_path == NULL)
                return 2;
        } else if (strcmp(arg, "--no-hashes") == 0) {
            no_hashes = 1;
        } else if (strcmp(arg, "--no-section-hashes") == 0) {
            no_section_hashes = 1;
        } else if (strcmp(arg, "--max-list") == 0 ||
                   strncmp(arg, "--max-list=", 11u) == 0) {
            const char *value = (strncmp(arg, "--max-list=", 11u) == 0)
                                    ? arg + 11u
                                    : option_value(argc, argv, &i, arg,
                                                   "--max-list");
            char *end = NULL;
            long n;
            if (value == NULL)
                return 2;
            n = strtol(value, &end, 10);
            if (end == NULL || *end != '\0' || n <= 0 || n > 1000000) {
                fprintf(stderr, "pekit: invalid --max-list value '%s'\n",
                        value);
                return 2;
            }
            max_list = (int)n;
        } else if (strcmp(arg, "-v") == 0 || strcmp(arg, "--verbose") == 0) {
            /* accepted, no effect on the report content */
        } else if (strcmp(arg, "--") == 0) {
            for (++i; i < argc; ++i) {
                if (target == NULL) {
                    target = argv[i];
                } else {
                    fprintf(stderr, "pekit: unexpected argument '%s'\n",
                            argv[i]);
                    return 2;
                }
            }
            break;
        } else if (arg[0] == '-') {
            fprintf(stderr, "pekit: unknown option '%s'\n", arg);
            usage(stderr, argv[0]);
            return 2;
        } else {
            if (target == NULL)
                target = arg;
            else {
                fprintf(stderr, "pekit: unexpected argument '%s'\n", arg);
                return 2;
            }
        }
    }
    if (target == NULL) {
        fprintf(stderr, "pekit: no target file specified\n\n");
        usage(stderr, argv[0]);
        return 2;
    }

    memset(&options, 0, sizeof(options));
    options.include_hashes = !no_hashes;
    options.include_section_hashes = !no_hashes && !no_section_hashes;
    options.max_list = max_list;
    err[0] = '\0';
    if (!pe_load(target, &pe, err, sizeof(err))) {
        fprintf(stderr, "pekit: %s\n", err[0] != '\0' ? err : "parse error");
        return 1;
    }

    if (report_path != NULL && strcmp(report_path, "-") != 0) {
        outfile = pk_fopen(report_path, "wb");
        if (outfile == NULL) {
            fprintf(stderr, "pekit: cannot create report '%s'\n", report_path);
            pe_free(&pe);
            return 1;
        }
    }

    ok = report_write(&pe, outfile, &options);
    pe_free(&pe);
    if (outfile != stdout) {
        if (fclose(outfile) != 0)
            ok = 0;
        if (!ok)
            fprintf(stderr, "pekit: error writing report '%s'\n", report_path);
        else
            fprintf(stderr, "pekit: report written to %s\n", report_path);
    }
    if (!ok)
        return 1;
    return 0;
}
