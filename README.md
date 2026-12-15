# PeKit Native

`pekit.exe` is a dependency-free C command-line tool that reads a Portable
Executable (PE) file and writes a complete text report.

## What It Is For

PeKit Native performs static inspection of Windows PE files. It does not run
the target, contact the network, or require the Windows loader. The result is a
self-contained text report that can be read, diffed, archived, or attached to
an investigation.

It helps answer questions such as:

- Which compiler, linker, and Visual Studio toolchain produced the binary?
- Which DLLs and functions does it import, and what is its imphash?
- What does it export, including forwarded symbols?
- Are the PE checksum, Rich header, and section layout consistent?
- Is it a .NET assembly, an Authenticode-signed file, or a packed binary?
- What resources, version information, and manifest does it embed?
- Is ASLR, DEP/NX, CFG, SafeSEH, or a security cookie configured?

## Real-World Use Cases

- **Malware triage and incident response:** capture hashes, imports, sections,
  resources, signatures, and suspicious layout details without executing a
  sample.
- **Release and build verification:** confirm compiler/linker metadata,
  checksums, embedded version information, and security flags before shipping.
- **Loader and dependency debugging:** inspect imports, delay imports, exports,
  forwarders, TLS callbacks, and load configuration when a DLL fails to load.
- **Build comparison and regression review:** generate reports for two builds
  and diff them to spot changed imports, sections, resources, or flags.
- **CI artifact inventory:** produce a deterministic text record of every PE
  artifact built by a pipeline.
- **Reverse engineering and CTF work:** get a fast structural overview before
  opening the file in a disassembler or debugger.
- **Legacy and compatibility audits:** identify architecture, subsystem,
  subsystem version, and imported API sets across large executable collections.

## Requirements

- C11 compiler (GCC, Clang, or MSVC)
- No third-party libraries

## Build

With GCC / MinGW:

```sh
make
```

With CMake:

```sh
cmake -S . -B build
cmake --build build --config Release
```

The binary is `pekit.exe` with Make, or `build/pekit.exe` with CMake on
Windows.

## Usage

```text
pekit.exe --target <file> [--report <file>] [options]
```

| Option | Description |
| --- | --- |
| `-t`, `--target <file>` | PE image to inspect (required) |
| `-r`, `--report <file>` | Write the report to this file |
| `--no-hashes` | Skip MD5/SHA-1/SHA-256 file hashes |
| `--no-section-hashes` | Skip per-section hashes |
| `--max-list <n>` | Maximum rows per large list (default: 2000) |
| `-h`, `--help` | Show help |

If `--report` is omitted, the report is written to standard output. Use
`--report -` to force standard output.

## Examples

```bat
pekit.exe --target sample.exe --report report.txt
pekit.exe -t sample.dll -r -
pekit.exe --target sample.exe --no-hashes --max-list 100 --report report.txt
```

Exit codes:

- `0` — success
- `1` — the target could not be parsed or the report could not be written
- `2` — invalid command-line arguments

## Development

```sh
make format        # apply .clang-format
make format-check  # verify formatting
make test          # run the C unit tests
make analyze       # run clang-tidy using .clang-tidy
make check         # format-check + test + analyze
```

The project uses Clang 22.1.8-compatible formatting/analysis settings. The
formatter and linter configuration files are the source of truth.

## Report Contents

The report includes:

- File summary, hashes, entropy, and PE checksum verification
- DOS header/stub, NT headers, optional header, and data directories
- Section headers, flags, entropy, hashes, and layout
- Rich header validation and records
- Exports, imports, delay imports, bound imports, and imphash
- Base relocations, TLS, load configuration, exceptions, and debug data
- CLR header and metadata for .NET assemblies
- Authenticode certificates
- Resources, version information, and manifest
- Overlay data and structural observations

Addresses are RVAs unless explicitly labeled as file offsets or virtual
addresses. The parser is bounds-checked and reports the parts it can decode
from malformed or truncated images.

## License

MIT. See [LICENSE](LICENSE).
