# PeKit Native (C)

`pekit.exe` is a dependency-free C implementation of the PeKit report. It
reads a PE image and writes a complete text report to a file (or standard
output). It does not use the browser, WebAssembly, `pelite`, or any third-party
library.

## Build

With GCC / MinGW:

```sh
make
```

With CMake (GCC, Clang, or MSVC):

```sh
cmake -S . -B build
cmake --build build --config Release
```

The resulting binary is `pekit.exe` (or `build/pekit.exe` for the CMake build
on Windows).

## Usage

```text
pekit.exe --target <file> [--report <file>] [options]

  -t, --target <file>       PE image to inspect (required)
  -r, --report <file>       write the report to <file>
                            (default: standard output; use '-' for stdout)
      --no-hashes           skip MD5/SHA-1/SHA-256 file hashes
      --no-section-hashes   skip per-section hashes
      --max-list <n>        maximum rows per large list (default 2000)
  -h, --help                show help
```

Example:

```bat
pekit.exe --target sample.exe --report report.txt
```

## What the report contains

- File summary, hashes (MD5, SHA-1, SHA-256), entropy and PE checksum
  verification
- DOS header and DOS stub strings
- NT file header and optional header, including decoded characteristics
- All 16 data directories with RVA, size, file offset, and owning section
- Section table, decoded flags, per-section entropy and hashes, layout
- Rich header with checksum validation and `@comp.id` records
- Exports (ordinals, RVAs, names, forwarders)
- Imports, delay imports, imphash, and bound imports
- Base relocations with per-type summaries
- TLS directory, callbacks, and raw TLS data
- Load configuration, including CFG / SafeSEH / security-cookie fields
- Exception (`pdata` / unwind) table with basic unwind information
- Debug directory and CodeView PDB information
- CLR runtime header and metadata version for .NET assemblies
- Authenticode certificate table entries
- Resource tree with type, name, language, RVA, file offset, size, and code page
- Version information (`VS_VERSIONINFO`) and embedded manifest
- Overlay / appended data and structural observations

## Notes

- The parser is deliberately bounds-checked and works on malformed or
  truncated images; it reports the parts it can decode instead of failing.
- Addresses in the report are RVAs unless explicitly labelled as file offsets
  or virtual addresses (VAs).
- The interactive pattern scanner from the web application is not part of a
  static report; the native tool focuses on complete, reproducible output.
## License

This native implementation is licensed under the MIT License; see
[LICENSE](LICENSE). The original PeKit web application remains under its own
license.
