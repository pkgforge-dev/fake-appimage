# fake-appimage

Turn a **statically linked 64-bit ELF executable** into a metadata-only
**Type 2 AppImage**.

The output is still the original static binary and runs directly, with the
same arguments, output, and exit status. Around it, `fake-appimage` adds what
AppImage integration tools, thumbnailers, and update inspectors expect to see:

- the AppImage Type 2 magic bytes (`AI\x02` at offset 8),
- the classic AppImage runtime metadata sections (`.digest_md5`, `.upd_info`,
  `.sha256_sig`, `.sig_key`),
- a small, valid **SquashFS 4.0** sidecar appended at the ELF boundary,
  containing `.DirIcon`, one `.desktop` entry, and an informational `AppRun`
  stub.

It is inspired by
[pkgforge-dev/appimagetool](https://github.com/pkgforge-dev/appimagetool) and
its fixed-size SquashFS metadata sidecar for DwarFS AppImages. Here there is no
DwarFS payload and no `uruntime`: the sidecar is the only filesystem, and the
original static executable is still the program.

Where they apply, flags and environment variables mirror pkgforge
appimagetool. See [pkgforge appimagetool compatibility](#pkgforge-appimagetool-compatibility).

> **This is not a real AppImage runtime.** There is no AppDir payload, no FUSE
> mount, and no portable environment setup. AppImage runtime options such as
> `--appimage-extract` or `--appimage-mount` are handled by the wrapped binary
> (not by this tool). What you get is direct execution plus AppImage-shaped
> metadata for desktop integration.

## Why

Use `fake-appimage` when you already have a small static binary that you want
to ship as an AppImage. Keeping the binary itself as the executable avoids
shipping the AppImage runtime, and skips the runtime startup layer so the
program launches a few milliseconds faster. The result still carries the
metadata and SquashFS sidecar that AppImage desktop integration tools,
thumbnailers, and update inspectors expect.

## How it works

```text
┌─────────────────────────────────────────────────────────────────────┐
│ original static ELF64                                               │
│   ELF header (+ AI\x02 at offset 0x08, EI_PAD zeroed)               │
│   program headers and loadable segments: untouched                  │
│   original sections: untouched                                      │
├─────────────────────────────────────────────────────────────────────┤
│ new non-allocated ELF sections (outside every PT_LOAD)              │
│   .digest_md5   16 B     MD5 with digest/signature/key zeroed       │
│   .upd_info     1024 B   update information string, NUL padded      │
│   .sha256_sig   1024 B   zero (unsigned)                            │
│   .sig_key      8192 B   zero (unsigned)                            │
│ updated copy of .shstrtab                                           │
│ new section header table (8-byte aligned; e_shoff points here)      │
├─────────────────────────────────────────────────────────────────────┤
│ SquashFS 4.0 sidecar, zero-padded to 4096 bytes                     │
│   /.DirIcon            user icon file/URL, or empty for DUMMY        │
│   /<app>.desktop       freedesktop entry with X-AppImage-* keys     │
│   /AppRun              #!/bin/sh stub that explains it is metadata  │
└─────────────────────────────────────────────────────────────────────┘
```

The ELF is modified only by appending sections and updating the section table
pointer/count/string-table index in the ELF header. Old section payloads,
program headers, loadable segments, and all code bytes remain where they were.
The new section header table ends exactly where the SquashFS begins, so both
the Linux loader and AppImage tooling compute the same payload offset.

SquashFS images are written directly by this crate's own small writer: no
`mksquashfs`, `squashfs-tools`, or `backhand` crate is needed, and identical
inputs produce identical bytes. The image has logical `bytes_used` and is
zero-padded to 4096 bytes like `mksquashfs` output.

## Requirements

- A current stable Rust toolchain (edition 2021; developed with Rust 1.100) to
  build the tool.
- A statically linked **64-bit** ELF executable as input:
  - `ET_EXEC` or `ET_DYN` (static PIE is accepted),
  - no `PT_INTERP`, no `.interp`, no `DT_NEEDED` entries,
  - at least one `PT_LOAD` segment,
  - no non-zero data after the ELF boundary (self-extracting wrappers and
    overlays are rejected instead of being silently broken).
- 32-bit ELF input is not supported and is rejected with a clear error.
- Little-endian and big-endian ELF64 inputs are parsed and edited. Execution
  still depends on your host kernel supporting the binary's architecture.

At runtime the produced AppImage has no dependencies beyond what the static
binary already needs. Running the tool itself requires only a normal Rust
toolchain; there are no helper downloads.

## Build and install

```sh
cargo build --release
./target/release/fake-appimage --help

# or
cargo install --path .
```

Run the test suite with:

```sh
cargo test
```

Integration tests compile small static C fixtures with `cc`. Fixture-based tests
fail loudly if the compiler or static libc is unavailable; set
`FAKE_APPIMAGE_SKIP_FIXTURE_TESTS=1` to skip them explicitly while still running
unit tests.

## Usage

```text
fake-appimage [OPTIONS] <BINARY>
fake-appimage --inspect <APPIMAGE>
```

`<BINARY>` is the static ELF64 executable to convert. With `--inspect` it is
the AppImage to inspect instead.

### Output naming

- `-o, --output <DIR>` / `OUTPATH` selects the **output directory** (default
  `.`, created if missing).
- `-n, --name <FILENAME>` / `OUTNAME` pins the output filename verbatim inside
  that directory. It must be a single plain file name (no `/`, `\`, `.`, or
  `..`), so it cannot escape the output directory.
- Output directories are created if missing; path-like `--name` values are
  rejected before anything is written.
- Without `--name`/`OUTNAME`, the filename follows pkgforge appimagetool's
  format:

  ```text
  <AppName>-<Version>-anylinux-<display_arch>.AppImage
  ```

  `AppName` is the sanitized application identity (`X-AppImage-Name`),
  `Version` is the resolved version (`UNKNOWN` when none is available), and
  `display_arch` is `ARCH` if set, otherwise `APPIMAGE_ARCH`, otherwise the
  architecture detected from the ELF header. Spaces and other unsafe filename
  characters in `AppName` and `Version` become `_`.
- `--appimage-arch` / `APPIMAGE_ARCH` sets the metadata architecture written to
  `X-AppImage-Arch=` and defaults to the ELF-detected architecture.
- `--arch` / `ARCH` is a display alias used only in automatic filenames and
  `GITHUB_REPOSITORY`-derived update information. It falls back to
  `--appimage-arch`.

Output is written atomically at mode `0755`. Existing output is preserved
unless `--force` is passed; writing over the input file is always refused.

### Quick start

```sh
# Creates ./mytool-UNKNOWN-anylinux-x86_64.AppImage (on an x86_64 host).
# An icon is required; use ICON=DUMMY if you want an empty .DirIcon.
fake-appimage ./mytool --icon ./mytool.png

# pkgforge-style environment variables
VERSION=1.2.3 ARCH=amd64 OUTPATH=dist ICON=./mytool.png fake-appimage ./mytool
# -> dist/mytool-1.2.3-anylinux-amd64.AppImage

# Pin the filename and set app metadata
fake-appimage ./mytool -o dist -n MyTool.AppImage \
  --app-name 'My Tool' --app-version 1.2.3 --icon ./mytool.svg

# Empty .DirIcon placeholder
ICON=DUMMY fake-appimage ./mytool -o dist

# Embed an existing desktop entry (augmented with X-AppImage-* keys)
fake-appimage ./mytool -o dist -n MyTool.AppImage \
  --desktop com.example.MyTool.desktop --icon ./mytool.svg

# Fill .upd_info
fake-appimage ./mytool -o dist --icon ./mytool.svg \
  --update-info 'gh-releases-zsync|example|mytool|latest|mytool-*.AppImage.zsync'

# Inspect the result
fake-appimage --inspect dist/MyTool.AppImage
```

### Options

| Option | Env var | Description |
| --- | --- | --- |
| `-o, --output <DIR>` | `OUTPATH` | Output directory (default `.`), created if missing. |
| `-n, --name <FILENAME>` | `OUTNAME` | Output filename override (single file name, no path separators). Without it, the `<AppName>-<Version>-anylinux-<display_arch>.AppImage` name is generated. |
| `--app-name <NAME>` | `APPNAME` | Raw application display name. Overrides desktop `Name=` and the `X-AppImage-Name` identity. Default: existing desktop `Name=`, else input file name. |
| `--app-version <VERSION>` | `VERSION` | App version. An epoch prefix up to the first `:` is stripped (`1:2.3` -> `2.3`). When unset, `~/version` is tried; then an existing `X-AppImage-Version` from `--desktop`; then `UNKNOWN`. |
| `--appimage-arch <ARCH>` | `APPIMAGE_ARCH` | Metadata architecture for `X-AppImage-Arch=`. Default: detected from the ELF header. Rust spellings `powerpc64`/`powerpc64le` are normalized to `ppc64`/`ppc64le`. |
| `--arch <ARCH>` | `ARCH` | Display architecture used in automatic filenames and derived update info. Falls back to `--appimage-arch`. |
| `-u, --update-info <STRING>` | `UPINFO` | Single-line update information (max 1024 bytes) stored NUL-padded in `.upd_info`. When set, a companion `<output>.zsync` file is also generated. When unset, `GITHUB_REPOSITORY` derives `gh-releases-zsync\|owner\|repo\|latest\|*<display_arch>.AppImage.zsync`. |
| `--id <ID>` | — | Desktop file ID/basename (a trailing `.desktop` is stripped and unsafe characters are sanitized). Default: input file name. Cannot be combined with `--desktop`. |
| `--desktop <FILE>` | `DESKTOP` | Embed an existing UTF-8 `.desktop` file instead of generating one. Its basename is kept; missing `Type`/`Name`/`Exec`/`Icon` keys are filled in. |
| `--icon <PATH\|URL>` | `ICON` | Required. Icon file path or HTTP(S) URL embedded byte-for-byte as `.DirIcon` (PNG or SVG recommended). `DUMMY` writes an empty `.DirIcon` instead of an image. |
| `--exec <COMMAND>` | — | `Exec=` value. Overrides generated or existing entries. |
| `--comment <TEXT>` | — | `Comment=` value. |
| `--categories <LIST>` | — | `Categories=` value; a trailing `;` is added when missing. |
| `--terminal` | — | Set `Terminal=true` (generated entries default to `false`). |
| `--no-apprun` | — | Omit the informational `AppRun` stub from the sidecar. |
| `-f, --force` | — | Overwrite an existing output file. |
| `--inspect` | — | Inspect the given AppImage instead of building. Exit status is 0 only for a complete-looking fake AppImage. Build options and environment variables are ignored in inspect mode. |
| `-v, --verbose` | — | Increase detail; repeatable (`-v`, `-vv`). Conflicts with `--quiet`. |
| `-q, --quiet` | — | Suppress informational output; repeatable (`-q`, `-qq`). |
| `--license` | — | Print license and component notices, then exit. Needs no input file. |
| `-h, --help`, `-V, --version` | — | Help and tool version. |

## pkgforge appimagetool compatibility

The equivalents below follow pkgforge-dev/appimagetool's names, defaults, and
behavior where they make sense for a single static executable instead of an
AppDir.

### Supported flags and environment variables

| appimagetool | fake-appimage equivalent | Notes |
| --- | --- | --- |
| positional `[APPDIR]` (`APPDIR` env) | positional `<BINARY>` | The input is one static executable, not an AppDir; there is no `APPDIR` env equivalent. |
| `-o, --output` / `OUTPATH` (default `.`) | same | Output directory; created if missing. |
| `-n, --name` / `OUTNAME` | same | Output filename override. |
| `APPNAME` env | `--app-name` / `APPNAME` | Display name override. |
| `VERSION` env, `~/version` fallback, epoch stripping | `--app-version` / `VERSION` | Also used in automatic filenames and `X-AppImage-Version`. Flag wins over env, which wins over `~/version`, then existing desktop value, then `UNKNOWN`. Empty env values are treated as unset; an empty `HOME`/`USERPROFILE` never resolves `~/version` to `./version`. |
| `--appimage-arch` / `APPIMAGE_ARCH` | same | Controls `X-AppImage-Arch`; defaults to the ELF-detected arch rather than the host arch. |
| `--arch` / `ARCH` | same | Display alias for filenames and derived update info. |
| `-u, --update-info` / `UPINFO` | same | Stored in `.upd_info`; also generates `<output>.zsync` next to the AppImage. |
| `GITHUB_REPOSITORY` env | same | Derives `gh-releases-zsync\|owner\|repo\|latest\|*<display_arch>.AppImage.zsync` when no update info is supplied (and triggers `.zsync` generation). Must be exactly `owner/repo`; malformed values are rejected instead of stored verbatim. |
| `ICON` env | `--icon` / `ICON` | Required. File path or HTTP(S) URL embedded as `.DirIcon`; `ICON=DUMMY` writes an empty `.DirIcon`. |
| `-v, --verbose` / `-q, --quiet` | same | Counted verbosity; `-v` and `-q` conflict. |
| `--license` | same | Prints license/component notices and exits. |

### appimagetool options that are not applicable

These exist upstream for release tagging and the DwarFS/uruntime build pipeline
and have no equivalent here:

- `--devel-release` / `DEVEL_RELEASE` — nightly/devel release tagging is not
  supported. `DEVEL_RELEASE` is ignored and the `--devel-release` flag is not
  accepted.
- `ADD_PERMA_ENV_VARS` and the `.envs` runtime section — embedded environment
  variables are not supported (upstream has no `--env` flag either; this tool
  rejects one).
- `RUNTIME`, `URUNTIME_LINK`, `--runtime`, `--runtime-url`, `--keep-mount`,
  `URUNTIME_PRELOAD` — no uruntime is embedded or downloaded.
- `DWARFS_COMP`, `DWARFSPROF`, `DWARFS_CMD`, `DWARFS_LINK`, `--dwarfs-comp`,
  `--dwarfs-profile`, `--mkdwarfs`, `--dwarfs-url` — no DwarFS payload.
- `--optimize-launch`, `OPTIMIZE_LAUNCH`, `--profile-timeout`,
  `OPTIMIZE_LAUNCH_TIMEOUT` — no profiling/FUSE launch pass.
- `--tmpdir` / `TMPDIR` — the tool only writes an atomic temporary file next
  to the output; it needs no cache or workspace directory.
- `SQUASHFS_METADATA_SIDECAR` — the SquashFS sidecar is always the payload.
- `SKIP_INTEGRITY_CHECKS` — no helper binaries are downloaded.

## `.desktop` metadata

For example, with `--app-name 'My Tool' --id com.example.MyTool --app-version 1.2.3 --comment 'Optional comment' --categories Utility`:

```ini
[Desktop Entry]
Type=Application
Name=My Tool
Comment=Optional comment
Exec=mytool
Icon=com.example.MyTool
Terminal=false
Categories=Utility;
X-AppImage-Name=My_Tool
X-AppImage-Version=1.2.3
X-AppImage-Arch=x86_64
```

- `Name=` is the raw human-readable name. `X-AppImage-Name=` and automatic
  filenames use the sanitized identity (`My_Tool`), matching pkgforge
  appimagetool's `sanitize_filename` behavior.
- The desktop basename is `<id>.desktop`.
- `Icon=` defaults to the sanitized ID. Integration tools use that name when
  deploying the icon extracted from `.DirIcon`; it is not a path.
- `Exec=` defaults to the input file name, quoted and `%`-escaped according to
  the freedesktop `Exec` rules. Integration tools normally rewrite `Exec` to
  the installed AppImage path anyway.
- `X-AppImage-Arch` is the `--appimage-arch`/`APPIMAGE_ARCH` value, or derived
  from the ELF machine (for example `x86_64`, `aarch64`, `riscv64`, `ppc64le`,
  `s390x`, `loongarch64`).

With `--desktop`, the file is carefully augmented rather than replaced:

- `[Desktop Entry]` must exist and every non-empty `Type` entry must be exactly
  `Application`; duplicate `Type` entries are normalized to one
  `Type=Application`.
- `Name`, `Exec`, `Comment`, and `Categories` values provided via options must
  not contain control characters. Existing desktop file lines are otherwise
  preserved as written.
- Existing `Name=`, `Exec=`, `Icon=`, comments, and other groups/actions are
  preserved unless overridden.
- Missing `Type=Application`, `Name`, `Exec`, or `Icon` are added; a missing
  `Icon` defaults to the sanitized desktop basename.
- Any existing `X-AppImage-Name`, `X-AppImage-Version`, and `X-AppImage-Arch`
  entries in `[Desktop Entry]` are removed and re-added exactly once.
- `--app-name` / `APPNAME` replaces the main group's `Name=`. The sanitized
  identity is computed from the final raw `Name=`.
- `X-AppImage-Version` falls back to the file's existing value when no version
  override exists.
- Explicit empty option values for env-backed fields are treated as unset and
  fall back normally; `--id ""` and empty `--exec`/`--comment`/`--categories`
  values are rejected.

## Runtime metadata sections

| Section | Size | Contents |
| --- | --- | --- |
| `.digest_md5` | 16 B | MD5 over the finished file with `.digest_md5`, `.sha256_sig`, and `.sig_key` zeroed. Written after the SquashFS is appended. |
| `.upd_info` | 1024 B | Update information (for example `zsync|...` or `gh-releases-zsync|...`), NUL-padded. Empty/all-zero if not supplied. |
| `.sha256_sig` | 1024 B | All zero; this tool does not sign AppImages. |
| `.sig_key` | 8192 B | All zero; placed immediately after `.sha256_sig`, as older validators expect them contiguous. |

Sections are `SHT_PROGBITS`, non-allocated, address 0, alignment 1, and live
outside every `PT_LOAD` segment. If the input already has non-allocated
sections with these names, their headers are reused and repointed at the new
appended data; allocated sections with these names are rejected.

The ELF bytes at offset 8 become `41 49 02` (`AI\x02`) and the remaining
`EI_PAD` bytes (11..15) are zeroed. The Linux ELF loader ignores
`EI_ABIVERSION`/`EI_PAD`, so the binary still runs normally.

There is no `.envs` section; embedded environment variables are intentionally
not supported.

## Zsync updates

When update information is set (via `--update-info`, `UPINFO`, or
`GITHUB_REPOSITORY`), `fake-appimage` also writes a companion zsync control
file next to the output:

```text
dist/MyTool.AppImage
dist/MyTool.AppImage.zsync
```

The control file is generated with `zsync-rs` (the same crate pkgforge
appimagetool uses), with both `Filename:` and `URL:` set to the output
filename. It is generated before either file is published, and existing
`.zsync` files are replaced when a build with update information succeeds.
Builds without update information do not create or remove a `.zsync` file.

External updaters such as `appimageupdatetool` and AppImageUpdate can update a
fake AppImage using this file. They only need the ELF magic/update-info
sections, a valid `.zsync`, and an HTTP server that serves both files with
range requests; no AppDir filesystem, FUSE mount, or runtime inside the
AppImage is involved.

Verified workflow with `appimageupdatetool`:

```sh
# Publish MyTool.AppImage and MyTool.AppImage.zsync on an HTTP server, with
# .upd_info pointing at the .zsync URL (for example zsync|http://host/MyTool.AppImage.zsync).

appimageupdatetool --check-for-update /path/to/MyTool.AppImage
appimageupdatetool --overwrite /path/to/MyTool.AppImage
```

The updater fetches the control file, reuses matching blocks from the local
file, downloads missing blocks with HTTP range requests, verifies SHA-1, and
replaces the file. In development testing this updated a fake AppImage with a
different ELF layout while preserving executable permissions and left the new
file byte-identical to the served target.

Limitations: the fake AppImage does not update itself from inside, does not
implement AppImageUpdate's runtime flags, and `.sha256_sig`/`.sig_key` remain
empty (unsigned). Host the AppImage under the `URL`/`Filename` recorded in the
`.zsync` (or a GitHub Releases asset matching the `gh-releases-zsync` pattern)
and make sure `.zsync` and AppImage remain paired for the same build.

## Dummy SquashFS sidecar

- Root directory, regular files only, sorted by name.
- `.DirIcon` and `<id>.desktop` are mode `0644`; `AppRun` is mode `0755`.
- Owner root:root, timestamps zero, deterministic output.
- Zstd-compressed data and metadata blocks (level 22, 128 KiB block size,
  SquashFS 4.0, compression ID 6), with no compression-options header — the
  same compressor settings pkgforge appimagetool uses through backhand.
  Incompressible blocks are stored raw with the per-block uncompressed bit.
  No fragments and no xattrs.
- Padded with zeros to 4096 bytes; `bytes_used` is the logical size.
- `AppRun` is a stub that exists so AppDir-oriented tools see a conventional
  layout; it is never called when the fake AppImage is executed normally. If
  `APPIMAGE` is set to an executable path (for example by a sandbox), it runs
  `exec "$APPIMAGE" "$@"`. Otherwise it prints
  `fake-appimage: This is not the real AppImage payload, this is a fake AppImage metadata sidecar, please run this AppImage directly or set APPIMAGE to its path.`
  to stderr and exits 1.

## Inspect mode

```sh
fake-appimage --inspect dist/MyTool.AppImage
```

prints the ELF architecture, magic bytes, payload offset, runtime sections,
embedded MD5, update info, SquashFS entry list, and desktop metadata. Exit
status is 0 only when the file has:

1. parseable ELF64 headers,
2. `AI\x02` at offset 8,
3. the four standard runtime sections (`.digest_md5`, `.upd_info`,
   `.sha256_sig`, `.sig_key`) present as non-allocated `PROGBITS` sections with
   their expected sizes (16, 1024, 1024, and 8192 bytes),
4. a readable SquashFS at the ELF boundary with a root `.DirIcon` and a root
   `.desktop` file (the desktop entry must be readable UTF-8, up to 8 MiB).

Build options and environment variables are ignored when `--inspect` is used;
`-q` suppresses the report and `-v` is accepted for symmetry.

The built-in SquashFS reader lists root directory names without loading file
contents and reads only the `.desktop` file (bounded to 8 MiB) during
inspection, so a large `.DirIcon` does not make the image unreadable. It
understands uncompressed, gzip-compressed, and zstd-compressed metadata/data
blocks and sparse data blocks for regular files stored directly in the root
directory. It does not implement fragment storage or xz, so `--inspect` may
report a read error for unrelated real-world AppImages that use those features.

The library helper `read_root_files()` eagerly reads every root file and caps
each file at 512 MiB for safety. The built-in SquashFS writer emits basic
directory inodes, so its public API is limited to root directory metadata up to
65532 bytes; the CLI builder only places `.DirIcon`, the desktop entry, and the
small `AppRun` stub there and is unaffected.

## Verifying with system tools

Let `P` be the payload offset printed by `fake-appimage --inspect`:

```sh
# List or extract the dummy filesystem
unsquashfs -ll -o "$P" dist/MyTool.AppImage
unsquashfs -o "$P" -d extracted dist/MyTool.AppImage

# Mount it with squashfuse
mkdir -p /tmp/mnt
squashfuse -o offset="$P" dist/MyTool.AppImage /tmp/mnt
ls -la /tmp/mnt
fusermount3 -u /tmp/mnt

# Validate the embedded desktop file
desktop-file-validate extracted/mytool.desktop

# ELF tools still parse the file
readelf -SW dist/MyTool.AppImage
readelf -x .upd_info dist/MyTool.AppImage

# The wrapped program still runs
dist/MyTool.AppImage --version
```

Integration points exercised during development:

- [`sat`](https://github.com/pkgforge-dev/sat) (AppImage thumbnailer) mounted
  the sidecar at the reported offset and rendered a thumbnail from `.DirIcon`.
- `appimageupdatetool --describe` recognized the file as AppImage Type 2 and
  displayed the embedded update information.
- `squashfuse`, `unsquashfs`, and `desktop-file-validate` accepted the sidecar
  and desktop entry.

## Limitations and caveats

- **Not a real AppImage runtime.** There is no payload application directory,
  no FUSE runtime inside the file, no `AppRun` execution, no portable
  `$HOME`/`$XDG_*` handling, no in-process self-update, and no signature
  verification. External tools can still update the file via the generated
  `.zsync` (see [Zsync updates](#zsync-updates)).
- `--appimage-extract`, `--appimage-mount`, `--appimage-offset`,
  `--appimage-updateinformation`, and related switches are passed straight to
  the wrapped static binary. If it does not understand them, they behave as
  normal arguments (or errors from the program).
- Extracting or mounting the file only reveals `.DirIcon`, the desktop entry,
  and the `AppRun` stub. There is no application filesystem.
- `.sha256_sig` and `.sig_key` are zero-filled. No signing is performed.
  `.upd_info` is stored so update tools can read it, but a fake AppImage does
  not implement AppImageUpdate's runtime protocol itself.
- There is no `.envs` section and no embedded or external dotenv support.
- The input must be a plain static **64-bit** executable. ELF32, dynamically
  linked binaries, shared libraries, relocatable objects, non-ELF files, inputs
  that already carry AppImage magic, and self-extracting wrappers/overlays with
  non-zero data past the ELF boundary are rejected.
- `--icon`/`ICON` is required. A file path or HTTP(S) URL is embedded
  byte-for-byte; choose a valid PNG or SVG so integration tools can decode it
  (no image validation is performed). `ICON=DUMMY` writes a zero-byte
  `.DirIcon` rather than an image.
- The automatic `anylinux` filename token is kept for pkgforge
  appimagetool-style naming compatibility. Use `-n`/`--name`/`OUTNAME` to pick
  any other filename.

## Project layout

```text
src/
├── main.rs       binary entry point
├── lib.rs        library root
├── cli.rs        clap CLI, env-var resolution, summaries, notices
├── builder.rs    build pipeline, naming, atomic output, inspection
├── elf.rs        ELF64 parser, static checks, section appender
├── squashfs.rs   SquashFS 4.0 writer and small inspection reader
├── desktop.rs    desktop entry generation and editing
└── error.rs      error type
tests/
└── integration.rs
```

## License

MIT. See [LICENSE](LICENSE).
