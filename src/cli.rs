//! Command-line interface for fake-appimage.
//!
//! Flag and environment-variable names follow pkgforge-dev/appimagetool where
//! an equivalent applies: OUTPATH/OUTNAME, APPNAME, VERSION, APPIMAGE_ARCH,
//! ARCH, UPINFO, DESKTOP, ICON and GITHUB_REPOSITORY.

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{ArgAction, Parser};

use crate::builder::{self, BuildOptions, BuildResult, InspectReport};
use crate::error::{Error, Result};

const LONG_ABOUT: &str = "\
Turn a statically linked 64-bit ELF executable into a metadata-only Type 2
AppImage.

The output is still the original static executable and runs directly. The tool
sets the AppImage magic bytes (AI\\x02 at offset 8), appends the standard
AppImage runtime metadata sections, and adds a small SquashFS 4.0 sidecar that
holds .DirIcon, one .desktop entry, and an informational AppRun stub so desktop
integration tools and thumbnailers can recognize and integrate the file.

This is NOT a real AppImage runtime: there is no AppDir payload, no FUSE mount,
and AppImage runtime options such as --appimage-extract are handled by the
wrapped binary, not by fake-appimage.

Where they apply, flags and environment variables mirror pkgforge-dev's
appimagetool: --output/OUTPATH, --name/OUTNAME, --app-name/APPNAME,
--appimage-arch/APPIMAGE_ARCH, --arch/ARCH, --app-version/VERSION,
--update-info/UPINFO, --desktop/DESKTOP and GITHUB_REPOSITORY, plus
-v/--verbose and -q/--quiet.
An icon is required: pass --icon/ICON with an icon file path or URL, or set
ICON=DUMMY for an empty .DirIcon.
When update information is set, a companion <output>.zsync control file is
written next to the AppImage. Embedded .envs sections are not supported.";

const AFTER_HELP: &str = "\
Environment variables (pkgforge appimagetool equivalents):
  OUTPATH             Output directory (same as --output)
  OUTNAME             Output filename (same as --name)
  APPNAME             Application display name (same as --app-name)
  VERSION             App version; an epoch prefix like 1:2.3 is stripped.
                      Falls back to ~/version when unset.
  APPIMAGE_ARCH       Metadata architecture (same as --appimage-arch)
  ARCH                Display architecture used in automatic filenames
  UPINFO              Update information (same as --update-info)
  DESKTOP             Existing .desktop file to embed (same as --desktop)
  GITHUB_REPOSITORY   Auto-derives gh-releases-zsync update info when UPINFO
                      and --update-info are unset
  ICON                Icon file path or URL (same as --icon); set to DUMMY
                      for an empty .DirIcon

Examples:
  fake-appimage ./mytool
  fake-appimage ./mytool -o dist -n MyTool.AppImage --app-name 'My Tool' --icon icon.png
  fake-appimage ./mytool -o dist --app-version 1.2.3 --arch amd64
  VERSION=1.2.3 ARCH=amd64 fake-appimage ./mytool -o dist
  fake-appimage ./mytool --desktop mytool.desktop --update-info 'zsync|https://example/mytool.zsync'
  OUTPATH=dist OUTNAME=MyTool.AppImage fake-appimage ./mytool
  fake-appimage --inspect dist/MyTool.AppImage

Without --name/OUTNAME, the output filename follows pkgforge appimagetool's
format: <AppName>-<Version>-anylinux-<display_arch>.AppImage (spaces and other
unsafe filename characters become underscores; Version is UNKNOWN when no
version is available). With update information set, <output>.zsync is written
beside the AppImage for use by appimageupdatetool/AppImageUpdate.

Exit status for --inspect is 0 only when the file looks like a complete fake
AppImage (magic, runtime sections, readable SquashFS with a desktop entry and
.DirIcon); 1 otherwise. -q suppresses informational output (repeatable), -v
adds detail (repeatable).";

#[derive(Debug, Parser)]
#[command(
    name = "fake-appimage",
    version,
    about = "Turn a static 64-bit executable into a metadata-only Type 2 AppImage",
    long_about = LONG_ABOUT,
    after_help = AFTER_HELP
)]
struct Cli {
    /// Static 64-bit ELF executable to convert, or the AppImage to inspect with --inspect
    #[arg(value_name = "BINARY", required_unless_present = "license")]
    file: Option<PathBuf>,

    /// Output directory (created if missing)
    #[arg(short, long, env = "OUTPATH", value_name = "DIR", default_value = ".")]
    output: PathBuf,

    /// Output filename (default: <AppName>-<Version>-anylinux-<display arch>.AppImage)
    #[arg(short = 'n', long = "name", env = "OUTNAME", value_name = "FILENAME")]
    output_name: Option<String>,

    /// Application display name (overrides desktop Name and X-AppImage-Name identity)
    #[arg(long = "app-name", env = "APPNAME", value_name = "NAME")]
    app_name: Option<String>,

    /// Desktop file ID / basename, without or with .desktop (default: input file name)
    #[arg(long, value_name = "ID")]
    id: Option<String>,

    /// Embed an existing .desktop file instead of generating one
    #[arg(long, env = "DESKTOP", value_name = "FILE")]
    desktop: Option<String>,

    /// Icon file path, URL, or DUMMY for an empty .DirIcon (required)
    #[arg(long, env = "ICON", value_name = "PATH_OR_URL")]
    icon: Option<String>,

    /// Exec= value (overrides a generated or existing desktop entry)
    #[arg(long = "exec", value_name = "COMMAND")]
    exec_value: Option<String>,

    /// Comment= value for the desktop entry
    #[arg(long, value_name = "TEXT")]
    comment: Option<String>,

    /// Categories= value for the desktop entry (a trailing ';' is added if missing)
    #[arg(long, value_name = "LIST")]
    categories: Option<String>,

    /// Set Terminal=true in the desktop entry
    #[arg(long)]
    terminal: bool,

    /// App version stored as X-AppImage-Version and used in filenames
    /// (falls back to ~/version when VERSION is unset)
    #[arg(long = "app-version", env = "VERSION", value_name = "VERSION")]
    app_version: Option<String>,

    /// Update information stored in the 1024-byte .upd_info section; also
    /// generates a companion <output>.zsync file next to the AppImage
    #[arg(
        short = 'u',
        long = "update-info",
        env = "UPINFO",
        value_name = "STRING"
    )]
    update_info: Option<String>,

    /// Omit the informational AppRun stub from the SquashFS sidecar
    #[arg(long)]
    no_apprun: bool,

    /// Metadata architecture written to X-AppImage-Arch (default: detected ELF arch)
    #[arg(long = "appimage-arch", env = "APPIMAGE_ARCH", value_name = "ARCH")]
    appimage_arch: Option<String>,

    /// Display architecture used in automatic output filenames / derived update info
    #[arg(long = "arch", env = "ARCH", value_name = "ARCH")]
    arch: Option<String>,

    /// Overwrite the output if it already exists
    #[arg(short, long)]
    force: bool,

    /// Inspect an existing AppImage instead of building one
    #[arg(long)]
    inspect: bool,

    /// Print license and third-party notices for this build, then exit
    #[arg(long)]
    license: bool,

    /// Increase verbosity (-v, -vv)
    #[arg(short = 'v', long, action = ArgAction::Count)]
    verbose: u8,

    /// Suppress informational output (-q, -qq)
    #[arg(short = 'q', long, action = ArgAction::Count, conflicts_with = "verbose")]
    quiet: u8,
}

pub fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("fake-appimage: error: {err}");
            ExitCode::from(1)
        }
    }
}

fn filter_nonempty(value: Option<String>) -> Option<String> {
    value.filter(|v| !v.trim().is_empty())
}

/// Fallback used by pkgforge appimagetool when `VERSION` is not set.
fn version_from_home() -> Option<String> {
    let home = env::var("HOME")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| {
            env::var("USERPROFILE")
                .ok()
                .filter(|v| !v.trim().is_empty())
        })?;
    let raw = fs::read_to_string(PathBuf::from(home).join("version")).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn run(cli: Cli) -> Result<ExitCode> {
    if cli.license {
        print!("{}", license_notices());
        return Ok(ExitCode::SUCCESS);
    }

    // Upstream uses verbosity = verbose - quiet (clap makes them conflict).
    let verbosity = (cli.verbose as i16 - cli.quiet as i16).clamp(-2, 1);
    let show_info = verbosity >= 0;
    let debug = verbosity >= 1;

    let Some(file) = cli.file else {
        return Err(Error::Config("missing input file".into()));
    };
    if cli.id.as_deref().is_some_and(|id| id.trim().is_empty()) {
        return Err(Error::Config("--id must not be empty".into()));
    }

    if cli.inspect {
        let report = builder::inspect(&file)?;
        if show_info {
            print_inspect(&report);
        }
        return Ok(if report.valid {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(1)
        });
    }

    let app_version = filter_nonempty(cli.app_version).or_else(version_from_home);
    let github_repository = filter_nonempty(env::var("GITHUB_REPOSITORY").ok());

    let mut opts = BuildOptions::new(file.clone());
    opts.output = Some(cli.output);
    opts.output_name = filter_nonempty(cli.output_name);
    opts.app_name = filter_nonempty(cli.app_name);
    opts.id = cli.id;
    opts.desktop = filter_nonempty(cli.desktop).map(PathBuf::from);
    opts.icon = filter_nonempty(cli.icon);
    opts.exec = cli.exec_value;
    opts.comment = cli.comment;
    opts.categories = cli.categories;
    opts.terminal = cli.terminal;
    opts.app_version = app_version;
    opts.update_info = filter_nonempty(cli.update_info);
    opts.github_repository = github_repository;
    opts.appimage_arch = filter_nonempty(cli.appimage_arch);
    opts.arch = filter_nonempty(cli.arch);
    opts.include_apprun = !cli.no_apprun;
    opts.force = cli.force;

    if debug {
        eprintln!(
            "[DEBUG] input={} output_dir={} output_name={:?} appimage_arch={:?} arch={:?} version={:?} update_info={:?} github_repository={:?}",
            file.display(),
            opts.output.as_deref().unwrap_or_else(|| std::path::Path::new(".")).display(),
            opts.output_name,
            opts.appimage_arch,
            opts.arch,
            opts.app_version,
            opts.update_info,
            opts.github_repository,
        );
    }

    let result = builder::build(&opts)?;
    if show_info {
        print_build(&result, debug);
    }
    Ok(ExitCode::SUCCESS)
}

fn license_notices() -> String {
    format!(
        "fake-appimage {}\nEffective license of this binary: MIT\n\n\
         Components linked into this binary:\n\
         \x20 clap (MIT OR Apache-2.0)\n\
         \x20 flate2 (MIT OR Apache-2.0), including miniz_oxide and crc32fast\n\
         \x20 md-5 (MIT OR Apache-2.0), including digest and generic-array\n\
         \x20 ureq (MIT OR Apache-2.0), including rustls (Apache-2.0 OR ISC OR MIT), ring (Apache-2.0 AND ISC), and webpki-roots (CDLA-Permissive-2.0)\n\
         \x20 zsync-rs (MIT)\n\
         \x20 zstd (BSD-3-Clause), including zstd-safe and libzstd (BSD-3-Clause / BSD-2-Clause)\n\
         \x20 transitive dependencies as listed in Cargo.lock\n\n\
         === fake-appimage ===\n\n{}",
        env!("CARGO_PKG_VERSION"),
        include_str!("../LICENSE")
    )
}

fn print_build(result: &BuildResult, verbose: bool) {
    println!("Built {}", result.output.display());
    println!("  size:        {} bytes", result.size);
    println!(
        "  arch:        {} (display: {})",
        result.arch, result.display_arch
    );
    println!(
        "  app name:    {} (desktop Name: {})",
        result.appimage_name, result.app_name
    );
    println!("  desktop:     {}", result.desktop_file);
    println!("  version:     {}", result.app_version);
    println!(
        "  SquashFS:    {} bytes used, payload offset {} ({} bytes on disk)",
        result.squashfs_bytes_used, result.payload_offset, result.payload_size
    );
    println!("  root files:  {}", result.root_files.join(", "));
    println!("  digest md5:  {}", result.digest_md5_hex);
    if let Some(update_info) = &result.update_info {
        println!("  update info: {update_info}");
    }
    if let Some(zsync) = &result.zsync {
        println!("  zsync:       {}", zsync.display());
    }
    println!(
        "  sections:    {}",
        result
            .sections
            .iter()
            .map(|s| format!("{}={}", s.name, s.size))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("  note:        executes as the original static binary; SquashFS is metadata-only");
    if verbose {
        println!("  section details:");
        for sec in &result.sections {
            println!(
                "    {:<15} size={} offset={}",
                sec.name, sec.size, sec.offset
            );
        }
        println!(
            "  payload:     offset={} size={}",
            result.payload_offset, result.payload_size
        );
        println!("  digest raw:  {}", builder::hex_encode(&result.digest_md5));
    }
}

fn print_inspect(report: &InspectReport) {
    println!("File:             {}", report.path.display());
    println!("Size:             {} bytes", report.size);
    println!(
        "Fake AppImage:    {}",
        if report.valid { "yes" } else { "no" }
    );
    println!(
        "ELF:              ELF{} {}, {}",
        report.bits, report.endianness, report.arch
    );
    println!(
        "AppImage magic:   {} (bytes 8..11: {})",
        if report.appimage_magic {
            "yes (AI\\x02, type 2)"
        } else {
            "no"
        },
        report.magic_hex
    );
    println!(
        "Payload offset:   {} ({} bytes from there to EOF)",
        report.payload_offset, report.payload_size
    );

    match &report.squashfs {
        Some(sq) => {
            let state = if sq.read_error.is_none() {
                "valid"
            } else {
                "superblock readable, root directory unreadable"
            };
            println!(
                "SquashFS:         {state}: SquashFS 4.0, {} inodes, {} compression, {} bytes used ({} bytes on disk)",
                sq.inodes,
                sq.compression_name(),
                sq.bytes_used,
                sq.on_disk_size
            );
            let files: Vec<String> = sq.files.iter().map(|name| escape_printable(name)).collect();
            println!("  root files:     {}", files.join(", "));
            if let Some(desktop) = &sq.desktop_file {
                println!("  desktop file:   {}", escape_printable(desktop));
            }
            if let Some(name) = &sq.desktop_name {
                println!("  Name:           {}", escape_printable(name));
            }
            if let Some(icon) = &sq.desktop_icon {
                println!("  Icon:           {}", escape_printable(icon));
            }
            if let Some(name) = &sq.appimage_name {
                println!("  X-AppImage-Name:    {}", escape_printable(name));
            }
            if let Some(version) = &sq.appimage_version {
                println!("  X-AppImage-Version: {}", escape_printable(version));
            }
            if let Some(arch) = &sq.appimage_arch {
                println!("  X-AppImage-Arch:    {}", escape_printable(arch));
            }
            if let Some(err) = &sq.read_error {
                println!("  read error:     {}", escape_printable(err));
            }
        }
        None => println!("SquashFS:         not found or unreadable at payload offset"),
    }

    println!("Runtime sections:");
    for sec in &report.runtime_sections {
        if sec.present {
            println!(
                "  {:<15} {} bytes at offset {}",
                sec.name, sec.size, sec.offset
            );
        } else {
            println!("  {:<15} missing", sec.name);
        }
    }
    if let Some(digest) = &report.digest_md5_hex {
        println!("Embedded MD5:     {digest}");
    }
    if let Some(info) = &report.update_info {
        println!("Update info:      {}", escape_printable(info));
    }
    for warning in &report.warnings {
        println!("Warning:          {}", escape_printable(warning));
    }
}

fn escape_printable(value: &str) -> String {
    value.chars().flat_map(|c| c.escape_default()).collect()
}
