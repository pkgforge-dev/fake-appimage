//! Build and inspect fake AppImages.
//!
//! A fake AppImage is a regular statically linked 64-bit ELF executable that
//! was given AppImage Type 2 magic bytes, the standard AppImage runtime metadata
//! sections, and a small SquashFS 4.0 metadata sidecar containing `.DirIcon`,
//! a `.desktop` entry, and (optionally) an informational `AppRun` stub.
//! Executing the file still runs the original static binary directly.

use std::collections::HashMap;
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{Cursor, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use md5::{Digest, Md5};
use zsync_rs::ControlFile;

use crate::desktop::{
    self, quote_exec_arg, DesktopRequest, APPIMAGE_ARCH_KEY, APPIMAGE_NAME_KEY,
    APPIMAGE_VERSION_KEY,
};
use crate::elf::{self, ElfFile};
use crate::error::{Error, Result};
use crate::squashfs::{self, build_squashfs, parse_superblock, SquashfsFile, SquashfsReader};

/// `AppRun` stub placed in the metadata SquashFS.
///
/// It exists so the dummy filesystem looks like a conventional AppDir to
/// tools that expect an `AppRun`. When a sandbox runs the stub with `APPIMAGE`
/// pointing at an executable path, it executes that binary directly. Otherwise
/// it prints a warning similar to pkgforge appimagetool's stub and fails.
pub const APPRUN_STUB: &[u8] = b"#!/bin/sh\n\
# fake-appimage metadata sidecar: there is no AppDir payload in this image.\n\
# The executable is the static ELF binary itself; run this file directly.\n\
if [ -x \"$APPIMAGE\" ]; then\n\
    exec \"$APPIMAGE\" \"$@\"\n\
fi\n\
echo \"fake-appimage: This is not the real AppImage payload, this is a fake AppImage metadata sidecar, please run this AppImage directly or set APPIMAGE to its path.\" >&2\n\
exit 1\n";

pub const DIGEST_MD5_SECTION: &str = ".digest_md5";
pub const UPD_INFO_SECTION: &str = ".upd_info";
pub const SHA256_SIG_SECTION: &str = ".sha256_sig";
pub const SIG_KEY_SECTION: &str = ".sig_key";

pub const DIGEST_MD5_SIZE: usize = 16;
pub const UPD_INFO_SIZE: usize = 1024;
pub const SHA256_SIG_SIZE: usize = 1024;
pub const SIG_KEY_SIZE: usize = 8192;

/// Standard Type 2 runtime metadata sections added to every fake AppImage.
pub const RUNTIME_SECTIONS: [(&str, usize); 4] = [
    (DIGEST_MD5_SECTION, DIGEST_MD5_SIZE),
    (UPD_INFO_SECTION, UPD_INFO_SIZE),
    (SHA256_SIG_SECTION, SHA256_SIG_SIZE),
    (SIG_KEY_SECTION, SIG_KEY_SIZE),
];

#[derive(Debug, Clone)]
pub struct BuildOptions {
    /// Statically linked 64-bit ELF executable to convert.
    pub binary: PathBuf,
    /// Output directory (created if missing). Defaults to the current directory.
    pub output: Option<PathBuf>,
    /// Output filename override (pkgforge `--name` / `OUTNAME`). When `None`,
    /// the filename is `<AppName>-<Version>-anylinux-<display_arch>.AppImage`.
    pub output_name: Option<String>,
    /// Raw application display name override (`--app-name` / `APPNAME`).
    pub app_name: Option<String>,
    pub id: Option<String>,
    /// Existing `.desktop` file to embed (augmented with X-AppImage metadata).
    pub desktop: Option<PathBuf>,
    /// Icon file path, HTTP(S) URL, or `DUMMY` for an empty `.DirIcon`. Required.
    pub icon: Option<String>,
    pub exec: Option<String>,
    pub comment: Option<String>,
    pub categories: Option<String>,
    pub terminal: bool,
    /// Version override (pkgforge `VERSION` semantics; an `epoch:` prefix is
    /// stripped). Falls back to an existing `X-AppImage-Version`, else UNKNOWN.
    pub app_version: Option<String>,
    /// Update information string. When `None`, `github_repository` is used to
    /// derive `gh-releases-zsync|owner|repo|latest|*<display_arch>.AppImage.zsync`.
    pub update_info: Option<String>,
    /// Value of `GITHUB_REPOSITORY`, used as an update-info fallback.
    pub github_repository: Option<String>,
    /// Metadata architecture override (`--appimage-arch` / `APPIMAGE_ARCH`).
    /// Defaults to the architecture detected from the ELF header.
    pub appimage_arch: Option<String>,
    /// Display architecture used in automatic output filenames and derived
    /// update information (`--arch` / `ARCH`). Defaults to `appimage_arch`.
    pub arch: Option<String>,
    pub include_apprun: bool,
    pub force: bool,
}

impl BuildOptions {
    pub fn new(binary: impl Into<PathBuf>) -> Self {
        Self {
            binary: binary.into(),
            output: None,
            output_name: None,
            app_name: None,
            id: None,
            desktop: None,
            icon: None,
            exec: None,
            comment: None,
            categories: None,
            terminal: false,
            app_version: None,
            update_info: None,
            github_repository: None,
            appimage_arch: None,
            arch: None,
            include_apprun: true,
            force: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SectionSummary {
    pub name: String,
    pub offset: u64,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct BuildResult {
    pub output: PathBuf,
    /// Companion `.zsync` control file, written when update information is set.
    pub zsync: Option<PathBuf>,
    pub size: u64,
    /// Architecture written to `X-AppImage-Arch=` (the metadata arch).
    pub arch: String,
    /// Display architecture used in automatic filenames / update-info URLs.
    pub display_arch: String,
    pub payload_offset: u64,
    pub payload_size: u64,
    pub squashfs_bytes_used: u64,
    pub desktop_file: String,
    /// Raw desktop `Name=` value.
    pub app_name: String,
    /// Sanitized application identity used for `X-AppImage-Name=` and
    /// automatic output filenames.
    pub appimage_name: String,
    pub app_version: String,
    pub digest_md5: [u8; 16],
    pub digest_md5_hex: String,
    pub update_info: Option<String>,
    pub sections: Vec<SectionSummary>,
    pub root_files: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct SectionReport {
    pub name: String,
    pub present: bool,
    pub offset: u64,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct SquashfsReport {
    pub bytes_used: u64,
    pub on_disk_size: u64,
    pub inodes: u32,
    pub compression: u16,
    pub files: Vec<String>,
    pub desktop_file: Option<String>,
    pub desktop_name: Option<String>,
    pub desktop_icon: Option<String>,
    pub appimage_name: Option<String>,
    pub appimage_version: Option<String>,
    pub appimage_arch: Option<String>,
    pub read_error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct InspectReport {
    pub path: PathBuf,
    pub size: u64,
    pub bits: u8,
    pub endianness: &'static str,
    pub arch: String,
    pub appimage_magic: bool,
    pub magic_hex: String,
    pub payload_offset: u64,
    pub payload_size: u64,
    pub squashfs: Option<SquashfsReport>,
    pub runtime_sections: Vec<SectionReport>,
    pub digest_md5_hex: Option<String>,
    pub update_info: Option<String>,
    pub valid: bool,
    pub warnings: Vec<String>,
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn io_path(path: &Path, source: std::io::Error) -> Error {
    Error::IoPath {
        path: path.to_path_buf(),
        source,
    }
}

fn inode_identity(metadata: &fs::Metadata) -> (u64, u64) {
    (metadata.dev(), metadata.ino())
}

fn ensure_output_path(protected: &[&Path], output: &Path, force: bool) -> Result<()> {
    for input in protected {
        if output == *input {
            return Err(Error::SameFile(output.to_path_buf()));
        }
        if let (Ok(in_meta), Ok(out_meta)) = (fs::metadata(input), fs::metadata(output)) {
            if inode_identity(&in_meta) == inode_identity(&out_meta) {
                return Err(Error::SameFile(output.to_path_buf()));
            }
        }
    }
    match fs::symlink_metadata(output) {
        Ok(meta) => {
            if meta.is_dir() {
                return Err(Error::Config(format!(
                    "output path is a directory: {}",
                    output.display()
                )));
            }
            if !force {
                return Err(Error::OutputExists(output.to_path_buf()));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(io_path(output, err)),
    }
    Ok(())
}

/// Remove an optional Debian-style epoch prefix (`1:2.3.4` -> `2.3.4`),
/// matching pkgforge appimagetool's version handling.
pub fn strip_epoch(version: &str) -> &str {
    match version.find(':') {
        Some(idx) => &version[idx + 1..],
        None => version,
    }
}

/// Normalize Rust architecture spellings to their pkgforge/uname equivalents.
pub fn normalize_asset_arch(arch: &str) -> String {
    match arch {
        "powerpc64" => "ppc64".to_string(),
        "powerpc64le" => "ppc64le".to_string(),
        other => other.to_string(),
    }
}

fn validate_arch(value: &str, flag: &str) -> Result<String> {
    let v = value.trim();
    if v.is_empty() {
        return Err(Error::Config(format!("{flag} must not be empty")));
    }
    if v.len() > 64
        || !v
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '+'))
    {
        return Err(Error::Config(format!(
            "{flag} contains unsupported characters: {value:?} (use letters, digits, '.', '_', '+', '-')"
        )));
    }
    Ok(v.to_string())
}

/// Compute the automatic output filename in pkgforge appimagetool's format.
pub fn compute_output_name(appimage_name: &str, version: &str, display_arch: &str) -> String {
    let version = desktop::sanitize_filename(version);
    if version.is_empty() {
        format!("{appimage_name}-anylinux-{display_arch}.AppImage")
    } else {
        format!("{appimage_name}-{version}-anylinux-{display_arch}.AppImage")
    }
}

fn github_update_info(repository: &str, display_arch: &str) -> Result<String> {
    let parts: Vec<&str> = repository.split('/').collect();
    match parts.as_slice() {
        [owner, repo] if !owner.is_empty() && !repo.is_empty() => Ok(format!(
            "gh-releases-zsync|{owner}|{repo}|latest|*{display_arch}.AppImage.zsync"
        )),
        _ => Err(Error::Config(format!(
            "GITHUB_REPOSITORY must be in owner/repo form, got {repository:?}"
        ))),
    }
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os: OsString = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn generate_zsync_bytes(data: &[u8], filename: &str) -> Result<Vec<u8>> {
    let mut reader = Cursor::new(data);
    let control = ControlFile::generate(&mut reader, filename, filename, None)
        .map_err(|e| Error::Zsync(format!("could not generate control file: {e}")))?;
    let mut out = Vec::new();
    control
        .write(&mut out)
        .map_err(|e| Error::Zsync(format!("could not serialize control file: {e}")))?;
    Ok(out)
}

fn validate_output_name(name: &str) -> Result<String> {
    if name.is_empty() {
        return Err(Error::Config(
            "output filename (--name / OUTNAME) must not be empty".into(),
        ));
    }
    if name.contains('\0') || name.contains('/') || name.contains('\\') {
        return Err(Error::Config(format!(
            "output filename (--name / OUTNAME) must be a single file name, got {name:?}"
        )));
    }
    if name == "." || name == ".." {
        return Err(Error::Config(format!(
            "output filename (--name / OUTNAME) must be a regular file name, got {name:?}"
        )));
    }
    Ok(name.to_string())
}

fn resolve_version(explicit: Option<&str>, existing: Option<&str>) -> Result<String> {
    match explicit {
        Some(raw) => {
            let stripped = strip_epoch(raw.trim()).trim();
            if stripped.is_empty() {
                return Err(Error::Config(
                    "app version must not be empty (after stripping any epoch prefix)".into(),
                ));
            }
            if desktop::sanitize_filename(stripped).is_empty() {
                return Err(Error::Config(format!(
                    "app version {stripped:?} has no filename-safe characters"
                )));
            }
            Ok(stripped.to_string())
        }
        None => Ok(existing
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .unwrap_or("UNKNOWN")
            .to_string()),
    }
}

/// Write `bytes` to `path` via a same-directory temporary file.
///
/// With `overwrite == false`, publishing uses a hard link so an existing
/// destination fails atomically instead of being replaced. With
/// `overwrite == true`, an atomic rename replaces the destination.
fn write_atomic(path: &Path, bytes: &[u8], mode: u32, overwrite: bool) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.exists() {
        fs::create_dir_all(parent).map_err(|e| io_path(parent, e))?;
    }
    if path.file_name().is_none() {
        return Err(Error::Config(format!(
            "output path has no file name: {}",
            path.display()
        )));
    }
    let mut last_err = None;
    for attempt in 0..1000u32 {
        let tmp_name = format!(".fake-appimage-{}-{}.tmp", std::process::id(), attempt);
        let tmp_path = parent.join(tmp_name);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
        {
            Ok(mut file) => {
                let write_res = file
                    .write_all(bytes)
                    .and_then(|_| file.flush())
                    .and_then(|_| file.sync_all());
                drop(file);
                if let Err(err) = write_res {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(io_path(&tmp_path, err));
                }
                if let Err(err) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode)) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(io_path(&tmp_path, err));
                }
                if overwrite {
                    if let Err(err) = fs::rename(&tmp_path, path) {
                        let _ = fs::remove_file(&tmp_path);
                        return Err(io_path(path, err));
                    }
                } else {
                    match fs::hard_link(&tmp_path, path) {
                        Ok(()) => {
                            let _ = fs::remove_file(&tmp_path);
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                            let _ = fs::remove_file(&tmp_path);
                            return Err(Error::OutputExists(path.to_path_buf()));
                        }
                        Err(err) => {
                            let _ = fs::remove_file(&tmp_path);
                            return Err(io_path(path, err));
                        }
                    }
                }
                return Ok(());
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(err);
            }
            Err(err) => return Err(io_path(&tmp_path, err)),
        }
    }
    Err(io_path(
        path,
        last_err.unwrap_or_else(|| std::io::Error::other("could not create temporary output file")),
    ))
}

fn validate_update_info(value: &str) -> Result<String> {
    if value.is_empty() {
        return Err(Error::Config("--update-info must not be empty".into()));
    }
    if value.contains('\n') || value.contains('\r') || value.contains('\0') {
        return Err(Error::Config(
            "--update-info must be a single line without NUL bytes".into(),
        ));
    }
    if value.len() > UPD_INFO_SIZE {
        return Err(Error::Config(format!(
            "--update-info is {} bytes; the .upd_info section holds at most {UPD_INFO_SIZE} bytes",
            value.len()
        )));
    }
    Ok(value.to_string())
}

const MAX_REMOTE_ICON_BYTES: u64 = 16 * 1024 * 1024;

fn is_icon_url(icon: &str) -> bool {
    icon.starts_with("http://") || icon.starts_with("https://")
}

fn is_local_icon(icon: &str) -> bool {
    icon != "DUMMY" && !is_icon_url(icon)
}

fn download_icon(url: &str) -> Result<Vec<u8>> {
    let mut last_error = String::new();
    for attempt in 0..3 {
        if attempt > 0 {
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        match try_download_icon(url) {
            Ok(bytes) => return Ok(bytes),
            Err(err) => last_error = err,
        }
    }
    Err(Error::Config(format!(
        "failed to download icon from {url}: {last_error}"
    )))
}

fn try_download_icon(url: &str) -> std::result::Result<Vec<u8>, String> {
    let response = ureq::get(url).call().map_err(|e| e.to_string())?;
    let mut limited = response
        .into_body()
        .into_reader()
        .take(MAX_REMOTE_ICON_BYTES + 1);
    let mut bytes = Vec::new();
    limited.read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    if bytes.len() as u64 > MAX_REMOTE_ICON_BYTES {
        return Err(format!(
            "icon exceeds {MAX_REMOTE_ICON_BYTES} bytes (16 MiB)"
        ));
    }
    if bytes.is_empty() {
        return Err("downloaded icon is empty".into());
    }
    Ok(bytes)
}

fn resolve_icon(icon: Option<&str>) -> Result<Vec<u8>> {
    let Some(icon) = icon else {
        return Err(Error::Config(
            "no icon specified: set --icon/ICON to an icon file path or URL, or set ICON=DUMMY for an empty .DirIcon"
                .into(),
        ));
    };
    if icon == "DUMMY" {
        return Ok(Vec::new());
    }
    if is_icon_url(icon) {
        return download_icon(icon);
    }
    let path = Path::new(icon);
    let bytes = fs::read(path).map_err(|e| io_path(path, e))?;
    if bytes.is_empty() {
        return Err(Error::Config(format!(
            "icon file is empty: {}",
            path.display()
        )));
    }
    Ok(bytes)
}

/// Build a fake AppImage from a static ELF executable.
pub fn build(opts: &BuildOptions) -> Result<BuildResult> {
    // Resolve and validate paths first so obvious mistakes fail immediately.
    let metadata = fs::metadata(&opts.binary).map_err(|e| io_path(&opts.binary, e))?;
    if !metadata.is_file() {
        return Err(Error::Config(format!(
            "input is not a regular file: {}",
            opts.binary.display()
        )));
    }
    let binary_name = opts
        .binary
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            Error::Config(format!(
                "input path has no usable UTF-8 file name: {}",
                opts.binary.display()
            ))
        })?
        .to_string();
    if opts.desktop.is_some() && opts.id.is_some() {
        return Err(Error::Config(
            "--id cannot be combined with --desktop (the desktop file's basename is used as the ID)"
                .into(),
        ));
    }

    // Read and validate the executable.
    let input = fs::read(&opts.binary).map_err(|e| io_path(&opts.binary, e))?;
    let elf = ElfFile::parse(&input)?;
    if elf.has_appimage_magic() {
        return Err(Error::Elf(
            "input already carries AppImage magic (AI\\x02); pass a plain static ELF executable"
                .into(),
        ));
    }
    if input.len() >= 11 && &input[8..11] == b"AI\x01" {
        return Err(Error::Elf(
            "input is an AppImage Type 1 file; pass a plain static ELF executable".into(),
        ));
    }
    elf.validate_static_executable()?;
    let detected_arch = elf.arch();

    // --appimage-arch / APPIMAGE_ARCH controls X-AppImage-Arch metadata.
    // --arch / ARCH is a display alias used in filenames and derived update
    // info, falling back to the metadata architecture (matching appimagetool).
    let appimage_arch = normalize_asset_arch(&validate_arch(
        opts.appimage_arch.as_deref().unwrap_or(&detected_arch),
        "--appimage-arch / APPIMAGE_ARCH",
    )?);
    let display_arch = validate_arch(
        opts.arch.as_deref().unwrap_or(&appimage_arch),
        "--arch / ARCH",
    )?;

    // AppImage tooling (and self-extracting ELF wrappers) locate appended data
    // at the end of the original ELF boundary. If non-zero data already lives
    // after that boundary, adding sections and a payload here would silently
    // move the boundary and break the original program.
    let boundary = elf.elf_boundary();
    if boundary > input.len() as u64 {
        return Err(Error::Elf(format!(
            "ELF boundary offset {boundary} lies past end of file ({} bytes)",
            input.len()
        )));
    }
    let trailing = &input[boundary as usize..];
    if trailing.iter().any(|&b| b != 0) {
        return Err(Error::Elf(format!(
            "input has {} bytes of non-zero trailing data after its ELF boundary at offset {boundary} \
             (a self-extracting wrapper or overlay); appending AppImage metadata would break it",
            trailing.len()
        )));
    }

    // Application identity defaults.
    let stem = binary_name
        .strip_suffix(".AppImage")
        .filter(|s| !s.is_empty())
        .unwrap_or(&binary_name)
        .to_string();
    let default_name = stem.clone();

    // Desktop entry source and version metadata.
    let (desktop_source, source_file_name) = match &opts.desktop {
        Some(path) => {
            let bytes = fs::read(path).map_err(|e| io_path(path, e))?;
            let text = String::from_utf8(bytes)
                .map_err(|_| Error::Desktop(format!("{} is not valid UTF-8", path.display())))?;
            let file_name = path
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| {
                    Error::Desktop(format!(
                        "desktop path has no usable UTF-8 file name: {}",
                        path.display()
                    ))
                })?
                .to_string();
            (Some(text), Some(file_name))
        }
        None => (None, None),
    };
    let default_id = match opts.id.as_deref() {
        Some(id) => desktop::sanitize_id(id),
        None => match &source_file_name {
            Some(file_name) => desktop::sanitize_id(file_name),
            None => desktop::sanitize_id(&stem),
        },
    };

    let existing_version = desktop_source
        .as_deref()
        .and_then(desktop::existing_appimage_version);
    let version = resolve_version(opts.app_version.as_deref(), existing_version.as_deref())?;

    let default_exec = quote_exec_arg(&binary_name)
        .map_err(|e| Error::Config(format!("invalid input file name for Exec=: {e}")))?;

    let desktop_info = desktop::prepare_desktop(&DesktopRequest {
        source: desktop_source.as_deref(),
        source_file_name: source_file_name.as_deref(),
        id: &default_id,
        name_override: opts.app_name.as_deref(),
        exec_override: opts.exec.as_deref(),
        comment: opts.comment.as_deref(),
        categories: opts.categories.as_deref(),
        terminal: if opts.terminal { Some(true) } else { None },
        version: &version,
        arch: &appimage_arch,
        default_name: &default_name,
        default_exec: &default_exec,
    })?;

    let raw_update_info = match &opts.update_info {
        Some(value) => Some(value.clone()),
        None => match opts.github_repository.as_deref() {
            Some(repo) => Some(github_update_info(repo, &display_arch)?),
            None => None,
        },
    };
    let update_info = match raw_update_info {
        Some(raw) => Some(validate_update_info(&raw)?),
        None => None,
    };

    // Resolve the output directory and filename. Output directories are
    // created on write; -n/--name/OUTNAME pins the filename verbatim.
    let output_dir = opts
        .output
        .clone()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| PathBuf::from("."));
    let output_filename = match opts.output_name.as_deref() {
        Some(name) => validate_output_name(name)?,
        None => compute_output_name(
            &desktop_info.appimage_name,
            &desktop_info.app_version,
            &display_arch,
        ),
    };
    let output_path = output_dir.join(&output_filename);
    if let Some(parent) = output_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if parent.exists() && !parent.is_dir() {
            return Err(Error::Config(format!(
                "output directory is not a directory: {}",
                parent.display()
            )));
        }
    }
    let mut protected: Vec<&Path> = vec![opts.binary.as_path()];
    if let Some(path) = opts.desktop.as_deref() {
        protected.push(path);
    }
    if let Some(icon) = opts.icon.as_deref().filter(|icon| is_local_icon(icon)) {
        protected.push(Path::new(icon));
    }
    ensure_output_path(&protected, &output_path, opts.force)?;

    // Icon and runtime metadata validation.
    let icon_bytes = resolve_icon(opts.icon.as_deref())?;

    // Build the metadata-only SquashFS.
    let mut files = vec![
        SquashfsFile::new(".DirIcon", icon_bytes, 0o644),
        SquashfsFile::new(
            desktop_info.file_name.clone(),
            desktop_info.content.as_bytes().to_vec(),
            0o644,
        ),
    ];
    if opts.include_apprun {
        files.push(SquashfsFile::new("AppRun", APPRUN_STUB.to_vec(), 0o755));
    }
    let squashfs_image = build_squashfs(&files)?;
    let squashfs_sb = parse_superblock(&squashfs_image, 0)?;
    let squashfs_bytes_used = squashfs_sb.bytes_used;
    let mut root_files: Vec<String> = files.iter().map(|f| f.name.clone()).collect();
    root_files.sort();

    // Prepare the runtime metadata sections.
    let digest_placeholder = vec![0u8; DIGEST_MD5_SIZE];
    let mut upd_info = vec![0u8; UPD_INFO_SIZE];
    if let Some(info) = &update_info {
        upd_info[..info.len()].copy_from_slice(info.as_bytes());
    }
    let sha256_sig = vec![0u8; SHA256_SIG_SIZE];
    let sig_key = vec![0u8; SIG_KEY_SIZE];

    let payloads: Vec<(&str, &[u8])> = vec![
        (DIGEST_MD5_SECTION, digest_placeholder.as_slice()),
        (UPD_INFO_SECTION, upd_info.as_slice()),
        (SHA256_SIG_SECTION, sha256_sig.as_slice()),
        (SIG_KEY_SECTION, sig_key.as_slice()),
    ];
    let (mut elf_out, layout) = elf::add_sections(&input, &payloads, true)?;

    let mut sections = Vec::with_capacity(RUNTIME_SECTIONS.len());
    for (name, _) in RUNTIME_SECTIONS {
        let (offset, size) = layout.sections.get(name).copied().ok_or_else(|| {
            Error::Elf(format!("internal error: section {name} was not laid out"))
        })?;
        sections.push(SectionSummary {
            name: name.to_string(),
            offset,
            size,
        });
    }

    let payload_offset = elf_out.len() as u64;
    let payload_size = squashfs_image.len() as u64;
    elf_out.extend_from_slice(&squashfs_image);

    // .digest_md5 is the MD5 of the finished file with the digest, signature,
    // and signing-key sections zeroed. Those sections are still zero here, so
    // hashing now gives exactly that value.
    let digest = Md5::digest(&elf_out);
    let mut digest_md5 = [0u8; DIGEST_MD5_SIZE];
    digest_md5.copy_from_slice(&digest);
    let digest_off = layout.sections[DIGEST_MD5_SECTION].0 as usize;
    elf_out[digest_off..digest_off + DIGEST_MD5_SIZE].copy_from_slice(&digest_md5);
    let digest_md5_hex = hex_encode(&digest_md5);

    let size = elf_out.len() as u64;

    // Like pkgforge appimagetool, emit <output>.zsync whenever update
    // information is present. Generate it before writing anything so a zsync
    // failure does not leave a partially updated output directory.
    let zsync_bytes = if update_info.is_some() {
        Some(generate_zsync_bytes(&elf_out, &output_filename)?)
    } else {
        None
    };

    write_atomic(&output_path, &elf_out, 0o755, opts.force)?;
    let zsync = match zsync_bytes {
        Some(bytes) => {
            let path = append_suffix(&output_path, ".zsync");
            write_atomic(&path, &bytes, 0o644, true)?;
            Some(path)
        }
        None => None,
    };

    Ok(BuildResult {
        output: output_path,
        zsync,
        size,
        arch: appimage_arch,
        display_arch,
        payload_offset,
        payload_size,
        squashfs_bytes_used,
        desktop_file: desktop_info.file_name,
        app_name: desktop_info.name,
        appimage_name: desktop_info.appimage_name,
        app_version: desktop_info.app_version,
        digest_md5,
        digest_md5_hex,
        update_info,
        sections,
        root_files,
    })
}

fn compression_name(id: u16) -> &'static str {
    match id {
        squashfs::COMPRESSION_GZIP => "gzip",
        squashfs::COMPRESSION_LZMA => "lzma",
        squashfs::COMPRESSION_LZO => "lzo",
        squashfs::COMPRESSION_XZ => "xz",
        squashfs::COMPRESSION_LZ4 => "lz4",
        squashfs::COMPRESSION_ZSTD => "zstd",
        _ => "unknown",
    }
}

/// Inspect an AppImage (typically one produced by this tool) and report what
/// AppImage integration tools would see.
pub fn inspect(path: &Path) -> Result<InspectReport> {
    let data = fs::read(path).map_err(|e| io_path(path, e))?;
    let elf = ElfFile::parse(&data).map_err(|e| {
        Error::Inspect(format!(
            "{} is not a parseable ELF file: {e}",
            path.display()
        ))
    })?;

    let magic_slice = data
        .get(elf::APPIMAGE_MAGIC_OFFSET..elf::APPIMAGE_MAGIC_OFFSET + 3)
        .unwrap_or(&[]);
    let magic_hex = hex_encode(magic_slice);
    let appimage_magic = magic_slice == elf::APPIMAGE_MAGIC.as_slice();

    let payload_offset = elf.elf_boundary();
    let mut warnings = Vec::new();
    let payload_size = if payload_offset <= data.len() as u64 {
        data.len() as u64 - payload_offset
    } else {
        warnings.push(format!(
            "ELF boundary {payload_offset} lies past end of file ({} bytes)",
            data.len()
        ));
        0
    };

    // SquashFS payload. Only names and the desktop entry are read here; a
    // huge .DirIcon does not need to be loaded to validate the image.
    const MAX_INSPECT_DESKTOP_BYTES: usize = 8 * 1024 * 1024;
    let mut squashfs_report: Option<SquashfsReport> = None;
    if payload_offset < data.len() as u64 {
        match SquashfsReader::new(&data, payload_offset as usize) {
            Ok(reader) => {
                let sb = reader.superblock.clone();
                let (file_names, mut read_error) = match reader.list_root_files() {
                    Ok(names) => (names, None),
                    Err(err) => {
                        warnings.push(format!("could not read SquashFS root directory: {err}"));
                        (Vec::new(), Some(err.to_string()))
                    }
                };
                let desktop_file = file_names
                    .iter()
                    .find(|name| name.ends_with(".desktop") && !name.starts_with('.'))
                    .or_else(|| file_names.iter().find(|name| name.ends_with(".desktop")))
                    .cloned();

                let mut desktop_name = None;
                let mut desktop_icon = None;
                let mut appimage_name = None;
                let mut appimage_version = None;
                let mut appimage_arch = None;
                if let Some(file) = &desktop_file {
                    let desktop_bytes = match reader.read_root_file(file, MAX_INSPECT_DESKTOP_BYTES)
                    {
                        Ok(Some(bytes)) => Some(bytes),
                        Ok(None) => {
                            let msg = format!("desktop entry {file:?} disappeared from SquashFS");
                            warnings.push(msg.clone());
                            read_error = Some(msg);
                            None
                        }
                        Err(err) => {
                            let msg = format!("could not read desktop entry {file:?}: {err}");
                            warnings.push(msg.clone());
                            read_error = Some(msg);
                            None
                        }
                    };
                    if let Some(bytes) = desktop_bytes {
                        match std::str::from_utf8(&bytes) {
                            Ok(text) => {
                                let values: HashMap<String, String> =
                                    desktop::read_desktop_keys(text).into_iter().collect();
                                desktop_name =
                                    values.get("Name").cloned().filter(|v| !v.is_empty());
                                desktop_icon =
                                    values.get("Icon").cloned().filter(|v| !v.is_empty());
                                appimage_name = values
                                    .get(APPIMAGE_NAME_KEY)
                                    .cloned()
                                    .filter(|v| !v.is_empty());
                                appimage_version = values
                                    .get(APPIMAGE_VERSION_KEY)
                                    .cloned()
                                    .filter(|v| !v.is_empty());
                                appimage_arch = values
                                    .get(APPIMAGE_ARCH_KEY)
                                    .cloned()
                                    .filter(|v| !v.is_empty());
                            }
                            Err(_) => {
                                let msg = format!(
                                    "desktop entry {file:?} inside SquashFS is not valid UTF-8"
                                );
                                warnings.push(msg.clone());
                                read_error = Some(msg);
                            }
                        }
                    }
                }

                squashfs_report = Some(SquashfsReport {
                    bytes_used: sb.bytes_used,
                    on_disk_size: payload_size,
                    inodes: sb.inodes,
                    compression: sb.compression,
                    files: file_names,
                    desktop_file,
                    desktop_name,
                    desktop_icon,
                    appimage_name,
                    appimage_version,
                    appimage_arch,
                    read_error,
                });
            }
            Err(err) => warnings.push(format!(
                "no readable SquashFS at payload offset {payload_offset}: {err}"
            )),
        }
    } else if payload_offset == data.len() as u64 {
        warnings.push("file has no appended SquashFS payload".into());
    }

    // Runtime metadata sections.
    let mut runtime_sections = Vec::new();
    let mut digest_md5_hex = None;
    let mut update_info = None;
    let mut all_runtime_sections_present = true;
    for (name, expected_size) in RUNTIME_SECTIONS {
        let sec = elf.section_index(name).map(|idx| &elf.sections[idx]);
        let (present, offset, size, readable) = match sec {
            Some(sec) => {
                let valid_sec = sec.sh_type == elf::SHT_PROGBITS
                    && sec.flags & elf::SHF_ALLOC == 0
                    && sec.size == expected_size as u64
                    && matches!(
                        elf.section_data(name),
                        Ok(Some(raw)) if raw.len() == expected_size
                    );
                if !valid_sec {
                    warnings.push(format!(
                        "runtime section {name} is invalid (expected non-allocated \
                         PROGBITS with {expected_size} bytes)"
                    ));
                }
                (true, sec.offset, sec.size, valid_sec)
            }
            None => (false, 0, 0, false),
        };
        if !readable {
            all_runtime_sections_present = false;
        }
        runtime_sections.push(SectionReport {
            name: name.to_string(),
            present,
            offset,
            size,
        });
    }
    if let Ok(Some(raw)) = elf.section_data(DIGEST_MD5_SECTION) {
        if raw.len() >= DIGEST_MD5_SIZE {
            digest_md5_hex = Some(hex_encode(&raw[..DIGEST_MD5_SIZE]));
        }
    }
    if let Ok(Some(raw)) = elf.section_data(UPD_INFO_SECTION) {
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        let text = String::from_utf8_lossy(&raw[..end]).trim_end().to_string();
        if !text.is_empty() {
            update_info = Some(text);
        }
    }

    let valid = appimage_magic
        && payload_offset <= data.len() as u64
        && all_runtime_sections_present
        && squashfs_report.as_ref().is_some_and(|sq| {
            sq.read_error.is_none()
                && sq.desktop_file.is_some()
                && sq.files.iter().any(|f| f == ".DirIcon")
        });

    Ok(InspectReport {
        path: path.to_path_buf(),
        size: data.len() as u64,
        bits: 64,
        endianness: if elf.little_endian {
            "little-endian"
        } else {
            "big-endian"
        },
        arch: elf.arch(),
        appimage_magic,
        magic_hex,
        payload_offset,
        payload_size,
        squashfs: squashfs_report,
        runtime_sections,
        digest_md5_hex,
        update_info,
        valid,
        warnings,
    })
}

impl SquashfsReport {
    pub fn compression_name(&self) -> &'static str {
        compression_name(self.compression)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_encoding() {
        assert_eq!(hex_encode(&[0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");
    }

    #[test]
    fn validates_update_info() {
        assert!(validate_update_info("").is_err());
        assert!(validate_update_info("a\nb").is_err());
        assert!(validate_update_info(&"x".repeat(UPD_INFO_SIZE + 1)).is_err());
        assert_eq!(
            validate_update_info(&"x".repeat(UPD_INFO_SIZE))
                .unwrap()
                .len(),
            UPD_INFO_SIZE
        );
    }

    #[test]
    fn strips_epochs_and_computes_pkgforge_names() {
        assert_eq!(strip_epoch("1:2.0.1"), "2.0.1");
        assert_eq!(strip_epoch("0:1.0.0-alpha"), "1.0.0-alpha");
        assert_eq!(strip_epoch("2.0.1"), "2.0.1");
        assert_eq!(strip_epoch("1:"), "");
        assert_eq!(
            compute_output_name("My_App", "2.0.1", "amd64"),
            "My_App-2.0.1-anylinux-amd64.AppImage"
        );
        assert_eq!(
            compute_output_name("My_App", "", "amd64"),
            "My_App-anylinux-amd64.AppImage"
        );
        assert_eq!(
            compute_output_name("My_App", "1.0:beta", "arm64"),
            "My_App-1.0_beta-anylinux-arm64.AppImage"
        );
        assert_eq!(resolve_version(Some("1:2.3"), None).unwrap(), "2.3");
        assert_eq!(resolve_version(None, Some("0.9")).unwrap(), "0.9");
        assert_eq!(resolve_version(None, None).unwrap(), "UNKNOWN");
        assert!(resolve_version(Some("1:"), None).is_err());
    }

    #[test]
    fn builds_github_update_information() {
        assert_eq!(
            github_update_info("owner/repo", "amd64").unwrap(),
            "gh-releases-zsync|owner|repo|latest|*amd64.AppImage.zsync"
        );
        assert!(github_update_info("owner/repo/extra", "amd64").is_err());
        assert!(github_update_info("justrepo", "amd64").is_err());
        assert!(github_update_info("owner/", "amd64").is_err());
        assert!(github_update_info("/repo", "amd64").is_err());
    }

    #[test]
    fn normalizes_and_validates_arches() {
        assert_eq!(normalize_asset_arch("powerpc64le"), "ppc64le");
        assert_eq!(normalize_asset_arch("powerpc64"), "ppc64");
        assert_eq!(normalize_asset_arch("x86_64"), "x86_64");
        assert_eq!(validate_arch(" amd64 ", "--arch").unwrap(), "amd64");
        assert!(validate_arch("", "--arch").is_err());
        assert!(validate_arch("../bad", "--arch").is_err());
        assert!(validate_arch("bad arch", "--arch").is_err());
    }
}
