use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use fake_appimage::builder::{
    self, hex_encode, BuildOptions, DIGEST_MD5_SECTION, SHA256_SIG_SECTION, SIG_KEY_SECTION,
    UPD_INFO_SECTION,
};
use fake_appimage::elf::ElfFile;
use fake_appimage::squashfs::{parse_superblock, SquashfsReader};
use md5::{Digest, Md5};
use tempfile::tempdir;

const HELLO_C: &str = r#"
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {
    printf("static-hello argc=%d", argc);
    for (int i = 1; i < argc; i++) {
        printf(" <%s>", argv[i]);
    }
    putchar('\n');
    if (argc > 1 && strcmp(argv[1], "fail") == 0) {
        return 42;
    }
    return 0;
}
"#;

fn compile(dir: &Path, name: &str, source: &str, flags: &[&str]) -> Option<PathBuf> {
    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".to_string());
    let src = dir.join(format!("{name}.c"));
    fs::write(&src, source).unwrap();
    let out = dir.join(name);
    let output = Command::new(&cc)
        .args(flags)
        .arg("-o")
        .arg(&out)
        .arg(&src)
        .output()
        .unwrap_or_else(|err| panic!("failed to run C compiler {cc:?}: {err}"));
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr);
        if std::env::var_os("FAKE_APPIMAGE_SKIP_FIXTURE_TESTS").is_some() {
            eprintln!(
                "skipping fixture test (FAKE_APPIMAGE_SKIP_FIXTURE_TESTS set): {}",
                detail.trim()
            );
            return None;
        }
        panic!(
            "failed to build C fixture with `{cc} {}`: {}\n\
             Install a C compiler with static libc support, or set \
             FAKE_APPIMAGE_SKIP_FIXTURE_TESTS=1 to skip fixture-based tests explicitly.",
            flags.join(" "),
            detail.trim()
        );
    }
    Some(out)
}

fn compile_static(dir: &Path, name: &str) -> Option<PathBuf> {
    compile(dir, name, HELLO_C, &["-O2", "-s", "-static"])
}

fn run(exe: &Path, args: &[&str]) -> std::process::Output {
    Command::new(exe)
        .args(args)
        .output()
        .expect("failed to execute binary")
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn section_bytes(data: &[u8], name: &str) -> Vec<u8> {
    let elf = ElfFile::parse(data).unwrap();
    elf.section_data(name).unwrap().unwrap().to_vec()
}

fn embedded_files(path: &Path) -> BTreeMap<String, Vec<u8>> {
    let data = fs::read(path).unwrap();
    let elf = ElfFile::parse(&data).unwrap();
    let offset = elf.elf_boundary() as usize;
    SquashfsReader::new(&data, offset)
        .unwrap()
        .read_root_files()
        .unwrap()
}

fn desktop_text(files: &BTreeMap<String, Vec<u8>>, name: &str) -> String {
    String::from_utf8(files[name].clone()).unwrap()
}

fn detected_arch(path: &Path) -> String {
    ElfFile::parse(&fs::read(path).unwrap()).unwrap().arch()
}

fn clean_cli(home: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fake-appimage"));
    cmd.env_clear().env("HOME", home);
    cmd
}

fn test_opts(binary: impl Into<PathBuf>) -> BuildOptions {
    let mut opts = BuildOptions::new(binary);
    opts.icon = Some("DUMMY".into());
    opts
}

#[test]
fn apprun_stub_execs_appimage_or_warns() {
    let dir = tempdir().unwrap();
    let apprun = dir.path().join("AppRun");
    fs::write(&apprun, fake_appimage::builder::APPRUN_STUB).unwrap();
    fs::set_permissions(&apprun, fs::Permissions::from_mode(0o755)).unwrap();

    let fake_appimage = dir.path().join("fake-appimage-binary");
    fs::write(
        &fake_appimage,
        "#!/bin/sh\nprintf 'executed:%s\\n' \"$1\"\n",
    )
    .unwrap();
    fs::set_permissions(&fake_appimage, fs::Permissions::from_mode(0o755)).unwrap();

    let out = Command::new(&apprun)
        .arg("hello")
        .env("APPIMAGE", &fake_appimage)
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(out.stdout, b"executed:hello\n");

    let out = Command::new(&apprun)
        .env_remove("APPIMAGE")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("This is not the real AppImage payload"),
        "{stderr}"
    );
}

#[test]
fn builds_runnable_fake_appimage_with_all_features() {
    let dir = tempdir().unwrap();
    let Some(input) = compile_static(dir.path(), "static-hello") else {
        return;
    };

    let icon_path = dir.path().join("custom-icon.png");
    let custom_icon = b"\x89PNG\r\n\x1a\ncustom-icon-data".to_vec();
    fs::write(&icon_path, &custom_icon).unwrap();

    let output_dir = dir.path().join("dist");
    let output_path = output_dir.join("StaticHello.AppImage");
    let update_info = "zsync|https://example.invalid/static-hello.zsync";
    let mut opts = test_opts(input.clone());
    opts.output = Some(output_dir.clone());
    opts.output_name = Some("StaticHello.AppImage".into());
    opts.app_name = Some("Static Hello".into());
    opts.icon = Some(icon_path.to_string_lossy().into_owned());
    opts.comment = Some("A static binary in AppImage clothing".into());
    opts.categories = Some("Utility;Development".into());
    opts.terminal = true;
    // Epoch prefixes are stripped like pkgforge appimagetool.
    opts.app_version = Some("1:1.2.3".into());
    opts.update_info = Some(update_info.into());

    let result = builder::build(&opts).unwrap();
    assert_eq!(result.output, output_path);
    assert_eq!(result.app_name, "Static Hello");
    assert_eq!(result.appimage_name, "Static_Hello");
    assert_eq!(result.app_version, "1.2.3");
    assert_eq!(result.arch, detected_arch(&input));
    assert_eq!(result.display_arch, detected_arch(&input));
    assert_eq!(result.desktop_file, "static-hello.desktop");
    assert_eq!(
        result.root_files,
        vec![".DirIcon", "AppRun", "static-hello.desktop"]
    );
    assert_eq!(result.update_info.as_deref(), Some(update_info));
    assert_eq!(result.size, fs::metadata(&output_path).unwrap().len());

    // Update information implies a companion zsync control file.
    let zsync_path = append_suffix(&output_path, ".zsync");
    assert_eq!(result.zsync.as_deref(), Some(zsync_path.as_path()));
    let zsync_bytes = fs::read(&zsync_path).unwrap();
    let zsync_text = String::from_utf8_lossy(&zsync_bytes);
    assert!(zsync_text.starts_with("zsync: 0.6.2\n"), "{zsync_text}");
    assert!(zsync_text.contains("Filename: StaticHello.AppImage\n"));
    assert!(zsync_text.contains("URL: StaticHello.AppImage\n"));
    assert!(zsync_text.contains(&format!("Length: {}\n", result.size)));
    assert!(zsync_text.contains("\nSHA-1: "), "{zsync_text}");
    assert_eq!(
        fs::metadata(&zsync_path).unwrap().permissions().mode() & 0o777,
        0o644
    );

    // The output must execute as the original static binary, with identical
    // stdout, arguments, and exit status.
    for args in [vec!["alpha", "beta"], vec!["fail"], vec![]] {
        let original = run(&input, &args);
        let wrapped = run(&output_path, &args);
        assert_eq!(
            wrapped.stdout, original.stdout,
            "stdout mismatch for {args:?}"
        );
        assert_eq!(
            wrapped.status.code(),
            original.status.code(),
            "exit code mismatch for {args:?}"
        );
        assert_eq!(
            wrapped.status.code(),
            if args.first() == Some(&"fail") {
                Some(42)
            } else {
                Some(0)
            }
        );
    }

    // Magic, ELF integrity, and runtime sections.
    let data = fs::read(&output_path).unwrap();
    assert_eq!(&data[..4], b"\x7fELF");
    assert_eq!(&data[8..11], b"AI\x02");
    assert_eq!(&data[11..16], &[0u8; 5]);
    assert_eq!(
        fs::metadata(&output_path).unwrap().permissions().mode() & 0o777,
        0o755
    );

    let elf = ElfFile::parse(&data).unwrap();
    elf.validate_static_executable().unwrap();
    assert!(elf.has_appimage_magic());
    assert_eq!(elf.elf_boundary(), result.payload_offset);
    assert_eq!(
        result.payload_offset + result.payload_size,
        data.len() as u64
    );

    let expected_sections = [
        (DIGEST_MD5_SECTION, 16u64),
        (UPD_INFO_SECTION, 1024),
        (SHA256_SIG_SECTION, 1024),
        (SIG_KEY_SECTION, 8192),
    ];
    for (name, size) in expected_sections {
        let idx = elf
            .section_index(name)
            .unwrap_or_else(|| panic!("missing {name}"));
        let sec = &elf.sections[idx];
        assert_eq!(sec.size, size, "{name} size");
        assert_eq!(sec.sh_type, 1, "{name} type");
        assert_eq!(sec.flags & 0x2, 0, "{name} must not be allocated");
        assert_eq!(sec.addr, 0);
    }
    let digest_sec = &elf.sections[elf.section_index(DIGEST_MD5_SECTION).unwrap()];
    let upd_sec = &elf.sections[elf.section_index(UPD_INFO_SECTION).unwrap()];
    let sig_sec = &elf.sections[elf.section_index(SHA256_SIG_SECTION).unwrap()];
    let key_sec = &elf.sections[elf.section_index(SIG_KEY_SECTION).unwrap()];
    assert_eq!(digest_sec.offset + 16, upd_sec.offset);
    assert_eq!(upd_sec.offset + 1024, sig_sec.offset);
    // Old signature validators expect .sha256_sig and .sig_key contiguous.
    assert_eq!(sig_sec.offset + sig_sec.size, key_sec.offset);
    assert!(key_sec.offset + key_sec.size < elf.elf_boundary());
    // .envs is intentionally not emitted.
    assert!(elf.section_index(".envs").is_none());

    // Section payloads.
    let stored_digest = section_bytes(&data, DIGEST_MD5_SECTION);
    assert_eq!(stored_digest.len(), 16);
    assert_eq!(stored_digest, result.digest_md5);
    assert_eq!(hex_encode(&stored_digest), result.digest_md5_hex);
    let upd = section_bytes(&data, UPD_INFO_SECTION);
    assert!(upd.starts_with(update_info.as_bytes()));
    assert!(upd[update_info.len()..].iter().all(|&b| b == 0));
    assert!(section_bytes(&data, SHA256_SIG_SECTION)
        .iter()
        .all(|&b| b == 0));
    assert!(section_bytes(&data, SIG_KEY_SECTION)
        .iter()
        .all(|&b| b == 0));

    // .digest_md5 = MD5 of the finished file with digest/signature/key zeroed.
    let mut zeroed = data.clone();
    let d_off = digest_sec.offset as usize;
    zeroed[d_off..d_off + 16].fill(0);
    let recomputed = Md5::digest(&zeroed);
    assert_eq!(recomputed.as_slice(), stored_digest.as_slice());

    // Appended SquashFS sidecar.
    let payload = &data[result.payload_offset as usize..];
    assert_eq!(&payload[..4], b"hsqs");
    assert_eq!(payload.len() % 4096, 0);
    let sb = parse_superblock(&data, result.payload_offset as usize).unwrap();
    assert_eq!(sb.bytes_used, result.squashfs_bytes_used);
    assert_eq!(sb.inodes, 4);
    assert_eq!(sb.major, 4);
    assert_eq!(sb.minor, 0);

    let reader = SquashfsReader::new(&data, result.payload_offset as usize).unwrap();
    let files = reader.read_root_files().unwrap();
    assert_eq!(files.len(), 3);
    assert_eq!(files[".DirIcon"], custom_icon);
    assert!(files["AppRun"].starts_with(b"#!/bin/sh\n"));
    assert!(files["AppRun"].windows(4).any(|w| w == b"exit"));
    let desktop = desktop_text(&files, "static-hello.desktop");
    assert!(desktop.contains("Type=Application\n"));
    assert!(desktop.contains("Name=Static Hello\n"));
    assert!(desktop.contains("Comment=A static binary in AppImage clothing\n"));
    assert!(desktop.contains("Exec=static-hello\n"));
    assert!(desktop.contains("Icon=static-hello\n"));
    assert!(desktop.contains("Terminal=true\n"));
    assert!(desktop.contains("Categories=Utility;Development;\n"));
    // X-AppImage-Name is the sanitized identity, like pkgforge appimagetool.
    assert!(desktop.contains("X-AppImage-Name=Static_Hello\n"));
    assert!(desktop.contains("X-AppImage-Version=1.2.3\n"));
    assert!(desktop.contains(&format!("X-AppImage-Arch={}\n", result.arch)));
    assert_eq!(desktop.matches("X-AppImage-Name=").count(), 1);

    // Inspector agrees with the build result.
    let report = builder::inspect(&output_path).unwrap();
    assert!(report.valid);
    assert!(report.appimage_magic);
    assert_eq!(report.magic_hex, "414902");
    assert_eq!(report.payload_offset, result.payload_offset);
    assert_eq!(report.payload_size, result.payload_size);
    assert_eq!(report.arch, result.arch);
    assert_eq!(report.update_info.as_deref(), Some(update_info));
    assert_eq!(
        report.digest_md5_hex.as_deref(),
        Some(result.digest_md5_hex.as_str())
    );
    assert_eq!(report.runtime_sections.len(), 4);
    assert!(report.runtime_sections.iter().all(|s| s.present));
    let sq = report.squashfs.unwrap();
    assert_eq!(sq.files, vec![".DirIcon", "AppRun", "static-hello.desktop"]);
    assert_eq!(sq.desktop_file.as_deref(), Some("static-hello.desktop"));
    assert_eq!(sq.desktop_name.as_deref(), Some("Static Hello"));
    assert_eq!(sq.appimage_name.as_deref(), Some("Static_Hello"));
    assert_eq!(sq.appimage_version.as_deref(), Some("1.2.3"));
    assert_eq!(sq.appimage_arch.as_deref(), Some(result.arch.as_str()));
    assert_eq!(sq.compression_name(), "zstd");
    assert!(sq.read_error.is_none());
}

#[test]
fn default_options_use_pkgforge_style_naming_and_metadata() {
    let dir = tempdir().unwrap();
    let Some(input) = compile_static(dir.path(), "demo-tool") else {
        return;
    };
    let arch = detected_arch(&input);
    let dist = dir.path().join("dist");

    let mut opts = test_opts(input.clone());
    opts.output = Some(dist.clone());
    let result = builder::build(&opts).unwrap();
    assert_eq!(
        result.output,
        dist.join(format!("demo-tool-UNKNOWN-anylinux-{arch}.AppImage"))
    );
    assert_eq!(result.desktop_file, "demo-tool.desktop");
    assert_eq!(result.app_name, "demo-tool");
    assert_eq!(result.appimage_name, "demo-tool");
    assert_eq!(result.app_version, "UNKNOWN");
    assert_eq!(result.arch, arch);
    assert_eq!(result.display_arch, arch);
    assert_eq!(
        result.root_files,
        vec![".DirIcon", "AppRun", "demo-tool.desktop"]
    );
    assert!(result.zsync.is_none());
    assert!(!append_suffix(&result.output, ".zsync").exists());

    let files = embedded_files(&result.output);
    assert!(files[".DirIcon"].is_empty());
    let desktop = desktop_text(&files, "demo-tool.desktop");
    assert!(desktop.contains("Type=Application\n"));
    assert!(desktop.contains("Name=demo-tool\n"));
    assert!(desktop.contains("Exec=demo-tool\n"));
    assert!(desktop.contains("Icon=demo-tool\n"));
    assert!(desktop.contains("Terminal=false\n"));
    assert!(desktop.contains("X-AppImage-Name=demo-tool\n"));
    assert!(desktop.contains("X-AppImage-Version=UNKNOWN\n"));
    let report = builder::inspect(&result.output).unwrap();
    assert!(report.valid);
    assert!(report.update_info.is_none());

    // Explicit display arch drives the filename while appimage arch drives
    // X-AppImage-Arch metadata.
    let mut opts2 = test_opts(input);
    opts2.output = Some(dist.clone());
    opts2.app_version = Some("2.0.0".into());
    opts2.appimage_arch = Some("x86_64".into());
    opts2.arch = Some("amd64".into());
    let result2 = builder::build(&opts2).unwrap();
    assert_eq!(
        result2.output,
        dist.join("demo-tool-2.0.0-anylinux-amd64.AppImage")
    );
    assert_eq!(result2.arch, "x86_64");
    assert_eq!(result2.display_arch, "amd64");
    let files2 = embedded_files(&result2.output);
    let desktop2 = desktop_text(&files2, "demo-tool.desktop");
    assert!(desktop2.contains("X-AppImage-Arch=x86_64\n"));
    assert!(desktop2.contains("X-AppImage-Name=demo-tool\n"));
}

#[test]
fn custom_desktop_is_augmented_and_apprun_can_be_omitted() {
    let dir = tempdir().unwrap();
    let Some(input) = compile_static(dir.path(), "tool") else {
        return;
    };
    let desktop_path = dir.path().join("com.example.Tool.desktop");
    let source = "[Desktop Entry]\nType=Application\nName=Old Name\nExec=old --flag\n\
                  X-AppImage-Name=Stale\nX-AppImage-Version=0.9\nX-AppImage-Arch=mips\n\n\
                  [Desktop Action New]\nName=New Window\nExec=old --new\n";
    fs::write(&desktop_path, source).unwrap();

    let dist = dir.path().join("dist");
    let mut opts = test_opts(input.clone());
    opts.output = Some(dist.clone());
    opts.output_name = Some("custom.AppImage".into());
    opts.desktop = Some(desktop_path);
    opts.include_apprun = false;
    opts.comment = Some("Added comment".into());
    opts.categories = Some("Utility".into());
    opts.terminal = true;
    let result = builder::build(&opts).unwrap();

    assert_eq!(result.output, dist.join("custom.AppImage"));
    assert_eq!(result.desktop_file, "com.example.Tool.desktop");
    assert_eq!(result.app_name, "Old Name");
    assert_eq!(result.appimage_name, "Old_Name");
    // Existing X-AppImage-Version is preserved when no version override exists.
    assert_eq!(result.app_version, "0.9");
    assert_eq!(
        result.root_files,
        vec![".DirIcon", "com.example.Tool.desktop"]
    );

    let files = embedded_files(&result.output);
    assert!(!files.contains_key("AppRun"));
    let desktop = desktop_text(&files, "com.example.Tool.desktop");
    assert_eq!(desktop.matches("X-AppImage-Name=").count(), 1);
    assert_eq!(desktop.matches("X-AppImage-Version=").count(), 1);
    assert_eq!(desktop.matches("X-AppImage-Arch=").count(), 1);
    assert!(!desktop.contains("Stale"));
    assert!(desktop.contains("X-AppImage-Name=Old_Name\n"));
    assert!(desktop.contains("X-AppImage-Version=0.9\n"));
    assert!(desktop.contains(&format!("X-AppImage-Arch={}\n", result.arch)));
    // Missing Icon falls back to the desktop ID, not the binary name.
    assert!(desktop.contains("Icon=com.example.Tool\n"));
    assert!(desktop.contains("Comment=Added comment\n"));
    assert!(desktop.contains("Categories=Utility;\n"));
    assert!(desktop.contains("Terminal=true\n"));
    // Existing action group survives untouched.
    assert!(desktop.contains("[Desktop Action New]\nName=New Window\nExec=old --new\n"));
    assert_eq!(desktop.matches("Comment=").count(), 1);
    assert_eq!(desktop.matches("Categories=").count(), 1);
    assert_eq!(desktop.matches("Terminal=").count(), 1);

    // --app-name override replaces Name= and X-AppImage-Name identity.
    let mut opts2 = opts.clone();
    opts2.output_name = Some("custom2.AppImage".into());
    opts2.app_name = Some("New Name".into());
    opts2.app_version = Some("2.0".into());
    let result2 = builder::build(&opts2).unwrap();
    assert_eq!(result2.app_name, "New Name");
    assert_eq!(result2.appimage_name, "New_Name");
    assert_eq!(result2.app_version, "2.0");
    let files2 = embedded_files(&result2.output);
    let text2 = desktop_text(&files2, "com.example.Tool.desktop");
    assert!(text2.contains("Name=New Name\n"));
    assert!(text2.contains("X-AppImage-Name=New_Name\n"));
    assert!(text2.contains("X-AppImage-Version=2.0\n"));
    assert!(!text2.contains("Old Name"));
}

#[test]
fn sanitizes_ids_quotes_filenames_and_supports_id_override() {
    let dir = tempdir().unwrap();
    let Some(input) = compile_static(dir.path(), "my tool") else {
        return;
    };
    let arch = detected_arch(&input);
    let dist = dir.path().join("dist");
    let mut opts = test_opts(input.clone());
    opts.output = Some(dist.clone());
    let result = builder::build(&opts).unwrap();
    assert_eq!(
        result.output,
        dist.join(format!("my_tool-UNKNOWN-anylinux-{arch}.AppImage"))
    );
    assert_eq!(result.desktop_file, "my-tool.desktop");
    assert_eq!(result.app_name, "my tool");
    assert_eq!(result.appimage_name, "my_tool");
    let files = embedded_files(&result.output);
    let text = desktop_text(&files, "my-tool.desktop");
    assert!(text.contains("Name=my tool\n"));
    assert!(text.contains("X-AppImage-Name=my_tool\n"));
    assert!(text.contains("Exec=\"my tool\"\n"), "{text}");
    // The file with spaces still executes after wrapping.
    let out = run(&result.output, &["x"]);
    assert!(String::from_utf8_lossy(&out.stdout).contains("<x>"));

    let mut opts2 = test_opts(input.clone());
    opts2.output = Some(dist.clone());
    opts2.output_name = Some("id.AppImage".into());
    opts2.id = Some("com.example.Demo App.desktop".into());
    let result2 = builder::build(&opts2).unwrap();
    assert_eq!(result2.desktop_file, "com.example.Demo-App.desktop");
    assert_eq!(result2.root_files[2], "com.example.Demo-App.desktop");

    // Non-ASCII bytes next to the .desktop suffix must not panic or truncate
    // inside a UTF-8 code point.
    let mut opts3 = test_opts(input);
    opts3.output = Some(dist);
    opts3.output_name = Some("unicode.AppImage".into());
    opts3.id = Some("aébbbbbbb.desktop".into());
    let result3 = builder::build(&opts3).unwrap();
    assert_eq!(result3.desktop_file, "a-bbbbbbb.desktop");
}

#[test]
fn github_repository_fallback_uses_display_arch() {
    let dir = tempdir().unwrap();
    let Some(input) = compile_static(dir.path(), "ghtool") else {
        return;
    };
    let dist = dir.path().join("dist");

    let mut opts = test_opts(input.clone());
    opts.output = Some(dist.clone());
    opts.output_name = Some("gh.AppImage".into());
    opts.github_repository = Some("owner/repo".into());
    opts.appimage_arch = Some("x86_64".into());
    opts.arch = Some("amd64".into());
    let result = builder::build(&opts).unwrap();
    assert_eq!(
        result.update_info.as_deref(),
        Some("gh-releases-zsync|owner|repo|latest|*amd64.AppImage.zsync")
    );
    // GitHub-derived update information also triggers zsync generation.
    let zsync_path = append_suffix(&result.output, ".zsync");
    assert_eq!(result.zsync.as_deref(), Some(zsync_path.as_path()));
    let zsync_text = String::from_utf8_lossy(&fs::read(&zsync_path).unwrap()).into_owned();
    assert!(zsync_text.contains("Filename: gh.AppImage\n"));
    let data = fs::read(&result.output).unwrap();
    assert!(section_bytes(&data, UPD_INFO_SECTION)
        .starts_with(b"gh-releases-zsync|owner|repo|latest|*amd64.AppImage.zsync"));

    // Auto filename uses appimage name + version + display arch.
    let mut opts2 = opts.clone();
    opts2.output_name = None;
    opts2.app_version = Some("1.2.3".into());
    let result2 = builder::build(&opts2).unwrap();
    assert_eq!(
        result2.output,
        dist.join("ghtool-1.2.3-anylinux-amd64.AppImage")
    );
    assert_eq!(
        result2.update_info.as_deref(),
        Some("gh-releases-zsync|owner|repo|latest|*amd64.AppImage.zsync")
    );
    let files = embedded_files(&result2.output);
    let desktop = desktop_text(&files, "ghtool.desktop");
    assert!(desktop.contains("Name=ghtool\n"));
    assert!(desktop.contains("X-AppImage-Name=ghtool\n"));
    assert!(desktop.contains("X-AppImage-Arch=x86_64\n"));

    // Explicit update info wins over GITHUB_REPOSITORY.
    let mut opts3 = opts;
    opts3.output_name = Some("explicit.AppImage".into());
    opts3.update_info = Some("zsync|https://example.invalid/explicit.zsync".into());
    let result3 = builder::build(&opts3).unwrap();
    assert_eq!(
        result3.update_info.as_deref(),
        Some("zsync|https://example.invalid/explicit.zsync")
    );
}

#[test]
fn arch_override_and_normalization() {
    let dir = tempdir().unwrap();
    let Some(input) = compile_static(dir.path(), "archtool") else {
        return;
    };
    let dist = dir.path().join("dist");
    let mut opts = test_opts(input.clone());
    opts.output = Some(dist.clone());
    opts.app_version = Some("1.0".into());
    opts.appimage_arch = Some("powerpc64le".into());
    let result = builder::build(&opts).unwrap();
    assert_eq!(result.arch, "ppc64le");
    assert_eq!(result.display_arch, "ppc64le");
    assert_eq!(
        result.output,
        dist.join("archtool-1.0-anylinux-ppc64le.AppImage")
    );
    let files = embedded_files(&result.output);
    let desktop = desktop_text(&files, "archtool.desktop");
    assert!(desktop.contains("X-AppImage-Arch=ppc64le\n"));

    let mut bad = test_opts(input);
    bad.output = Some(dist);
    bad.output_name = Some("bad.AppImage".into());
    bad.arch = Some("bad arch".into());
    let err = builder::build(&bad).unwrap_err().to_string();
    assert!(err.contains("--arch / ARCH"), "{err}");
}

#[test]
fn rejects_dynamic_inputs_existing_outputs_and_overlays() {
    let dir = tempdir().unwrap();
    // Dynamically linked fixture: reject with a clear message.
    if let Some(dynamic) = compile(dir.path(), "dynamic", HELLO_C, &["-O2", "-s"]) {
        let mut opts = test_opts(dynamic.clone());
        opts.output = Some(dir.path().join("dist"));
        let err = builder::build(&opts).unwrap_err().to_string();
        assert!(err.contains("dynamically linked"), "{err}");
    }
    // Shared object with a non-zero entry point must not pass as an executable.
    if let Some(shared) = compile(
        dir.path(),
        "libshared",
        "void _start(void) {}\n",
        &["-shared", "-fPIC", "-nostdlib", "-Wl,-e,_start"],
    ) {
        let mut opts = test_opts(shared);
        opts.output = Some(dir.path().join("dist"));
        let err = builder::build(&opts).unwrap_err().to_string();
        assert!(err.contains("shared library"), "{err}");
    }

    let Some(input) = compile_static(dir.path(), "static-hello") else {
        return;
    };
    let dist = dir.path().join("dist");
    let out = dist.join("hello.AppImage");
    let mut opts = test_opts(input.clone());
    opts.output = Some(dist.clone());
    opts.output_name = Some("hello.AppImage".into());
    builder::build(&opts).unwrap();
    let first = fs::read(&out).unwrap();

    // Existing output: refused unless --force.
    let err = builder::build(&opts).unwrap_err().to_string();
    assert!(
        err.contains("already exists") && err.contains("--force"),
        "{err}"
    );
    opts.force = true;
    builder::build(&opts).unwrap();
    assert_eq!(first, fs::read(&out).unwrap());

    // Output == input: always refused (output dir = input's dir, output name =
    // input's basename).
    let mut same = test_opts(input.clone());
    same.output = input.parent().map(Path::to_path_buf);
    same.output_name = input
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_string);
    same.force = true;
    let err = builder::build(&same).unwrap_err().to_string();
    assert!(err.contains("same as the input"), "{err}");

    // Already-AppImage input: refused.
    let mut again = test_opts(out.clone());
    again.output = Some(dist.clone());
    again.output_name = Some("again.AppImage".into());
    let err = builder::build(&again).unwrap_err().to_string();
    assert!(err.contains("already carries AppImage magic"), "{err}");

    // Non-zero overlay/trailing data: refused instead of silently breaking it.
    let overlay = dir.path().join("overlay");
    let mut overlay_bytes = fs::read(&input).unwrap();
    overlay_bytes.extend_from_slice(b"embedded payload trailer");
    fs::write(&overlay, &overlay_bytes).unwrap();
    let mut overlay_opts = test_opts(overlay);
    overlay_opts.output = Some(dist.clone());
    overlay_opts.output_name = Some("overlay.AppImage".into());
    let err = builder::build(&overlay_opts).unwrap_err().to_string();
    assert!(err.contains("trailing data"), "{err}");

    // Sectionless ELFs (e_shoff = e_shnum = e_shstrndx = 0) must get the same
    // trailing-data guard, and a clean sectionless executable must still work.
    let mut raw_sectionless = fs::read(&input).unwrap();
    raw_sectionless[40..48].fill(0); // e_shoff
    raw_sectionless[60..64].fill(0); // e_shnum + e_shstrndx
    let boundary = ElfFile::parse(&raw_sectionless).unwrap().elf_boundary() as usize;
    let sectionless = raw_sectionless[..boundary].to_vec();
    let sectionless_path = dir.path().join("sectionless");
    fs::write(&sectionless_path, &sectionless).unwrap();
    fs::set_permissions(&sectionless_path, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(run(&sectionless_path, &["sl"]).status.code(), Some(0));
    let mut sec_opts = test_opts(sectionless_path.clone());
    sec_opts.output = Some(dist.clone());
    sec_opts.output_name = Some("sectionless.AppImage".into());
    let sec_result = builder::build(&sec_opts).unwrap();
    assert!(String::from_utf8_lossy(&run(&sec_result.output, &["sl"]).stdout).contains("<sl>"));

    let mut sectionless_overlay = sectionless.clone();
    sectionless_overlay.extend_from_slice(b"embedded payload trailer");
    let sectionless_overlay_path = dir.path().join("sectionless-overlay");
    fs::write(&sectionless_overlay_path, &sectionless_overlay).unwrap();
    let mut sec_overlay_opts = test_opts(sectionless_overlay_path);
    sec_overlay_opts.output = Some(dist.clone());
    sec_overlay_opts.output_name = Some("sectionless-overlay.AppImage".into());
    let err = builder::build(&sec_overlay_opts).unwrap_err().to_string();
    assert!(err.contains("trailing data"), "{err}");

    // Harmless all-zero padding after the ELF is accepted.
    let padded = dir.path().join("padded");
    let mut padded_bytes = fs::read(&input).unwrap();
    padded_bytes.extend_from_slice(&[0u8; 64]);
    fs::write(&padded, &padded_bytes).unwrap();
    let mut padded_opts = test_opts(padded);
    padded_opts.output = Some(dist);
    padded_opts.output_name = Some("padded.AppImage".into());
    let padded_result = builder::build(&padded_opts).unwrap();
    assert_eq!(run(&padded_result.output, &[]).status.code(), Some(0));
}

#[test]
fn refuses_output_colliding_with_desktop_or_icon_inputs() {
    let dir = tempdir().unwrap();
    let Some(input) = compile_static(dir.path(), "collide") else {
        return;
    };

    let desktop_path = dir.path().join("victim.desktop");
    let desktop_content = "[Desktop Entry]\nType=Application\nName=Victim\n";
    fs::write(&desktop_path, desktop_content).unwrap();
    let mut opts = test_opts(input.clone());
    opts.output = Some(dir.path().to_path_buf());
    opts.output_name = Some("victim.desktop".into());
    opts.desktop = Some(desktop_path.clone());
    opts.force = true;
    let err = builder::build(&opts).unwrap_err().to_string();
    assert!(err.contains("same as the input"), "{err}");
    assert_eq!(fs::read_to_string(&desktop_path).unwrap(), desktop_content);

    let icon_path = dir.path().join("victim-icon.png");
    let icon_content = b"icon bytes";
    fs::write(&icon_path, icon_content).unwrap();
    let mut opts = test_opts(input);
    opts.output = Some(dir.path().to_path_buf());
    opts.output_name = Some("victim-icon.png".into());
    opts.icon = Some(icon_path.to_string_lossy().into_owned());
    opts.force = true;
    let err = builder::build(&opts).unwrap_err().to_string();
    assert!(err.contains("same as the input"), "{err}");
    assert_eq!(fs::read(&icon_path).unwrap(), icon_content);
}

#[test]
fn output_is_reproducible() {
    let dir = tempdir().unwrap();
    let Some(input) = compile_static(dir.path(), "repro") else {
        return;
    };
    let icon_path = dir.path().join("icon.bin");
    fs::write(&icon_path, b"deterministic icon bytes").unwrap();
    let desktop_path = dir.path().join("repro.desktop");
    fs::write(
        &desktop_path,
        "[Desktop Entry]\nType=Application\nName=Repro\n",
    )
    .unwrap();

    let build_to = |dist_name: &str| {
        let mut opts = test_opts(input.clone());
        opts.output = Some(dir.path().join(dist_name));
        opts.output_name = Some("repro.AppImage".into());
        opts.icon = Some(icon_path.to_string_lossy().into_owned());
        opts.desktop = Some(desktop_path.clone());
        opts.update_info = Some("zsync|https://example.invalid/repro.zsync".into());
        builder::build(&opts).unwrap()
    };
    let a = build_to("dist-a");
    let b = build_to("dist-b");
    assert_eq!(fs::read(&a.output).unwrap(), fs::read(&b.output).unwrap());
    assert_eq!(a.digest_md5, b.digest_md5);
    let a_zsync = a.zsync.as_ref().unwrap();
    let b_zsync = b.zsync.as_ref().unwrap();
    assert_eq!(a_zsync, &append_suffix(&a.output, ".zsync"));
    assert_eq!(fs::read(a_zsync).unwrap(), fs::read(b_zsync).unwrap());
}

#[test]
fn icon_is_required_and_supports_dummy_and_urls() {
    let dir = tempdir().unwrap();
    let Some(input) = compile_static(dir.path(), "icontool") else {
        return;
    };
    let dist = dir.path().join("dist");

    // No icon: fail rather than embedding a fallback image.
    let mut missing = BuildOptions::new(input.clone());
    missing.output = Some(dist.clone());
    missing.output_name = Some("missing.AppImage".into());
    let err = builder::build(&missing).unwrap_err().to_string();
    assert!(err.contains("no icon specified"), "{err}");
    assert!(err.contains("ICON=DUMMY"), "{err}");
    assert!(!dist.join("missing.AppImage").exists());

    // ICON=DUMMY / --icon DUMMY writes an empty .DirIcon.
    let mut dummy = test_opts(input.clone());
    dummy.output = Some(dist.clone());
    dummy.output_name = Some("dummy.AppImage".into());
    let dummy_result = builder::build(&dummy).unwrap();
    let dummy_files = embedded_files(&dummy_result.output);
    assert!(dummy_files.contains_key(".DirIcon"));
    assert!(dummy_files[".DirIcon"].is_empty());

    // An HTTP(S) icon URL is downloaded and embedded byte-for-byte.
    let icon_bytes = b"\x89PNG\r\n\x1a\nremote-icon".to_vec();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let served = icon_bytes.clone();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = [0u8; 1024];
        let _ = stream.read(&mut request);
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            served.len()
        )
        .unwrap();
        stream.write_all(&served).unwrap();
    });
    let mut remote = test_opts(input.clone());
    remote.output = Some(dist.clone());
    remote.output_name = Some("remote.AppImage".into());
    remote.icon = Some(format!("http://{addr}/icon.png"));
    let remote_result = builder::build(&remote).unwrap();
    server.join().unwrap();
    let remote_files = embedded_files(&remote_result.output);
    assert_eq!(remote_files[".DirIcon"], icon_bytes);
}

#[test]
fn cli_builds_and_inspects_files() {
    let exe = env!("CARGO_BIN_EXE_fake-appimage");
    let help = Command::new(exe).arg("--help").output().unwrap();
    assert!(help.status.success());
    let help_text = String::from_utf8_lossy(&help.stdout);
    assert!(help_text.contains("fake-appimage"));
    assert!(help_text.contains("OUTPATH"));
    assert!(help_text.contains("OUTNAME"));
    assert!(help_text.contains("APPNAME"));
    assert!(help_text.contains("APPIMAGE_ARCH"));
    assert!(help_text.contains("GITHUB_REPOSITORY"));
    assert!(help_text.contains("DESKTOP"));
    assert!(help_text.contains("ICON"));
    assert!(help_text.contains("DUMMY"));
    assert!(!help_text.contains("$0.env"));
    assert!(!help_text.contains("dotenv"));
    assert!(!help_text.contains("ADD_PERMA_ENV_VARS"));
    assert!(!help_text.contains("--env"));
    assert!(!help_text.contains("DEVEL_RELEASE"));
    assert!(!help_text.contains("--devel-release"));
    assert!(help_text.contains("--update-info"));
    assert!(help_text.contains("--inspect"));
    let version = Command::new(exe).arg("--version").output().unwrap();
    assert!(version.status.success());
    assert!(String::from_utf8_lossy(&version.stdout).contains(env!("CARGO_PKG_VERSION")));

    let dir = tempdir().unwrap();
    let home = dir.path().join("home");
    let work = dir.path().join("work");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&work).unwrap();
    let Some(input) = compile_static(dir.path(), "cli-tool") else {
        return;
    };
    let dist = work.join("dist");
    let out = dist.join("cli-tool.AppImage");
    let build = clean_cli(&home)
        .current_dir(&work)
        .env("ICON", "DUMMY")
        .args([
            input.to_str().unwrap(),
            "--output",
            dist.to_str().unwrap(),
            "--name",
            "cli-tool.AppImage",
            "--app-name",
            "CLI Tool",
            "--app-version",
            "7.8.9",
            "--update-info",
            "gh-releases-zsync|example|cli-tool|latest|cli-tool-*.AppImage.zsync",
            "--quiet",
        ])
        .output()
        .unwrap();
    assert!(
        build.status.success(),
        "build failed: {}",
        String::from_utf8_lossy(&build.stderr)
    );
    assert!(build.stdout.is_empty(), "quiet mode should not print");
    assert!(out.exists());
    assert!(append_suffix(&out, ".zsync").exists());
    assert_eq!(run(&out, &["ok"]).status.code(), Some(0));

    let inspect = clean_cli(&home)
        .args(["--inspect", out.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        inspect.status.success(),
        "inspect failed: {}",
        String::from_utf8_lossy(&inspect.stdout)
    );
    let report = String::from_utf8_lossy(&inspect.stdout);
    assert!(report.contains("Fake AppImage:    yes"), "{report}");
    assert!(report.contains("Name:           CLI Tool"), "{report}");
    assert!(report.contains("X-AppImage-Name:    CLI_Tool"), "{report}");
    assert!(report.contains("X-AppImage-Version: 7.8.9"), "{report}");
    assert!(
        report.contains("gh-releases-zsync|example|cli-tool|latest|cli-tool-*.AppImage.zsync"),
        "{report}"
    );

    // Inspecting a plain static ELF is reported as not-a-fake-AppImage.
    let plain = clean_cli(&home)
        .args(["--inspect", input.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(plain.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&plain.stdout).contains("Fake AppImage:    no"));

    // Quiet inspect suppresses the report but preserves the exit status.
    let inspect_quiet = clean_cli(&home)
        .args(["--inspect", out.to_str().unwrap(), "-q"])
        .output()
        .unwrap();
    assert!(inspect_quiet.status.success());
    assert!(inspect_quiet.stdout.is_empty());
    let plain_quiet = clean_cli(&home)
        .args(["--inspect", input.to_str().unwrap(), "-q"])
        .output()
        .unwrap();
    assert_eq!(plain_quiet.status.code(), Some(1));
    assert!(plain_quiet.stdout.is_empty());

    // Removed envs support: --env is not a valid option anymore.
    let bad_env = clean_cli(&home)
        .args([input.to_str().unwrap(), "--env", "MODE=test"])
        .output()
        .unwrap();
    assert_eq!(bad_env.status.code(), Some(2));

    // Explicit empty --id is rejected instead of silently becoming "application".
    let empty_id = clean_cli(&home)
        .env("ICON", "DUMMY")
        .args([
            input.to_str().unwrap(),
            "--id",
            "",
            "-o",
            dist.to_str().unwrap(),
            "-q",
        ])
        .output()
        .unwrap();
    assert_eq!(empty_id.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&empty_id.stderr).contains("--id must not be empty"));

    // Missing icon fails unless ICON=DUMMY or --icon is supplied.
    let no_icon = clean_cli(&home)
        .args([input.to_str().unwrap(), "-o", dist.to_str().unwrap(), "-q"])
        .output()
        .unwrap();
    assert_eq!(no_icon.status.code(), Some(1));
    let no_icon_err = String::from_utf8_lossy(&no_icon.stderr);
    assert!(no_icon_err.contains("no icon specified"), "{no_icon_err}");
    assert!(no_icon_err.contains("ICON=DUMMY"), "{no_icon_err}");

    // Invalid invocations return clap's error exit code (2).
    let bad = clean_cli(&home).output().unwrap();
    assert_eq!(bad.status.code(), Some(2));
}

#[test]
fn cli_honors_desktop_env_var() {
    let dir = tempdir().unwrap();
    let home = dir.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let Some(input) = compile_static(dir.path(), "deskenv") else {
        return;
    };
    let work = dir.path().join("work");
    fs::create_dir_all(&work).unwrap();
    let desktop = dir.path().join("com.example.DesktopEnv.desktop");
    fs::write(
        &desktop,
        "[Desktop Entry]\nType=Application\nName=Desktop Env\nExec=deskenv\nIcon=desk-env\n",
    )
    .unwrap();

    let output = clean_cli(&home)
        .current_dir(&work)
        .env("OUTPATH", "dist")
        .env("OUTNAME", "DesktopEnv.AppImage")
        .env("DESKTOP", &desktop)
        .env("ICON", "DUMMY")
        .arg(&input)
        .arg("-q")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "build failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let files = embedded_files(&work.join("dist/DesktopEnv.AppImage"));
    assert!(files.contains_key("com.example.DesktopEnv.desktop"));
    let text = desktop_text(&files, "com.example.DesktopEnv.desktop");
    assert!(text.contains("Name=Desktop Env\n"), "{text}");
    assert!(text.contains("Icon=desk-env\n"), "{text}");
    assert!(text.contains("X-AppImage-Name=Desktop_Env\n"), "{text}");

    let empty = clean_cli(&home)
        .current_dir(&work)
        .env("OUTPATH", "dist")
        .env("OUTNAME", "EmptyDesktopEnv.AppImage")
        .env("DESKTOP", "")
        .env("ICON", "DUMMY")
        .arg(&input)
        .arg("-q")
        .output()
        .unwrap();
    assert!(
        empty.status.success(),
        "build failed: {}",
        String::from_utf8_lossy(&empty.stderr)
    );
    let files = embedded_files(&work.join("dist/EmptyDesktopEnv.AppImage"));
    assert!(files.contains_key("deskenv.desktop"));
}

#[test]
fn cli_honors_pkgforge_style_env_vars() {
    let dir = tempdir().unwrap();
    let home = dir.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let Some(input) = compile_static(dir.path(), "envtool") else {
        return;
    };
    let work = dir.path().join("work");
    fs::create_dir_all(&work).unwrap();

    let output = clean_cli(&home)
        .current_dir(&work)
        .env("ICON", "DUMMY")
        .env("OUTPATH", "dist")
        .env("OUTNAME", "EnvTool.AppImage")
        .env("APPNAME", "Env App")
        .env("VERSION", "2:3.4.5")
        .env("APPIMAGE_ARCH", "x86_64")
        .env("ARCH", "amd64")
        .env(
            "UPINFO",
            "gh-releases-zsync|env|tool|latest|*amd64.AppImage.zsync",
        )
        .env("ADD_PERMA_ENV_VARS", "A=1\nB=2") // must be ignored (not supported)
        .env("GITHUB_REPOSITORY", "ignored/ignored")
        .env("DEVEL_RELEASE", "1") // must be ignored (not supported)
        .arg(&input)
        .arg("-q")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "build failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let product = work.join("dist/EnvTool.AppImage");
    assert!(product.exists());
    assert_eq!(run(&product, &["env"]).status.code(), Some(0));

    let files = embedded_files(&product);
    assert!(files[".DirIcon"].is_empty());
    let desktop = desktop_text(&files, "envtool.desktop");
    assert!(desktop.contains("Name=Env App\n"), "{desktop}");
    assert!(!desktop.contains("Nightly"), "{desktop}");
    assert!(desktop.contains("X-AppImage-Name=Env_App\n"), "{desktop}");
    assert!(desktop.contains("X-AppImage-Version=3.4.5\n"), "{desktop}");
    assert!(desktop.contains("X-AppImage-Arch=x86_64\n"), "{desktop}");
    let data = fs::read(&product).unwrap();
    let upd = section_bytes(&data, UPD_INFO_SECTION);
    assert!(upd.starts_with(b"gh-releases-zsync|env|tool|latest|*amd64.AppImage.zsync"));

    let report = builder::inspect(&product).unwrap();
    assert!(report.valid);
    let sq = report.squashfs.unwrap();
    assert_eq!(sq.desktop_name.as_deref(), Some("Env App"));
    assert_eq!(sq.appimage_name.as_deref(), Some("Env_App"));
    assert_eq!(sq.appimage_version.as_deref(), Some("3.4.5"));
    assert_eq!(sq.appimage_arch.as_deref(), Some("x86_64"));
    assert_eq!(
        report.update_info.as_deref(),
        Some("gh-releases-zsync|env|tool|latest|*amd64.AppImage.zsync")
    );

    // Explicit flags win over environment variables.
    let overridden = clean_cli(&home)
        .current_dir(&work)
        .env("ICON", "does-not-exist.png")
        .env("OUTPATH", "envdist")
        .env("OUTNAME", "EnvName.AppImage")
        .env("APPNAME", "Env Name")
        .env("VERSION", "9.9.9")
        .env("ARCH", "amd64")
        .args([
            input.to_str().unwrap(),
            "--output",
            "flagdist",
            "--name",
            "FlagName.AppImage",
            "--app-name",
            "Flag Name",
            "--app-version",
            "1.0",
            "--arch",
            "arm64",
            "--icon",
            "DUMMY",
            "-q",
        ])
        .output()
        .unwrap();
    assert!(
        overridden.status.success(),
        "build failed: {}",
        String::from_utf8_lossy(&overridden.stderr)
    );
    assert!(work.join("flagdist/FlagName.AppImage").exists());
    assert!(!work.join("envdist").exists());
    let files = embedded_files(&work.join("flagdist/FlagName.AppImage"));
    let desktop = desktop_text(&files, "envtool.desktop");
    assert!(desktop.contains("Name=Flag Name\n"), "{desktop}");
    assert!(desktop.contains("X-AppImage-Name=Flag_Name\n"), "{desktop}");
    assert!(desktop.contains("X-AppImage-Version=1.0\n"), "{desktop}");
}

#[test]
fn cli_flags_mirror_appimagetool_and_naming_rules() {
    let dir = tempdir().unwrap();
    let home = dir.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let Some(input) = compile_static(dir.path(), "flagtool") else {
        return;
    };
    let work = dir.path().join("work");
    fs::create_dir_all(&work).unwrap();

    // Auto-generated filename in pkgforge format, with verbose output.
    let output = clean_cli(&home)
        .current_dir(&work)
        .env("ICON", "DUMMY")
        .args([
            input.to_str().unwrap(),
            "--app-name",
            "Flag App",
            "--app-version",
            "1:2.0",
            "--appimage-arch",
            "aarch64",
            "--arch",
            "arm64",
            "--output",
            "dist",
            "-v",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "build failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("section details:"), "{stdout}");
    let product = work.join("dist/Flag_App-2.0-anylinux-arm64.AppImage");
    assert!(product.exists(), "missing {}", product.display());
    let files = embedded_files(&product);
    let desktop = desktop_text(&files, "flagtool.desktop");
    assert!(desktop.contains("Name=Flag App\n"));
    assert!(!desktop.contains("Nightly"));
    assert!(desktop.contains("X-AppImage-Name=Flag_App\n"));
    assert!(desktop.contains("X-AppImage-Version=2.0\n"));
    assert!(desktop.contains("X-AppImage-Arch=aarch64\n"));

    // Default naming uses UNKNOWN when no version is available, and "." when
    // OUTPATH is unset.
    let output2 = clean_cli(&home)
        .current_dir(&work)
        .env("ICON", "DUMMY")
        .arg(&input)
        .arg("-q")
        .output()
        .unwrap();
    assert!(
        output2.status.success(),
        "build failed: {}",
        String::from_utf8_lossy(&output2.stderr)
    );
    let arch = detected_arch(&input);
    let default_product = work.join(format!("flagtool-UNKNOWN-anylinux-{arch}.AppImage"));
    assert!(
        default_product.exists(),
        "missing {}",
        default_product.display()
    );

    // -v and -q conflict; clap exits with status 2.
    let conflict = clean_cli(&home)
        .current_dir(&work)
        .args([input.to_str().unwrap(), "-v", "-q"])
        .output()
        .unwrap();
    assert_eq!(conflict.status.code(), Some(2));

    // --license works without an input file.
    let license = clean_cli(&home).arg("--license").output().unwrap();
    assert!(license.status.success());
    let text = String::from_utf8_lossy(&license.stdout);
    assert!(text.contains("Effective license of this binary: MIT"));
    assert!(text.contains("MIT License"));
}

#[test]
fn cli_version_file_github_repository_and_env_validation() {
    let dir = tempdir().unwrap();
    let home = dir.path().join("home");
    fs::create_dir_all(&home).unwrap();
    fs::write(home.join("version"), "4:5.6.7\n").unwrap();
    let Some(input) = compile_static(dir.path(), "hometool") else {
        return;
    };
    let work = dir.path().join("work");
    fs::create_dir_all(&work).unwrap();

    // ~/version is used when VERSION is unset; ARCH drives derived update info.
    let output = clean_cli(&home)
        .current_dir(&work)
        .env("ICON", "DUMMY")
        .env("OUTPATH", "dist")
        .env("OUTNAME", "home.AppImage")
        .env("GITHUB_REPOSITORY", "owner/repo")
        .env("ARCH", "riscv64")
        .env("VERSION", "")
        .env("UPINFO", "")
        .env("DEVEL_RELEASE", "yes") // must be ignored (not supported)
        .arg(&input)
        .arg("-q")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "build failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let product = work.join("dist/home.AppImage");
    let files = embedded_files(&product);
    let desktop = desktop_text(&files, "hometool.desktop");
    assert!(desktop.contains("X-AppImage-Version=5.6.7\n"), "{desktop}");
    assert!(desktop.contains(&format!("X-AppImage-Arch={}\n", detected_arch(&input))));
    let data = fs::read(&product).unwrap();
    let upd = section_bytes(&data, UPD_INFO_SECTION);
    assert!(upd.starts_with(b"gh-releases-zsync|owner|repo|latest|*riscv64.AppImage.zsync"));

    // HOME="" must not make ~/version resolve to ./version in the cwd.
    let nohome = work.join("nohome");
    fs::create_dir_all(&nohome).unwrap();
    fs::write(nohome.join("version"), "7.7.7\n").unwrap();
    let bogus = clean_cli(Path::new(""))
        .current_dir(&nohome)
        .env("ICON", "DUMMY")
        .env("OUTPATH", "dist")
        .env("OUTNAME", "nohome.AppImage")
        .arg(&input)
        .arg("-q")
        .output()
        .unwrap();
    assert!(
        bogus.status.success(),
        "build failed: {}",
        String::from_utf8_lossy(&bogus.stderr)
    );
    let files = embedded_files(&nohome.join("dist/nohome.AppImage"));
    let desktop = desktop_text(&files, "hometool.desktop");
    assert!(
        desktop.contains("X-AppImage-Version=UNKNOWN\n"),
        "{desktop}"
    );
    assert!(!desktop.contains("7.7.7"));

    // Missing input returns clap exit code 2.
    let missing = clean_cli(&home).arg("--inspect").output().unwrap();
    assert_eq!(missing.status.code(), Some(2));
}

#[test]
fn rejects_bad_metadata_inputs_and_32bit_elfs() {
    let dir = tempdir().unwrap();
    let Some(input) = compile_static(dir.path(), "meta") else {
        return;
    };
    let dist = dir.path().join("dist");
    let out = dist.join("meta.AppImage");

    let mut opts = test_opts(input.clone());
    opts.output = Some(dist.clone());
    opts.output_name = Some("meta.AppImage".into());

    // Empty / oversized / multiline update info.
    opts.update_info = Some(String::new());
    assert!(builder::build(&opts)
        .unwrap_err()
        .to_string()
        .contains("--update-info"));
    opts.update_info = Some("x".repeat(1025));
    assert!(builder::build(&opts)
        .unwrap_err()
        .to_string()
        .contains("1024"));
    opts.update_info = Some("a\nb".into());
    assert!(builder::build(&opts)
        .unwrap_err()
        .to_string()
        .contains("single line"));
    opts.update_info = None;

    // Empty version, empty output name, path-like output names, invalid arch.
    opts.app_version = Some("1:".into());
    assert!(builder::build(&opts)
        .unwrap_err()
        .to_string()
        .contains("version"));
    opts.app_version = Some("/".into());
    assert!(builder::build(&opts)
        .unwrap_err()
        .to_string()
        .contains("filename-safe"));
    opts.app_version = None;
    opts.output_name = Some(String::new());
    assert!(builder::build(&opts)
        .unwrap_err()
        .to_string()
        .contains("output filename"));
    for bad_name in [
        "../escape.AppImage",
        "/tmp/absolute.AppImage",
        "sub/foo.AppImage",
        "sub\\foo.AppImage",
        ".",
        "..",
    ] {
        opts.output_name = Some(bad_name.into());
        let err = builder::build(&opts).unwrap_err().to_string();
        assert!(
            err.contains("single file name") || err.contains("regular file name"),
            "{bad_name}: {err}"
        );
    }
    opts.output_name = Some("meta.AppImage".into());
    opts.arch = Some("bad arch".into());
    assert!(builder::build(&opts)
        .unwrap_err()
        .to_string()
        .contains("--arch"));
    opts.arch = None;

    // Malformed GITHUB_REPOSITORY fails instead of becoming bogus update info.
    opts.github_repository = Some("not-a-repo".into());
    let err = builder::build(&opts).unwrap_err().to_string();
    assert!(err.contains("GITHUB_REPOSITORY"), "{err}");
    opts.github_repository = Some("owner/".into());
    let err = builder::build(&opts).unwrap_err().to_string();
    assert!(err.contains("GITHUB_REPOSITORY"), "{err}");
    opts.github_repository = None;

    // Missing desktop file.
    opts.desktop = Some(dir.path().join("missing.desktop"));
    assert!(builder::build(&opts).is_err());
    // --id cannot be combined with --desktop.
    let valid_desktop = dir.path().join("valid.desktop");
    fs::write(
        &valid_desktop,
        "[Desktop Entry]\nType=Application\nName=Valid\n",
    )
    .unwrap();
    opts.desktop = Some(valid_desktop.clone());
    opts.id = Some("explicit-id".into());
    let err = builder::build(&opts).unwrap_err().to_string();
    assert!(
        err.contains("--id cannot be combined with --desktop"),
        "{err}"
    );
    opts.id = None;
    opts.desktop = None;
    // Empty icon.
    let empty_icon = dir.path().join("empty.png");
    fs::write(&empty_icon, b"").unwrap();
    opts.icon = Some(empty_icon.to_string_lossy().into_owned());
    assert!(builder::build(&opts)
        .unwrap_err()
        .to_string()
        .contains("icon file is empty"));
    // Desktop Type=Link is rejected.
    let link_desktop = dir.path().join("link.desktop");
    fs::write(&link_desktop, "[Desktop Entry]\nType=Link\nName=Link\n").unwrap();
    opts.icon = Some("DUMMY".into());
    opts.desktop = Some(link_desktop);
    assert!(builder::build(&opts)
        .unwrap_err()
        .to_string()
        .contains("Type must be Application"));
    // None of these failed attempts should have created the output.
    assert!(!out.exists());

    // 32-bit ELF inputs are rejected.
    let mut elf32 = fs::read(&input).unwrap();
    elf32[4] = 1; // ELFCLASS32
    let elf32_path = dir.path().join("thirtytwo");
    fs::write(&elf32_path, &elf32).unwrap();
    let mut opts32 = test_opts(elf32_path);
    opts32.output = Some(dist);
    opts32.output_name = Some("thirtytwo.AppImage".into());
    let err = builder::build(&opts32).unwrap_err().to_string();
    assert!(err.contains("32-bit ELF files are not supported"), "{err}");
}

#[test]
fn output_path_and_permissions_checks() {
    let dir = tempdir().unwrap();
    let Some(input) = compile_static(dir.path(), "perm") else {
        return;
    };
    let blocker = dir.path().join("not-a-dir");
    fs::write(&blocker, b"file").unwrap();
    let mut opts = test_opts(input.clone());
    opts.output = Some(blocker);
    opts.output_name = Some("out.AppImage".into());
    let err = builder::build(&opts).unwrap_err().to_string();
    assert!(err.contains("not a directory"), "{err}");

    // Output directory gets created recursively.
    let nested = dir.path().join("a/b/c");
    let mut ok = test_opts(input);
    ok.output = Some(nested.clone());
    ok.output_name = Some("nested.AppImage".into());
    let result = builder::build(&ok).unwrap();
    assert_eq!(result.output, nested.join("nested.AppImage"));
    assert!(result.output.exists());
}
