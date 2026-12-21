//! Desktop entry generation, validation, and editing.
//!
//! The desktop file stored in the dummy SquashFS is what AppImage integration
//! tools read to learn the application's name, icon name, and desktop ID. This
//! module either generates a minimal freedesktop `.desktop` entry or augments
//! a user-supplied one, always adding the `X-AppImage-*` metadata keys that
//! pkgforge's appimagetool also writes.

use std::collections::HashMap;

use crate::error::{Error, Result};

pub const APPIMAGE_NAME_KEY: &str = "X-AppImage-Name";
pub const APPIMAGE_VERSION_KEY: &str = "X-AppImage-Version";
pub const APPIMAGE_ARCH_KEY: &str = "X-AppImage-Arch";

pub struct DesktopRequest<'a> {
    /// Existing `.desktop` content, if the user supplied one.
    pub source: Option<&'a str>,
    /// Basename of the existing `.desktop` file (required when `source` is
    /// `Some`). It must end in `.desktop`.
    pub source_file_name: Option<&'a str>,
    /// Sanitized application ID used for generated file names and the
    /// default icon name.
    pub id: &'a str,
    pub name_override: Option<&'a str>,
    pub exec_override: Option<&'a str>,
    pub comment: Option<&'a str>,
    pub categories: Option<&'a str>,
    /// `Some(true)` forces `Terminal=true`; `None` keeps an existing value
    /// (or uses `false` for generated files).
    pub terminal: Option<bool>,
    pub version: &'a str,
    pub arch: &'a str,
    pub default_name: &'a str,
    /// Already quoted/escaped for the `Exec=` key.
    pub default_exec: &'a str,
}

#[derive(Debug, Clone)]
pub struct DesktopInfo {
    pub file_name: String,
    pub content: String,
    /// Raw human-readable application name (the desktop entry's `Name=`).
    pub name: String,
    /// Sanitized application name used for `X-AppImage-Name=` and automatic
    /// output filenames, matching pkgforge appimagetool's naming rule.
    pub appimage_name: String,
    pub exec: String,
    pub icon: String,
    pub app_version: String,
}

fn desktop_err<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::Desktop(msg.into()))
}

/// Sanitize a string for use in an AppImage output filename.
///
/// Mirrors pkgforge appimagetool's `sanitize_filename`: whitespace, control
/// characters, and `" : > < * | ? / \ NUL` become `_`; trailing underscores
/// are trimmed.
pub fn sanitize_filename(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_whitespace()
                || c.is_control()
                || matches!(
                    c,
                    '"' | ':' | '>' | '<' | '*' | '|' | '?' | '/' | '\\' | '\0'
                )
            {
                '_'
            } else {
                c
            }
        })
        .collect::<String>()
        .trim_end_matches('_')
        .to_string()
}

/// Turn an arbitrary name into a safe desktop-file ID (without `.desktop`).
///
/// Only ASCII letters, digits, `.`, `_`, `+`, and `-` are kept; everything else
/// becomes `-`. Leading/trailing `-` and `.` are trimmed.
pub fn sanitize_id(raw: &str) -> String {
    let mut s = raw.trim();
    if s.len() >= 8 && s.as_bytes()[s.len() - 8..].eq_ignore_ascii_case(b".desktop") {
        s = &s[..s.len() - 8];
    }
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '+' | '-') {
            out.push(ch);
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches(|c| c == '-' || c == '.');
    let mut result = if trimmed.is_empty() {
        "application".to_string()
    } else {
        trimmed.to_string()
    };
    if result.len() > 200 {
        result.truncate(200);
        while result.ends_with('-') || result.ends_with('.') {
            result.pop();
        }
        if result.is_empty() {
            result.push_str("application");
        }
    }
    result
}

/// Validate the basename of a user-supplied `.desktop` file.
pub fn validate_source_file_name(file_name: &str) -> Result<String> {
    if file_name.is_empty()
        || file_name == ".desktop"
        || file_name.contains('/')
        || file_name.contains('\\')
        || file_name.contains('\0')
        || file_name.contains('\n')
        || file_name.contains('\r')
    {
        return desktop_err(format!("invalid desktop file name {file_name:?}"));
    }
    if !file_name.ends_with(".desktop") {
        return desktop_err(format!(
            "desktop file must have a .desktop extension, got {file_name:?}"
        ));
    }
    if file_name.len() > 255 {
        return desktop_err("desktop file name is longer than 255 bytes");
    }
    Ok(file_name.to_string())
}

fn validate_value(field: &str, value: &str) -> Result<String> {
    if value.chars().any(char::is_control) {
        return desktop_err(format!("{field} must not contain control characters"));
    }
    Ok(value.trim().to_string())
}

/// Escape backslashes for values written into desktop entry string fields.
/// Control characters (including newlines) are rejected by `validate_value`.
fn escape_desktop_value(value: &str) -> String {
    value.replace('\\', "\\\\")
}

fn normalize_categories(value: &str) -> Result<String> {
    let mut v = validate_value("Categories", value)?;
    if v.is_empty() {
        return desktop_err("Categories must not be empty");
    }
    if !v.ends_with(';') {
        v.push(';');
    }
    Ok(v)
}

/// Quote one argument for the freedesktop `Exec=` key.
///
/// Field codes are escaped by doubling `%`, and characters outside the
/// spec's safe set trigger double-quoting with `"`, `` ` ``, `$`, and `\`
/// escaped by a backslash.
pub fn quote_exec_arg(arg: &str) -> Result<String> {
    if arg.is_empty() {
        return desktop_err("command must not be empty");
    }
    if arg.contains('\n') || arg.contains('\r') || arg.contains('\0') {
        return desktop_err("command must not contain line breaks or NUL bytes");
    }
    let escaped_field_codes = arg.replace('%', "%%");
    let safe = escaped_field_codes.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(c, '_' | '@' | '%' | '+' | '=' | ':' | ',' | '.' | '/' | '-')
    });
    if safe {
        return Ok(escaped_field_codes);
    }
    let mut out = String::with_capacity(escaped_field_codes.len() + 2);
    out.push('"');
    for ch in escaped_field_codes.chars() {
        if matches!(ch, '"' | '`' | '$' | '\\') {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    Ok(out)
}

fn normalize_text(text: &str) -> String {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    text.replace("\r\n", "\n").replace('\r', "\n")
}

fn is_group_header(line: &str) -> bool {
    let t = line.trim();
    t.len() >= 2 && t.starts_with('[') && t.ends_with(']')
}

fn find_main_group(lines: &[&str]) -> Option<(usize, usize)> {
    let start = lines
        .iter()
        .position(|line| line.trim() == "[Desktop Entry]")?;
    let end = lines[start + 1..]
        .iter()
        .position(|line| is_group_header(line))
        .map(|rel| start + 1 + rel)
        .unwrap_or(lines.len());
    Some((start, end))
}

fn split_key_line(line: &str) -> Option<(&str, &str)> {
    let trimmed_start = line.trim_start();
    if trimmed_start.starts_with('#') || trimmed_start.starts_with(';') {
        return None;
    }
    let eq = line.find('=')?;
    let key = line[..eq].trim();
    if key.is_empty() || key.chars().any(char::is_whitespace) || key.starts_with('[') {
        return None;
    }
    Some((key, line[eq + 1..].trim()))
}

fn main_group_values(normalized: &str) -> Option<HashMap<String, String>> {
    let lines: Vec<&str> = normalized.split('\n').collect();
    let (start, end) = find_main_group(&lines)?;
    let mut map = HashMap::new();
    for line in &lines[start + 1..end] {
        if let Some((key, value)) = split_key_line(line) {
            map.entry(key.to_string())
                .or_insert_with(|| value.to_string());
        }
    }
    Some(map)
}

/// Read a key from the `[Desktop Entry]` group of an existing desktop file.
pub fn read_desktop_key(content: &str, key: &str) -> Option<String> {
    let normalized = normalize_text(content);
    main_group_values(&normalized)?.get(key).cloned()
}

/// Read all key/value pairs from the `[Desktop Entry]` group (for inspection).
pub fn read_desktop_keys(content: &str) -> Vec<(String, String)> {
    let normalized = normalize_text(content);
    let Some(map) = main_group_values(&normalized) else {
        return Vec::new();
    };
    let mut pairs: Vec<(String, String)> = map.into_iter().collect();
    pairs.sort();
    pairs
}

/// Return an existing `X-AppImage-Version` value from a desktop entry.
pub fn existing_appimage_version(content: &str) -> Option<String> {
    read_desktop_key(content, APPIMAGE_VERSION_KEY)
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Generate or augment a desktop entry and add AppImage metadata keys.
pub fn prepare_desktop(req: &DesktopRequest<'_>) -> Result<DesktopInfo> {
    let version = validate_value("app version", req.version)?;
    if version.is_empty() {
        return desktop_err("app version must not be empty");
    }
    let arch = validate_value("architecture", req.arch)?;
    if arch.is_empty() {
        return desktop_err("architecture must not be empty");
    }

    match req.source {
        None => build_default(req, &version, &arch),
        Some(source) => augment_source(req, source, &version, &arch),
    }
}

fn validate_override(field: &str, value: Option<&str>) -> Result<Option<String>> {
    match value {
        Some(v) => {
            let cleaned = validate_value(field, v)?;
            if cleaned.is_empty() {
                return desktop_err(format!("{field} must not be empty"));
            }
            Ok(Some(cleaned))
        }
        None => Ok(None),
    }
}

fn resolve_text_field(
    field: &str,
    override_value: Option<&str>,
    existing: Option<&str>,
    default: &str,
) -> Result<String> {
    if let Some(value) = override_value {
        let cleaned = validate_value(field, value)?;
        if cleaned.is_empty() {
            return desktop_err(format!("{field} must not be empty"));
        }
        return Ok(cleaned);
    }
    if let Some(value) = existing.map(str::trim).filter(|v| !v.is_empty()) {
        return Ok(value.to_string());
    }
    let fallback = validate_value(field, default)?;
    if fallback.is_empty() {
        return desktop_err(format!("{field} must not be empty"));
    }
    Ok(fallback)
}

fn appimage_identity(name: &str) -> Result<String> {
    let identity = sanitize_filename(name);
    if identity.is_empty() {
        return desktop_err("application name must contain at least one filename-safe character");
    }
    Ok(identity)
}

fn build_default(req: &DesktopRequest<'_>, version: &str, arch: &str) -> Result<DesktopInfo> {
    let name = resolve_text_field("Name", req.name_override, None, req.default_name)?;
    let exec = resolve_text_field("Exec", req.exec_override, None, req.default_exec)?;
    let comment = validate_override("Comment", req.comment)?;
    let categories = match req.categories {
        Some(v) => Some(normalize_categories(v)?),
        None => None,
    };
    let icon = sanitize_id(req.id);
    let appimage_name = appimage_identity(&name)?;

    let mut lines: Vec<String> = Vec::new();
    lines.push("[Desktop Entry]".into());
    lines.push("Type=Application".into());
    lines.push(format!("Name={}", escape_desktop_value(&name)));
    if let Some(comment) = &comment {
        lines.push(format!("Comment={}", escape_desktop_value(comment)));
    }
    lines.push(format!("Exec={exec}"));
    lines.push(format!("Icon={icon}"));
    lines.push(format!(
        "Terminal={}",
        if req.terminal.unwrap_or(false) {
            "true"
        } else {
            "false"
        }
    ));
    if let Some(categories) = &categories {
        lines.push(format!("Categories={}", escape_desktop_value(categories)));
    }
    lines.push(format!("{APPIMAGE_NAME_KEY}={appimage_name}"));
    lines.push(format!(
        "{APPIMAGE_VERSION_KEY}={}",
        escape_desktop_value(version)
    ));
    lines.push(format!("{APPIMAGE_ARCH_KEY}={arch}"));

    Ok(DesktopInfo {
        file_name: format!("{icon}.desktop"),
        content: lines.join("\n") + "\n",
        name,
        appimage_name,
        exec,
        icon,
        app_version: version.to_string(),
    })
}

fn augment_source(
    req: &DesktopRequest<'_>,
    source: &str,
    version: &str,
    arch: &str,
) -> Result<DesktopInfo> {
    let file_name = match req.source_file_name {
        Some(name) => validate_source_file_name(name)?,
        None => return desktop_err("source desktop file name is missing"),
    };
    let normalized = normalize_text(source);
    let lines: Vec<&str> = normalized.split('\n').collect();
    let Some((group_start, group_end)) = find_main_group(&lines) else {
        return desktop_err("desktop file is missing a [Desktop Entry] group");
    };

    let mut existing: HashMap<String, String> = HashMap::new();
    for line in &lines[group_start + 1..group_end] {
        if let Some((key, value)) = split_key_line(line) {
            existing
                .entry(key.to_string())
                .or_insert_with(|| value.to_string());
        }
    }

    // Every non-empty Type entry must be exactly Application; duplicate Type
    // entries are normalized to a single Type=Application below.
    let type_values: Vec<&str> = lines[group_start + 1..group_end]
        .iter()
        .filter_map(|line| split_key_line(line))
        .filter(|(key, _)| *key == "Type")
        .map(|(_, value)| value.trim())
        .collect();
    if let Some(bad) = type_values
        .iter()
        .find(|value| !value.is_empty() && **value != "Application")
    {
        return desktop_err(format!(
            "desktop entry Type must be Application, got {bad:?}"
        ));
    }

    let name_from_existing = existing
        .get("Name")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    let name_needs_write = req.name_override.is_some() || name_from_existing.is_none();
    let name = resolve_text_field(
        "Name",
        req.name_override,
        name_from_existing,
        req.default_name,
    )?;
    let appimage_name = appimage_identity(&name)?;

    let exec_from_existing = existing
        .get("Exec")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    let exec_needs_write = req.exec_override.is_some() || exec_from_existing.is_none();
    let exec = resolve_text_field(
        "Exec",
        req.exec_override,
        exec_from_existing,
        req.default_exec,
    )?;

    let icon_from_existing = existing
        .get("Icon")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let icon_needs_write = icon_from_existing.is_none();
    let icon = icon_from_existing.unwrap_or_else(|| req.id.to_string());

    let comment = validate_override("Comment", req.comment)?;
    let categories = match req.categories {
        Some(v) => Some(normalize_categories(v)?),
        None => None,
    };

    // Copy the main group, removing keys that are replaced below.
    let mut main_lines: Vec<String> = Vec::new();
    for line in &lines[group_start + 1..group_end] {
        if let Some((key, _)) = split_key_line(line) {
            let drop = matches!(
                key,
                APPIMAGE_NAME_KEY | APPIMAGE_VERSION_KEY | APPIMAGE_ARCH_KEY
            ) || key == "Type"
                || (key == "Name" && name_needs_write)
                || (key == "Exec" && exec_needs_write)
                || (key == "Icon" && icon_needs_write)
                || (key == "Terminal" && req.terminal.is_some())
                || (key == "Comment" && comment.is_some())
                || (key == "Categories" && categories.is_some());
            if drop {
                continue;
            }
        }
        main_lines.push((*line).to_string());
    }
    while main_lines.last().is_some_and(|l| l.trim().is_empty()) {
        main_lines.pop();
    }

    main_lines.push("Type=Application".into());
    if name_needs_write {
        main_lines.push(format!("Name={}", escape_desktop_value(&name)));
    }
    if exec_needs_write {
        main_lines.push(format!("Exec={exec}"));
    }
    if icon_needs_write {
        main_lines.push(format!("Icon={icon}"));
    }
    if let Some(terminal) = req.terminal {
        main_lines.push(format!(
            "Terminal={}",
            if terminal { "true" } else { "false" }
        ));
    }
    if let Some(comment) = &comment {
        main_lines.push(format!("Comment={}", escape_desktop_value(comment)));
    }
    if let Some(categories) = &categories {
        main_lines.push(format!("Categories={}", escape_desktop_value(categories)));
    }
    main_lines.push(format!("{APPIMAGE_NAME_KEY}={appimage_name}"));
    main_lines.push(format!(
        "{APPIMAGE_VERSION_KEY}={}",
        escape_desktop_value(version)
    ));
    main_lines.push(format!("{APPIMAGE_ARCH_KEY}={arch}"));

    // Reassemble: prefix (including the [Desktop Entry] header), main group,
    // then any remaining groups separated by a blank line.
    let mut out_lines: Vec<String> = lines[..=group_start]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    out_lines.extend(main_lines);
    let mut trailing: Vec<String> = lines[group_end..]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    while trailing.last().is_some_and(|l| l.trim().is_empty()) {
        trailing.pop();
    }
    while trailing.first().is_some_and(|l| l.trim().is_empty()) {
        trailing.remove(0);
    }
    if !trailing.is_empty() {
        out_lines.push(String::new());
        out_lines.extend(trailing);
    }
    let mut content = out_lines.join("\n");
    if !content.ends_with('\n') {
        content.push('\n');
    }

    Ok(DesktopInfo {
        file_name,
        content,
        name,
        appimage_name,
        exec,
        icon,
        app_version: version.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_request<'a>() -> DesktopRequest<'a> {
        DesktopRequest {
            source: None,
            source_file_name: None,
            id: "demo",
            name_override: None,
            exec_override: None,
            comment: None,
            categories: None,
            terminal: None,
            version: "1.2.3",
            arch: "x86_64",
            default_name: "demo",
            default_exec: "demo",
        }
    }

    #[test]
    fn sanitizes_ids() {
        assert_eq!(sanitize_id("My App"), "My-App");
        assert_eq!(sanitize_id("com.example.App.desktop"), "com.example.App");
        assert_eq!(sanitize_id("  weird///name  "), "weird-name");
        assert_eq!(sanitize_id("..."), "application");
        assert_eq!(sanitize_id(""), "application");
        assert_eq!(sanitize_id("../escape"), "escape");
        // Non-ASCII text around the ".desktop" suffix must not panic on slicing.
        assert_eq!(sanitize_id("aébbbbbbb"), "a-bbbbbbb");
        assert_eq!(sanitize_id("aé.desktop"), "a");
        assert_eq!(sanitize_id("éééééééé.desktop"), "application");
    }

    #[test]
    fn sanitizes_filenames_like_appimagetool() {
        assert_eq!(sanitize_filename("hello world"), "hello_world");
        assert_eq!(sanitize_filename("app:name"), "app_name");
        assert_eq!(sanitize_filename("My App 2.0"), "My_App_2.0");
        assert_eq!(sanitize_filename("a/b\\c?d"), "a_b_c_d");
        assert_eq!(sanitize_filename("trailing___"), "trailing");
        assert_eq!(sanitize_filename(""), "");
    }

    #[test]
    fn quotes_exec_arguments() {
        assert_eq!(quote_exec_arg("hello").unwrap(), "hello");
        assert_eq!(quote_exec_arg("my tool").unwrap(), "\"my tool\"");
        assert_eq!(quote_exec_arg("100%").unwrap(), "100%%");
        assert_eq!(quote_exec_arg("a$b").unwrap(), "\"a\\$b\"");
        assert!(quote_exec_arg("a\nb").is_err());
    }

    #[test]
    fn builds_default_desktop_entry() {
        let info = prepare_desktop(&base_request()).unwrap();
        assert_eq!(info.file_name, "demo.desktop");
        assert_eq!(info.name, "demo");
        assert_eq!(info.appimage_name, "demo");
        assert_eq!(info.icon, "demo");
        assert_eq!(info.app_version, "1.2.3");
        assert!(info.content.contains("Type=Application\n"));
        assert!(info.content.contains("Name=demo\n"));
        assert!(info.content.contains("Exec=demo\n"));
        assert!(info.content.contains("Icon=demo\n"));
        assert!(info.content.contains("X-AppImage-Name=demo\n"));
        assert!(info.content.contains("X-AppImage-Version=1.2.3\n"));
        assert!(info.content.contains("X-AppImage-Arch=x86_64\n"));
    }

    #[test]
    fn appimage_name_is_sanitized_but_desktop_name_stays_raw() {
        let req = DesktopRequest {
            name_override: Some("My App"),
            ..base_request()
        };
        let info = prepare_desktop(&req).unwrap();
        assert_eq!(info.name, "My App");
        assert_eq!(info.appimage_name, "My_App");
        assert!(info.content.contains("Name=My App\n"));
        assert!(info.content.contains("X-AppImage-Name=My_App\n"));
    }

    #[test]
    fn augments_custom_desktop_entry() {
        let source = "[Desktop Entry]\nName=Old\nExec=old --flag\nIcon=old-icon\n\
                      X-AppImage-Name=Stale\nX-AppImage-Version=0.1\nX-AppImage-Arch=mips\n\n\
                      [Desktop Action new]\nName=New Window\nExec=old --new\n";
        let req = DesktopRequest {
            source: Some(source),
            source_file_name: Some("custom.desktop"),
            id: "ignored",
            name_override: Some("New Name"),
            exec_override: None,
            comment: Some("A comment"),
            categories: Some("Utility;Development"),
            terminal: Some(true),
            version: "2.0",
            arch: "aarch64",
            default_name: "fallback",
            default_exec: "fallback",
        };
        let info = prepare_desktop(&req).unwrap();
        assert_eq!(info.file_name, "custom.desktop");
        assert_eq!(info.name, "New Name");
        assert_eq!(info.exec, "old --flag");
        assert_eq!(info.icon, "old-icon");
        assert_eq!(info.content.matches("X-AppImage-Name=").count(), 1);
        assert!(info.content.contains("X-AppImage-Name=New_Name\n"));
        assert!(info.content.contains("X-AppImage-Version=2.0\n"));
        assert!(info.content.contains("X-AppImage-Arch=aarch64\n"));
        assert!(!info.content.contains("Stale"));
        assert!(!info.content.contains("X-AppImage-Version=0.1"));
        assert!(info.content.contains("Terminal=true\n"));
        assert!(info.content.contains("Comment=A comment\n"));
        assert!(info.content.contains("Categories=Utility;Development;\n"));
        // Action groups must survive untouched.
        assert!(info
            .content
            .contains("[Desktop Action new]\nName=New Window\nExec=old --new\n"));
    }

    #[test]
    fn normalizes_desktop_type_entries() {
        let source = "[Desktop Entry]\nType=Application\nType=Application\nName=Demo\n";
        let req = DesktopRequest {
            source: Some(source),
            source_file_name: Some("demo.desktop"),
            id: "demo",
            ..base_request()
        };
        let info = prepare_desktop(&req).unwrap();
        assert_eq!(info.content.matches("Type=").count(), 1);
        assert!(info.content.contains("Type=Application\n"));

        let lower = "[Desktop Entry]\nType=application\nName=Demo\n";
        let req_lower = DesktopRequest {
            source: Some(lower),
            source_file_name: Some("demo.desktop"),
            id: "demo",
            ..base_request()
        };
        let err = prepare_desktop(&req_lower).unwrap_err().to_string();
        assert!(err.contains("Type must be Application"), "{err}");
    }

    #[test]
    fn handles_crlf_bom_and_preserves_locale_fields() {
        let source = "\u{feff}[Desktop Entry]\r\nType=Application\r\nName=Demo\r\n\
                      Name[de]=Demo DE\r\nExec=demo %U\r\nComment=Hello\r\n\r\n\
                      [Desktop Action new]\r\nName=New Window\r\nExec=demo --new\r\n";
        let req = DesktopRequest {
            source: Some(source),
            source_file_name: Some("demo.desktop"),
            id: "demo",
            ..base_request()
        };
        let info = prepare_desktop(&req).unwrap();
        assert!(!info.content.contains('\r'));
        assert!(info.content.contains("Name=Demo\nName[de]=Demo DE\n"));
        assert!(info.content.contains("Comment=Hello\n"));
        assert!(info.content.contains("X-AppImage-Name=Demo\n"));
        assert!(info
            .content
            .contains("[Desktop Action new]\nName=New Window\nExec=demo --new\n"));
    }

    #[test]
    fn escapes_backslashes_in_written_values() {
        let req = DesktopRequest {
            name_override: Some("A\\B"),
            comment: Some("C:\\temp"),
            version: "1\\2",
            ..base_request()
        };
        let info = prepare_desktop(&req).unwrap();
        assert_eq!(info.name, "A\\B");
        assert_eq!(info.appimage_name, "A_B");
        assert!(info.content.contains("Name=A\\\\B\n"), "{}", info.content);
        assert!(info.content.contains("Comment=C:\\\\temp\n"));
        assert!(info.content.contains("X-AppImage-Name=A_B\n"));
        assert!(info.content.contains("X-AppImage-Version=1\\\\2\n"));
    }

    #[test]
    fn rejects_control_characters_in_values() {
        let req = DesktopRequest {
            name_override: Some("Bad\tName"),
            ..base_request()
        };
        assert!(prepare_desktop(&req).is_err());
        let req = DesktopRequest {
            comment: Some("line\x07bell"),
            ..base_request()
        };
        assert!(prepare_desktop(&req).is_err());
    }

    #[test]
    fn fills_missing_required_keys_in_custom_entry() {
        let source = "[Desktop Entry]\nType=Application\nName=Demo\n";
        let req = DesktopRequest {
            source: Some(source),
            source_file_name: Some("demo.desktop"),
            id: "demo",
            ..base_request()
        };
        let info = prepare_desktop(&req).unwrap();
        assert!(info.content.contains("Exec=demo\n"));
        assert!(info.content.contains("Icon=demo\n"));
        assert!(info.content.contains("X-AppImage-Name=Demo\n"));
    }

    #[test]
    fn rejects_non_application_type_and_bad_source_name() {
        let source = "[Desktop Entry]\nType=Link\nName=Demo\n";
        let req = DesktopRequest {
            source: Some(source),
            source_file_name: Some("demo.desktop"),
            id: "demo",
            ..base_request()
        };
        assert!(prepare_desktop(&req).is_err());

        let req = DesktopRequest {
            source_file_name: Some("not-a-desktop-file"),
            ..base_request()
        };
        assert!(validate_source_file_name(req.source_file_name.unwrap()).is_err());
    }
}
