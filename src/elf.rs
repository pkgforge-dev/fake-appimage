//! Minimal, dependency-free ELF64 reader/editor.
//!
//! Only the pieces needed by fake-appimage live here: validating that an input
//! is a statically linked 64-bit executable, reading sections, and appending
//! new non-allocated sections without disturbing any loadable segment or
//! existing section. Both little-endian and big-endian ELF64 files are
//! supported; 32-bit ELF files are rejected.
//!
//! The section editor works by *appending* to the file:
//!
//! ```text
//! original ELF bytes
//! new section payloads       (non-allocated, outside every PT_LOAD)
//! new .shstrtab              (original name table + appended names)
//! padding to 8 bytes
//! new section header table   (e_shoff now points here)
//! ```
//!
//! Old section payloads, program headers, and the section header bytes of
//! untouched sections stay valid. Only e_shoff/e_shentsize/e_shnum/e_shstrndx
//! (and optionally the AppImage magic bytes plus EI_PAD zeros at offset 8) are
//! rewritten in the ELF header.

use std::collections::{HashMap, HashSet};

use crate::error::{Error, Result};

pub const ELF_MAGIC: &[u8; 4] = b"\x7fELF";
pub const APPIMAGE_MAGIC: &[u8; 3] = b"AI\x02";
pub const APPIMAGE_MAGIC_OFFSET: usize = 8;

pub const ELFCLASS64: u8 = 2;
pub const ELFHEADER64_SIZE: usize = 64;
pub const ELFPHDR64_SIZE: usize = 56;
pub const ELFSHDR64_SIZE: usize = 64;
pub const ELFSHDR64_ALIGN: usize = 8;

pub const ET_EXEC: u16 = 2;
pub const ET_DYN: u16 = 3;

pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;
pub const PT_INTERP: u32 = 3;

pub const SHT_NULL: u32 = 0;
pub const SHT_PROGBITS: u32 = 1;
pub const SHT_STRTAB: u32 = 3;
pub const SHT_DYNAMIC: u32 = 6;
pub const SHT_NOBITS: u32 = 8;

pub const SHF_ALLOC: u64 = 0x2;

pub const DT_NULL: u64 = 0;
pub const DT_NEEDED: u64 = 1;
pub const DT_SONAME: u64 = 14;
pub const DT_FLAGS_1: u64 = 0x6fff_fffb;
pub const DF_1_PIE: u64 = 0x0800_0000;

pub const SHN_UNDEF: u16 = 0;
pub const SHN_LORESERVE: u16 = 0xFF00;
pub const SHN_XINDEX: u16 = 0xFFFF;
pub const PN_XNUM: u16 = 0xFFFF;

fn elf_err<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::Elf(msg.into()))
}

fn read_u16(data: &[u8], off: u64, little: bool) -> Option<u16> {
    let off = usize::try_from(off).ok()?;
    let bytes: [u8; 2] = data.get(off..off.checked_add(2)?)?.try_into().ok()?;
    Some(if little {
        u16::from_le_bytes(bytes)
    } else {
        u16::from_be_bytes(bytes)
    })
}

fn read_u32(data: &[u8], off: u64, little: bool) -> Option<u32> {
    let off = usize::try_from(off).ok()?;
    let bytes: [u8; 4] = data.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(if little {
        u32::from_le_bytes(bytes)
    } else {
        u32::from_be_bytes(bytes)
    })
}

fn read_u64(data: &[u8], off: u64, little: bool) -> Option<u64> {
    let off = usize::try_from(off).ok()?;
    let bytes: [u8; 8] = data.get(off..off.checked_add(8)?)?.try_into().ok()?;
    Some(if little {
        u64::from_le_bytes(bytes)
    } else {
        u64::from_be_bytes(bytes)
    })
}

fn slice_at(data: &[u8], off: u64, len: u64) -> Option<&[u8]> {
    let start = usize::try_from(off).ok()?;
    let end = usize::try_from(off.checked_add(len)?).ok()?;
    data.get(start..end)
}

fn write_u16(buf: &mut [u8], off: usize, value: u16, little: bool) {
    let bytes = if little {
        value.to_le_bytes()
    } else {
        value.to_be_bytes()
    };
    buf[off..off + 2].copy_from_slice(&bytes);
}

fn write_u64(buf: &mut [u8], off: usize, value: u64, little: bool) {
    let bytes = if little {
        value.to_le_bytes()
    } else {
        value.to_be_bytes()
    };
    buf[off..off + 8].copy_from_slice(&bytes);
}

fn push_u32(out: &mut Vec<u8>, value: u32, little: bool) {
    out.extend_from_slice(&if little {
        value.to_le_bytes()
    } else {
        value.to_be_bytes()
    });
}

fn push_u64(out: &mut Vec<u8>, value: u64, little: bool) {
    out.extend_from_slice(&if little {
        value.to_le_bytes()
    } else {
        value.to_be_bytes()
    });
}

#[derive(Debug, Clone)]
pub struct ProgramHeader {
    pub p_type: u32,
    pub p_flags: u32,
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_paddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
    pub p_align: u64,
}

#[derive(Debug, Clone, Default)]
pub struct SectionHeader {
    pub name_off: u32,
    pub sh_type: u32,
    pub flags: u64,
    pub addr: u64,
    pub offset: u64,
    pub size: u64,
    pub link: u32,
    pub info: u32,
    pub addralign: u64,
    pub entsize: u64,
}

#[derive(Debug, Clone)]
pub struct SectionLayout {
    /// New/target section name -> (file offset, size).
    pub sections: HashMap<String, (u64, u64)>,
}

#[derive(Debug, Default)]
struct DynamicInfo {
    has_table: bool,
    needed: bool,
    soname: bool,
    flags_1: u64,
}

/// Parsed view of an ELF64 file (little- or big-endian).
pub struct ElfFile<'a> {
    data: &'a [u8],
    pub little_endian: bool,
    pub e_type: u16,
    pub e_machine: u16,
    pub e_version: u32,
    pub e_entry: u64,
    pub e_phoff: u64,
    pub e_shoff: u64,
    pub e_flags: u32,
    pub e_ehsize: u16,
    pub e_phentsize: u16,
    pub e_phnum: u16,
    pub e_shentsize: u16,
    pub e_shnum: u16,
    pub e_shstrndx: u16,
    pub program_headers: Vec<ProgramHeader>,
    pub sections: Vec<SectionHeader>,
    pub section_names: Vec<String>,
    shstrtab_data: Vec<u8>,
}

impl<'a> ElfFile<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        if data.len() < 16 {
            return elf_err("file is too short to be an ELF file");
        }
        if &data[..4] != ELF_MAGIC {
            return elf_err("file does not start with the ELF magic");
        }
        match data[4] {
            ELFCLASS64 => {}
            1 => {
                return elf_err(
                    "32-bit ELF files are not supported; only 64-bit ELF executables are supported",
                )
            }
            other => return elf_err(format!("unsupported ELF class {other}")),
        }
        let little = match data[5] {
            1 => true,
            2 => false,
            other => return elf_err(format!("unsupported ELF data encoding {other}")),
        };
        if data[6] != 1 {
            return elf_err(format!("unsupported ELF ident version {}", data[6]));
        }
        if data.len() < ELFHEADER64_SIZE {
            return elf_err("file is shorter than its ELF64 header");
        }

        let e_type = read_u16(data, 16, little).unwrap();
        let e_machine = read_u16(data, 18, little).unwrap();
        let e_version = read_u32(data, 20, little).unwrap();
        let e_entry = read_u64(data, 24, little).unwrap();
        let e_phoff = read_u64(data, 32, little).unwrap();
        let e_shoff = read_u64(data, 40, little).unwrap();
        let e_flags = read_u32(data, 48, little).unwrap();
        let e_ehsize = read_u16(data, 52, little).unwrap();
        let e_phentsize = read_u16(data, 54, little).unwrap();
        let e_phnum = read_u16(data, 56, little).unwrap();
        let e_shentsize = read_u16(data, 58, little).unwrap();
        let e_shnum = read_u16(data, 60, little).unwrap();
        let e_shstrndx = read_u16(data, 62, little).unwrap();

        if (e_ehsize as usize) < ELFHEADER64_SIZE {
            return elf_err(format!(
                "invalid ELF header size {e_ehsize} (expected at least {ELFHEADER64_SIZE})"
            ));
        }
        if e_version != 1 {
            return elf_err(format!("unsupported ELF header version {e_version}"));
        }
        if e_phnum == PN_XNUM {
            return elf_err("extended program-header numbering is not supported");
        }

        // Program headers.
        let mut program_headers = Vec::new();
        if e_phnum > 0 {
            if e_phoff == 0 || (e_phentsize as usize) < ELFPHDR64_SIZE {
                return elf_err("invalid ELF program header table");
            }
            let table_len = (e_phentsize as u64)
                .checked_mul(e_phnum as u64)
                .ok_or_else(|| Error::Elf("ELF program header table overflows".into()))?;
            if slice_at(data, e_phoff, table_len).is_none() {
                return elf_err("ELF program header table extends past end of file");
            }
            for i in 0..e_phnum as u64 {
                let off = e_phoff + i * e_phentsize as u64;
                program_headers.push(ProgramHeader {
                    p_type: read_u32(data, off, little).unwrap(),
                    p_flags: read_u32(data, off + 4, little).unwrap(),
                    p_offset: read_u64(data, off + 8, little).unwrap(),
                    p_vaddr: read_u64(data, off + 16, little).unwrap(),
                    p_paddr: read_u64(data, off + 24, little).unwrap(),
                    p_filesz: read_u64(data, off + 32, little).unwrap(),
                    p_memsz: read_u64(data, off + 40, little).unwrap(),
                    p_align: read_u64(data, off + 48, little).unwrap(),
                });
            }
        }

        // Section headers.
        let mut sections: Vec<SectionHeader> = Vec::new();
        let mut shstrtab_data: Vec<u8> = Vec::new();
        let mut section_names: Vec<String> = Vec::new();

        if e_shoff != 0 || e_shnum != 0 {
            if e_shoff == 0 {
                return elf_err(
                    "invalid ELF section header table (e_shoff is 0 but e_shnum is non-zero)",
                );
            }
            if e_shnum == 0 {
                return elf_err("extended ELF section numbering is not supported");
            }
            if e_shstrndx == SHN_XINDEX {
                return elf_err("extended ELF section-name indexing is not supported");
            }
            if (e_shentsize as usize) < ELFSHDR64_SIZE {
                return elf_err(format!(
                    "invalid ELF section header size {e_shentsize} (expected at least {ELFSHDR64_SIZE})"
                ));
            }
            let table_len = (e_shentsize as u64)
                .checked_mul(e_shnum as u64)
                .ok_or_else(|| Error::Elf("ELF section header table overflows".into()))?;
            if slice_at(data, e_shoff, table_len).is_none() {
                return elf_err("ELF section header table extends past end of file");
            }
            for i in 0..e_shnum as u64 {
                let off = e_shoff + i * e_shentsize as u64;
                sections.push(SectionHeader {
                    name_off: read_u32(data, off, little).unwrap(),
                    sh_type: read_u32(data, off + 4, little).unwrap(),
                    flags: read_u64(data, off + 8, little).unwrap(),
                    addr: read_u64(data, off + 16, little).unwrap(),
                    offset: read_u64(data, off + 24, little).unwrap(),
                    size: read_u64(data, off + 32, little).unwrap(),
                    link: read_u32(data, off + 40, little).unwrap(),
                    info: read_u32(data, off + 44, little).unwrap(),
                    addralign: read_u64(data, off + 48, little).unwrap(),
                    entsize: read_u64(data, off + 56, little).unwrap(),
                });
            }

            if e_shstrndx != SHN_UNDEF {
                let idx = e_shstrndx as usize;
                let sec = sections.get(idx).ok_or_else(|| {
                    Error::Elf(format!("e_shstrndx {idx} is outside the section table"))
                })?;
                if sec.sh_type == SHT_NOBITS {
                    return elf_err(".shstrtab has no file-backed data");
                }
                let raw = slice_at(data, sec.offset, sec.size)
                    .ok_or_else(|| Error::Elf(".shstrtab extends past end of file".into()))?;
                shstrtab_data.extend_from_slice(raw);
            }

            for sec in &sections {
                section_names.push(read_cstr(&shstrtab_data, sec.name_off as usize));
            }
        }

        Ok(Self {
            data,
            little_endian: little,
            e_type,
            e_machine,
            e_version,
            e_entry,
            e_phoff,
            e_shoff,
            e_flags,
            e_ehsize,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            e_shstrndx,
            program_headers,
            sections,
            section_names,
            shstrtab_data,
        })
    }

    pub fn section_index(&self, name: &str) -> Option<usize> {
        self.section_names.iter().position(|n| n == name)
    }

    pub fn section_data(&self, name: &str) -> Result<Option<&'a [u8]>> {
        let Some(idx) = self.section_index(name) else {
            return Ok(None);
        };
        let sec = &self.sections[idx];
        if sec.sh_type == SHT_NOBITS {
            return Ok(None);
        }
        let raw = slice_at(self.data, sec.offset, sec.size)
            .ok_or_else(|| Error::Elf(format!("section {name:?} extends past end of file")))?;
        Ok(Some(raw))
    }

    /// Largest file-backed byte used by ELF headers, program segments,
    /// sections, or the section header table.
    ///
    /// AppImage tooling uses `max(end of section header table, end of last
    /// section)` as the payload offset. We conservatively also include
    /// program headers and every non-NOBITS section.
    pub fn elf_boundary(&self) -> u64 {
        let mut boundary = (ELFHEADER64_SIZE).max(self.e_ehsize as usize) as u64;
        if !self.program_headers.is_empty() {
            boundary = boundary.max(self.e_phoff + self.e_phentsize as u64 * self.e_phnum as u64);
        }
        if !self.sections.is_empty() {
            boundary = boundary.max(self.e_shoff + self.e_shentsize as u64 * self.e_shnum as u64);
        }
        for sec in &self.sections {
            if sec.sh_type != SHT_NOBITS && sec.size > 0 {
                boundary = boundary.max(sec.offset.saturating_add(sec.size));
            }
        }
        for ph in &self.program_headers {
            if ph.p_filesz > 0 {
                boundary = boundary.max(ph.p_offset.saturating_add(ph.p_filesz));
            }
        }
        boundary
    }

    pub fn arch(&self) -> String {
        match (self.e_machine, self.little_endian) {
            (21, true) => "ppc64le".to_string(),
            (3, _) => "i686".to_string(),
            (8, _) => "mips".to_string(),
            (20, _) => "ppc".to_string(),
            (21, false) => "ppc64".to_string(),
            (22, _) => "s390x".to_string(),
            (40, _) => "armhf".to_string(),
            (62, _) => "x86_64".to_string(),
            (183, _) => "aarch64".to_string(),
            (243, _) => "riscv64".to_string(),
            (258, _) => "loongarch64".to_string(),
            (other, _) => format!("machine-{other}"),
        }
    }

    pub fn has_appimage_magic(&self) -> bool {
        self.data
            .get(APPIMAGE_MAGIC_OFFSET..APPIMAGE_MAGIC_OFFSET + APPIMAGE_MAGIC.len())
            == Some(APPIMAGE_MAGIC.as_slice())
    }

    fn dynamic_info(&self) -> Result<DynamicInfo> {
        let mut info = DynamicInfo::default();
        let scan = |offset: u64, size: u64, info: &mut DynamicInfo| -> Result<()> {
            if slice_at(self.data, offset, size).is_none() {
                return elf_err("dynamic table extends past end of file");
            }
            info.has_table = true;
            let mut pos = 0u64;
            while pos + 16 <= size {
                let tag = read_u64(self.data, offset + pos, self.little_endian).unwrap();
                let value = read_u64(self.data, offset + pos + 8, self.little_endian).unwrap();
                if tag == DT_NULL {
                    break;
                }
                match tag {
                    DT_NEEDED => info.needed = true,
                    DT_SONAME => info.soname = true,
                    DT_FLAGS_1 => info.flags_1 |= value,
                    _ => {}
                }
                pos += 16;
            }
            Ok(())
        };

        for ph in &self.program_headers {
            if ph.p_type == PT_DYNAMIC {
                scan(ph.p_offset, ph.p_filesz, &mut info)?;
            }
        }
        for sec in &self.sections {
            if sec.sh_type == SHT_DYNAMIC {
                scan(sec.offset, sec.size, &mut info)?;
            }
        }
        Ok(info)
    }

    /// Reject dynamically linked executables, shared libraries, relocatable
    /// objects, and core files.
    ///
    /// Static PIE binaries are `ET_DYN` with a dynamic table marked
    /// `DF_1_PIE` and no `PT_INTERP`/`DT_NEEDED` entries. An `ET_DYN` with a
    /// dynamic table that is not marked PIE (or that has `DT_SONAME`) is
    /// treated as a shared library; `ld.so` falls into this category too.
    pub fn validate_static_executable(&self) -> Result<()> {
        if self.e_type != ET_EXEC && self.e_type != ET_DYN {
            let kind = match self.e_type {
                1 => "relocatable object",
                4 => "core file",
                _ => "non-executable",
            };
            return elf_err(format!(
                "input is an ELF {kind}, not an executable; pass a statically linked 64-bit executable"
            ));
        }
        if self.e_type == ET_DYN && self.e_entry == 0 {
            return elf_err(
                "input looks like a shared library (ET_DYN with entry point 0); \
                 pass a statically linked executable",
            );
        }
        if self.program_headers.iter().any(|ph| ph.p_type == PT_INTERP) {
            return elf_err(
                "input is dynamically linked (it has a PT_INTERP program header); \
                 only statically linked executables are supported",
            );
        }
        if self.section_index(".interp").is_some() {
            return elf_err(
                "input is dynamically linked (it has an .interp section); \
                 only statically linked executables are supported",
            );
        }
        let dynamic = self.dynamic_info()?;
        if dynamic.needed {
            return elf_err(
                "input is dynamically linked (DT_NEEDED entries found); \
                 only statically linked executables are supported",
            );
        }
        if self.e_type == ET_DYN
            && dynamic.has_table
            && (dynamic.soname || dynamic.flags_1 & DF_1_PIE == 0)
        {
            return elf_err(
                "input looks like a shared library or dynamic loader (ET_DYN is not marked \
                 DF_1_PIE or carries DT_SONAME); pass a statically linked executable",
            );
        }
        if !self.program_headers.iter().any(|ph| ph.p_type == PT_LOAD) {
            return elf_err("input has no PT_LOAD program headers");
        }
        Ok(())
    }
}

fn read_cstr(table: &[u8], offset: usize) -> String {
    if offset >= table.len() {
        return String::new();
    }
    let end = table[offset..]
        .iter()
        .position(|&b| b == 0)
        .map(|p| offset + p)
        .unwrap_or(table.len());
    String::from_utf8_lossy(&table[offset..end]).into_owned()
}

/// Write AppImage Type 2 magic bytes at offset 8.
///
/// Bytes 8..=10 become `AI\x02`; bytes 11..=15 (the remainder of ELF EI_PAD)
/// are zeroed. ELF EI_ABIVERSION/padding is ignored by the Linux loader.
pub fn set_appimage_magic(data: &mut [u8]) -> Result<()> {
    if data.len() < 16 {
        return elf_err("file is too short to carry ELF identification bytes");
    }
    data[APPIMAGE_MAGIC_OFFSET..16].fill(0);
    data[APPIMAGE_MAGIC_OFFSET..APPIMAGE_MAGIC_OFFSET + APPIMAGE_MAGIC.len()]
        .copy_from_slice(APPIMAGE_MAGIC);
    Ok(())
}

fn find_at_boundary(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || from >= haystack.len() {
        return None;
    }
    let mut start = from;
    while start + needle.len() <= haystack.len() {
        let rel = haystack[start..]
            .windows(needle.len())
            .position(|w| w == needle)?;
        let pos = start + rel;
        if pos == 0 || haystack[pos - 1] == 0 {
            return Some(pos);
        }
        start = pos + 1;
    }
    None
}

fn add_shstr_name(shstr: &mut Vec<u8>, name: &str) -> Result<u32> {
    let mut needle = Vec::with_capacity(name.len() + 1);
    needle.extend_from_slice(name.as_bytes());
    needle.push(0);
    if let Some(pos) = find_at_boundary(shstr, &needle, 0) {
        return u32::try_from(pos).map_err(|_| Error::Elf("string table offset overflow".into()));
    }
    if shstr.last().copied() != Some(0) {
        shstr.push(0);
    }
    let pos = shstr.len();
    shstr.extend_from_slice(&needle);
    u32::try_from(pos).map_err(|_| Error::Elf("string table offset overflow".into()))
}

fn push_section_header(out: &mut Vec<u8>, sec: &SectionHeader, little: bool) {
    push_u32(out, sec.name_off, little);
    push_u32(out, sec.sh_type, little);
    push_u64(out, sec.flags, little);
    push_u64(out, sec.addr, little);
    push_u64(out, sec.offset, little);
    push_u64(out, sec.size, little);
    push_u32(out, sec.link, little);
    push_u32(out, sec.info, little);
    push_u64(out, sec.addralign, little);
    push_u64(out, sec.entsize, little);
}

/// Append or replace non-allocated ELF64 sections.
///
/// *payloads* is an ordered slice of `(name, bytes)`. A non-allocated section
/// with the same name is reused; allocated same-name sections are rejected. New
/// sections are appended, keeping every loadable segment and existing section
/// payload untouched, and placing section payloads, an updated `.shstrtab`,
/// alignment padding, and a new section header table at the end.
///
/// Thus the new ELF boundary is the end of the section header table.
pub fn add_sections(
    data: &[u8],
    payloads: &[(&str, &[u8])],
    appimage_magic: bool,
) -> Result<(Vec<u8>, SectionLayout)> {
    let elf = ElfFile::parse(data)?;

    let mut shdrs: Vec<SectionHeader> = if elf.sections.is_empty() {
        vec![SectionHeader::default()]
    } else {
        elf.sections.clone()
    };

    let mut old_name_to_index: HashMap<&str, usize> = HashMap::new();
    for (i, name) in elf.section_names.iter().enumerate() {
        if !name.is_empty() {
            old_name_to_index.entry(name.as_str()).or_insert(i);
        }
    }

    let has_shstrtab = !elf.sections.is_empty() && elf.e_shstrndx != SHN_UNDEF;
    let mut shstr: Vec<u8> = if has_shstrtab {
        elf.shstrtab_data.clone()
    } else {
        // Without a name table, old sh_name values are meaningless. Zero them
        // so existing sections do not accidentally resolve into our new table.
        for (idx, sec) in shdrs.iter_mut().enumerate() {
            if idx != 0 {
                sec.name_off = 0;
            }
        }
        vec![0]
    };
    if shstr.is_empty() {
        shstr.push(0);
    }

    let mut targets: Vec<(usize, usize)> = Vec::new(); // (section idx, payload idx)
    let mut target_by_name: HashMap<String, usize> = HashMap::new();
    let mut seen_names: HashSet<&str> = HashSet::new();

    for (pidx, (name, _payload)) in payloads.iter().enumerate() {
        if name.is_empty() || name.contains('\0') {
            return elf_err(format!("invalid section name {name:?}"));
        }
        if !name.is_ascii() {
            return elf_err(format!("section name {name:?} is not ASCII"));
        }
        if *name == ".shstrtab" {
            return elf_err("cannot replace .shstrtab with a data section");
        }
        if !seen_names.insert(name) {
            return elf_err(format!("duplicate section {name:?} in payload list"));
        }
        if let Some(&existing) = old_name_to_index.get(name) {
            let sec = &shdrs[existing];
            if existing == 0 || (sec.flags & SHF_ALLOC) != 0 {
                return elf_err(format!(
                    "existing section {name:?} is loadable/allocated and cannot be \
                     repurposed as an AppImage metadata section"
                ));
            }
            targets.push((existing, pidx));
            target_by_name.insert((*name).to_string(), existing);
        } else {
            let name_off = add_shstr_name(&mut shstr, name)?;
            let idx = shdrs.len();
            shdrs.push(SectionHeader {
                name_off,
                sh_type: SHT_PROGBITS,
                flags: 0,
                addr: 0,
                offset: 0,
                size: 0,
                link: 0,
                info: 0,
                addralign: 0,
                entsize: 0,
            });
            targets.push((idx, pidx));
            target_by_name.insert((*name).to_string(), idx);
        }
    }

    let shstr_index: usize = if has_shstrtab {
        elf.e_shstrndx as usize
    } else {
        let name_off = add_shstr_name(&mut shstr, ".shstrtab")?;
        let idx = shdrs.len();
        shdrs.push(SectionHeader {
            name_off,
            sh_type: SHT_STRTAB,
            flags: 0,
            addr: 0,
            offset: 0,
            size: 0,
            link: 0,
            info: 0,
            addralign: 0,
            entsize: 0,
        });
        idx
    };

    if shdrs.len() >= SHN_LORESERVE as usize {
        return elf_err(
            "ELF already has too many sections to add AppImage sections \
             (extended section numbering would be required)",
        );
    }

    let mut out: Vec<u8> = data.to_vec();
    let mut payload_offsets: HashMap<usize, (u64, u64)> = HashMap::new();

    // Append target payloads contiguously. Keeping .sha256_sig and .sig_key
    // adjacent matters to older AppImage signature validators.
    for &(sec_idx, pidx) in &targets {
        let (_, payload) = payloads[pidx];
        let off = out.len() as u64;
        let size = payload.len() as u64;
        out.extend_from_slice(payload);
        let sec = &mut shdrs[sec_idx];
        sec.sh_type = SHT_PROGBITS;
        sec.flags = 0;
        sec.addr = 0;
        sec.link = 0;
        sec.info = 0;
        sec.offset = off;
        sec.size = size;
        sec.addralign = 1;
        sec.entsize = 0;
        payload_offsets.insert(sec_idx, (off, size));
    }

    let shstr_offset = out.len() as u64;
    out.extend_from_slice(&shstr);
    {
        let sec = &mut shdrs[shstr_index];
        sec.sh_type = SHT_STRTAB;
        sec.flags = 0;
        sec.addr = 0;
        sec.link = 0;
        sec.info = 0;
        sec.offset = shstr_offset;
        sec.size = shstr.len() as u64;
        sec.addralign = 1;
        sec.entsize = 0;
    }

    let pad = (ELFSHDR64_ALIGN - (out.len() % ELFSHDR64_ALIGN)) % ELFSHDR64_ALIGN;
    out.resize(out.len() + pad, 0);
    let new_shoff = out.len() as u64;

    for sec in &shdrs {
        push_section_header(&mut out, sec, elf.little_endian);
    }

    // Rewrite only the ELF64 header fields that changed.
    let little = elf.little_endian;
    write_u64(&mut out, 40, new_shoff, little);
    write_u16(&mut out, 58, ELFSHDR64_SIZE as u16, little);
    write_u16(&mut out, 60, shdrs.len() as u16, little);
    write_u16(&mut out, 62, shstr_index as u16, little);

    if appimage_magic {
        set_appimage_magic(&mut out)?;
    }

    let mut layout_sections: HashMap<String, (u64, u64)> = HashMap::new();
    for (name, _) in payloads {
        let idx = target_by_name[*name];
        let (off, size) = payload_offsets[&idx];
        layout_sections.insert((*name).to_string(), (off, size));
    }

    Ok((
        out,
        SectionLayout {
            sections: layout_sections,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_elf64_be() -> Vec<u8> {
        // ELF64 big-endian header with one PT_LOAD and no section headers.
        let mut out = vec![0u8; ELFHEADER64_SIZE + ELFPHDR64_SIZE + 4];
        out[..4].copy_from_slice(ELF_MAGIC);
        out[4] = ELFCLASS64;
        out[5] = 2; // ELFDATA2MSB
        out[6] = 1;

        let put16 = |buf: &mut [u8], off: usize, v: u16| {
            buf[off..off + 2].copy_from_slice(&v.to_be_bytes())
        };
        let put32 = |buf: &mut [u8], off: usize, v: u32| {
            buf[off..off + 4].copy_from_slice(&v.to_be_bytes())
        };
        let put64 = |buf: &mut [u8], off: usize, v: u64| {
            buf[off..off + 8].copy_from_slice(&v.to_be_bytes())
        };

        put16(&mut out, 16, ET_EXEC);
        put16(&mut out, 18, 21); // EM_PPC64, big-endian -> ppc64
        put32(&mut out, 20, 1);
        put64(&mut out, 24, 0x1000); // entry
        put64(&mut out, 32, ELFHEADER64_SIZE as u64); // e_phoff
        put64(&mut out, 40, 0); // e_shoff
        put32(&mut out, 48, 0);
        put16(&mut out, 52, ELFHEADER64_SIZE as u16);
        put16(&mut out, 54, ELFPHDR64_SIZE as u16);
        put16(&mut out, 56, 1);
        put16(&mut out, 58, ELFSHDR64_SIZE as u16);
        put16(&mut out, 60, 0);
        put16(&mut out, 62, 0);

        let p = ELFHEADER64_SIZE;
        put32(&mut out, p, PT_LOAD);
        put32(&mut out, p + 4, 5);
        put64(&mut out, p + 8, (ELFHEADER64_SIZE + ELFPHDR64_SIZE) as u64);
        put64(&mut out, p + 16, 0x1000);
        put64(&mut out, p + 24, 0x1000);
        put64(&mut out, p + 32, 4);
        put64(&mut out, p + 40, 4);
        put64(&mut out, p + 48, 0x1000);
        out[ELFHEADER64_SIZE + ELFPHDR64_SIZE..].copy_from_slice(b"data");
        out
    }

    #[test]
    fn rejects_elf32() {
        let mut out = vec![0u8; 64];
        out[..4].copy_from_slice(ELF_MAGIC);
        out[4] = 1; // ELFCLASS32
        out[5] = 1;
        out[6] = 1;
        let err = ElfFile::parse(&out).err().unwrap().to_string();
        assert!(err.contains("32-bit ELF files are not supported"), "{err}");
    }

    #[test]
    fn parses_elf64_big_endian_and_adds_sections() {
        let input = minimal_elf64_be();
        let elf = ElfFile::parse(&input).unwrap();
        assert!(!elf.little_endian);
        assert_eq!(elf.arch(), "ppc64");
        elf.validate_static_executable().unwrap();

        let payload = vec![0xABu8; 16];
        let (out, layout) = add_sections(
            &input,
            &[(".digest_md5", &payload), (".upd_info", &[0u8; 32])],
            true,
        )
        .unwrap();
        assert_eq!(&out[8..11], APPIMAGE_MAGIC);
        let parsed = ElfFile::parse(&out).unwrap();
        assert_eq!(
            parsed.section_names,
            vec!["", ".digest_md5", ".upd_info", ".shstrtab"]
        );
        assert_eq!(
            parsed.section_data(".digest_md5").unwrap().unwrap(),
            &payload[..]
        );
        assert_eq!(parsed.section_data(".upd_info").unwrap().unwrap().len(), 32);
        assert_eq!(parsed.elf_boundary() as usize, out.len());
        assert_eq!(layout.sections.len(), 2);
        assert_eq!(layout.sections.get(".digest_md5").unwrap().1, 16);
    }

    #[test]
    fn rejects_dynamic_elf64() {
        let mut out = vec![0u8; ELFHEADER64_SIZE + 2 * ELFPHDR64_SIZE];
        out[..4].copy_from_slice(ELF_MAGIC);
        out[4] = ELFCLASS64;
        out[5] = 1;
        out[6] = 1;
        out[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
        out[18..20].copy_from_slice(&62u16.to_le_bytes());
        out[20..24].copy_from_slice(&1u32.to_le_bytes());
        out[24..32].copy_from_slice(&0x1000u64.to_le_bytes());
        out[32..40].copy_from_slice(&(ELFHEADER64_SIZE as u64).to_le_bytes());
        out[52..54].copy_from_slice(&(ELFHEADER64_SIZE as u16).to_le_bytes());
        out[54..56].copy_from_slice(&(ELFPHDR64_SIZE as u16).to_le_bytes());
        out[56..58].copy_from_slice(&2u16.to_le_bytes());
        out[58..60].copy_from_slice(&(ELFSHDR64_SIZE as u16).to_le_bytes());
        let ph = ELFHEADER64_SIZE;
        out[ph..ph + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        let ph2 = ph + ELFPHDR64_SIZE;
        out[ph2..ph2 + 4].copy_from_slice(&PT_INTERP.to_le_bytes());
        let elf = ElfFile::parse(&out).unwrap();
        let err = elf.validate_static_executable().unwrap_err().to_string();
        assert!(err.contains("dynamically linked"), "{err}");
    }

    fn minimal_elf64_with_dynamic(e_type: u16, dynamic: &[(u64, u64)]) -> Vec<u8> {
        let dyn_off = ELFHEADER64_SIZE + 2 * ELFPHDR64_SIZE;
        let dyn_size = dynamic.len() * 16;
        let mut out = vec![0u8; dyn_off + dyn_size];
        out[..4].copy_from_slice(ELF_MAGIC);
        out[4] = ELFCLASS64;
        out[5] = 1;
        out[6] = 1;
        out[16..18].copy_from_slice(&e_type.to_le_bytes());
        out[18..20].copy_from_slice(&62u16.to_le_bytes());
        out[20..24].copy_from_slice(&1u32.to_le_bytes());
        out[24..32].copy_from_slice(&0x1000u64.to_le_bytes());
        out[32..40].copy_from_slice(&(ELFHEADER64_SIZE as u64).to_le_bytes());
        out[52..54].copy_from_slice(&(ELFHEADER64_SIZE as u16).to_le_bytes());
        out[54..56].copy_from_slice(&(ELFPHDR64_SIZE as u16).to_le_bytes());
        out[56..58].copy_from_slice(&2u16.to_le_bytes());
        out[58..60].copy_from_slice(&(ELFSHDR64_SIZE as u16).to_le_bytes());

        let total_len = out.len() as u64;
        let load = ELFHEADER64_SIZE;
        out[load..load + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        out[load + 4..load + 8].copy_from_slice(&5u32.to_le_bytes());
        out[load + 32..load + 40].copy_from_slice(&total_len.to_le_bytes());
        out[load + 40..load + 48].copy_from_slice(&total_len.to_le_bytes());
        out[load + 48..load + 56].copy_from_slice(&0x1000u64.to_le_bytes());

        let dyn_ph = load + ELFPHDR64_SIZE;
        out[dyn_ph..dyn_ph + 4].copy_from_slice(&PT_DYNAMIC.to_le_bytes());
        out[dyn_ph + 4..dyn_ph + 8].copy_from_slice(&6u32.to_le_bytes());
        out[dyn_ph + 8..dyn_ph + 16].copy_from_slice(&(dyn_off as u64).to_le_bytes());
        out[dyn_ph + 16..dyn_ph + 24].copy_from_slice(&(dyn_off as u64).to_le_bytes());
        out[dyn_ph + 32..dyn_ph + 40].copy_from_slice(&(dyn_size as u64).to_le_bytes());
        out[dyn_ph + 40..dyn_ph + 48].copy_from_slice(&(dyn_size as u64).to_le_bytes());
        out[dyn_ph + 48..dyn_ph + 56].copy_from_slice(&8u64.to_le_bytes());

        for (i, &(tag, value)) in dynamic.iter().enumerate() {
            let off = dyn_off + i * 16;
            out[off..off + 8].copy_from_slice(&tag.to_le_bytes());
            out[off + 8..off + 16].copy_from_slice(&value.to_le_bytes());
        }
        out
    }

    #[test]
    fn distinguishes_static_pie_from_shared_objects() {
        // Real static PIE: ET_DYN with DF_1_PIE and no SONAME.
        let pie = minimal_elf64_with_dynamic(ET_DYN, &[(DT_FLAGS_1, DF_1_PIE), (DT_NULL, 0)]);
        ElfFile::parse(&pie)
            .unwrap()
            .validate_static_executable()
            .unwrap();

        // Shared object without SONAME: ET_DYN, nonzero entry, no DF_1_PIE.
        let lib = minimal_elf64_with_dynamic(ET_DYN, &[(0x6fff_fef5, 0), (DT_NULL, 0)]);
        let err = ElfFile::parse(&lib)
            .unwrap()
            .validate_static_executable()
            .unwrap_err()
            .to_string();
        assert!(err.contains("shared library"), "{err}");

        // ld.so-like object: DT_SONAME and non-PIE FLAGS_1.
        let loader =
            minimal_elf64_with_dynamic(ET_DYN, &[(DT_SONAME, 1), (DT_FLAGS_1, 1), (DT_NULL, 0)]);
        let err = ElfFile::parse(&loader)
            .unwrap()
            .validate_static_executable()
            .unwrap_err()
            .to_string();
        assert!(err.contains("shared library"), "{err}");

        // Missing PT_INTERP but DT_NEEDED still marks an executable dynamic.
        let needed = minimal_elf64_with_dynamic(ET_EXEC, &[(DT_NEEDED, 1), (DT_NULL, 0)]);
        let err = ElfFile::parse(&needed)
            .unwrap()
            .validate_static_executable()
            .unwrap_err()
            .to_string();
        assert!(err.contains("DT_NEEDED"), "{err}");
    }

    #[test]
    fn rejects_bad_header_version_and_malformed_section_table() {
        let mut bad_version = minimal_elf64_be();
        bad_version[20..24].copy_from_slice(&2u32.to_be_bytes());
        let err = ElfFile::parse(&bad_version).err().unwrap().to_string();
        assert!(err.contains("unsupported ELF header version"), "{err}");

        let mut bad_sections = minimal_elf64_be();
        bad_sections[60..62].copy_from_slice(&1u16.to_be_bytes()); // e_shnum = 1, e_shoff = 0
        let err = ElfFile::parse(&bad_sections).err().unwrap().to_string();
        assert!(err.contains("e_shoff is 0"), "{err}");
    }
}
