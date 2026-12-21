//! Self-contained SquashFS 4.0 writer and a small reader for inspection.
//!
//! The writer intentionally supports the small subset needed for a
//! metadata-only AppImage sidecar: regular files in the root directory, fixed
//! ownership and timestamps, and zstd-compressed metadata/data blocks. It
//! emits deterministic images and needs no external mksquashfs or backhand
//! binary.
//!
//! Images produced here are ordinary SquashFS 4.0 images accepted by the Linux
//! kernel, squashfuse, unsquashfs, and libappimage. Blocks are zstd-compressed
//! at level 22 (the same compressor settings pkgforge appimagetool uses through
//! backhand), without a compression-options header. Blocks that do not shrink
//! are stored uncompressed with the standard per-block uncompressed bit.

use std::collections::{BTreeMap, HashSet};
use std::io::Read;

use flate2::read::ZlibDecoder;

use crate::error::{Error, Result};

pub const SQUASHFS_MAGIC: u32 = 0x7371_7368;
pub const SQUASHFS_MAJOR: u16 = 4;
pub const SQUASHFS_MINOR: u16 = 0;

pub const METADATA_SIZE: usize = 8192;
pub const BLOCK_SIZE: usize = 131072;
pub const BLOCK_LOG: u16 = 17;

pub const COMPRESSION_GZIP: u16 = 1;
pub const COMPRESSION_LZMA: u16 = 2;
pub const COMPRESSION_LZO: u16 = 3;
pub const COMPRESSION_XZ: u16 = 4;
pub const COMPRESSION_LZ4: u16 = 5;
pub const COMPRESSION_ZSTD: u16 = 6;

// Superblock flags (SquashFS 4.0).
pub const FLAG_UNCOMPRESSED_INODES: u16 = 1 << 0;
pub const FLAG_UNCOMPRESSED_DATA: u16 = 1 << 1;
pub const FLAG_NO_FRAGMENTS: u16 = 1 << 4;
pub const FLAG_NO_XATTRS: u16 = 1 << 9;

/// The sidecar uses zstd-compressed metadata/data, no fragments, no xattrs.
pub const WRITER_FLAGS: u16 = FLAG_NO_FRAGMENTS | FLAG_NO_XATTRS;

/// zstd level used by pkgforge appimagetool's metadata sidecar (backhand).
pub const SIDECAR_ZSTD_LEVEL: i32 = 22;

pub const COMPRESSED_BIT_META: u16 = 1 << 15;
pub const COMPRESSED_BIT_BLOCK: u32 = 1 << 24;
pub const INVALID_FRAG: u32 = 0xFFFF_FFFF;
pub const INVALID_U64: u64 = 0xFFFF_FFFF_FFFF_FFFF;

pub const INODE_DIR: u16 = 1;
pub const INODE_REG: u16 = 2;
pub const INODE_LDIR: u16 = 8;
pub const INODE_LREG: u16 = 9;

pub const DIR_TYPE_REG: u16 = 2;
pub const MAX_NAME_LEN: usize = 255;
pub const MAX_DIR_ENTRIES_PER_HEADER: usize = 256;
pub const PAD_ALIGNMENT: usize = 4096;
pub const SUPERBLOCK_SIZE: usize = 96;
const MIN_BLOCK_SIZE: u32 = 4096;
const MAX_BLOCK_SIZE: u32 = 1 << 20;
/// Safety limit for APIs that eagerly read every root file into memory.
const EAGER_READ_FILE_LIMIT: usize = 512 * 1024 * 1024;

fn sq_err<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::Squashfs(msg.into()))
}

fn compress_block_zstd(raw: &[u8]) -> Result<Vec<u8>> {
    zstd::bulk::compress(raw, SIDECAR_ZSTD_LEVEL)
        .map_err(|e| Error::Squashfs(format!("zstd compression failed: {e}")))
}

pub fn push_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

pub fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

pub fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn get_u16(data: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        data.get(off..off.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn get_u32(data: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        data.get(off..off.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn get_u64(data: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        data.get(off..off.checked_add(8)?)?.try_into().ok()?,
    ))
}

/// One regular file in the SquashFS root directory.
#[derive(Debug, Clone)]
pub struct SquashfsFile {
    pub name: String,
    pub data: Vec<u8>,
    pub mode: u16,
}

impl SquashfsFile {
    pub fn new(name: impl Into<String>, data: impl Into<Vec<u8>>, mode: u16) -> Self {
        Self {
            name: name.into(),
            data: data.into(),
            mode,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SquashfsSuperblock {
    pub magic: u32,
    pub inodes: u32,
    pub mkfs_time: u32,
    pub block_size: u32,
    pub fragments: u32,
    pub compression: u16,
    pub block_log: u16,
    pub flags: u16,
    pub no_ids: u16,
    pub major: u16,
    pub minor: u16,
    pub root_inode: u64,
    pub bytes_used: u64,
    pub id_table_start: u64,
    pub xattr_id_table_start: u64,
    pub inode_table_start: u64,
    pub directory_table_start: u64,
    pub fragment_table_start: u64,
    pub lookup_table_start: u64,
}

#[derive(Debug, Clone)]
struct MetadataTable {
    /// Encoded blocks including their 2-byte metadata header.
    blocks: Vec<Vec<u8>>,
    logical_lens: Vec<usize>,
    rel_offsets: Vec<u32>,
    logical_starts: Vec<usize>,
}

impl MetadataTable {
    fn from_bytes(data: &[u8]) -> Result<Self> {
        let mut blocks = Vec::new();
        let mut logical_lens = Vec::new();
        let mut rel_offsets = Vec::new();
        let mut logical_starts = Vec::new();
        let mut rel = 0usize;
        let mut logical = 0usize;
        for chunk in data.chunks(METADATA_SIZE) {
            let compressed = compress_block_zstd(chunk)?;
            let mut block = Vec::new();
            if compressed.len() > chunk.len() {
                // Store incompressible blocks raw with the uncompressed bit.
                push_u16(&mut block, COMPRESSED_BIT_META | chunk.len() as u16);
                block.extend_from_slice(chunk);
            } else {
                push_u16(&mut block, compressed.len() as u16);
                block.extend_from_slice(&compressed);
            }
            rel_offsets.push(
                u32::try_from(rel)
                    .map_err(|_| Error::Squashfs("metadata table exceeds 4 GiB".into()))?,
            );
            logical_starts.push(logical);
            rel = rel
                .checked_add(block.len())
                .ok_or_else(|| Error::Squashfs("metadata table size overflow".into()))?;
            logical += chunk.len();
            logical_lens.push(chunk.len());
            blocks.push(block);
        }
        Ok(Self {
            blocks,
            logical_lens,
            rel_offsets,
            logical_starts,
        })
    }

    fn locate(&self, logical_offset: usize) -> Result<(u32, u32)> {
        if self.blocks.is_empty() {
            return sq_err("empty metadata table");
        }
        let idx = self
            .logical_starts
            .partition_point(|&start| start <= logical_offset)
            .saturating_sub(1);
        let block_start = self.logical_starts[idx];
        let within = logical_offset - block_start;
        if within >= self.logical_lens[idx] {
            return sq_err(format!(
                "metadata offset {logical_offset} is outside the table"
            ));
        }
        Ok((self.rel_offsets[idx], within as u32))
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.blocks.iter().map(Vec::len).sum());
        for block in &self.blocks {
            out.extend_from_slice(block);
        }
        out
    }
}

fn push_inode_header(out: &mut Vec<u8>, inode_type: u16, mode: u16, inode_number: u32) {
    push_u16(out, inode_type);
    push_u16(out, mode & 0o7777);
    push_u16(out, 0); // uid index
    push_u16(out, 0); // gid index
    push_u32(out, 0); // mtime
    push_u32(out, inode_number);
}

/// Serialize the root basic directory inode. `file_size` is the virtual
/// directory size (directory data length + 3); the placeholder and final inode
/// therefore have identical length and field layout.
fn push_root_dir_inode(out: &mut Vec<u8>, inode_number: u32, file_size: u16) {
    push_inode_header(out, INODE_DIR, 0o755, inode_number);
    push_u32(out, 0); // directory metadata block relative to directory table start
    push_u32(out, 2); // nlink
    push_u16(out, file_size);
    push_u16(out, 0); // offset inside the first directory metadata block
    push_u32(out, inode_number + 1); // parent inode (matches mksquashfs for root)
}

struct FileRecord {
    name_bytes: Vec<u8>,
    data_len: usize,
    mode: u16,
    start_block: u32,
    block_sizes: Vec<u32>,
}

/// Build a complete, padded SquashFS 4.0 image containing *files*.
///
/// Entries live directly in the root directory. The result is deterministic:
/// files are sorted by name, all timestamps are zero, and ownership is
/// root:root. The returned bytes are zero-padded to a 4096-byte boundary; the
/// superblock's `bytes_used` gives the logical image size.
///
/// Only basic directory inodes are emitted, so the encoded root directory is
/// limited to 65532 bytes (roughly 3,000 short names, fewer with long names).
/// Exceeding that limit is reported as an error.
pub fn build_squashfs(files: &[SquashfsFile]) -> Result<Vec<u8>> {
    // Validate names and sort by UTF-8 bytes.
    let mut order: Vec<usize> = (0..files.len()).collect();
    order.sort_by(|&a, &b| files[a].name.as_bytes().cmp(files[b].name.as_bytes()));
    let mut names_seen: BTreeMap<Vec<u8>, ()> = BTreeMap::new();
    for &idx in &order {
        let entry = &files[idx];
        if entry.name.is_empty()
            || entry.name == "."
            || entry.name == ".."
            || entry.name.contains('/')
            || entry.name.contains('\0')
        {
            return sq_err(format!("invalid SquashFS file name {:?}", entry.name));
        }
        let encoded = entry.name.as_bytes().to_vec();
        if encoded.len() > MAX_NAME_LEN {
            return sq_err(format!(
                "SquashFS file name is longer than {MAX_NAME_LEN} bytes: {:?}",
                entry.name
            ));
        }
        if entry.mode > 0o7777 {
            return sq_err(format!(
                "invalid mode {:o} for {:?}",
                entry.mode, entry.name
            ));
        }
        if entry.data.len() > u32::MAX as usize {
            return sq_err(format!(
                "file {:?} is too large for a basic SquashFS inode",
                entry.name
            ));
        }
        if names_seen.insert(encoded, ()).is_some() {
            return sq_err(format!("duplicate SquashFS file name {:?}", entry.name));
        }
    }
    if files.len() > u16::MAX as usize - 1 {
        return sq_err("too many files for a basic SquashFS root directory");
    }

    // 1. File data blocks, starting right after the 96-byte superblock.
    let mut body = vec![0u8; SUPERBLOCK_SIZE];
    let mut records: Vec<FileRecord> = Vec::with_capacity(files.len());
    for &idx in &order {
        let entry = &files[idx];
        let start_block = u32::try_from(body.len())
            .map_err(|_| Error::Squashfs("SquashFS image exceeds 4 GiB".into()))?;
        let mut block_sizes = Vec::new();
        for block in entry.data.chunks(BLOCK_SIZE) {
            let compressed = compress_block_zstd(block)?;
            if compressed.len() > block.len() {
                body.extend_from_slice(block);
                block_sizes.push(COMPRESSED_BIT_BLOCK | block.len() as u32);
            } else {
                body.extend_from_slice(&compressed);
                block_sizes.push(compressed.len() as u32);
            }
        }
        records.push(FileRecord {
            name_bytes: entry.name.as_bytes().to_vec(),
            data_len: entry.data.len(),
            mode: entry.mode,
            start_block,
            block_sizes,
        });
    }

    // 2. Inode table. File inodes come first (numbered 1..n), then the root
    //    directory inode (number n+1).
    let mut inodes: Vec<u8> = Vec::new();
    let mut file_inode_offsets: Vec<usize> = Vec::with_capacity(records.len());
    for (i, rec) in records.iter().enumerate() {
        file_inode_offsets.push(inodes.len());
        push_inode_header(&mut inodes, INODE_REG, rec.mode, (i + 1) as u32);
        push_u32(&mut inodes, rec.start_block);
        push_u32(&mut inodes, INVALID_FRAG);
        push_u32(&mut inodes, 0); // fragment offset
        push_u32(&mut inodes, rec.data_len as u32);
        for &size_word in &rec.block_sizes {
            push_u32(&mut inodes, size_word);
        }
    }

    let root_inode_number = (records.len() + 1) as u32;
    let root_inode_offset = inodes.len();
    push_root_dir_inode(&mut inodes, root_inode_number, 0);

    let inode_meta_placeholder = MetadataTable::from_bytes(&inodes)?;
    let mut file_locations: Vec<(u32, u32)> = Vec::with_capacity(records.len());
    for &off in &file_inode_offsets {
        file_locations.push(inode_meta_placeholder.locate(off)?);
    }
    let (root_block_rel, root_offset_in_block) =
        inode_meta_placeholder.locate(root_inode_offset)?;
    let root_inode_packed = ((root_block_rel as u64) << 16) | root_offset_in_block as u64;

    // 3. Directory table. Entries are sorted by name; headers are grouped by
    //    the inode-table metadata block their entries point into.
    let mut dir_data: Vec<u8> = Vec::new();
    let mut i = 0usize;
    while i < records.len() {
        let block_rel = file_locations[i].0;
        let mut end = i + 1;
        while end < records.len()
            && file_locations[end].0 == block_rel
            && end - i < MAX_DIR_ENTRIES_PER_HEADER
        {
            end += 1;
        }
        let base_inode = (i + 1) as u32;
        push_u32(&mut dir_data, (end - i - 1) as u32);
        push_u32(&mut dir_data, block_rel);
        push_u32(&mut dir_data, base_inode);
        for j in i..end {
            let (_, offset) = file_locations[j];
            let inode_number = (j + 1) as u32;
            let delta = inode_number - base_inode;
            if delta > u16::MAX as u32 {
                return sq_err("inode number delta is too large for a directory entry");
            }
            let name_bytes = &records[j].name_bytes;
            push_u16(&mut dir_data, offset as u16);
            push_u16(&mut dir_data, delta as u16);
            push_u16(&mut dir_data, DIR_TYPE_REG);
            push_u16(&mut dir_data, (name_bytes.len() - 1) as u16);
            dir_data.extend_from_slice(name_bytes);
        }
        i = end;
    }

    let virtual_dir_size = dir_data.len() + 3;
    if virtual_dir_size > u16::MAX as usize {
        return sq_err(
            "root directory metadata exceeds the 65535-byte basic directory inode limit \
             (use fewer or shorter file names)",
        );
    }

    let mut final_root_inode: Vec<u8> = Vec::with_capacity(32);
    push_root_dir_inode(
        &mut final_root_inode,
        root_inode_number,
        virtual_dir_size as u16,
    );
    debug_assert_eq!(final_root_inode.len(), 32);
    inodes[root_inode_offset..root_inode_offset + 32].copy_from_slice(&final_root_inode);

    let inode_meta = MetadataTable::from_bytes(&inodes)?;
    debug_assert_eq!(
        inode_meta.locate(root_inode_offset)?,
        (root_block_rel, root_offset_in_block)
    );
    // Compression sizes may differ by a byte or two between placeholder and
    // final root inode bytes, but block layout and logical offsets are
    // unchanged, so earlier metadata block offsets and all inode locations hold.
    debug_assert_eq!(inode_meta.blocks.len(), inode_meta_placeholder.blocks.len());
    for (&off, &expected) in file_inode_offsets.iter().zip(&file_locations) {
        debug_assert_eq!(inode_meta.locate(off)?, expected);
    }

    let inode_table_start = body.len() as u64;
    body.extend_from_slice(&inode_meta.encode());

    let dir_meta = MetadataTable::from_bytes(&dir_data)?;
    let directory_table_start = body.len() as u64;
    body.extend_from_slice(&dir_meta.encode());

    // 4. ID table: one ID (0 = root). Metadata block first, then its index.
    let id_meta_offset = body.len();
    push_u16(&mut body, COMPRESSED_BIT_META | 4);
    push_u32(&mut body, 0); // uid/gid 0
    let id_table_start = body.len() as u64;
    push_u64(&mut body, id_meta_offset as u64);

    let bytes_used = body.len() as u64;
    if bytes_used > u32::MAX as u64 {
        return sq_err("SquashFS image exceeds 4 GiB");
    }

    let mut superblock = Vec::with_capacity(SUPERBLOCK_SIZE);
    push_u32(&mut superblock, SQUASHFS_MAGIC);
    push_u32(&mut superblock, (records.len() + 1) as u32);
    push_u32(&mut superblock, 0); // mkfs_time
    push_u32(&mut superblock, BLOCK_SIZE as u32);
    push_u32(&mut superblock, 0); // fragments
    push_u16(&mut superblock, COMPRESSION_ZSTD);
    push_u16(&mut superblock, BLOCK_LOG);
    push_u16(&mut superblock, WRITER_FLAGS);
    push_u16(&mut superblock, 1); // no_ids
    push_u16(&mut superblock, SQUASHFS_MAJOR);
    push_u16(&mut superblock, SQUASHFS_MINOR);
    push_u64(&mut superblock, root_inode_packed);
    push_u64(&mut superblock, bytes_used);
    push_u64(&mut superblock, id_table_start);
    push_u64(&mut superblock, INVALID_U64); // xattr_id_table_start
    push_u64(&mut superblock, inode_table_start);
    push_u64(&mut superblock, directory_table_start);
    push_u64(&mut superblock, INVALID_U64); // fragment_table_start
    push_u64(&mut superblock, INVALID_U64); // lookup_table_start
    debug_assert_eq!(superblock.len(), SUPERBLOCK_SIZE);
    body[..SUPERBLOCK_SIZE].copy_from_slice(&superblock);

    let pad = (PAD_ALIGNMENT - (body.len() % PAD_ALIGNMENT)) % PAD_ALIGNMENT;
    body.resize(body.len() + pad, 0);
    Ok(body)
}

// ---------------------------------------------------------------------------
// Minimal reader used by `fake-appimage --inspect` and the test suite.
// ---------------------------------------------------------------------------

pub fn parse_superblock(image: &[u8], offset: usize) -> Result<SquashfsSuperblock> {
    let end = offset
        .checked_add(SUPERBLOCK_SIZE)
        .ok_or_else(|| Error::Squashfs("SquashFS offset overflow".into()))?;
    let raw = image
        .get(offset..end)
        .ok_or_else(|| Error::Squashfs("missing SquashFS superblock (truncated image)".into()))?;
    let sb = SquashfsSuperblock {
        magic: get_u32(raw, 0).unwrap(),
        inodes: get_u32(raw, 4).unwrap(),
        mkfs_time: get_u32(raw, 8).unwrap(),
        block_size: get_u32(raw, 12).unwrap(),
        fragments: get_u32(raw, 16).unwrap(),
        compression: get_u16(raw, 20).unwrap(),
        block_log: get_u16(raw, 22).unwrap(),
        flags: get_u16(raw, 24).unwrap(),
        no_ids: get_u16(raw, 26).unwrap(),
        major: get_u16(raw, 28).unwrap(),
        minor: get_u16(raw, 30).unwrap(),
        root_inode: get_u64(raw, 32).unwrap(),
        bytes_used: get_u64(raw, 40).unwrap(),
        id_table_start: get_u64(raw, 48).unwrap(),
        xattr_id_table_start: get_u64(raw, 56).unwrap(),
        inode_table_start: get_u64(raw, 64).unwrap(),
        directory_table_start: get_u64(raw, 72).unwrap(),
        fragment_table_start: get_u64(raw, 80).unwrap(),
        lookup_table_start: get_u64(raw, 88).unwrap(),
    };
    if sb.magic != SQUASHFS_MAGIC {
        return sq_err("not a little-endian SquashFS 4.0 image");
    }
    if (sb.major, sb.minor) != (SQUASHFS_MAJOR, SQUASHFS_MINOR) {
        return sq_err(format!(
            "unsupported SquashFS version {}.{} (expected 4.0)",
            sb.major, sb.minor
        ));
    }
    if sb.bytes_used < SUPERBLOCK_SIZE as u64 {
        return sq_err("invalid SquashFS bytes_used field");
    }
    let used = usize::try_from(sb.bytes_used)
        .map_err(|_| Error::Squashfs("SquashFS bytes_used does not fit in memory".into()))?;
    let image_end = offset
        .checked_add(used)
        .ok_or_else(|| Error::Squashfs("SquashFS offset overflow".into()))?;
    if image_end > image.len() {
        return sq_err("SquashFS image is truncated");
    }
    if !(MIN_BLOCK_SIZE..=MAX_BLOCK_SIZE).contains(&sb.block_size)
        || !sb.block_size.is_power_of_two()
        || sb.block_size.trailing_zeros() != sb.block_log as u32
    {
        return sq_err(format!(
            "invalid SquashFS block size/log ({}, {})",
            sb.block_size, sb.block_log
        ));
    }
    Ok(sb)
}

fn decompress_block(raw: &[u8], compression: u16, max_out: usize) -> Result<Vec<u8>> {
    match compression {
        COMPRESSION_GZIP => {
            let decoder = ZlibDecoder::new(raw);
            // Read at most one byte over the limit so over-expansion is detected
            // without allocating unbounded memory.
            let mut limited = decoder.take(max_out as u64 + 1);
            let mut out = Vec::new();
            limited
                .read_to_end(&mut out)
                .map_err(|e| Error::Squashfs(format!("gzip/zlib decompression failed: {e}")))?;
            if out.len() > max_out {
                return sq_err(format!(
                    "compressed SquashFS block expands beyond {max_out} bytes"
                ));
            }
            Ok(out)
        }
        COMPRESSION_XZ => sq_err("xz-compressed SquashFS blocks are not supported by the reader"),
        COMPRESSION_ZSTD => {
            let decoder = zstd::stream::read::Decoder::new(raw)
                .map_err(|e| Error::Squashfs(format!("zstd decompression failed: {e}")))?;
            let mut limited = decoder.take(max_out as u64 + 1);
            let mut out = Vec::new();
            limited
                .read_to_end(&mut out)
                .map_err(|e| Error::Squashfs(format!("zstd decompression failed: {e}")))?;
            if out.len() > max_out {
                return sq_err(format!(
                    "compressed SquashFS block expands beyond {max_out} bytes"
                ));
            }
            Ok(out)
        }
        other => sq_err(format!("unsupported SquashFS compression id {other}")),
    }
}

struct MetaCursor<'r, 'a> {
    reader: &'r SquashfsReader<'a>,
    block_rel: usize,
    offset: usize,
    buf: Vec<u8>,
    next_rel: usize,
    loaded: bool,
    started: bool,
}

impl<'r, 'a> MetaCursor<'r, 'a> {
    fn new(
        reader: &'r SquashfsReader<'a>,
        table_start: u64,
        block_rel: u64,
        offset: u16,
    ) -> Result<Self> {
        let table_start = usize::try_from(table_start)
            .map_err(|_| Error::Squashfs("table offset overflow".into()))?;
        let block_rel = usize::try_from(block_rel)
            .map_err(|_| Error::Squashfs("metadata block offset overflow".into()))?;
        let block_rel = table_start
            .checked_add(block_rel)
            .ok_or_else(|| Error::Squashfs("metadata block offset overflow".into()))?;
        Ok(Self {
            reader,
            block_rel,
            offset: offset as usize,
            buf: Vec::new(),
            next_rel: block_rel,
            loaded: false,
            started: false,
        })
    }

    fn read(&mut self, count: usize) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(count);
        while out.len() < count {
            if !self.loaded {
                let (buf, next_rel) = self.reader.read_meta_block(self.block_rel)?;
                if !self.started {
                    // The initial inode/directory offset must point inside the
                    // first metadata block, not at or beyond its end.
                    if self.offset >= buf.len() {
                        return sq_err(format!(
                            "metadata offset {} is outside a {}-byte metadata block",
                            self.offset,
                            buf.len()
                        ));
                    }
                    self.started = true;
                }
                self.buf = buf;
                self.next_rel = next_rel;
                self.loaded = true;
            }
            if self.offset >= self.buf.len() {
                self.block_rel = self.next_rel;
                self.loaded = false;
                self.offset = 0;
                continue;
            }
            let take = (count - out.len()).min(self.buf.len() - self.offset);
            out.extend_from_slice(&self.buf[self.offset..self.offset + take]);
            self.offset += take;
        }
        Ok(out)
    }
}

pub struct SquashfsReader<'a> {
    image: &'a [u8],
    offset: usize,
    pub superblock: SquashfsSuperblock,
}

impl<'a> SquashfsReader<'a> {
    pub fn new(image: &'a [u8], offset: usize) -> Result<Self> {
        let superblock = parse_superblock(image, offset)?;
        Ok(Self {
            image,
            offset,
            superblock,
        })
    }

    fn slice(&self, rel_offset: usize, size: usize) -> Result<&'a [u8]> {
        let used = usize::try_from(self.superblock.bytes_used)
            .map_err(|_| Error::Squashfs("SquashFS image too large".into()))?;
        let rel_end = rel_offset
            .checked_add(size)
            .ok_or_else(|| Error::Squashfs("SquashFS structure offset overflow".into()))?;
        if rel_end > used {
            return sq_err("SquashFS structure points outside the image");
        }
        let start = self
            .offset
            .checked_add(rel_offset)
            .ok_or_else(|| Error::Squashfs("SquashFS offset overflow".into()))?;
        let end = start
            .checked_add(size)
            .filter(|&e| e <= self.image.len())
            .ok_or_else(|| Error::Squashfs("SquashFS structure points past end of file".into()))?;
        Ok(&self.image[start..end])
    }

    fn read_meta_block(&self, rel_offset: usize) -> Result<(Vec<u8>, usize)> {
        let header = get_u16(self.slice(rel_offset, 2)?, 0).unwrap();
        let stored = (header & !COMPRESSED_BIT_META) as usize;
        if stored == 0 || stored > METADATA_SIZE {
            return sq_err(format!("invalid SquashFS metadata block length {stored}"));
        }
        let raw = self.slice(rel_offset + 2, stored)?;
        let next_rel = rel_offset + 2 + stored;
        if header & COMPRESSED_BIT_META != 0 {
            Ok((raw.to_vec(), next_rel))
        } else {
            Ok((
                decompress_block(raw, self.superblock.compression, METADATA_SIZE)?,
                next_rel,
            ))
        }
    }

    fn read_root_inode_location(&self) -> Result<(u64, u16, u32)> {
        let sb = &self.superblock;
        let block_rel = sb.root_inode >> 16;
        let offset = (sb.root_inode & 0xFFFF) as u16;
        let mut cur = MetaCursor::new(self, sb.inode_table_start, block_rel, offset)?;
        let head = cur.read(16)?;
        let inode_type = get_u16(&head, 0).unwrap();
        match inode_type {
            INODE_DIR => {
                let rest = cur.read(16)?;
                let start_block = get_u32(&rest, 0).unwrap() as u64;
                let file_size = get_u16(&rest, 8).unwrap() as u32;
                let dir_off = get_u16(&rest, 10).unwrap();
                Ok((start_block, dir_off, file_size))
            }
            INODE_LDIR => {
                let rest = cur.read(24)?;
                let file_size = get_u32(&rest, 4).unwrap();
                let start_block = get_u32(&rest, 8).unwrap() as u64;
                let dir_off = get_u16(&rest, 18).unwrap();
                Ok((start_block, dir_off, file_size))
            }
            other => sq_err(format!("root inode is not a directory (type {other})")),
        }
    }

    fn read_file_inode(&self, block_rel: u32, offset: u16, max_size: usize) -> Result<Vec<u8>> {
        let sb = &self.superblock;
        let mut cur = MetaCursor::new(self, sb.inode_table_start, block_rel as u64, offset)?;
        let head = cur.read(16)?;
        let inode_type = get_u16(&head, 0).unwrap();
        let (start_block, file_size, fragment): (u64, u64, u32) = match inode_type {
            INODE_REG => {
                let rest = cur.read(16)?;
                (
                    get_u32(&rest, 0).unwrap() as u64,
                    get_u32(&rest, 12).unwrap() as u64,
                    get_u32(&rest, 4).unwrap(),
                )
            }
            INODE_LREG => {
                let rest = cur.read(40)?;
                (
                    get_u64(&rest, 0).unwrap(),
                    get_u64(&rest, 8).unwrap(),
                    get_u32(&rest, 28).unwrap(),
                )
            }
            other => return sq_err(format!("unsupported root file inode type {other}")),
        };
        if fragment != INVALID_FRAG {
            return sq_err("files stored in fragments are not supported by the reader");
        }
        let file_size = usize::try_from(file_size)
            .map_err(|_| Error::Squashfs("file size does not fit in memory".into()))?;
        let max_size = max_size.min(EAGER_READ_FILE_LIMIT);
        if file_size > max_size {
            return sq_err(format!(
                "file is {file_size} bytes, above the {max_size}-byte read limit"
            ));
        }
        let block_size = sb.block_size as usize;
        let nblocks = file_size.div_ceil(block_size);
        let mut sizes = Vec::with_capacity(nblocks);
        for _ in 0..nblocks {
            let raw = cur.read(4)?;
            sizes.push(get_u32(&raw, 0).unwrap());
        }

        let mut out = Vec::new();
        let mut remaining = file_size;
        let mut data_pos = usize::try_from(start_block)
            .map_err(|_| Error::Squashfs("data block offset overflow".into()))?;
        for size_word in sizes {
            let expected = remaining.min(block_size);
            let compressed = size_word & COMPRESSED_BIT_BLOCK == 0;
            let stored = (size_word & !COMPRESSED_BIT_BLOCK) as usize;
            if compressed && stored == 0 {
                // Sparse block: a compressed size of zero expands to zeros.
                out.resize(
                    out.len()
                        .checked_add(expected)
                        .ok_or_else(|| Error::Squashfs("file output size overflow".into()))?,
                    0,
                );
                remaining -= expected;
                continue;
            }
            let raw = self.slice(data_pos, stored)?;
            data_pos += stored;
            let block = if compressed {
                decompress_block(raw, sb.compression, expected)?
            } else {
                raw.to_vec()
            };
            if block.len() != expected {
                return sq_err(format!(
                    "SquashFS data block expands to {} bytes, expected {expected}",
                    block.len()
                ));
            }
            out.extend_from_slice(&block);
            remaining -= expected;
        }
        if remaining != 0 {
            return sq_err("SquashFS file data is truncated");
        }
        Ok(out)
    }

    fn read_root_regular_entries(&self) -> Result<Vec<(Vec<u8>, u32, u16)>> {
        let sb = &self.superblock;
        let (dir_block, dir_off, dir_size) = self.read_root_inode_location()?;
        if dir_size < 3 {
            return sq_err("invalid root directory size");
        }
        let data_len = (dir_size - 3) as usize;

        let mut entries: Vec<(Vec<u8>, u32, u16)> = Vec::new();
        let mut seen: HashSet<Vec<u8>> = HashSet::new();
        let mut consumed = 0usize;
        let mut cur = MetaCursor::new(self, sb.directory_table_start, dir_block, dir_off)?;
        while consumed < data_len {
            if data_len - consumed < 12 {
                return sq_err("truncated SquashFS directory header");
            }
            let header = cur.read(12)?;
            consumed += 12;
            let count = get_u32(&header, 0).unwrap() as u64 + 1;
            let inode_block = get_u32(&header, 4).unwrap();
            if count > MAX_DIR_ENTRIES_PER_HEADER as u64 {
                return sq_err("invalid directory header entry count");
            }
            for _ in 0..count {
                if data_len - consumed < 8 {
                    return sq_err("truncated SquashFS directory entry");
                }
                let entry = cur.read(8)?;
                consumed += 8;
                let inode_off = get_u16(&entry, 0).unwrap();
                let entry_type = get_u16(&entry, 4).unwrap();
                let name_len = get_u16(&entry, 6).unwrap() as usize + 1;
                if name_len > MAX_NAME_LEN + 1 {
                    return sq_err("SquashFS directory entry name is too long");
                }
                if data_len - consumed < name_len {
                    return sq_err("truncated SquashFS directory entry name");
                }
                let name_bytes = cur.read(name_len)?;
                consumed += name_len;
                if entry_type == DIR_TYPE_REG {
                    if !seen.insert(name_bytes.clone()) {
                        return sq_err("duplicate regular file name in root directory");
                    }
                    entries.push((name_bytes, inode_block, inode_off));
                }
            }
        }
        Ok(entries)
    }

    /// Return the sorted regular file names stored directly in the root
    /// directory without reading any file contents.
    ///
    /// Non-UTF-8 names are rejected instead of being lossily merged.
    pub fn list_root_files(&self) -> Result<Vec<String>> {
        let mut names = Vec::new();
        for (raw_name, _, _) in self.read_root_regular_entries()? {
            let name = String::from_utf8(raw_name)
                .map_err(|_| Error::Squashfs("root file name is not valid UTF-8".into()))?;
            names.push(name);
        }
        names.sort();
        Ok(names)
    }

    /// Read one regular file from the root directory, refusing files larger
    /// than `max_size` bytes (capped at 512 MiB for safety).
    pub fn read_root_file(&self, name: &str, max_size: usize) -> Result<Option<Vec<u8>>> {
        let target = name.as_bytes();
        let entries = self.read_root_regular_entries()?;
        let Some((_, block_rel, offset)) = entries.into_iter().find(|(n, _, _)| n == target) else {
            return Ok(None);
        };
        Ok(Some(self.read_file_inode(block_rel, offset, max_size)?))
    }

    /// Return all regular files stored directly in the root directory.
    ///
    /// Compressed metadata/data blocks using gzip or zstd (including sparse
    /// blocks) are supported; fragment storage and xz are not. Each eagerly-read
    /// file is limited to 512 MiB; use [`Self::list_root_files`] and
    /// [`Self::read_root_file`] to avoid loading large icons during inspection.
    pub fn read_root_files(&self) -> Result<BTreeMap<String, Vec<u8>>> {
        let entries = self.read_root_regular_entries()?;
        let mut result = BTreeMap::new();
        for (raw_name, block_rel, offset) in entries {
            let name = String::from_utf8(raw_name)
                .map_err(|_| Error::Squashfs("root file name is not valid UTF-8".into()))?;
            let data = self.read_file_inode(block_rel, offset, EAGER_READ_FILE_LIMIT)?;
            result.insert(name, data);
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_files() -> Vec<SquashfsFile> {
        vec![
            SquashfsFile::new(".DirIcon", b"fake icon".to_vec(), 0o644),
            SquashfsFile::new(
                "demo.desktop",
                b"[Desktop Entry]\nName=Demo\n".to_vec(),
                0o644,
            ),
            SquashfsFile::new("AppRun", b"#!/bin/sh\nexit 1\n".to_vec(), 0o755),
        ]
    }

    #[test]
    fn builds_valid_readable_image() {
        let image = build_squashfs(&sample_files()).unwrap();
        assert_eq!(image.len() % 4096, 0);
        assert_eq!(&image[..4], b"hsqs");
        let sb = parse_superblock(&image, 0).unwrap();
        assert_eq!(sb.magic, SQUASHFS_MAGIC);
        assert_eq!(sb.inodes, 4);
        assert_eq!(sb.major, 4);
        assert_eq!(sb.minor, 0);
        assert_eq!(sb.compression, COMPRESSION_ZSTD);
        assert_eq!(sb.flags, WRITER_FLAGS);
        assert_eq!(
            sb.flags & (FLAG_UNCOMPRESSED_INODES | FLAG_UNCOMPRESSED_DATA),
            0
        );
        assert_eq!(sb.block_size, BLOCK_SIZE as u32);
        assert_eq!(sb.fragments, 0);
        assert_eq!(sb.no_ids, 1);
        assert_eq!(sb.root_inode >> 16, 0);
        assert!(sb.bytes_used as usize <= image.len());
        assert!(sb.bytes_used as usize > 96);

        let reader = SquashfsReader::new(&image, 0).unwrap();
        let files = reader.read_root_files().unwrap();
        assert_eq!(files.len(), 3);
        assert_eq!(files[".DirIcon"], b"fake icon");
        assert_eq!(files["AppRun"], b"#!/bin/sh\nexit 1\n");
        assert!(files["demo.desktop"].starts_with(b"[Desktop Entry]"));
    }

    #[test]
    fn compresses_metadata_and_data_blocks_with_zstd() {
        let image = build_squashfs(&sample_files()).unwrap();
        let sb = parse_superblock(&image, 0).unwrap();
        // Inode metadata for these files is repetitive enough to compress.
        let meta_off = sb.inode_table_start as usize;
        let meta_header = u16::from_le_bytes(image[meta_off..meta_off + 2].try_into().unwrap());
        assert_eq!(
            meta_header & COMPRESSED_BIT_META,
            0,
            "expected compressed inode metadata block"
        );

        // A compressible 8 KiB file must shrink dramatically under zstd.
        let zeros = vec![0u8; 8192];
        let image =
            build_squashfs(&[SquashfsFile::new("zeros.bin", zeros.clone(), 0o644)]).unwrap();
        let sb = parse_superblock(&image, 0).unwrap();
        assert_eq!(sb.compression, COMPRESSION_ZSTD);
        assert!(
            sb.bytes_used < 1024,
            "zstd did not compress zeros: {} bytes used",
            sb.bytes_used
        );
        let back = SquashfsReader::new(&image, 0)
            .unwrap()
            .read_root_file("zeros.bin", 1024 * 1024)
            .unwrap()
            .unwrap();
        assert_eq!(back, zeros);
    }

    #[test]
    fn is_deterministic_and_sorts_names() {
        let mut reversed = sample_files();
        reversed.reverse();
        let a = build_squashfs(&sample_files()).unwrap();
        let b = build_squashfs(&reversed).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn handles_multi_block_and_empty_files() {
        let big: Vec<u8> = (0..300_000usize).map(|i| (i % 251) as u8).collect();
        let files = vec![
            SquashfsFile::new("big.bin", big.clone(), 0o644),
            SquashfsFile::new("empty", Vec::new(), 0o644),
        ];
        let image = build_squashfs(&files).unwrap();
        let reader = SquashfsReader::new(&image, 0).unwrap();
        assert_eq!(reader.list_root_files().unwrap(), vec!["big.bin", "empty"]);
        let err = reader
            .read_root_file("big.bin", 10)
            .unwrap_err()
            .to_string();
        assert!(err.contains("read limit"), "{err}");
        let files = SquashfsReader::new(&image, 0)
            .unwrap()
            .read_root_files()
            .unwrap();
        assert_eq!(files["big.bin"], big);
        assert_eq!(files["empty"], b"");
    }

    #[test]
    fn handles_228_root_files() {
        let files: Vec<SquashfsFile> = (0..228u32)
            .map(|i| SquashfsFile::new(format!("f{i:03}"), vec![i as u8], 0o644))
            .collect();
        let image = build_squashfs(&files).unwrap();
        let reader = SquashfsReader::new(&image, 0).unwrap();
        let names = reader.list_root_files().unwrap();
        assert_eq!(names.len(), 228);
        assert_eq!(names[0], "f000");
        assert_eq!(names[227], "f227");
        let back = reader.read_root_files().unwrap();
        assert_eq!(back.len(), 228);
        assert_eq!(back["f227"], vec![227]);
    }

    #[test]
    fn reads_root_inode_in_metadata_block_past_8192() {
        // Synthetic minimal SquashFS: the inode table starts with an 8192-byte
        // uncompressed metadata block, so the root inode block is at relative
        // offset 8194 (>= METADATA_SIZE). Regression test for the old bogus
        // "block_rel >= 8192" rejection.
        let inode_table_start = SUPERBLOCK_SIZE;
        let root_block_rel = (METADATA_SIZE + 2) as u64; // 8194
        let root_block_abs = inode_table_start + root_block_rel as usize;

        let mut root_inode = Vec::new();
        push_root_dir_inode(&mut root_inode, 1, 3); // empty directory
        assert_eq!(root_inode.len(), 32);

        let mut image = vec![0u8; SUPERBLOCK_SIZE];
        // First inode metadata block: header + 8192 zero bytes (unused).
        push_u16(&mut image, COMPRESSED_BIT_META | METADATA_SIZE as u16);
        image.resize(image.len() + METADATA_SIZE, 0);
        assert_eq!(image.len(), root_block_abs);
        // Root inode metadata block (uncompressed).
        push_u16(&mut image, COMPRESSED_BIT_META | root_inode.len() as u16);
        image.extend_from_slice(&root_inode);
        let directory_table_start = image.len() as u64;
        let bytes_used = image.len() as u64;

        let mut sb = Vec::new();
        push_u32(&mut sb, SQUASHFS_MAGIC);
        push_u32(&mut sb, 1); // inodes
        push_u32(&mut sb, 0); // mtime
        push_u32(&mut sb, BLOCK_SIZE as u32);
        push_u32(&mut sb, 0); // fragments
        push_u16(&mut sb, COMPRESSION_ZSTD);
        push_u16(&mut sb, BLOCK_LOG);
        push_u16(&mut sb, WRITER_FLAGS);
        push_u16(&mut sb, 1); // ids
        push_u16(&mut sb, SQUASHFS_MAJOR);
        push_u16(&mut sb, SQUASHFS_MINOR);
        push_u64(&mut sb, root_block_rel << 16);
        push_u64(&mut sb, bytes_used);
        push_u64(&mut sb, bytes_used); // id_table_start (unused by this read)
        push_u64(&mut sb, INVALID_U64);
        push_u64(&mut sb, inode_table_start as u64);
        push_u64(&mut sb, directory_table_start);
        push_u64(&mut sb, INVALID_U64);
        push_u64(&mut sb, INVALID_U64);
        assert_eq!(sb.len(), SUPERBLOCK_SIZE);
        image[..SUPERBLOCK_SIZE].copy_from_slice(&sb);

        let reader = SquashfsReader::new(&image, 0).unwrap();
        assert_eq!(reader.superblock.root_inode >> 16, root_block_rel);
        assert!(reader.list_root_files().unwrap().is_empty());
    }

    #[test]
    fn reads_sparse_data_blocks_as_zeros() {
        // Synthetic SquashFS with one file whose two data blocks are sparse
        // (size words 0). Metadata blocks are stored uncompressed.
        let file_size = (BLOCK_SIZE as u32) * 2;
        let name = b"sparse.bin";
        let mut dir_data = Vec::new();
        push_u32(&mut dir_data, 0); // header count - 1
        push_u32(&mut dir_data, 0); // inode metadata block rel
        push_u32(&mut dir_data, 1); // base inode number
        push_u16(&mut dir_data, 0); // inode offset
        push_u16(&mut dir_data, 0); // inode delta
        push_u16(&mut dir_data, DIR_TYPE_REG);
        push_u16(&mut dir_data, (name.len() - 1) as u16);
        dir_data.extend_from_slice(name);
        let virtual_dir_size = (dir_data.len() + 3) as u16;

        let mut inode_bytes = Vec::new();
        push_inode_header(&mut inode_bytes, INODE_REG, 0o644, 1);
        push_u32(&mut inode_bytes, SUPERBLOCK_SIZE as u32); // start_block (unused)
        push_u32(&mut inode_bytes, INVALID_FRAG);
        push_u32(&mut inode_bytes, 0); // fragment offset
        push_u32(&mut inode_bytes, file_size);
        push_u32(&mut inode_bytes, 0); // sparse block 1
        push_u32(&mut inode_bytes, 0); // sparse block 2
        let root_inode_offset = inode_bytes.len() as u64;
        push_root_dir_inode(&mut inode_bytes, 2, virtual_dir_size);

        let mut image = vec![0u8; SUPERBLOCK_SIZE];
        let inode_table_start = image.len() as u64;
        push_u16(&mut image, COMPRESSED_BIT_META | inode_bytes.len() as u16);
        image.extend_from_slice(&inode_bytes);
        let directory_table_start = image.len() as u64;
        push_u16(&mut image, COMPRESSED_BIT_META | dir_data.len() as u16);
        image.extend_from_slice(&dir_data);
        let bytes_used = image.len() as u64;

        let mut sb = Vec::new();
        push_u32(&mut sb, SQUASHFS_MAGIC);
        push_u32(&mut sb, 2); // inodes
        push_u32(&mut sb, 0);
        push_u32(&mut sb, BLOCK_SIZE as u32);
        push_u32(&mut sb, 0); // fragments
        push_u16(&mut sb, COMPRESSION_ZSTD);
        push_u16(&mut sb, BLOCK_LOG);
        push_u16(&mut sb, WRITER_FLAGS);
        push_u16(&mut sb, 1);
        push_u16(&mut sb, SQUASHFS_MAJOR);
        push_u16(&mut sb, SQUASHFS_MINOR);
        push_u64(&mut sb, root_inode_offset); // root inode block rel = 0
        push_u64(&mut sb, bytes_used);
        push_u64(&mut sb, bytes_used); // id_table_start (unused here)
        push_u64(&mut sb, INVALID_U64);
        push_u64(&mut sb, inode_table_start);
        push_u64(&mut sb, directory_table_start);
        push_u64(&mut sb, INVALID_U64);
        push_u64(&mut sb, INVALID_U64);
        assert_eq!(sb.len(), SUPERBLOCK_SIZE);
        image[..SUPERBLOCK_SIZE].copy_from_slice(&sb);

        let reader = SquashfsReader::new(&image, 0).unwrap();
        let back = reader
            .read_root_file("sparse.bin", EAGER_READ_FILE_LIMIT)
            .unwrap()
            .unwrap();
        assert_eq!(back.len(), file_size as usize);
        assert!(back.iter().all(|&b| b == 0));
    }

    #[test]
    fn validates_block_size_and_decompression_limits() {
        let image = build_squashfs(&sample_files()).unwrap();
        for (block_size, block_log) in [
            (0u32, 0u16),
            (1, 0),
            (2048, 11),
            (131072, 16),
            (2 * 1024 * 1024, 21),
            (65536, 17),
        ] {
            let mut bad = image.clone();
            bad[12..16].copy_from_slice(&block_size.to_le_bytes());
            bad[22..24].copy_from_slice(&block_log.to_le_bytes());
            assert!(
                parse_superblock(&bad, 0).is_err(),
                "accepted block_size={block_size} block_log={block_log}"
            );
        }

        use flate2::write::ZlibEncoder;
        use flate2::Compression;
        use std::io::Write;
        let payload = vec![7u8; 1000];
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&payload).unwrap();
        let compressed = encoder.finish().unwrap();
        assert_eq!(
            decompress_block(&compressed, COMPRESSION_GZIP, 1000).unwrap(),
            payload
        );
        let err = decompress_block(&compressed, COMPRESSION_GZIP, 999)
            .unwrap_err()
            .to_string();
        assert!(err.contains("expands beyond 999 bytes"), "{err}");

        let zstd_compressed = compress_block_zstd(&payload).unwrap();
        assert_eq!(
            decompress_block(&zstd_compressed, COMPRESSION_ZSTD, 1000).unwrap(),
            payload
        );
        let err = decompress_block(&zstd_compressed, COMPRESSION_ZSTD, 999)
            .unwrap_err()
            .to_string();
        assert!(err.contains("expands beyond 999 bytes"), "{err}");
    }

    #[test]
    fn reads_image_at_nonzero_offset() {
        let image = build_squashfs(&sample_files()).unwrap();
        let mut wrapped = vec![0xAAu8; 1234];
        wrapped.extend_from_slice(&image);
        let reader = SquashfsReader::new(&wrapped, 1234).unwrap();
        assert_eq!(
            reader.superblock.bytes_used as usize,
            parse_superblock(&image, 0).unwrap().bytes_used as usize
        );
        let files = reader.read_root_files().unwrap();
        assert_eq!(files.len(), 3);
    }

    #[test]
    fn rejects_invalid_names_and_duplicates() {
        assert!(build_squashfs(&[SquashfsFile::new("a/b", b"x".to_vec(), 0o644)]).is_err());
        assert!(build_squashfs(&[SquashfsFile::new("", b"x".to_vec(), 0o644)]).is_err());
        assert!(build_squashfs(&[
            SquashfsFile::new("same", b"x".to_vec(), 0o644),
            SquashfsFile::new("same", b"y".to_vec(), 0o644),
        ])
        .is_err());
        assert!(build_squashfs(&[SquashfsFile::new("x", b"x".to_vec(), 0o10000)]).is_err());
    }
}
