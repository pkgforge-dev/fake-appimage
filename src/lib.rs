//! Turn a statically linked 64-bit ELF executable into a metadata-only Type 2
//! AppImage.
//!
//! The resulting file is still the original static binary: it executes
//! directly, with the same arguments and exit status. Around it we add what
//! AppImage integration tools expect to find:
//!
//! * AppImage Type 2 magic (`AI\x02`) at ELF offset 8,
//! * the legacy AppImage runtime ELF sections (`.digest_md5`, `.upd_info`,
//!   `.sha256_sig`, `.sig_key`),
//! * a small, valid SquashFS 4.0 image appended at the ELF boundary that holds
//!   `.DirIcon`, one `.desktop` entry, and an informational `AppRun` stub.

pub mod builder;
pub mod cli;
pub mod desktop;
pub mod elf;
pub mod error;
pub mod squashfs;

pub use builder::{build, inspect, BuildOptions, BuildResult, InspectReport};
pub use error::{Error, Result};
