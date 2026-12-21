//! Error type shared by the library and CLI.

use std::fmt;
use std::io;
use std::path::PathBuf;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
pub enum Error {
    IoPath { path: PathBuf, source: io::Error },
    Elf(String),
    Squashfs(String),
    Desktop(String),
    Config(String),
    Zsync(String),
    OutputExists(PathBuf),
    SameFile(PathBuf),
    Inspect(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::IoPath { path, source } => {
                write!(f, "{}: {source}", path.display())
            }
            Error::Elf(msg) => write!(f, "ELF error: {msg}"),
            Error::Squashfs(msg) => write!(f, "SquashFS error: {msg}"),
            Error::Desktop(msg) => write!(f, "desktop entry error: {msg}"),
            Error::Config(msg) => write!(f, "{msg}"),
            Error::Zsync(msg) => write!(f, "zsync error: {msg}"),
            Error::OutputExists(path) => write!(
                f,
                "output already exists: {} (use --force to overwrite)",
                path.display()
            ),
            Error::SameFile(path) => write!(
                f,
                "output path is the same as the input file: {}",
                path.display()
            ),
            Error::Inspect(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::IoPath { source, .. } => Some(source),
            _ => None,
        }
    }
}
