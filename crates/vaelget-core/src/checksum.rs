//! Cryptographic checksum validation and digest helpers.

use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{CoreError, Outcome};

/// Supported cryptographic checksum algorithms.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "algo", content = "hex", rename_all = "lowercase")]
pub enum Checksum {
    /// 64-character lowercase SHA-256 hex digest.
    Sha256(String),
    /// 64-character lowercase BLAKE3 hex digest.
    Blake3(String),
}

impl Checksum {
    /// Validates and constructs a SHA-256 checksum from hex text.
    pub fn sha256(hex: impl Into<String>) -> Outcome<Self> {
        let normalized = normalize_hex_64(&hex.into(), "sha256")?;
        Ok(Self::Sha256(normalized))
    }

    /// Validates and constructs a BLAKE3 checksum from hex text.
    pub fn blake3(hex: impl Into<String>) -> Outcome<Self> {
        let normalized = normalize_hex_64(&hex.into(), "blake3")?;
        Ok(Self::Blake3(normalized))
    }

    /// Parses `<algo>:<hex>` or raw 64-hex (defaults to SHA-256).
    pub fn parse(input: &str) -> Outcome<Self> {
        if let Some((algo, hex)) = input.split_once(':') {
            match algo.trim().to_ascii_lowercase().as_str() {
                "sha256" => Self::sha256(hex),
                "blake3" => Self::blake3(hex),
                _ => Err(CoreError::InvalidIdentity("unsupported checksum algorithm")),
            }
        } else {
            Self::sha256(input)
        }
    }

    /// Returns the expected lowercase hex string.
    pub fn hex(&self) -> &str {
        match self {
            Self::Sha256(h) | Self::Blake3(h) => h,
        }
    }

    /// Verifies in-memory bytes against this checksum.
    pub fn verify_bytes(&self, bytes: &[u8]) -> Outcome<()> {
        let actual = match self {
            Self::Sha256(_) => sha256_hex(bytes),
            Self::Blake3(_) => blake3_hex(bytes),
        };
        if actual != self.hex() {
            return Err(CoreError::ChecksumMismatch {
                expected: self.hex().to_owned(),
                actual,
            });
        }
        Ok(())
    }

    /// Streams and verifies a file against this checksum without loading it all into memory.
    pub fn verify_file(&self, path: &Path) -> Outcome<()> {
        let mut file = File::open(path)?;
        let actual = match self {
            Self::Sha256(_) => sha256_reader(&mut file)?,
            Self::Blake3(_) => blake3_reader(&mut file)?,
        };
        if actual != self.hex() {
            return Err(CoreError::ChecksumMismatch {
                expected: self.hex().to_owned(),
                actual,
            });
        }
        Ok(())
    }
}

impl fmt::Display for Checksum {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sha256(h) => write!(f, "sha256:{h}"),
            Self::Blake3(h) => write!(f, "blake3:{h}"),
        }
    }
}

/// Validates a 64-character hexadecimal digest string and normalizes to lowercase.
pub fn normalize_hex_64(input: &str, label: &str) -> Outcome<String> {
    let trimmed = input.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CoreError::InvalidPath(format!(
            "invalid {label} digest: expected 64 hex characters"
        )));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Computes lowercase SHA-256 hex for `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    encode_hex(&digest)
}

/// Incremental streaming SHA-256 hasher producing lowercase hex digests.
#[derive(Clone, Debug, Default)]
pub struct Sha256Hasher(Sha256);

impl Sha256Hasher {
    /// Creates a new streaming SHA-256 hasher.
    pub fn new() -> Self {
        Self(Sha256::new())
    }

    /// Feeds `data` into the digest state.
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    /// Finalizes the digest and returns the 64-character lowercase hex string.
    pub fn finalize_hex(self) -> String {
        encode_hex(&self.0.finalize())
    }
}

/// Computes lowercase BLAKE3 hex for `bytes`.
pub fn blake3_hex(bytes: &[u8]) -> String {
    let digest = blake3::hash(bytes);
    digest.to_hex().to_string()
}

/// Streams a reader and returns lowercase SHA-256 hex.
pub fn sha256_reader<R: Read>(reader: &mut R) -> io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    loop {
        let read = reader.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(encode_hex(&hasher.finalize()))
}

/// Streams a reader and returns lowercase BLAKE3 hex.
pub fn blake3_reader<R: Read>(reader: &mut R) -> io::Result<String> {
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 65_536];
    loop {
        let read = reader.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
