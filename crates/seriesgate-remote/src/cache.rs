//! Atomic last-known-good configuration disk cache for control-plane outage survival.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

const CONFIG_FILE: &str = "last-good.toml";
const HASH_FILE: &str = "last-good.sha256";

/// Compute lowercase hexadecimal SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Cached last-known-good configuration read from disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedConfig {
    pub toml: String,
    pub sha256: String,
}

/// Atomic file-backed cache storing the most recent validated remote configuration.
#[derive(Debug, Clone)]
pub struct DiskCache {
    dir: PathBuf,
}

impl DiskCache {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// Persist `toml` and its `sha256` atomically using temp-file + rename.
    pub fn save(&self, toml: &str, sha256: &str) -> io::Result<()> {
        fs::create_dir_all(&self.dir)?;
        atomic_write(&self.dir.join(CONFIG_FILE), toml.as_bytes())?;
        atomic_write(&self.dir.join(HASH_FILE), sha256.as_bytes())?;
        Ok(())
    }

    /// Load the last-known-good configuration from disk if present and consistent.
    pub fn load(&self) -> io::Result<Option<CachedConfig>> {
        let cfg_path = self.dir.join(CONFIG_FILE);
        if !cfg_path.exists() {
            return Ok(None);
        }
        let toml = fs::read_to_string(&cfg_path)?;
        let computed = sha256_hex(toml.as_bytes());
        let hash_path = self.dir.join(HASH_FILE);
        if let Ok(saved_hash) = fs::read_to_string(&hash_path) {
            let trimmed = saved_hash.trim();
            if !trimmed.is_empty() && trimmed != computed {
                return Ok(None);
            }
        }
        Ok(Some(CachedConfig { toml, sha256: computed }))
    }
}

fn atomic_write(target: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = target.with_extension("tmp");
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, target)?;
    Ok(())
}
