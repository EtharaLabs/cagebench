use std::fs;
use std::path::Path;

use crate::yaml::{is_bidi_or_control, parse_flat_yaml};

pub const MAX_DISPUTE_BYTES: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisputeRecord {
    pub tool: String,
    pub epoch_id: String,
    pub binary_sha256: String,
    pub filed_utc: String,
    pub summary: String,
}

impl DisputeRecord {
    pub fn load_and_verify(path: &Path) -> Result<Self, String> {
        let meta = fs::symlink_metadata(path)
            .map_err(|e| format!("cannot stat dispute {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(format!(
                "refusing symlink or non-regular dispute file {}",
                path.display()
            ));
        }
        let bytes =
            fs::read(path).map_err(|e| format!("cannot read dispute {}: {e}", path.display()))?;
        if bytes.len() > MAX_DISPUTE_BYTES {
            return Err(format!(
                "dispute file {} is {} bytes (limit {MAX_DISPUTE_BYTES})",
                path.display(),
                bytes.len()
            ));
        }
        let text = String::from_utf8(bytes)
            .map_err(|e| format!("dispute file {} is not UTF-8: {e}", path.display()))?;
        if text.contains('<') || text.contains('>') {
            return Err("dispute record must be plain text without HTML tags".to_owned());
        }
        for ch in text.chars() {
            if ch != '\n' && ch != '\r' && is_bidi_or_control(ch) {
                return Err("dispute record contains forbidden control or BiDi char".to_owned());
            }
        }
        let map = parse_flat_yaml(&text)?;
        let req = |key: &str| -> Result<String, String> {
            map.get(key)
                .filter(|v| !v.is_empty())
                .cloned()
                .ok_or_else(|| format!("missing required dispute field '{key}'"))
        };

        let binary_sha256 = req("binary_sha256")?;
        if binary_sha256.len() != 64 || !binary_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("binary_sha256 must be 64 hexadecimal characters".to_owned());
        }

        Ok(Self {
            tool: req("tool")?,
            epoch_id: req("epoch_id")?,
            binary_sha256: binary_sha256.to_ascii_lowercase(),
            filed_utc: req("filed_utc")?,
            summary: req("summary")?,
        })
    }
}
