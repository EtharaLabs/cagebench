use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub fn is_bidi_or_control(ch: char) -> bool {
    if ch.is_control() {
        return true;
    }
    matches!(
        ch,
        '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

pub fn parse_flat_yaml(text: &str) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    for (line_idx, raw_line) in text.lines().enumerate() {
        let line_no = line_idx + 1;
        for ch in raw_line.chars() {
            if ch != '\t' && is_bidi_or_control(ch) {
                return Err(format!(
                    "line {line_no}: forbidden control or BiDi character"
                ));
            }
        }
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, val) = line
            .split_once(':')
            .ok_or_else(|| format!("line {line_no}: expected 'key: value' entry"))?;
        let key = key.trim();
        let val = val.trim();
        if key.is_empty() {
            return Err(format!("line {line_no}: empty key"));
        }
        if map.contains_key(key) {
            return Err(format!("line {line_no}: duplicate key '{key}'"));
        }
        map.insert(key.to_owned(), val.to_owned());
    }
    Ok(map)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterManifest {
    pub tool: String,
    pub surface_class: String,
    pub tier_b1: String,
    pub tier_b2: String,
    pub status: String,
    pub binary: String,
    pub base_url_env: String,
    pub command: String,
}

impl AdapterManifest {
    pub fn load(path: &Path) -> Result<Self, String> {
        let meta = fs::symlink_metadata(path)
            .map_err(|e| format!("cannot stat adapter {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(format!(
                "refusing symlink or non-regular adapter file {}",
                path.display()
            ));
        }
        let text = fs::read_to_string(path)
            .map_err(|e| format!("cannot read adapter {}: {e}", path.display()))?;
        let map = parse_flat_yaml(&text)?;
        let req = |key: &str| -> Result<String, String> {
            map.get(key)
                .filter(|v| !v.is_empty())
                .cloned()
                .ok_or_else(|| format!("{}: missing field '{key}'", path.display()))
        };

        let surface_class = req("surface_class")?;
        if !matches!(
            surface_class.as_str(),
            "HeadlessCli" | "Tui" | "DesktopGui" | "DaemonPlusGui"
        ) {
            return Err(format!("invalid surface_class '{surface_class}'"));
        }
        let tier_b1 = req("tier_b1")?;
        let tier_b2 = req("tier_b2")?;
        for tier in [&tier_b1, &tier_b2] {
            if !matches!(tier.as_str(), "Supported" | "NotApplicable" | "Opaque") {
                return Err(format!("invalid tier support value '{tier}'"));
            }
        }
        let status = req("status")?;
        if !matches!(
            status.as_str(),
            "Reference" | "BaselineCohort" | "Unmeasured"
        ) {
            return Err(format!("invalid adapter status '{status}'"));
        }

        Ok(Self {
            tool: req("tool")?,
            surface_class,
            tier_b1,
            tier_b2,
            status,
            binary: req("binary")?,
            base_url_env: req("base_url_env")?,
            command: req("command")?,
        })
    }
}
