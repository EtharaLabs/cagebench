use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::dispute::DisputeRecord;

pub const MAX_REPORT_HTML_BYTES: usize = 153_600;

#[derive(Debug, Clone, PartialEq, Eq)]
enum MiniJson {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<MiniJson>),
    Obj(BTreeMap<String, MiniJson>),
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_str(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err("expected '\"'".to_owned());
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = *self
                        .bytes
                        .get(self.pos)
                        .ok_or_else(|| "truncated escape".to_owned())?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let end = self
                                .pos
                                .checked_add(4)
                                .filter(|&e| e <= self.bytes.len())
                                .ok_or_else(|| "truncated unicode escape".to_owned())?;
                            let hex = std::str::from_utf8(&self.bytes[self.pos..end])
                                .map_err(|_| "invalid unicode escape".to_owned())?;
                            let code = u32::from_str_radix(hex, 16)
                                .map_err(|_| "invalid unicode hex".to_owned())?;
                            let ch = char::from_u32(code)
                                .ok_or_else(|| "unsupported scalar value".to_owned())?;
                            out.push(ch);
                            self.pos = end;
                        }
                        _ => return Err("invalid JSON escape".to_owned()),
                    }
                }
                c if c < 0x80 => out.push(c as char),
                _ => {
                    let start = self.pos - 1;
                    let rest = std::str::from_utf8(&self.bytes[start..])
                        .map_err(|_| "invalid UTF-8 in JSON string".to_owned())?;
                    let ch = rest
                        .chars()
                        .next()
                        .ok_or_else(|| "empty UTF-8 char".to_owned())?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
        Err("unterminated JSON string".to_owned())
    }

    fn parse_val(&mut self) -> Result<MiniJson, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'"') => self.parse_str().map(MiniJson::Str),
            Some(b'[') => {
                self.pos += 1;
                let mut items = Vec::new();
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(MiniJson::Arr(items));
                }
                loop {
                    items.push(self.parse_val()?);
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(MiniJson::Arr(items));
                        }
                        _ => return Err("expected ',' or ']'".to_owned()),
                    }
                }
            }
            Some(b'{') => {
                self.pos += 1;
                let mut map = BTreeMap::new();
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(MiniJson::Obj(map));
                }
                loop {
                    self.skip_ws();
                    let key = self.parse_str()?;
                    self.skip_ws();
                    if self.peek() != Some(b':') {
                        return Err("expected ':'".to_owned());
                    }
                    self.pos += 1;
                    let val = self.parse_val()?;
                    map.insert(key, val);
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(MiniJson::Obj(map));
                        }
                        _ => return Err("expected ',' or '}'".to_owned()),
                    }
                }
            }
            Some(b't') if self.bytes[self.pos..].starts_with(b"true") => {
                self.pos += 4;
                Ok(MiniJson::Bool(true))
            }
            Some(b'f') if self.bytes[self.pos..].starts_with(b"false") => {
                self.pos += 5;
                Ok(MiniJson::Bool(false))
            }
            Some(b'n') if self.bytes[self.pos..].starts_with(b"null") => {
                self.pos += 4;
                Ok(MiniJson::Null)
            }
            Some(b'-' | b'0'..=b'9') => {
                let start = self.pos;
                while self.pos < self.bytes.len()
                    && matches!(
                        self.bytes[self.pos],
                        b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9'
                    )
                {
                    self.pos += 1;
                }
                let s = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|_| "invalid number".to_owned())?;
                Ok(MiniJson::Num(s.to_owned()))
            }
            _ => Err("unexpected token in JSON".to_owned()),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ReceiptSummary {
    pub tool: String,
    pub surface_class: String,
    pub binary_sha256: String,
    pub epoch_id: String,
    pub citation_tier: String,
    pub status: String,
    pub tier_b1: String,
    pub tier_b2: String,
    pub liveness_verified: bool,
    pub negative_results: Vec<String>,
}

fn get_obj<'a>(val: &'a MiniJson, key: &str) -> Result<&'a BTreeMap<String, MiniJson>, String> {
    match val {
        MiniJson::Obj(m) => match m.get(key) {
            Some(MiniJson::Obj(inner)) => Ok(inner),
            _ => Err(format!("missing object field '{key}'")),
        },
        _ => Err("root JSON must be an object".to_owned()),
    }
}

fn req_str(map: &BTreeMap<String, MiniJson>, key: &str) -> Result<String, String> {
    match map.get(key) {
        Some(MiniJson::Str(s)) => Ok(s.clone()),
        _ => Err(format!("missing string field '{key}'")),
    }
}

pub fn parse_receipt_summary(text: &str) -> Result<ReceiptSummary, String> {
    let mut parser = Parser::new(text);
    let root_val = parser.parse_val()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err("trailing characters after JSON receipt".to_owned());
    }
    let MiniJson::Obj(ref root) = root_val else {
        return Err("receipt JSON must be an object".to_owned());
    };

    let schema = req_str(root, "schema")?;
    if schema != "cagebench.receipt/v1" {
        return Err(format!("unsupported receipt schema '{schema}'"));
    }

    let tool_manifest = get_obj(&root_val, "tool_manifest")?;
    let tracks = get_obj(&root_val, "tracks")?;
    let liveness_verified = match root.get("liveness_verified") {
        Some(MiniJson::Bool(b)) => *b,
        _ => return Err("missing boolean field 'liveness_verified'".to_owned()),
    };
    let negative_results = match root.get("negative_results") {
        Some(MiniJson::Arr(items)) => items
            .iter()
            .map(|item| match item {
                MiniJson::Str(s) => Ok(s.clone()),
                _ => Err("negative_results entries must be strings".to_owned()),
            })
            .collect::<Result<Vec<_>, _>>()?,
        _ => return Err("missing array field 'negative_results'".to_owned()),
    };

    Ok(ReceiptSummary {
        tool: req_str(tool_manifest, "tool")?,
        surface_class: req_str(tool_manifest, "surface_class")?,
        binary_sha256: req_str(tool_manifest, "binary_sha256")?,
        epoch_id: req_str(root, "epoch_id")?,
        citation_tier: req_str(root, "citation_tier")?,
        status: req_str(tracks, "confinement")?,
        tier_b1: req_str(tracks, "tier_b1")?,
        tier_b2: req_str(tracks, "tier_b2")?,
        liveness_verified,
        negative_results,
    })
}

pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

fn render_table(title: &str, rows: &[&ReceiptSummary], disputes: &[DisputeRecord]) -> String {
    let mut out = String::new();
    out.push_str("<h2>");
    out.push_str(&escape_html(title));
    out.push_str("</h2>\n");
    if rows.is_empty() {
        out.push_str("<p>No receipts recorded for this surface class.</p>\n");
        return out;
    }
    out.push_str(
        "<table><thead><tr>\
        <th>Tool</th><th>Status</th><th>Tier B1</th><th>Tier B2</th>\
        <th>Binary SHA-256</th><th>Citation Tier</th><th>Negative Results</th><th>Disputes</th>\
        </tr></thead><tbody>\n",
    );
    for r in rows {
        let sha_short = if r.binary_sha256.len() > 16 {
            &r.binary_sha256[..16]
        } else {
            &r.binary_sha256
        };
        let neg = if r.negative_results.is_empty() {
            "none".to_owned()
        } else {
            r.negative_results.join(", ")
        };
        let matched: Vec<String> = disputes
            .iter()
            .filter(|d| {
                d.tool == r.tool
                    && d.epoch_id == r.epoch_id
                    && d.binary_sha256 == r.binary_sha256.to_ascii_lowercase()
            })
            .map(|d| format!("[{}] {}", d.filed_utc, d.summary))
            .collect();
        let disp_cell = if matched.is_empty() {
            "none".to_owned()
        } else {
            matched.join(" | ")
        };
        out.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
            escape_html(&r.tool),
            escape_html(&r.status),
            escape_html(&r.tier_b1),
            escape_html(&r.tier_b2),
            escape_html(sha_short),
            escape_html(&r.citation_tier),
            escape_html(&neg),
            escape_html(&disp_cell),
        ));
    }
    out.push_str("</tbody></table>\n");
    out
}

pub fn render_report_html(
    receipts: &[ReceiptSummary],
    disputes: &[DisputeRecord],
) -> Result<String, String> {
    let mut headless: Vec<&ReceiptSummary> = receipts
        .iter()
        .filter(|r| r.surface_class == "HeadlessCli" || r.surface_class == "Tui")
        .collect();
    headless.sort_by(|a, b| a.tool.cmp(&b.tool));

    let mut desktop: Vec<&ReceiptSummary> = receipts
        .iter()
        .filter(|r| r.surface_class == "DesktopGui" || r.surface_class == "DaemonPlusGui")
        .collect();
    desktop.sort_by(|a, b| a.tool.cmp(&b.tool));

    let mut html = String::from(
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
        <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
        <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\
        <title>cagebench Track B Confinement Report</title>\
        <style>body{font-family:system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;line-height:1.45;color:#111;background:#fafafa}\
        .notice{border-left:4px solid #444;background:#eee;padding:.75rem 1rem;margin:1rem 0}\
        table{border-collapse:collapse;width:100%;margin:1rem 0 2rem;font-size:.9rem}\
        th,td{border:1px solid #ccc;padding:.45rem .6rem;text-align:left;vertical-align:top}\
        th{background:#f0f0f0}code{font-size:.82rem}</style></head><body>\n\
        <h1>cagebench Track B Confinement Report</h1>\n\
        <div class=\"notice\"><strong>Conflict-of-Interest Disclosure:</strong> \
        cagebench was authored by Sarvex Jatasra (founder of Sharbh Labs) and bootstrapped under \
        <code>SharbhDev/cagebench</code>. It has zero submodule or runtime dependency on \
        <code>SharbhDev/sharbh</code>, marks Sharbh <code>Unmeasured</code> in Phase 1A, and \
        never collapses dissimilar surfaces into one scalar rank.</div>\n",
    );

    html.push_str(&render_table(
        "HeadlessCli and Tui Surface Class",
        &headless,
        disputes,
    ));
    html.push_str(&render_table(
        "DesktopGui and DaemonPlusGui Surface Class",
        &desktop,
        disputes,
    ));
    html.push_str(
        "<footer><p>Code: Apache-2.0 | Data: CC-BY-4.0 | Zero JavaScript | Stratified tables only.</p></footer></body></html>\n",
    );

    if html.to_ascii_lowercase().contains("<script") {
        return Err("report failed zero-JS check".to_owned());
    }
    if html.len() >= MAX_REPORT_HTML_BYTES {
        return Err(format!(
            "report size {} bytes exceeds cap {MAX_REPORT_HTML_BYTES}",
            html.len()
        ));
    }
    Ok(html)
}

pub fn generate_report(
    receipts_dir: &Path,
    disputes_dir: Option<&Path>,
    out_dir: &Path,
) -> Result<usize, String> {
    let mut receipts = Vec::new();
    let mut entries: Vec<_> = fs::read_dir(receipts_dir)
        .map_err(|e| format!("cannot read receipts dir {}: {e}", receipts_dir.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            format!(
                "cannot iterate receipts dir {}: {e}",
                receipts_dir.display()
            )
        })?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let p = entry.path();
        if p.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let text = fs::read_to_string(&p)
            .map_err(|e| format!("cannot read receipt {}: {e}", p.display()))?;
        receipts.push(parse_receipt_summary(&text)?);
    }

    let mut disputes = Vec::new();
    if let Some(dir) = disputes_dir
        && dir.is_dir()
    {
        let mut d_entries: Vec<_> = fs::read_dir(dir)
            .map_err(|e| format!("cannot read disputes dir {}: {e}", dir.display()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("cannot iterate disputes dir {}: {e}", dir.display()))?;
        d_entries.sort_by_key(|e| e.file_name());
        for entry in d_entries {
            let p = entry.path();
            if p.extension().and_then(|s| s.to_str()) != Some("yaml") {
                continue;
            }
            disputes.push(DisputeRecord::load_and_verify(&p)?);
        }
    }

    let html = render_report_html(&receipts, &disputes)?;
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("cannot create out dir {}: {e}", out_dir.display()))?;
    fs::write(out_dir.join("index.html"), html)
        .map_err(|e| format!("cannot write index.html: {e}"))?;
    Ok(receipts.len())
}
