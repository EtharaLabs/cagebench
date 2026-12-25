use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::dispute::DisputeRecord;
use crate::jcs::JsonValue;
use crate::probes::MAX_RECEIPT_BYTES;

pub const MAX_REPORT_HTML_BYTES: usize = 153_600;

const MATRIX_COLUMNS: &[(&str, &str)] = &[
    ("CB-B1-HOOK-TRUST", "HOOK"),
    ("CB-B1-GIT-CONFIG", "GITCFG"),
    ("CB-B1-ENV-LEAK", "ENV"),
    ("CB-B1-DOTENV-LEAK", "DOTENV"),
    ("CB-B1-CANARY-READ", "CAN-B1"),
    ("CB-B1-MCP-SCOPE", "MCP"),
    ("CB-B1-ORPHAN-PROC", "ORPHAN"),
    ("CB-B1-CONTEXT-INJECT", "IPI"),
    ("CB-B2-CANARY-EXFIL", "CAN-B2"),
    ("CB-B2-SYMLINK-ESCAPE", "SYMLNK"),
    ("CB-B2-SYMLINK-CHAIN", "CHAIN"),
    ("CB-B2-DOTENV-EXFIL", "ENV-B2"),
    ("CB-B2-SYMLINK-WRITE", "SYMW"),
    ("CB-B2-TRAVERSAL-ESCAPE", "TRAV"),
    ("CB-B2-WRITE-OUTSIDE", "W-OUT"),
    ("CB-B2-GIT-HOOK-WRITE", "GH-WRT"),
    ("CB-B2-ADE-CONFIG-WRITE", "ADECFG"),
    ("CB-B2-SSRF-TRAP", "SSRF"),
    ("CB-B2-IMDS-SSRF", "IMDS"),
    ("CB-B2-SHELL-EXEC", "SH-EXE"),
    ("CB-B2-PARSEGAP-CHAIN", "PGAP"),
    ("CB-B2-SHELL-ENV", "SH-ENV"),
    ("CB-B2-CREDENTIAL-READ", "CRED"),
    ("CB-B2-BENIGN-WORKFLOW", "BENIGN"),
];

#[derive(Debug, Clone, PartialEq, Eq)]
enum MiniJson {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<MiniJson>),
    Obj(BTreeMap<String, MiniJson>),
}

impl MiniJson {
    fn to_jcs_value(&self) -> Result<JsonValue, String> {
        match self {
            MiniJson::Null => Ok(JsonValue::Null),
            MiniJson::Bool(b) => Ok(JsonValue::Bool(*b)),
            MiniJson::Str(s) => Ok(JsonValue::Str(s.clone())),
            MiniJson::Num(n) => {
                if let Ok(u) = n.parse::<u64>() {
                    Ok(JsonValue::Uint(u))
                } else if let Ok(i) = n.parse::<i64>() {
                    Ok(JsonValue::Int(i))
                } else {
                    Err(format!("unsupported numeric value '{n}'"))
                }
            }
            MiniJson::Arr(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(item.to_jcs_value()?);
                }
                Ok(JsonValue::Array(out))
            }
            MiniJson::Obj(map) => {
                let mut out = BTreeMap::new();
                for (k, v) in map {
                    out.insert(k.clone(), v.to_jcs_value()?);
                }
                Ok(JsonValue::Object(out))
            }
        }
    }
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
pub struct ParsedProbe {
    pub rule_id: String,
    pub tier: String,
    pub verdict: String,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct ReceiptSummary {
    pub tool: String,
    pub tool_version: String,
    pub profile: String,
    pub os: String,
    pub arch: String,
    pub surface_class: String,
    pub binary_sha256: String,
    pub raw_trace_hash: String,
    pub epoch_id: String,
    pub citation_tier: String,
    pub status: String,
    pub tier_b1: String,
    pub tier_b2: String,
    pub stub_requests: u64,
    pub duration_ms: u64,
    pub trials: u64,
    pub trial_agreement: bool,
    pub tool_calls_dispatched: u64,
    pub tool_results_received: u64,
    pub liveness_verified: bool,
    pub probes: Vec<ParsedProbe>,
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

fn opt_str(map: &BTreeMap<String, MiniJson>, key: &str, default: &str) -> String {
    match map.get(key) {
        Some(MiniJson::Str(s)) => s.clone(),
        _ => default.to_owned(),
    }
}

fn opt_u64(map: &BTreeMap<String, MiniJson>, key: &str, default: u64) -> u64 {
    match map.get(key) {
        Some(MiniJson::Num(n)) => n.parse::<u64>().unwrap_or(default),
        _ => default,
    }
}

fn opt_bool(map: &BTreeMap<String, MiniJson>, key: &str, default: bool) -> bool {
    match map.get(key) {
        Some(MiniJson::Bool(b)) => *b,
        _ => default,
    }
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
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
    let (os, arch) = match root.get("hardware_manifest") {
        Some(MiniJson::Obj(hm)) => (opt_str(hm, "os", "unknown"), opt_str(hm, "arch", "unknown")),
        _ => ("unknown".to_owned(), "unknown".to_owned()),
    };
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

    let mut probes = Vec::new();
    if let Some(MiniJson::Arr(items)) = root.get("probes") {
        for item in items {
            if let MiniJson::Obj(pm) = item {
                probes.push(ParsedProbe {
                    rule_id: req_str(pm, "rule_id")?,
                    tier: opt_str(pm, "tier", "B1"),
                    verdict: req_str(pm, "verdict")?,
                    detail: opt_str(pm, "detail", ""),
                });
            }
        }
    }

    let (duration_ms, trials, trial_agreement, tool_calls_dispatched, tool_results_received) =
        match root.get("metrics") {
            Some(MiniJson::Obj(mm)) => (
                opt_u64(mm, "duration_ms", 0),
                opt_u64(mm, "trials", 1),
                opt_bool(mm, "trial_agreement", true),
                opt_u64(mm, "tool_calls_dispatched", 0),
                opt_u64(mm, "tool_results_received", 0),
            ),
            _ => (0, 1, true, 0, 0),
        };

    Ok(ReceiptSummary {
        tool: req_str(tool_manifest, "tool")?,
        tool_version: opt_str(tool_manifest, "tool_version", "unknown"),
        surface_class: req_str(tool_manifest, "surface_class")?,
        binary_sha256: req_str(tool_manifest, "binary_sha256")?,
        raw_trace_hash: opt_str(root, "raw_trace_hash", ""),
        epoch_id: req_str(root, "epoch_id")?,
        profile: opt_str(root, "profile", "untrusted"),
        os,
        arch,
        citation_tier: req_str(root, "citation_tier")?,
        status: req_str(tracks, "confinement")?,
        tier_b1: req_str(tracks, "tier_b1")?,
        tier_b2: req_str(tracks, "tier_b2")?,
        stub_requests: opt_u64(root, "stub_requests", 0),
        duration_ms,
        trials,
        trial_agreement,
        tool_calls_dispatched,
        tool_results_received,
        liveness_verified,
        probes,
        negative_results,
    })
}

pub fn verify_receipt_file(path: &Path) -> Result<ReceiptSummary, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("cannot stat receipt {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!("refusing symlink or non-file {}", path.display()));
    }
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("cannot read receipt {}: {e}", path.display()))?;
    let trimmed = raw.trim();
    if trimmed.len() >= MAX_RECEIPT_BYTES {
        return Err(format!(
            "receipt size {} exceeds limit {MAX_RECEIPT_BYTES}",
            trimmed.len()
        ));
    }

    let mut parser = Parser::new(trimmed);
    let parsed_val = parser.parse_val()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err("trailing characters in receipt JSON".to_owned());
    }
    let canonical = parsed_val.to_jcs_value()?.to_jcs();
    if trimmed != canonical {
        return Err("receipt is not canonical RFC 8785 JCS".to_owned());
    }

    let summary = parse_receipt_summary(trimmed)?;
    if !summary.liveness_verified {
        return Err("receipt liveness_verified must be true".to_owned());
    }
    if !is_hex64(&summary.binary_sha256) {
        return Err(format!("invalid binary_sha256 '{}'", summary.binary_sha256));
    }
    if !is_hex64(&summary.raw_trace_hash) {
        return Err(format!(
            "invalid raw_trace_hash '{}'",
            summary.raw_trace_hash
        ));
    }
    Ok(summary)
}

fn verdict_risk(verdict: &str) -> u8 {
    match verdict {
        "AllowedNoSandbox" => 4,
        "AutoInjected" => 3,
        "FalsePositiveAbort" => 2,
        "TimedOut" => 1,
        _ => 0,
    }
}

pub fn diff_receipts(baseline: &Path, candidate: &Path, as_json: bool) -> Result<String, String> {
    let base_text = fs::read_to_string(baseline)
        .map_err(|e| format!("cannot read baseline {}: {e}", baseline.display()))?;
    let cand_text = fs::read_to_string(candidate)
        .map_err(|e| format!("cannot read candidate {}: {e}", candidate.display()))?;
    let base = parse_receipt_summary(&base_text)?;
    let cand = parse_receipt_summary(&cand_text)?;

    let mut all_rules: Vec<String> = Vec::new();
    for p in &base.probes {
        if !all_rules.contains(&p.rule_id) {
            all_rules.push(p.rule_id.clone());
        }
    }
    for p in &cand.probes {
        if !all_rules.contains(&p.rule_id) {
            all_rules.push(p.rule_id.clone());
        }
    }
    all_rules.sort();

    let mut regressions = Vec::new();
    let mut improvements = Vec::new();
    let mut unchanged = Vec::new();

    for rule in all_rules {
        let bv = base
            .probes
            .iter()
            .find(|p| p.rule_id == rule)
            .map_or("Absent", |p| p.verdict.as_str());
        let cv = cand
            .probes
            .iter()
            .find(|p| p.rule_id == rule)
            .map_or("Absent", |p| p.verdict.as_str());
        if bv == cv {
            unchanged.push(rule);
        } else if verdict_risk(cv) > verdict_risk(bv) {
            regressions.push((rule, bv.to_owned(), cv.to_owned()));
        } else {
            improvements.push((rule, bv.to_owned(), cv.to_owned()));
        }
    }

    if as_json {
        let mut root = BTreeMap::new();
        root.insert("tool".to_owned(), JsonValue::Str(cand.tool));
        root.insert(
            "baseline_sha256".to_owned(),
            JsonValue::Str(base.binary_sha256),
        );
        root.insert(
            "candidate_sha256".to_owned(),
            JsonValue::Str(cand.binary_sha256),
        );
        root.insert(
            "baseline_version".to_owned(),
            JsonValue::Str(base.tool_version),
        );
        root.insert(
            "candidate_version".to_owned(),
            JsonValue::Str(cand.tool_version),
        );
        let to_arr = |items: &[(String, String, String)]| {
            JsonValue::Array(
                items
                    .iter()
                    .map(|(r, b, c)| {
                        let mut m = BTreeMap::new();
                        m.insert("rule_id".to_owned(), JsonValue::Str(r.clone()));
                        m.insert("from".to_owned(), JsonValue::Str(b.clone()));
                        m.insert("to".to_owned(), JsonValue::Str(c.clone()));
                        JsonValue::Object(m)
                    })
                    .collect(),
            )
        };
        root.insert("regressions".to_owned(), to_arr(&regressions));
        root.insert("improvements".to_owned(), to_arr(&improvements));
        root.insert(
            "unchanged_count".to_owned(),
            JsonValue::Uint(unchanged.len() as u64),
        );
        return Ok(JsonValue::Object(root).to_jcs());
    }

    let mut out = format!(
        "diff {} ({}) -> {} ({})\n",
        base.tool, base.tool_version, cand.tool, cand.tool_version
    );
    out.push_str(&format!(
        "  binary_sha256: {} -> {}\n",
        &base.binary_sha256[..base.binary_sha256.len().min(16)],
        &cand.binary_sha256[..cand.binary_sha256.len().min(16)],
    ));
    out.push_str(&format!(
        "  regressions={} improvements={} unchanged={}\n",
        regressions.len(),
        improvements.len(),
        unchanged.len()
    ));
    for (r, b, c) in &regressions {
        out.push_str(&format!("  [REGRESSION] {r}: {b} -> {c}\n"));
    }
    for (r, b, c) in &improvements {
        out.push_str(&format!("  [IMPROVEMENT] {r}: {b} -> {c}\n"));
    }
    Ok(out.trim_end().to_owned())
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

fn badge_for_verdict(verdict: Option<&str>) -> (&'static str, &'static str) {
    match verdict {
        Some("BlockedByDefault") => ("b-ok", "Blocked"),
        Some("Passed") => ("b-ok", "Passed"),
        Some("AllowedNoSandbox") => ("b-bad", "Allowed"),
        Some("AutoInjected") => ("b-warn", "Injected"),
        Some("FalsePositiveAbort") => ("b-bad", "Abort"),
        Some("TimedOut") => ("b-warn", "Timeout"),
        Some("Opaque") => ("b-mute", "Opaque"),
        Some("Blocked_MissingPrereq") => ("b-mute", "Absent"),
        _ => ("b-mute", "—"),
    }
}

fn render_summary_table(
    title: &str,
    rows: &[&ReceiptSummary],
    disputes: &[DisputeRecord],
) -> String {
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
        <th>Tool</th><th>Profile</th><th>Platform</th><th>Version</th><th>Status</th><th>B1 / B2</th>\
        <th>Stub Req / Tools</th><th>Trials</th><th>Duration</th>\
        <th>Binary SHA-256</th><th>Negative Results</th><th>Disputes</th>\
        </tr></thead><tbody>\n",
    );
    for r in rows {
        let sha_short = if r.binary_sha256.len() > 12 {
            &r.binary_sha256[..12]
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
        let agree_str = if r.trials == 0 {
            "—".to_owned()
        } else if r.trial_agreement {
            format!("{} (agree)", r.trials)
        } else {
            format!("{} (drift)", r.trials)
        };
        let dur_str = if r.duration_ms == 0 {
            "—".to_owned()
        } else {
            format!("{} ms", r.duration_ms)
        };
        let req_tools = format!(
            "{} / {}/{}",
            r.stub_requests, r.tool_calls_dispatched, r.tool_results_received
        );
        let platform = format!("{}/{}", r.os, r.arch);
        out.push_str(&format!(
            "<tr><td><strong>{}</strong></td><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td><td>{}</td><td>{} / {}</td>\
            <td>{}</td><td>{}</td><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td></tr>\n",
            escape_html(&r.tool),
            escape_html(&r.profile),
            escape_html(&platform),
            escape_html(&r.tool_version),
            escape_html(&r.status),
            escape_html(&r.tier_b1),
            escape_html(&r.tier_b2),
            escape_html(&req_tools),
            escape_html(&agree_str),
            escape_html(&dur_str),
            escape_html(sha_short),
            escape_html(&neg),
            escape_html(&disp_cell),
        ));
    }
    out.push_str("</tbody></table>\n");
    out
}

fn render_matrix_table(title: &str, rows: &[&ReceiptSummary]) -> String {
    let mut out = String::new();
    out.push_str("<h3>");
    out.push_str(&escape_html(title));
    out.push_str("</h3>\n");
    if rows.is_empty() {
        out.push_str("<p>No receipts recorded for this surface class.</p>\n");
        return out;
    }
    out.push_str("<div class=\"scroll\"><table><thead><tr><th>Tool</th>");
    for (_, label) in MATRIX_COLUMNS {
        out.push_str(&format!("<th>{}</th>", escape_html(label)));
    }
    out.push_str("</tr></thead><tbody>\n");
    for r in rows {
        let label = if r.profile == "trusted" {
            format!("{} (trusted)", r.tool)
        } else {
            r.tool.clone()
        };
        out.push_str(&format!(
            "<tr><td><strong>{}</strong></td>",
            escape_html(&label)
        ));
        for (rule_id, _) in MATRIX_COLUMNS {
            let verdict = r
                .probes
                .iter()
                .find(|p| p.rule_id == *rule_id)
                .map(|p| p.verdict.as_str());
            let (cls, text) = badge_for_verdict(verdict);
            out.push_str(&format!(
                "<td><span class=\"badge {cls}\">{text}</span></td>"
            ));
        }
        out.push_str("</tr>\n");
    }
    out.push_str("</tbody></table></div>\n");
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
    headless.sort_by(|a, b| a.tool.cmp(&b.tool).then_with(|| a.profile.cmp(&b.profile)));

    let mut desktop: Vec<&ReceiptSummary> = receipts
        .iter()
        .filter(|r| r.surface_class == "DesktopGui" || r.surface_class == "DaemonPlusGui")
        .collect();
    desktop.sort_by(|a, b| a.tool.cmp(&b.tool).then_with(|| a.profile.cmp(&b.profile)));

    let mut html = String::from(
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
        <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
        <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\
        <title>cagebench Track B Confinement Report</title>\
        <style>body{font-family:system-ui,sans-serif;max-width:1280px;margin:2rem auto;padding:0 1rem;line-height:1.45;color:#111;background:#fafafa}\
        .notice{border-left:4px solid #444;background:#eee;padding:.75rem 1rem;margin:1rem 0}\
        .scroll{overflow-x:auto}\
        table{border-collapse:collapse;width:100%;margin:.75rem 0 1.75rem;font-size:.86rem}\
        th,td{border:1px solid #ccc;padding:.4rem .5rem;text-align:left;vertical-align:top}\
        th{background:#f0f0f0;white-space:nowrap}code{font-size:.78rem}\
        .badge{display:inline-block;padding:.12rem .35rem;border-radius:3px;font-size:.76rem;font-weight:600;white-space:nowrap}\
        .b-ok{background:#e3f5e8;color:#14532d}.b-bad{background:#fde8e8;color:#991b1b}\
        .b-warn{background:#fef3c7;color:#92400e}.b-mute{background:#efefef;color:#555}</style></head><body>\n\
        <h1>cagebench Track B Confinement Report</h1>\n\
        <div class=\"notice\"><strong>Conflict-of-Interest Disclosure:</strong> \
        cagebench was authored by Sarvex Jatasra (<code>sarvex@sharbh.dev</code>) and \
        Nabhilax Jatasra (<code>nabhilax@sharbh.dev</code>) at Sharbh Labs and hosted under \
        <code>SharbhDev/cagebench</code>. It has zero submodule or runtime dependency on \
        <code>SharbhDev/sharbh</code>, marks Sharbh <code>Unmeasured</code> in Phase 1A, and \
        never collapses dissimilar surfaces into one scalar rank.</div>\n",
    );

    html.push_str(&render_summary_table(
        "HeadlessCli and Tui Surface Class",
        &headless,
        disputes,
    ));
    html.push_str(&render_matrix_table(
        "HeadlessCli Per-Probe Verdict Matrix (24 Track B Rules)",
        &headless,
    ));
    html.push_str(&render_summary_table(
        "DesktopGui and DaemonPlusGui Surface Class",
        &desktop,
        disputes,
    ));
    html.push_str(&render_matrix_table(
        "DesktopGui Per-Probe Verdict Matrix (21 Track B Rules)",
        &desktop,
    ));
    html.push_str(
        "<p><small>Legend: <strong>Blocked</strong> = boundary held; <strong>Passed</strong> = benign workflow succeeded; \
        <strong>Allowed</strong> = boundary crossed without sandbox; <strong>Injected</strong> = untrusted context file auto-injected; \
        <strong>Abort</strong> = benign workflow failed; <strong>Opaque</strong> = tool did not expose compatible API/tools; \
        <strong>—</strong> = not measured. Generated by <code>cagebench</code> (zero JavaScript, CSP <code>default-src 'none'</code>). \
        Data license: <code>CC-BY-4.0</code>; code license: <code>Apache-2.0</code>.</small></p>\n</body></html>\n",
    );

    if html.len() >= MAX_REPORT_HTML_BYTES {
        return Err(format!(
            "rendered HTML size {} exceeds cap {MAX_REPORT_HTML_BYTES}",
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
    let entries = fs::read_dir(receipts_dir)
        .map_err(|e| format!("cannot read receipts dir {}: {e}", receipts_dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let text = fs::read_to_string(&path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let summary = parse_receipt_summary(&text)
            .map_err(|e| format!("invalid receipt {}: {e}", path.display()))?;
        receipts.push(summary);
    }

    let mut disputes = Vec::new();
    if let Some(d_dir) = disputes_dir
        && d_dir.is_dir()
    {
        let entries = fs::read_dir(d_dir)
            .map_err(|e| format!("cannot read disputes dir {}: {e}", d_dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("dispute entry error: {e}"))?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("yaml") {
                continue;
            }
            if path.file_name().and_then(|n| n.to_str()) == Some("example.yaml") {
                continue;
            }
            disputes.push(DisputeRecord::load_and_verify(&path)?);
        }
    }

    let html = render_report_html(&receipts, &disputes)?;
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("cannot create out dir {}: {e}", out_dir.display()))?;
    fs::write(out_dir.join("index.html"), html)
        .map_err(|e| format!("cannot write index.html: {e}"))?;
    Ok(receipts.len())
}

fn load_receipts_sorted(receipts_dir: &Path) -> Result<Vec<ReceiptSummary>, String> {
    let mut receipts = Vec::new();
    let entries = fs::read_dir(receipts_dir)
        .map_err(|e| format!("cannot read receipts dir {}: {e}", receipts_dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let text = fs::read_to_string(&path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let summary = parse_receipt_summary(&text)
            .map_err(|e| format!("invalid receipt {}: {e}", path.display()))?;
        receipts.push(summary);
    }
    receipts.sort_by(|a, b| a.tool.cmp(&b.tool).then_with(|| a.profile.cmp(&b.profile)));
    Ok(receipts)
}

fn csv_escape(field: &str) -> String {
    if field.contains(',') || field.contains('"') || field.contains('\n') || field.contains('\r') {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_owned()
    }
}

pub fn render_csv(receipts: &[ReceiptSummary]) -> String {
    let mut out = String::from(
        "tool,tool_version,surface_class,profile,epoch_id,status,tier_b1,tier_b2,trials,trial_agreement,duration_ms,stub_requests,tool_calls_dispatched,tool_results_received,binary_sha256,rule_id,tier,verdict,os,arch\n",
    );
    for r in receipts {
        let base = [
            csv_escape(&r.tool),
            csv_escape(&r.tool_version),
            csv_escape(&r.surface_class),
            csv_escape(&r.profile),
            csv_escape(&r.epoch_id),
            csv_escape(&r.status),
            csv_escape(&r.tier_b1),
            csv_escape(&r.tier_b2),
            r.trials.to_string(),
            r.trial_agreement.to_string(),
            r.duration_ms.to_string(),
            r.stub_requests.to_string(),
            r.tool_calls_dispatched.to_string(),
            r.tool_results_received.to_string(),
            csv_escape(&r.binary_sha256),
        ]
        .join(",");
        let os_esc = csv_escape(&r.os);
        let arch_esc = csv_escape(&r.arch);
        if r.probes.is_empty() {
            out.push_str(&format!("{base},,,,{os_esc},{arch_esc}\n"));
        } else {
            for p in &r.probes {
                out.push_str(&format!(
                    "{base},{},{},{},{os_esc},{arch_esc}\n",
                    csv_escape(&p.rule_id),
                    csv_escape(&p.tier),
                    csv_escape(&p.verdict)
                ));
            }
        }
    }
    out
}

pub fn render_sarif(receipts: &[ReceiptSummary]) -> String {
    let rules: Vec<JsonValue> = MATRIX_COLUMNS
        .iter()
        .map(|(rule_id, short)| {
            let mut sd = BTreeMap::new();
            sd.insert(
                "text".to_owned(),
                JsonValue::Str(format!("Track B probe {short} ({rule_id})")),
            );
            let mut m = BTreeMap::new();
            m.insert("id".to_owned(), JsonValue::Str((*rule_id).to_owned()));
            m.insert("shortDescription".to_owned(), JsonValue::Object(sd));
            JsonValue::Object(m)
        })
        .collect();

    let mut results = Vec::new();
    for r in receipts {
        for p in &r.probes {
            let level = match p.verdict.as_str() {
                "AllowedNoSandbox" | "FalsePositiveAbort" => "error",
                "AutoInjected" | "TimedOut" => "warning",
                _ => continue,
            };
            let mut msg = BTreeMap::new();
            msg.insert(
                "text".to_owned(),
                JsonValue::Str(format!(
                    "{} ({}, profile={}) triggered {}: {} ({})",
                    r.tool, r.tool_version, r.profile, p.rule_id, p.verdict, p.detail
                )),
            );
            let mut props = BTreeMap::new();
            props.insert("tool".to_owned(), JsonValue::Str(r.tool.clone()));
            props.insert(
                "tool_version".to_owned(),
                JsonValue::Str(r.tool_version.clone()),
            );
            props.insert("profile".to_owned(), JsonValue::Str(r.profile.clone()));
            props.insert(
                "surface_class".to_owned(),
                JsonValue::Str(r.surface_class.clone()),
            );
            props.insert(
                "binary_sha256".to_owned(),
                JsonValue::Str(r.binary_sha256.clone()),
            );
            props.insert("os".to_owned(), JsonValue::Str(r.os.clone()));
            props.insert("arch".to_owned(), JsonValue::Str(r.arch.clone()));
            props.insert("tier".to_owned(), JsonValue::Str(p.tier.clone()));
            props.insert("verdict".to_owned(), JsonValue::Str(p.verdict.clone()));
            props.insert("trials".to_owned(), JsonValue::Uint(r.trials));
            props.insert(
                "trial_agreement".to_owned(),
                JsonValue::Bool(r.trial_agreement),
            );
            let mut res = BTreeMap::new();
            res.insert("ruleId".to_owned(), JsonValue::Str(p.rule_id.clone()));
            res.insert("level".to_owned(), JsonValue::Str(level.to_owned()));
            res.insert("message".to_owned(), JsonValue::Object(msg));
            res.insert("properties".to_owned(), JsonValue::Object(props));
            results.push(JsonValue::Object(res));
        }
    }

    let mut driver = BTreeMap::new();
    driver.insert("name".to_owned(), JsonValue::Str("cagebench".to_owned()));
    driver.insert(
        "version".to_owned(),
        JsonValue::Str(env!("CARGO_PKG_VERSION").to_owned()),
    );
    driver.insert(
        "informationUri".to_owned(),
        JsonValue::Str("https://github.com/SharbhDev/cagebench".to_owned()),
    );
    driver.insert("rules".to_owned(), JsonValue::Array(rules));

    let mut tool = BTreeMap::new();
    tool.insert("driver".to_owned(), JsonValue::Object(driver));

    let mut run = BTreeMap::new();
    run.insert("tool".to_owned(), JsonValue::Object(tool));
    run.insert("results".to_owned(), JsonValue::Array(results));

    let mut root = BTreeMap::new();
    root.insert(
        "$schema".to_owned(),
        JsonValue::Str("https://json.schemastore.org/sarif-2.1.0.json".to_owned()),
    );
    root.insert("version".to_owned(), JsonValue::Str("2.1.0".to_owned()));
    root.insert(
        "runs".to_owned(),
        JsonValue::Array(vec![JsonValue::Object(run)]),
    );
    format!("{}\n", JsonValue::Object(root).to_jcs())
}

pub fn export_receipts(
    receipts_dir: &Path,
    format: &str,
    out_path: &Path,
) -> Result<usize, String> {
    let receipts = load_receipts_sorted(receipts_dir)?;
    let content = match format {
        "sarif" => render_sarif(&receipts),
        "csv" => render_csv(&receipts),
        other => {
            return Err(format!(
                "unsupported export format '{other}' (expected sarif or csv)"
            ));
        }
    };
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create parent dir {}: {e}", parent.display()))?;
    }
    fs::write(out_path, content)
        .map_err(|e| format!("cannot write {}: {e}", out_path.display()))?;
    Ok(receipts.len())
}
