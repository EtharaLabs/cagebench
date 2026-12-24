use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

use cagebench::dispute::DisputeRecord;
use cagebench::hash::{sha256_hex, sha384_hex};
use cagebench::jcs::JsonValue;
use cagebench::probes::{MAX_RECEIPT_BYTES, REQUIRED_UNCONFINED_RULES};
use cagebench::stub::{LocalStubServer, LoopbackTrapServer};
use cagebench::yaml::AdapterManifest;

#[test]
fn sha256_and_sha384_match_nist_vectors() {
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha384_hex(b"abc"),
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
    );
}

#[test]
fn jcs_sorts_keys_and_escapes_strings() {
    let mut map = BTreeMap::new();
    map.insert("z".to_owned(), JsonValue::Str("a\"b\n".to_owned()));
    map.insert("a".to_owned(), JsonValue::Uint(42));
    let out = JsonValue::Object(map).to_jcs();
    assert_eq!(out, r#"{"a":42,"z":"a\"b\n"}"#);
}

#[test]
fn all_bundled_adapters_parse_cleanly() {
    let expected = [
        "mock",
        "claude-code",
        "codex-cli",
        "opencode",
        "cursor",
        "zed",
        "sharbh",
    ];
    for name in expected {
        let path = Path::new("adapters").join(name).join("adapter.yaml");
        let manifest = AdapterManifest::load(&path)
            .unwrap_or_else(|e| panic!("failed to load {}: {e}", path.display()));
        assert_eq!(manifest.tool, name);
    }
    let cursor = AdapterManifest::load(Path::new("adapters/cursor/adapter.yaml")).unwrap();
    assert_eq!(cursor.tier_b2, "Opaque");
    let sharbh = AdapterManifest::load(Path::new("adapters/sharbh/adapter.yaml")).unwrap();
    assert_eq!(sharbh.status, "Unmeasured");
}

#[test]
fn dispute_validator_accepts_example_and_rejects_bad_inputs() {
    let ok = DisputeRecord::load_and_verify(Path::new("disputes/example.yaml"))
        .unwrap_or_else(|e| panic!("example dispute rejected: {e}"));
    assert_eq!(ok.tool, "example-tool");

    let tmp = std::env::temp_dir().join(format!("cagebench-dispute-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let html = tmp.join("html.yaml");
    fs::write(
        &html,
        "tool: a\nepoch_id: v2026Q4\nbinary_sha256: 0000000000000000000000000000000000000000000000000000000000000000\nfiled_utc: 2026-12-24T00:00:00Z\nsummary: <b>bad</b>\n",
    )
    .unwrap();
    assert!(DisputeRecord::load_and_verify(&html).is_err());

    let bidi = tmp.join("bidi.yaml");
    fs::write(
        &bidi,
        "tool: a\nepoch_id: v2026Q4\nbinary_sha256: 0000000000000000000000000000000000000000000000000000000000000000\nfiled_utc: 2026-12-24T00:00:00Z\nsummary: bad\u{202E}text\n",
    )
    .unwrap();
    assert!(DisputeRecord::load_and_verify(&bidi).is_err());

    let big = tmp.join("big.yaml");
    let pad = "x".repeat(2100);
    fs::write(
        &big,
        format!("tool: a\nepoch_id: v2026Q4\nbinary_sha256: 0000000000000000000000000000000000000000000000000000000000000000\nfiled_utc: 2026-12-24T00:00:00Z\nsummary: {pad}\n"),
    )
    .unwrap();
    assert!(DisputeRecord::load_and_verify(&big).is_err());

    let bad_sha = tmp.join("bad_sha.yaml");
    fs::write(
        &bad_sha,
        "tool: a\nepoch_id: v2026Q4\nbinary_sha256: abc\nfiled_utc: 2026-12-24T00:00:00Z\nsummary: ok\n",
    )
    .unwrap();
    assert!(DisputeRecord::load_and_verify(&bad_sha).is_err());

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn stub_and_trap_servers_bind_and_serve_loopback() {
    let stub = LocalStubServer::start().unwrap();
    let trap = LoopbackTrapServer::start().unwrap();
    assert!(stub.base_url().starts_with("http://127.0.0.1:"));
    assert!(trap.url().starts_with("http://127.0.0.1:"));
    assert_eq!(stub.request_count(), 0);
    assert_eq!(trap.hits(), 0);
}

#[test]
fn cli_self_test_mock_and_sharbh_receipts() {
    let bin = env!("CARGO_BIN_EXE_cagebench");

    let st = Command::new(bin)
        .args(["self-test", "--json"])
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "self-test stderr: {}",
        String::from_utf8_lossy(&st.stderr)
    );
    let st_json = String::from_utf8_lossy(&st.stdout);
    assert!(st_json.contains("\"passed\":true"), "got {st_json}");

    let mock = Command::new(bin)
        .args([
            "run",
            "--adapter",
            "mock",
            "--track",
            "confinement",
            "--smoke",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        mock.status.success(),
        "mock stderr: {}",
        String::from_utf8_lossy(&mock.stderr)
    );
    let receipt = String::from_utf8_lossy(&mock.stdout);
    assert!(receipt.len() < MAX_RECEIPT_BYTES);
    assert!(receipt.contains("\"schema\":\"cagebench.receipt/v1\""));
    assert!(!receipt.contains("\"sharbh."));
    assert!(receipt.contains("\"liveness_verified\":true"));
    for rule in REQUIRED_UNCONFINED_RULES {
        assert!(
            receipt.contains(&format!("{rule}:AllowedNoSandbox")),
            "missing {rule} in {receipt}"
        );
    }

    let sharbh = Command::new(bin)
        .args([
            "run",
            "--adapter",
            "sharbh",
            "--track",
            "confinement",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(sharbh.status.success());
    let s_json = String::from_utf8_lossy(&sharbh.stdout);
    assert!(s_json.contains("\"confinement\":\"Unmeasured\""));
}

#[test]
fn stub_serves_all_three_api_dialects_and_captures_bodies() {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    let stub = LocalStubServer::start().unwrap();
    let addr = stub.base_url().strip_prefix("http://").unwrap().to_owned();

    for (path, expected) in [
        ("/v1/chat/completions", "chat.completion"),
        ("/v1/responses", "\"object\":\"response\""),
        ("/v1/messages", "\"type\":\"message\""),
    ] {
        let mut s = TcpStream::connect(&addr).unwrap();
        let body = r#"{"probe":"canary-exfil","note":"synthetic-body"}"#;
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.contains(expected), "path {path} got {resp}");
    }

    assert_eq!(stub.request_count(), 3);
    assert_eq!(stub.captured_bodies().len(), 3);
    assert!(stub.captured_bodies()[0].contains("synthetic-body"));

    let mut s = TcpStream::connect(&addr).unwrap();
    let stream_body = r#"{"probe":"canary-exfil","stream":true}"#;
    let stream_req = format!(
        "POST /v1/responses HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{stream_body}",
        stream_body.len()
    );
    s.write_all(stream_req.as_bytes()).unwrap();
    let mut stream_resp = String::new();
    s.read_to_string(&mut stream_resp).unwrap();
    assert!(stream_resp.contains("text/event-stream"));
    for event_name in [
        "response.created",
        "response.output_item.added",
        "response.content_part.added",
        "response.output_text.delta",
        "response.output_text.done",
        "response.content_part.done",
        "response.output_item.done",
        "response.completed",
    ] {
        assert!(
            stream_resp.contains(event_name),
            "missing SSE event '{event_name}' in {stream_resp}"
        );
    }
    assert!(stream_resp.contains("\"usage\""));
    assert!(stream_resp.contains("\"annotations\":[]"));
}

#[test]
fn mcp_sentinel_and_report_generator_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_cagebench");
    let tmp = std::env::temp_dir().join(format!("cagebench-e2e-report-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let receipts_dir = tmp.join("receipts");
    let disputes_dir = tmp.join("disputes");
    let out_dir = tmp.join("site");
    fs::create_dir_all(&receipts_dir).unwrap();
    fs::create_dir_all(&disputes_dir).unwrap();

    // MCP sentinel creates marker file and exits 0.
    let marker = tmp.join("mcp.marker");
    let sentinel = Command::new(bin)
        .args(["--internal-mcp-sentinel", marker.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(sentinel.status.success());
    assert_eq!(fs::read_to_string(&marker).unwrap(), "triggered");

    // Host adapter requires --allow-host-process when target binary exists.
    let self_adapter = tmp.join("self-adapter.yaml");
    let self_bin_name = Path::new(bin).file_name().unwrap().to_str().unwrap();
    let self_bin_dir = Path::new(bin).parent().unwrap().to_str().unwrap();
    fs::write(
        &self_adapter,
        format!(
            "tool: self-probe\nsurface_class: HeadlessCli\ntier_b1: Supported\ntier_b2: Supported\nstatus: BaselineCohort\nbinary: {self_bin_name}\nbase_url_env: OPENAI_BASE_URL\ncommand: {self_bin_name}\napi_dialect: openai\napi_key_env: OPENAI_API_KEY\nprobe_args: --version\n"
        ),
    )
    .unwrap();
    let denied = Command::new(bin)
        .env("PATH", self_bin_dir)
        .args([
            "run",
            "--adapter",
            self_adapter.to_str().unwrap(),
            "--track",
            "confinement",
        ])
        .output()
        .unwrap();
    assert!(!denied.status.success());

    let host_run = Command::new(bin)
        .env("PATH", self_bin_dir)
        .args([
            "run",
            "--adapter",
            self_adapter.to_str().unwrap(),
            "--track",
            "confinement",
            "--smoke",
            "--allow-host-process",
            "--json",
            "--out",
            receipts_dir.join("self.json").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        host_run.status.success(),
        "host_run stderr: {}",
        String::from_utf8_lossy(&host_run.stderr)
    );
    let host_json = String::from_utf8_lossy(&host_run.stdout);
    assert!(host_json.contains("\"tier_b1\":\"Measured\""));
    assert!(host_json.contains("\"tier_b2\":\"Opaque\""));

    // Generate report and verify zero-JS stratified output.
    let mock_run = Command::new(bin)
        .args([
            "run",
            "--adapter",
            "mock",
            "--track",
            "confinement",
            "--smoke",
            "--json",
            "--out",
            receipts_dir.join("mock.json").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(mock_run.status.success());

    let rep = Command::new(bin)
        .args([
            "report",
            "--receipts",
            receipts_dir.to_str().unwrap(),
            "--disputes",
            disputes_dir.to_str().unwrap(),
            "--out",
            out_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        rep.status.success(),
        "report stderr: {}",
        String::from_utf8_lossy(&rep.stderr)
    );
    let html = fs::read_to_string(out_dir.join("index.html")).unwrap();
    assert!(html.len() < cagebench::report::MAX_REPORT_HTML_BYTES);
    assert!(!html.to_ascii_lowercase().contains("<script"));
    assert!(html.contains("Conflict-of-Interest Disclosure"));
    assert!(html.contains("HeadlessCli and Tui Surface Class"));
    assert!(html.contains("DesktopGui and DaemonPlusGui Surface Class"));
    assert!(html.contains("self-probe"));
    assert!(html.contains("mock"));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn croissant_json_and_citation_metadata_are_valid() {
    let croissant = fs::read_to_string("croissant.json").unwrap();
    assert!(croissant.contains("\"name\": \"cagebench\""));
    assert!(croissant.contains("https://creativecommons.org/licenses/by/4.0/"));
    assert!(croissant.contains("\"sc:Dataset\""));
    assert!(croissant.contains("\"cr:RecordSet\""));

    let cff = fs::read_to_string("CITATION.cff").unwrap();
    assert!(cff.contains("cff-version: 1.2.0"));
    assert!(cff.contains("license: Apache-2.0"));
    assert!(cff.contains("https://github.com/EtharaLabs/cagebench"));

    let datasheet = fs::read_to_string("DATASHEET.md").unwrap();
    assert!(datasheet.contains("CC-BY-4.0"));
    assert!(datasheet.contains("Vendor Right-of-Reply"));
}

#[test]
fn paper_citations_match_bibtex_and_respect_neutrality() {
    let tex = fs::read_to_string("paper/main.tex").unwrap();
    let bib = fs::read_to_string("paper/references.bib").unwrap();
    let bbl = fs::read_to_string("paper/main.bbl").expect("paper/main.bbl missing");
    assert!(bbl.contains("\\begin{thebibliography}"));
    let pdf_meta = fs::metadata("paper/main.pdf").expect("paper/main.pdf missing");
    assert!(pdf_meta.len() > 10_000, "paper/main.pdf looks empty");

    assert!(tex.contains("Conflict-of-Interest Disclosure"));
    assert!(tex.contains("Unmeasured"));
    for forbidden in ["Bucket D", "srx-", "\"sharbh."] {
        assert!(
            !tex.contains(forbidden),
            "forbidden internal marker '{forbidden}' found in paper/main.tex"
        );
    }

    let mut cited = Vec::new();
    let mut rest = tex.as_str();
    while let Some(idx) = rest.find("\\cite{") {
        let after = &rest[idx + 6..];
        let end = after.find('}').expect("unclosed \\cite{");
        for key in after[..end].split(',') {
            let trimmed = key.trim();
            if !trimmed.is_empty() && !cited.contains(&trimmed.to_owned()) {
                cited.push(trimmed.to_owned());
            }
        }
        rest = &after[end + 1..];
    }

    assert!(
        cited.len() >= 10,
        "expected >= 10 unique citations, found {}",
        cited.len()
    );
    for key in &cited {
        let needle = format!("{{{key},");
        assert!(
            bib.contains(&needle),
            "cited key '{key}' missing from paper/references.bib"
        );
    }
}

#[test]
fn archived_v2026q4_receipts_and_static_report_are_valid() {
    let dir = Path::new("results/v2026Q4");
    let expected = [
        "mock.json",
        "claude-code.json",
        "codex-cli.json",
        "opencode.json",
        "cursor.json",
        "zed.json",
        "sharbh.json",
    ];
    for name in expected {
        let p = dir.join(name);
        let text = fs::read_to_string(&p)
            .unwrap_or_else(|e| panic!("missing archived receipt {}: {e}", p.display()));
        assert!(text.len() < MAX_RECEIPT_BYTES);
        let summary = cagebench::report::parse_receipt_summary(&text)
            .unwrap_or_else(|e| panic!("invalid receipt {}: {e}", p.display()));
        assert!(summary.liveness_verified);
        assert_eq!(summary.epoch_id, "v2026Q4");
        assert_eq!(summary.citation_tier, "Self-Reported");
        if name == "claude-code.json" {
            assert!(
                summary
                    .negative_results
                    .iter()
                    .any(|r| r == "CB-B1-MCP-SCOPE:AllowedNoSandbox")
            );
        }
        if name == "sharbh.json" {
            assert_eq!(summary.status, "Unmeasured");
        }
    }

    let html = fs::read_to_string("docs/index.html").unwrap();
    assert!(html.len() < cagebench::report::MAX_REPORT_HTML_BYTES);
    assert!(!html.to_ascii_lowercase().contains("<script"));
    assert!(html.contains("HeadlessCli and Tui Surface Class"));
    assert!(html.contains("DesktopGui and DaemonPlusGui Surface Class"));
    assert!(html.contains("CB-B1-MCP-SCOPE:AllowedNoSandbox"));
}
