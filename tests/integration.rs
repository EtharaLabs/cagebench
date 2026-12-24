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
