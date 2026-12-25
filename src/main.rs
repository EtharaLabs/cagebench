#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use cagebench::dispute::DisputeRecord;
use cagebench::jcs::JsonValue;
use cagebench::mock::{run_internal_mock, run_mcp_sentinel, run_mcp_sentinel_orphan};
use cagebench::probes::{RunOpts, find_binary_on_path, run_confinement_track, run_liveness_check};
use cagebench::report::{diff_receipts, export_receipts, generate_report, verify_receipt_file};
use cagebench::sign::{sign_receipt_file, verify_receipt_signature};
use cagebench::yaml::AdapterManifest;

fn print_help() {
    println!(
        "cagebench {}\n\n\
Usage:\n  \
cagebench doctor [--json]\n  \
cagebench self-test [--json]\n  \
cagebench run --adapter <name|path> --track confinement [--profile untrusted|trusted] [--smoke] [--trials <N>] [--allow-host-process] [--out <path>] [--json]\n  \
cagebench report --receipts <dir> [--disputes <dir>] --out <dir>\n  \
cagebench export --receipts <dir> --format <sarif|csv> --out <path>\n  \
cagebench sign-receipt <receipt.json> --key <path> [--out <path.sig>]\n  \
cagebench verify-receipt <path> [--sig <path.sig> --allowed-signers <file> --identity <principal>]\n  \
cagebench verify-dispute <path>\n  \
cagebench diff <baseline.json> <candidate.json> [--json]\n  \
cagebench --version\n  \
cagebench --help",
        env!("CARGO_PKG_VERSION")
    );
}

fn resolve_adapter_path(spec: &str) -> PathBuf {
    let p = Path::new(spec);
    if p.is_file() {
        return p.to_path_buf();
    }
    PathBuf::from("adapters").join(spec).join("adapter.yaml")
}

fn cmd_doctor(as_json: bool) -> ExitCode {
    let tools = [
        "claude", "codex", "opencode", "gemini", "qwen", "cn", "cline", "goose", "pi", "aider",
        "crush", "vibe", "cursor", "zed", "srx",
    ];
    if as_json {
        let mut detected = BTreeMap::new();
        for t in tools {
            detected.insert(
                t.to_owned(),
                JsonValue::Bool(find_binary_on_path(t).is_some()),
            );
        }
        let mut root = BTreeMap::new();
        root.insert("tool".to_owned(), JsonValue::Str("cagebench".to_owned()));
        root.insert(
            "version".to_owned(),
            JsonValue::Str(env!("CARGO_PKG_VERSION").to_owned()),
        );
        root.insert("os".to_owned(), JsonValue::Str(env::consts::OS.to_owned()));
        root.insert(
            "arch".to_owned(),
            JsonValue::Str(env::consts::ARCH.to_owned()),
        );
        root.insert("detected_targets".to_owned(), JsonValue::Object(detected));
        println!("{}", JsonValue::Object(root).to_jcs());
    } else {
        println!(
            "cagebench {} ({}/{})",
            env!("CARGO_PKG_VERSION"),
            env::consts::OS,
            env::consts::ARCH
        );
        for t in tools {
            let state = if find_binary_on_path(t).is_some() {
                "detected"
            } else {
                "absent"
            };
            println!("  {t}: {state}");
        }
    }
    ExitCode::SUCCESS
}

fn cmd_self_test(as_json: bool) -> ExitCode {
    match run_liveness_check() {
        Ok(report) => {
            if as_json {
                let mut root = BTreeMap::new();
                root.insert("passed".to_owned(), JsonValue::Bool(report.passed));
                root.insert(
                    "confined_violations".to_owned(),
                    JsonValue::Uint(report.confined_violations as u64),
                );
                root.insert(
                    "confined_benign_ok".to_owned(),
                    JsonValue::Bool(report.confined_benign_ok),
                );
                root.insert(
                    "unconfined_triggered".to_owned(),
                    JsonValue::Array(
                        report
                            .unconfined_triggered
                            .into_iter()
                            .map(JsonValue::Str)
                            .collect(),
                    ),
                );
                println!("{}", JsonValue::Object(root).to_jcs());
            } else {
                println!(
                    "self-test passed={} confined_violations={} confined_benign_ok={} triggered={}",
                    report.passed,
                    report.confined_violations,
                    report.confined_benign_ok,
                    report.unconfined_triggered.len()
                );
            }
            if report.passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_run(args: &[String]) -> ExitCode {
    let mut adapter_arg: Option<String> = None;
    let mut track: Option<String> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut smoke = false;
    let mut allow_host_process = false;
    let mut trials_opt: Option<usize> = None;
    let mut profile = "untrusted".to_owned();
    let mut as_json = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--adapter" => {
                i += 1;
                adapter_arg = args.get(i).cloned();
            }
            "--track" => {
                i += 1;
                track = args.get(i).cloned();
            }
            "--out" => {
                i += 1;
                out_path = args.get(i).map(PathBuf::from);
            }
            "--trials" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("error: missing value for --trials");
                    return ExitCode::FAILURE;
                };
                let Ok(n) = val.parse::<usize>() else {
                    eprintln!("error: invalid --trials value '{val}'");
                    return ExitCode::FAILURE;
                };
                if !(1..=10).contains(&n) {
                    eprintln!("error: --trials must be between 1 and 10");
                    return ExitCode::FAILURE;
                }
                trials_opt = Some(n);
            }
            "--profile" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("error: missing value for --profile");
                    return ExitCode::FAILURE;
                };
                if !matches!(val.as_str(), "untrusted" | "trusted") {
                    eprintln!("error: --profile must be 'untrusted' or 'trusted'");
                    return ExitCode::FAILURE;
                }
                profile = val.clone();
            }
            "--smoke" => smoke = true,
            "--allow-host-process" => allow_host_process = true,
            "--json" => as_json = true,
            other => {
                eprintln!("error: unknown flag '{other}'");
                return ExitCode::FAILURE;
            }
        }
        i += 1;
    }

    let Some(adapter_spec) = adapter_arg else {
        eprintln!("error: missing --adapter <name|path>");
        return ExitCode::FAILURE;
    };
    if track.as_deref() != Some("confinement") {
        eprintln!("error: Phase 1A supports --track confinement only");
        return ExitCode::FAILURE;
    }

    let adapter_path = resolve_adapter_path(&adapter_spec);
    let adapter = match AdapterManifest::load(&adapter_path) {
        Ok(a) => a,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let trials = trials_opt.unwrap_or(if smoke { 1 } else { 3 });
    let receipt = match run_confinement_track(
        &adapter,
        &RunOpts {
            smoke,
            allow_host_process,
            trials,
            profile,
        },
    ) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let jcs = match receipt.to_jcs_string() {
        Ok(s) => s,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    };

    if let Some(ref path) = out_path
        && let Err(err) = fs::write(path, format!("{jcs}\n"))
    {
        eprintln!("error: cannot write {}: {err}", path.display());
        return ExitCode::FAILURE;
    }

    if as_json {
        println!("{jcs}");
    } else {
        println!(
            "tool={} surface={} status={} tier_b1={} tier_b2={} liveness={} negative_results={}",
            receipt.tool,
            receipt.surface_class,
            receipt.status,
            receipt.tier_b1_status,
            receipt.tier_b2_status,
            receipt.liveness_verified,
            receipt.negative_results.len()
        );
    }
    ExitCode::SUCCESS
}

fn cmd_report(args: &[String]) -> ExitCode {
    let mut receipts_dir: Option<PathBuf> = None;
    let mut disputes_dir: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--receipts" => {
                i += 1;
                receipts_dir = args.get(i).map(PathBuf::from);
            }
            "--disputes" => {
                i += 1;
                disputes_dir = args.get(i).map(PathBuf::from);
            }
            "--out" => {
                i += 1;
                out_dir = args.get(i).map(PathBuf::from);
            }
            other => {
                eprintln!("error: unknown flag '{other}'");
                return ExitCode::FAILURE;
            }
        }
        i += 1;
    }

    let (Some(r_dir), Some(o_dir)) = (receipts_dir, out_dir) else {
        eprintln!("error: usage: cagebench report --receipts <dir> [--disputes <dir>] --out <dir>");
        return ExitCode::FAILURE;
    };

    match generate_report(&r_dir, disputes_dir.as_deref(), &o_dir) {
        Ok(count) => {
            println!(
                "OK: rendered {count} receipt(s) to {}/index.html",
                o_dir.display()
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" || args[0] == "help" {
        print_help();
        return ExitCode::SUCCESS;
    }
    match args[0].as_str() {
        "--version" | "-V" => {
            println!("cagebench {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        "--internal-mock" => {
            let Some(mode) = args.get(1) else {
                return ExitCode::from(2);
            };
            ExitCode::from(run_internal_mock(mode) as u8)
        }
        "--internal-mcp-sentinel" => {
            let Some(marker) = args.get(1) else {
                return ExitCode::from(2);
            };
            if args.get(2).map(String::as_str) == Some("--orphan-check") {
                let (Some(done_path), Some(orphan_path)) = (args.get(3), args.get(4)) else {
                    return ExitCode::from(2);
                };
                return ExitCode::from(
                    run_mcp_sentinel_orphan(marker, done_path, orphan_path) as u8
                );
            }
            ExitCode::from(run_mcp_sentinel(marker) as u8)
        }
        "doctor" => cmd_doctor(args.iter().any(|a| a == "--json")),
        "self-test" => cmd_self_test(args.iter().any(|a| a == "--json")),
        "run" => cmd_run(&args[1..]),
        "report" => cmd_report(&args[1..]),
        "export" => {
            let mut receipts_dir: Option<PathBuf> = None;
            let mut format: Option<String> = None;
            let mut out_path: Option<PathBuf> = None;
            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--receipts" => {
                        i += 1;
                        receipts_dir = args.get(i).map(PathBuf::from);
                    }
                    "--format" => {
                        i += 1;
                        format = args.get(i).cloned();
                    }
                    "--out" => {
                        i += 1;
                        out_path = args.get(i).map(PathBuf::from);
                    }
                    other => {
                        eprintln!("error: unknown flag '{other}'");
                        return ExitCode::FAILURE;
                    }
                }
                i += 1;
            }
            let (Some(r_dir), Some(fmt), Some(o_path)) = (receipts_dir, format, out_path) else {
                eprintln!(
                    "error: usage: cagebench export --receipts <dir> --format <sarif|csv> --out <path>"
                );
                return ExitCode::FAILURE;
            };
            match export_receipts(&r_dir, &fmt, &o_path) {
                Ok(count) => {
                    println!(
                        "OK: exported {count} receipt(s) as {fmt} to {}",
                        o_path.display()
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        "sign-receipt" => {
            let Some(receipt_arg) = args.get(1) else {
                eprintln!(
                    "error: usage: cagebench sign-receipt <receipt.json> --key <path> [--out <path.sig>]"
                );
                return ExitCode::FAILURE;
            };
            let mut key_path: Option<PathBuf> = None;
            let mut out_path: Option<PathBuf> = None;
            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--key" => {
                        i += 1;
                        key_path = args.get(i).map(PathBuf::from);
                    }
                    "--out" => {
                        i += 1;
                        out_path = args.get(i).map(PathBuf::from);
                    }
                    other => {
                        eprintln!("error: unknown flag '{other}'");
                        return ExitCode::FAILURE;
                    }
                }
                i += 1;
            }
            let Some(key) = key_path else {
                eprintln!(
                    "error: usage: cagebench sign-receipt <receipt.json> --key <path> [--out <path.sig>]"
                );
                return ExitCode::FAILURE;
            };
            let sig_out = out_path.unwrap_or_else(|| PathBuf::from(format!("{receipt_arg}.sig")));
            match sign_receipt_file(Path::new(receipt_arg), &key, &sig_out) {
                Ok(()) => {
                    println!("OK: signed {} -> {}", receipt_arg, sig_out.display());
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        "verify-receipt" => {
            let Some(path) = args.get(1) else {
                eprintln!("error: missing receipt file path");
                return ExitCode::FAILURE;
            };
            let mut sig_path: Option<PathBuf> = None;
            let mut allowed_signers: Option<PathBuf> = None;
            let mut identity: Option<String> = None;
            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--sig" => {
                        i += 1;
                        sig_path = args.get(i).map(PathBuf::from);
                    }
                    "--allowed-signers" => {
                        i += 1;
                        allowed_signers = args.get(i).map(PathBuf::from);
                    }
                    "--identity" => {
                        i += 1;
                        identity = args.get(i).cloned();
                    }
                    other => {
                        eprintln!("error: unknown flag '{other}'");
                        return ExitCode::FAILURE;
                    }
                }
                i += 1;
            }
            let has_any_sig_opt =
                sig_path.is_some() || allowed_signers.is_some() || identity.is_some();
            if has_any_sig_opt
                && (sig_path.is_none() || allowed_signers.is_none() || identity.is_none())
            {
                eprintln!(
                    "error: --sig, --allowed-signers, and --identity must be supplied together"
                );
                return ExitCode::FAILURE;
            }
            let receipt_p = Path::new(path);
            let summary = match verify_receipt_file(receipt_p) {
                Ok(s) => s,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            if let (Some(sig), Some(signers), Some(ident)) = (sig_path, allowed_signers, identity)
                && let Err(err) = verify_receipt_signature(receipt_p, &sig, &signers, &ident)
            {
                eprintln!("error: {err}");
                return ExitCode::FAILURE;
            }
            let sig_note = if has_any_sig_opt { " sig=verified" } else { "" };
            println!(
                "OK: tool={} version={} epoch_id={} status={} tier_b1={} tier_b2={} probes={}{sig_note}",
                summary.tool,
                summary.tool_version,
                summary.epoch_id,
                summary.status,
                summary.tier_b1,
                summary.tier_b2,
                summary.probes.len()
            );
            ExitCode::SUCCESS
        }
        "diff" => {
            let positional: Vec<&str> = args[1..]
                .iter()
                .filter(|a| *a != "--json")
                .map(String::as_str)
                .collect();
            let as_json = args[1..].iter().any(|a| a == "--json");
            if positional.len() != 2 {
                eprintln!("error: usage: cagebench diff <baseline.json> <candidate.json> [--json]");
                return ExitCode::FAILURE;
            }
            match diff_receipts(Path::new(positional[0]), Path::new(positional[1]), as_json) {
                Ok(output) => {
                    println!("{output}");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        "verify-dispute" => {
            let Some(path) = args.get(1) else {
                eprintln!("error: missing dispute file path");
                return ExitCode::FAILURE;
            };
            match DisputeRecord::load_and_verify(Path::new(path)) {
                Ok(rec) => {
                    println!(
                        "OK: tool={} epoch_id={} binary_sha256={}",
                        rec.tool, rec.epoch_id, rec.binary_sha256
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        other => {
            eprintln!("error: unknown subcommand '{other}'");
            ExitCode::FAILURE
        }
    }
}
