use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::report::verify_receipt_file;

pub const SSHSIG_NAMESPACE: &str = "cagebench.receipt/v1";

fn refuse_symlink(path: &Path, label: &str) -> Result<(), String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("cannot stat {label} {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "refusing symlink or non-file {label} {}",
            path.display()
        ));
    }
    Ok(())
}

pub fn sign_receipt_file(
    receipt_path: &Path,
    key_path: &Path,
    out_sig_path: &Path,
) -> Result<(), String> {
    verify_receipt_file(receipt_path)?;
    refuse_symlink(key_path, "signing key")?;

    let raw = fs::read_to_string(receipt_path)
        .map_err(|e| format!("cannot read receipt {}: {e}", receipt_path.display()))?;
    let canonical = raw.trim();

    let mut child = Command::new("ssh-keygen")
        .args(["-Y", "sign", "-f"])
        .arg(key_path)
        .args(["-n", SSHSIG_NAMESPACE])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn ssh-keygen: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(canonical.as_bytes())
            .map_err(|e| format!("failed writing receipt bytes to ssh-keygen: {e}"))?;
    }

    let output = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting on ssh-keygen: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("ssh-keygen -Y sign failed: {}", stderr.trim()));
    }

    let sig = String::from_utf8(output.stdout)
        .map_err(|_| "ssh-keygen produced non-UTF-8 signature output".to_owned())?;
    if !sig.starts_with("-----BEGIN SSH SIGNATURE-----") {
        return Err("ssh-keygen output missing SSH SIGNATURE armor header".to_owned());
    }

    if let Some(parent) = out_sig_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create parent dir {}: {e}", parent.display()))?;
    }
    fs::write(out_sig_path, sig)
        .map_err(|e| format!("cannot write signature {}: {e}", out_sig_path.display()))?;
    Ok(())
}

pub fn verify_receipt_signature(
    receipt_path: &Path,
    sig_path: &Path,
    allowed_signers: &Path,
    identity: &str,
) -> Result<String, String> {
    verify_receipt_file(receipt_path)?;
    refuse_symlink(sig_path, "signature")?;
    refuse_symlink(allowed_signers, "allowed-signers")?;
    if identity.trim().is_empty() || identity.chars().any(char::is_control) {
        return Err("identity must be non-empty without control characters".to_owned());
    }

    let raw = fs::read_to_string(receipt_path)
        .map_err(|e| format!("cannot read receipt {}: {e}", receipt_path.display()))?;
    let canonical = raw.trim();

    let mut child = Command::new("ssh-keygen")
        .args(["-Y", "verify", "-f"])
        .arg(allowed_signers)
        .args(["-I", identity, "-n", SSHSIG_NAMESPACE, "-s"])
        .arg(sig_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn ssh-keygen: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(canonical.as_bytes())
            .map_err(|e| format!("failed writing receipt bytes to ssh-keygen: {e}"))?;
    }

    let output = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting on ssh-keygen: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(format!(
            "ssh-keygen -Y verify failed: {} {}",
            stderr.trim(),
            stdout.trim()
        ));
    }

    let msg = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    Ok(msg)
}
