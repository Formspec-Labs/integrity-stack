// Rust guideline compliant 2026-02-21
//! CLI argument parsing, dispatch, and output rendering.
//!
//! The CLI surface keeps a universal `verify <bundle.zip>` command and a
//! production `verify-export <bundle.zip>` command for Trellis/WOS export
//! bundles. Parsing is hand-rolled (no `clap` / `argh` dependency) to match
//! the dep-light posture of `integrity-stack/`.

use std::fs;
use std::io::Write;
use std::path::PathBuf;

use integrity_bundle::{BundleEntry, read_stored_zip};
use integrity_cbor::{decode_cbor_value, map_lookup_bytes, sha256_bytes};
use integrity_verify::trellis::Severity;
use integrity_verify::{
    BundleEntryView, ProfileRegistry, SubstrateTier, VerificationReport, VerifyBundleInput,
    VerifyEvent, verify_universal,
};
use trellis_verify_wos::WosVerificationReport;

/// Output format selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputFormat {
    Text,
    Json,
    Both,
}

impl OutputFormat {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            "both" => Ok(Self::Both),
            other => Err(format!(
                "unknown --format value `{other}` (expected text|json|both)"
            )),
        }
    }
}

/// Parsed `verify` subcommand options.
#[derive(Debug)]
pub struct VerifyArgs {
    pub bundle_path: PathBuf,
    pub format: OutputFormat,
}

const CLI_SUBSTRATE_TIER_CEILING: SubstrateTier = SubstrateTier::L0;

const USAGE: &str = "\
usage: integrity-verify <command>

commands:
  verify <bundle.zip> [--format text|json|both]
  verify-export <bundle.zip> [--format text|json|both]
    [--trusted-signing-key-registry-sha256 <64 lowercase hex>]

`verify` enumerates ZIP entries, parses each `.cbor` entry as a COSE_Sign1
envelope, runs the universal verifier (envelope shape, signature when public
keys are available, bundle structural ordering), and prints a
VerificationReport including substrate_tier. It does not register permissive
semantic profile shims; use `verify-export` for WOS/Trellis export semantics.

`verify-export` verifies a Trellis/WOS export ZIP through
trellis_verify_wos::verify_export_zip. An optional independently selected
registry digest must match the exact embedded registry bytes before verification.
A matching snapshot does not establish agency identity, freshness or disclosure
permission. Without a pin, registry selection is reported as not_requested.

Exit code 0 on a verified report; exit code 1 on any failure.";

/// CLI top-level dispatcher.
///
/// `registry_factory` is a closure so tests can substitute a registry without
/// depending on a WOS profile plugin.
pub fn run(
    args: &[String],
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    registry_factory: &dyn Fn() -> ProfileRegistry,
) -> Result<(), String> {
    let command = args.get(1).map(String::as_str).unwrap_or("");
    match command {
        "verify" => {
            let parsed = parse_verify_args(&args[2..])?;
            let registry = registry_factory();
            verify_command(&parsed, &registry, stdout)
        }
        "verify-export" => {
            let parsed = parse_verify_export_args(&args[2..])?;
            verify_export_command(&parsed, stdout)
        }
        "help" | "--help" | "-h" | "" => {
            let _ = stderr.write_all(USAGE.as_bytes());
            let _ = stderr.write_all(b"\n");
            Ok(())
        }
        other => Err(format!(
            "unknown command `{other}` — run `integrity-verify --help` for usage"
        )),
    }
}

#[derive(Debug)]
struct VerifyExportArgs {
    bundle_path: PathBuf,
    format: OutputFormat,
    trusted_registry_sha256: Option<String>,
}

fn parse_verify_args(rest: &[String]) -> Result<VerifyArgs, String> {
    let mut bundle_path: Option<PathBuf> = None;
    let mut format = OutputFormat::Both;

    let mut index = 0;
    while index < rest.len() {
        let token = &rest[index];
        match token.as_str() {
            "--format" => {
                let value = rest
                    .get(index + 1)
                    .ok_or_else(|| "--format requires a value".to_string())?;
                format = OutputFormat::parse(value)?;
                index += 2;
            }
            "--help" | "-h" => {
                return Err(USAGE.to_string());
            }
            other if other.starts_with("--") => {
                return Err(format!("unknown flag `{other}`"));
            }
            _ => {
                if bundle_path.is_some() {
                    return Err(format!("unexpected positional argument `{token}`"));
                }
                bundle_path = Some(PathBuf::from(token));
                index += 1;
            }
        }
    }
    let bundle_path = bundle_path.ok_or_else(|| USAGE.to_string())?;
    Ok(VerifyArgs {
        bundle_path,
        format,
    })
}

fn parse_verify_export_args(rest: &[String]) -> Result<VerifyExportArgs, String> {
    let mut bundle_path: Option<PathBuf> = None;
    let mut format = OutputFormat::Both;
    let mut trusted_registry_sha256 = None;

    let mut index = 0;
    while index < rest.len() {
        let token = &rest[index];
        match token.as_str() {
            "--format" => {
                let value = rest
                    .get(index + 1)
                    .ok_or_else(|| "--format requires a value".to_string())?;
                format = OutputFormat::parse(value)?;
                index += 2;
            }
            "--trusted-signing-key-registry-sha256" => {
                if trusted_registry_sha256.is_some() {
                    return Err("duplicate --trusted-signing-key-registry-sha256".into());
                }
                let value = rest.get(index + 1).ok_or_else(|| {
                    "--trusted-signing-key-registry-sha256 requires a value".to_string()
                })?;
                if value.len() != 64
                    || !value
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                {
                    return Err(
                        "registry SHA-256 must contain exactly 64 lowercase hex characters".into(),
                    );
                }
                trusted_registry_sha256 = Some(value.clone());
                index += 2;
            }
            "--help" | "-h" => {
                return Err(USAGE.to_string());
            }
            other if other.starts_with("--") => {
                return Err(format!("unknown flag `{other}`"));
            }
            _ => {
                if bundle_path.is_some() {
                    return Err(format!("unexpected positional argument `{token}`"));
                }
                bundle_path = Some(PathBuf::from(token));
                index += 1;
            }
        }
    }
    let bundle_path = bundle_path.ok_or_else(|| USAGE.to_string())?;
    Ok(VerifyExportArgs {
        bundle_path,
        format,
        trusted_registry_sha256,
    })
}

fn verify_command(
    args: &VerifyArgs,
    registry: &ProfileRegistry,
    stdout: &mut dyn Write,
) -> Result<(), String> {
    let zip_bytes = fs::read(&args.bundle_path).map_err(|error| {
        format!(
            "failed to read bundle `{}`: {error}",
            args.bundle_path.display()
        )
    })?;
    let entries = read_stored_zip(&zip_bytes)
        .map_err(|error| format!("failed to parse bundle ZIP: {error}"))?;

    let mut event_indices: Vec<usize> = Vec::new();
    for (index, entry) in entries.iter().enumerate() {
        if is_candidate_event_path(entry) {
            event_indices.push(index);
        }
    }

    let bundle_views: Vec<BundleEntryView<'_>> = entries
        .iter()
        .map(|entry| BundleEntryView { path: entry.path() })
        .collect();

    let verify_events: Vec<VerifyEvent<'_>> = event_indices
        .iter()
        .map(|&i| VerifyEvent {
            sign1_bytes: entries[i].bytes(),
            public_key: None,
            detached_payload: None,
        })
        .collect();

    let input = VerifyBundleInput {
        events: verify_events.as_slice(),
        bundle_entries: Some(bundle_views.as_slice()),
        chain_events: None,
        canonical_digest_check: None,
    };
    let report = verify_universal(&input, registry);

    let text_section = render_text(&report, &event_indices, &entries);
    let json_section = render_json(&report)?;

    match args.format {
        OutputFormat::Text => {
            stdout
                .write_all(text_section.as_bytes())
                .map_err(stdout_err)?;
        }
        OutputFormat::Json => {
            stdout
                .write_all(json_section.as_bytes())
                .map_err(stdout_err)?;
            stdout.write_all(b"\n").map_err(stdout_err)?;
        }
        OutputFormat::Both => {
            stdout
                .write_all(text_section.as_bytes())
                .map_err(stdout_err)?;
            stdout.write_all(b"\n").map_err(stdout_err)?;
            stdout
                .write_all(json_section.as_bytes())
                .map_err(stdout_err)?;
            stdout.write_all(b"\n").map_err(stdout_err)?;
        }
    }

    if !report.universal_failures.is_empty()
        || !report.bundle_findings.is_empty()
        || !report.profile_verified
    {
        return Err(format!(
            "verification failed: substrate_tier={:?} universal_failures={} bundle_findings={} profile_verified={}",
            report.substrate_tier,
            report.universal_failures.len(),
            report.bundle_findings.len(),
            report.profile_verified
        ));
    }
    Ok(())
}

fn verify_export_command(args: &VerifyExportArgs, stdout: &mut dyn Write) -> Result<(), String> {
    let zip_bytes = fs::read(&args.bundle_path).map_err(|error| {
        format!(
            "failed to read bundle `{}`: {error}",
            args.bundle_path.display()
        )
    })?;
    // Select the raw registry from the same owned bytes that reach verification.
    check_registry_pin(&zip_bytes, args.trusted_registry_sha256.as_deref())?;
    let (verified, scope) = integrity_verify::trellis::verify_export_zip_with_evidence(
        &zip_bytes,
        &trellis_verify_wos::WosRecordValidator,
        |export| {
            let signed =
                integrity_cose::decode_cose_sign1(export.members.get("000-manifest.cbor")?).ok()?;
            let manifest = decode_cbor_value(signed.payload()?).ok()?;
            let scope = map_lookup_bytes(manifest.as_map()?, "scope").ok()?;
            String::from_utf8(scope).ok()
        },
    );
    let report: WosVerificationReport = verified.into();
    let text_section = render_export_text(&report, args.trusted_registry_sha256.as_deref());
    let json_section = render_export_json(
        &report,
        args.trusted_registry_sha256.as_deref(),
        scope.flatten(),
        &zip_bytes,
    )?;

    match args.format {
        OutputFormat::Text => stdout
            .write_all(text_section.as_bytes())
            .map_err(stdout_err)?,
        OutputFormat::Json => {
            stdout
                .write_all(json_section.as_bytes())
                .map_err(stdout_err)?;
            stdout.write_all(b"\n").map_err(stdout_err)?;
        }
        OutputFormat::Both => {
            stdout
                .write_all(text_section.as_bytes())
                .map_err(stdout_err)?;
            stdout.write_all(b"\n").map_err(stdout_err)?;
            stdout
                .write_all(json_section.as_bytes())
                .map_err(stdout_err)?;
            stdout.write_all(b"\n").map_err(stdout_err)?;
        }
    }

    if export_failure_count(&report) != 0
        || !report.trellis.structure_verified
        || !report.trellis.integrity_verified
    {
        return Err(format!(
            "export verification failed: failures={}",
            export_failure_count(&report)
        ));
    }
    Ok(())
}

/// Requires the exact independently selected registry snapshot when supplied.
fn check_registry_pin(zip_bytes: &[u8], expected: Option<&str>) -> Result<(), String> {
    let Some(expected) = expected else {
        return Ok(());
    };
    let entries = read_stored_zip(zip_bytes)
        .map_err(|error| format!("registry pin: failed to parse ZIP: {error}"))?;
    // Core export parsing removes exactly one root component. Count before
    // collecting into a map so duplicate relative names cannot overwrite.
    let mut registries = entries.iter().filter(|entry| {
        entry
            .path()
            .split_once('/')
            .is_some_and(|(_, relative)| relative == "030-signing-key-registry.cbor")
    });
    let registry = registries
        .next()
        .ok_or_else(|| "registry pin: missing signing-key registry".to_string())?;
    if registries.next().is_some() {
        return Err("registry pin: ambiguous signing-key registry members".into());
    }
    let observed: String = sha256_bytes(registry.bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    if observed != expected {
        return Err(format!(
            "registry pin mismatch: expected={expected} observed={observed}"
        ));
    }
    Ok(())
}

fn registry_pin_status(expected: Option<&str>) -> &'static str {
    if expected.is_some() {
        "matched"
    } else {
        "not_requested"
    }
}

fn stdout_err(error: std::io::Error) -> String {
    format!("failed to write to stdout: {error}")
}

fn is_candidate_event_path(entry: &BundleEntry) -> bool {
    entry.path().ends_with(".cbor")
}

fn render_text(
    report: &VerificationReport,
    event_indices: &[usize],
    entries: &[BundleEntry],
) -> String {
    let tier = report
        .substrate_tier
        .map(SubstrateTier::as_str)
        .unwrap_or("none");
    let mut out = String::new();
    out.push_str("integrity-verify report\n");
    out.push_str(&format!("  substrate_tier: {tier}\n"));
    out.push_str(&format!(
        "  cli_tier_ceiling: {}\n",
        CLI_SUBSTRATE_TIER_CEILING.as_str()
    ));
    out.push_str(&format!(
        "  universal_verified: {}\n",
        report.universal_verified
    ));
    out.push_str(&format!(
        "  profile_verified: {}\n",
        report.profile_verified
    ));
    out.push_str(&format!("  bundle_entries: {}\n", entries.len()));
    out.push_str(&format!("  signed_events: {}\n", event_indices.len()));
    out.push_str(&format!("  bundle_checked: {}\n", report.bundle_checked));
    out.push_str(&format!("  chain_checked: {}\n", report.chain_checked));
    out.push_str(&format!(
        "  canonical_checked: {}\n",
        report.canonical_checked
    ));
    out.push_str(&format!(
        "  universal_failures: {}\n",
        report.universal_failures.len()
    ));
    for failure in &report.universal_failures {
        out.push_str(&format!(
            "    - kind={} event_index={} message={}\n",
            failure.kind.as_str(),
            failure.event_index,
            failure.message
        ));
    }
    out.push_str(&format!(
        "  bundle_findings: {}\n",
        report.bundle_findings.len()
    ));
    for finding in &report.bundle_findings {
        out.push_str(&format!(
            "    - kind={} entry_index={} message={}\n",
            finding.kind, finding.entry_index, finding.message
        ));
    }
    out.push_str(&format!(
        "  profile_results: {} (verified={})\n",
        report.profile_results.len(),
        report.profile_results.iter().filter(|r| r.verified).count()
    ));
    out
}

fn render_json(report: &VerificationReport) -> Result<String, String> {
    let mut root = serde_json::Map::new();
    root.insert(
        "substrate_tier".into(),
        match report.substrate_tier {
            Some(tier) => serde_json::Value::String(tier.as_str().into()),
            None => serde_json::Value::Null,
        },
    );
    root.insert(
        "cli_tier_ceiling".into(),
        serde_json::Value::String(CLI_SUBSTRATE_TIER_CEILING.as_str().into()),
    );
    root.insert(
        "universal_verified".into(),
        serde_json::Value::Bool(report.universal_verified),
    );
    root.insert(
        "profile_verified".into(),
        serde_json::Value::Bool(report.profile_verified),
    );
    root.insert(
        "bundle_checked".into(),
        serde_json::Value::Bool(report.bundle_checked),
    );
    root.insert(
        "chain_checked".into(),
        serde_json::Value::Bool(report.chain_checked),
    );
    root.insert(
        "canonical_checked".into(),
        serde_json::Value::Bool(report.canonical_checked),
    );

    let failures: Vec<serde_json::Value> = report
        .universal_failures
        .iter()
        .map(|f| {
            let mut row = serde_json::Map::new();
            row.insert(
                "kind".into(),
                serde_json::Value::String(f.kind.as_str().into()),
            );
            row.insert(
                "event_index".into(),
                serde_json::Value::Number(serde_json::Number::from(f.event_index as u64)),
            );
            row.insert(
                "message".into(),
                serde_json::Value::String(f.message.clone()),
            );
            serde_json::Value::Object(row)
        })
        .collect();
    root.insert(
        "universal_failures".into(),
        serde_json::Value::Array(failures),
    );

    let bundle_findings: Vec<serde_json::Value> = report
        .bundle_findings
        .iter()
        .map(|f| {
            let mut row = serde_json::Map::new();
            row.insert("kind".into(), serde_json::Value::String(f.kind.into()));
            row.insert(
                "entry_index".into(),
                serde_json::Value::Number(serde_json::Number::from(f.entry_index as u64)),
            );
            row.insert(
                "message".into(),
                serde_json::Value::String(f.message.clone()),
            );
            serde_json::Value::Object(row)
        })
        .collect();
    root.insert(
        "bundle_findings".into(),
        serde_json::Value::Array(bundle_findings),
    );

    let profile_results: Vec<serde_json::Value> = report
        .profile_results
        .iter()
        .map(|r| {
            let mut row = serde_json::Map::new();
            row.insert(
                "verifier_id".into(),
                serde_json::Value::String(r.verifier_id.clone()),
            );
            row.insert(
                "verdict".into(),
                serde_json::Value::String(r.verdict.clone()),
            );
            row.insert("verified".into(), serde_json::Value::Bool(r.verified));
            let findings: Vec<serde_json::Value> = r
                .findings
                .iter()
                .map(|s| serde_json::Value::String(s.clone()))
                .collect();
            row.insert("findings".into(), serde_json::Value::Array(findings));
            serde_json::Value::Object(row)
        })
        .collect();
    root.insert(
        "profile_results".into(),
        serde_json::Value::Array(profile_results),
    );

    serde_json::to_string_pretty(&serde_json::Value::Object(root))
        .map_err(|error| format!("failed to serialize report JSON: {error}"))
}

fn render_export_text(report: &WosVerificationReport, registry_pin: Option<&str>) -> String {
    let mut out = String::new();
    out.push_str("integrity-verify export report\n");
    out.push_str(&format!(
        "  signing_key_registry_pin: {}\n",
        registry_pin_status(registry_pin)
    ));
    if let Some(digest) = registry_pin {
        out.push_str(&format!(
            "  expected_registry_sha256: {digest}\n  observed_registry_sha256: {digest}\n"
        ));
    }
    out.push_str(&format!(
        "  structure_verified: {}\n",
        report.trellis.structure_verified
    ));
    out.push_str(&format!(
        "  integrity_verified: {}\n",
        report.trellis.integrity_verified
    ));
    out.push_str(&format!(
        "  readability_verified: {}\n",
        report.trellis.readability_verified
    ));
    out.push_str(&format!(
        "  trellis_failures: {}\n",
        trellis_failure_count(report)
    ));
    out.push_str(&format!("  wos_findings: {}\n", report.wos_findings.len()));
    out.push_str(&format!("  wos_failures: {}\n", wos_failure_count(report)));
    for finding in &report.wos_findings {
        out.push_str(&format!(
            "    - severity={:?} kind={} message={}\n",
            finding.severity, finding.kind, finding.message
        ));
    }
    out
}

fn render_export_json(
    report: &WosVerificationReport,
    registry_pin: Option<&str>,
    ledger_scope: Option<String>,
    archive_bytes: &[u8],
) -> Result<String, String> {
    let mut root = serde_json::Map::new();
    let archive_digest: String = sha256_bytes(archive_bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    root.insert(
        "archive_sha256".into(),
        serde_json::json!(format!("sha256:{archive_digest}")),
    );
    let verified = report.trellis.structure_verified
        && report.trellis.integrity_verified
        && export_failure_count(report) == 0;
    root.insert(
        "ledger_scope".into(),
        serde_json::json!(ledger_scope.filter(|_| verified)),
    );
    root.insert(
        "signing_key_registry_pin".into(),
        serde_json::json!({
            "status": registry_pin_status(registry_pin),
            "expected_sha256": registry_pin,
            "observed_sha256": registry_pin,
        }),
    );
    root.insert(
        "structure_verified".into(),
        serde_json::Value::Bool(report.trellis.structure_verified),
    );
    root.insert(
        "integrity_verified".into(),
        serde_json::Value::Bool(report.trellis.integrity_verified),
    );
    root.insert(
        "readability_verified".into(),
        serde_json::Value::Bool(report.trellis.readability_verified),
    );
    root.insert(
        "trellis_failures".into(),
        serde_json::Value::Number(serde_json::Number::from(trellis_failure_count(report))),
    );
    root.insert(
        "wos_failures".into(),
        serde_json::Value::Number(serde_json::Number::from(wos_failure_count(report))),
    );
    root.insert("verified".into(), serde_json::Value::Bool(verified));
    let wos_findings: Vec<serde_json::Value> = report
        .wos_findings
        .iter()
        .map(|finding| {
            let mut row = serde_json::Map::new();
            row.insert(
                "kind".into(),
                serde_json::Value::String(finding.kind.clone()),
            );
            row.insert(
                "severity".into(),
                serde_json::Value::String(format!("{:?}", finding.severity)),
            );
            row.insert(
                "message".into(),
                serde_json::Value::String(finding.message.clone()),
            );
            serde_json::Value::Object(row)
        })
        .collect();
    root.insert(
        "wos_findings".into(),
        serde_json::Value::Array(wos_findings),
    );

    serde_json::to_string_pretty(&serde_json::Value::Object(root))
        .map_err(|error| format!("failed to serialize export report JSON: {error}"))
}

fn export_failure_count(report: &WosVerificationReport) -> usize {
    trellis_failure_count(report) + wos_failure_count(report)
}

fn trellis_failure_count(report: &WosVerificationReport) -> usize {
    report.trellis.event_failures.len()
        + report.trellis.checkpoint_failures.len()
        + report.trellis.proof_failures.len()
}

fn wos_failure_count(report: &WosVerificationReport) -> usize {
    report
        .wos_findings
        .iter()
        .filter(|finding| finding.severity == Severity::Failure)
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::time::{SystemTime, UNIX_EPOCH};

    use ed25519_dalek::{Signer, SigningKey};
    use integrity_bundle::{Bundle, BundleEntry};
    use integrity_cose::{protected_header_bytes, sig_structure_bytes, sign1_bytes};
    use integrity_verify::{ProfileVerificationResult, ProfileVerifier};

    struct CliVerifier {
        verified: bool,
    }

    impl ProfileVerifier for CliVerifier {
        fn verifier_id(&self) -> &str {
            "cli-default"
        }

        fn verify_profile_record(&self, _: &[u8], _: &[u8]) -> ProfileVerificationResult {
            if self.verified {
                ProfileVerificationResult::verified(self.verifier_id(), "ok")
            } else {
                ProfileVerificationResult::failed(
                    self.verifier_id(),
                    "failed",
                    vec!["profile rejected record".into()],
                )
            }
        }
    }

    fn signed_event(protected_header: Vec<u8>, payload: &[u8]) -> Vec<u8> {
        let signing_key = SigningKey::from_bytes(&[0x51; 32]);
        let sig_struct = sig_structure_bytes(&protected_header, payload);
        let signature = signing_key.sign(&sig_struct);
        sign1_bytes(&protected_header, payload, signature.to_bytes())
    }

    fn retired_dispatch_header() -> Vec<u8> {
        vec![
            0xa4, 0x01, 0x27, 0x04, 0x50, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab,
            0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0x3a, 0x00, 0x01, 0x00, 0x00, 0x01, 0x3a,
            0x00, 0x01, 0x00, 0x02, 0x18, 0x63,
        ]
    }

    fn test_bundle_path(name: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock must be after UNIX_EPOCH")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "integrity-verify-cli-{name}-{}-{nonce}.zip",
            std::process::id()
        ))
    }

    fn write_test_bundle(name: &str, entries: &[(&str, Vec<u8>)]) -> PathBuf {
        let mut bundle = Bundle::new();
        for (path, bytes) in entries {
            bundle.add_entry(BundleEntry::new(*path, bytes.clone()));
        }
        let zip = bundle.to_zip_bytes().expect("test bundle should serialize");
        let path = test_bundle_path(name);
        std::fs::write(&path, zip).expect("test bundle should write");
        path
    }

    #[test]
    fn parse_format_tokens() {
        assert_eq!(OutputFormat::parse("text").unwrap(), OutputFormat::Text);
        assert_eq!(OutputFormat::parse("json").unwrap(), OutputFormat::Json);
        assert_eq!(OutputFormat::parse("both").unwrap(), OutputFormat::Both);
        assert!(OutputFormat::parse("yaml").is_err());
    }

    #[test]
    fn verify_args_require_bundle_path() {
        let err = parse_verify_args(&[]).unwrap_err();
        assert!(err.contains("usage:"), "{err}");
    }

    #[test]
    fn verify_args_accept_flags() {
        let args = parse_verify_args(&["/tmp/bundle.zip".into(), "--format".into(), "json".into()])
            .unwrap();
        assert_eq!(args.format, OutputFormat::Json);
        assert_eq!(args.bundle_path.to_str().unwrap(), "/tmp/bundle.zip");
    }

    #[test]
    fn verify_export_args_accept_flags() {
        let args =
            parse_verify_export_args(&["/tmp/bundle.zip".into(), "--format".into(), "json".into()])
                .unwrap();
        assert_eq!(args.format, OutputFormat::Json);
        assert_eq!(args.bundle_path.to_str().unwrap(), "/tmp/bundle.zip");
    }

    const ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    fn registry_zip(paths: &[&str]) -> Vec<u8> {
        let mut bundle = Bundle::new();
        for path in paths {
            bundle.add_entry(BundleEntry::new(*path, b"abc".to_vec()));
        }
        bundle.to_zip_bytes().unwrap()
    }

    #[test]
    fn registry_pin_args_refuse_invalid_or_duplicate_selection() {
        for digest in ["", "abc", &"A".repeat(64), &"g".repeat(64), &"0".repeat(65)] {
            assert!(
                parse_verify_export_args(&[
                    "bundle.zip".into(),
                    "--trusted-signing-key-registry-sha256".into(),
                    digest.into(),
                ])
                .is_err()
            );
        }
        assert!(
            parse_verify_export_args(&[
                "bundle.zip".into(),
                "--trusted-signing-key-registry-sha256".into(),
            ])
            .is_err()
        );
        assert!(
            parse_verify_export_args(&[
                "bundle.zip".into(),
                "--trusted-signing-key-registry-sha256".into(),
                ABC_SHA256.into(),
                "--trusted-signing-key-registry-sha256".into(),
                ABC_SHA256.into(),
            ])
            .is_err()
        );
        let parsed = parse_verify_export_args(&[
            "bundle.zip".into(),
            "--trusted-signing-key-registry-sha256".into(),
            ABC_SHA256.into(),
        ])
        .unwrap();
        assert_eq!(parsed.trusted_registry_sha256.as_deref(), Some(ABC_SHA256));
    }

    #[test]
    fn registry_pin_matches_exact_raw_member_and_refuses_other_snapshot() {
        let zip = registry_zip(&["root/030-signing-key-registry.cbor"]);
        assert!(check_registry_pin(&zip, Some(ABC_SHA256)).is_ok());
        let error = check_registry_pin(&zip, Some(&"0".repeat(64))).unwrap_err();
        assert!(error.contains("registry pin mismatch"));
        assert!(error.contains(ABC_SHA256));
        assert!(check_registry_pin(&zip, None).is_ok());
        assert_eq!(registry_pin_status(None), "not_requested");
    }

    #[test]
    fn registry_pin_refuses_missing_ambiguous_nested_and_malformed_members() {
        for paths in [
            vec!["root/readme.txt"],
            vec!["root/nested/030-signing-key-registry.cbor"],
            vec!["030-signing-key-registry.cbor"],
        ] {
            assert!(check_registry_pin(&registry_zip(&paths), Some(ABC_SHA256)).is_err());
        }
        let mut zip = registry_zip(&[
            "roota/030-signing-key-registry.cbor",
            "rootb/030-signing-key-registry.cbor",
        ]);
        assert!(
            check_registry_pin(&zip, Some(ABC_SHA256))
                .unwrap_err()
                .contains("ambiguous")
        );
        // Same-path duplicates cannot be constructed by Bundle. Change both ZIP
        // path copies without touching content/CRC to exercise reader preservation.
        for index in 0..zip.len() - 5 {
            if &zip[index..index + 5] == b"rootb" {
                zip[index + 4] = b'a';
            }
        }
        assert!(
            check_registry_pin(&zip, Some(ABC_SHA256))
                .unwrap_err()
                .contains("ambiguous")
        );
        assert!(check_registry_pin(b"not a ZIP", Some(ABC_SHA256)).is_err());
    }

    #[test]
    fn matching_registry_does_not_bypass_native_export_verification() {
        let path = write_test_bundle(
            "pin-without-proof",
            &[("root/030-signing-key-registry.cbor", b"abc".to_vec())],
        );
        let mut stdout = Vec::new();
        let result = run(
            &[
                "integrity-verify".into(),
                "verify-export".into(),
                path.display().to_string(),
                "--format".into(),
                "json".into(),
                "--trusted-signing-key-registry-sha256".into(),
                ABC_SHA256.into(),
            ],
            &mut stdout,
            &mut Vec::new(),
            &ProfileRegistry::new,
        );
        let _ = std::fs::remove_file(path);
        assert!(result.is_err());
        let report: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(report["verified"], false);
        assert!(report["ledger_scope"].is_null());
        assert_eq!(report["signing_key_registry_pin"]["status"], "matched");
    }

    #[test]
    fn matching_registry_does_not_bypass_manifest_signature_failure() {
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(
            "../../../trellis/fixtures/vectors/export/001-two-event-chain/expected-export.zip",
        );
        let entries = read_stored_zip(&std::fs::read(fixture).unwrap()).unwrap();
        let mut bundle = Bundle::new();
        for entry in entries {
            let mut bytes = entry.bytes().to_vec();
            if entry.path().ends_with("/000-manifest.cbor") {
                *bytes.last_mut().unwrap() ^= 1;
            }
            bundle.add_entry(BundleEntry::new(entry.path(), bytes));
        }
        let path = test_bundle_path("pin-invalid-manifest");
        std::fs::write(&path, bundle.to_zip_bytes().unwrap()).unwrap();
        let mut stdout = Vec::new();
        let result = run(
            &[
                "integrity-verify".into(),
                "verify-export".into(),
                path.display().to_string(),
                "--format".into(),
                "json".into(),
                "--trusted-signing-key-registry-sha256".into(),
                "5fb219dd247fab84a0c747ca1cfe1ac1431f226d52ca0f4eab80c92df1dc1ada".into(),
            ],
            &mut stdout,
            &mut Vec::new(),
            &ProfileRegistry::new,
        );
        let _ = std::fs::remove_file(path);
        assert!(result.is_err());
        let report: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(report["verified"], false);
        assert!(report["ledger_scope"].is_null());
        assert_eq!(report["signing_key_registry_pin"]["status"], "matched");
        assert_eq!(report["integrity_verified"], false);
    }

    #[test]
    fn usage_declares_verify_export_command() {
        assert!(USAGE.contains("verify-export <bundle.zip>"));
    }

    #[test]
    fn run_help_command_succeeds() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let registry = || ProfileRegistry::new();
        run(
            &["integrity-verify".into(), "--help".into()],
            &mut stdout,
            &mut stderr,
            &registry,
        )
        .unwrap();
        assert!(String::from_utf8(stderr).unwrap().contains("usage"));
    }

    #[test]
    fn run_rejects_unknown_command() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let registry = || ProfileRegistry::new();
        let err = run(
            &["integrity-verify".into(), "explode".into()],
            &mut stdout,
            &mut stderr,
            &registry,
        )
        .unwrap_err();
        assert!(err.contains("unknown command"), "{err}");
    }

    #[test]
    fn verify_reports_retired_dispatch_label_as_failure() {
        let retired_event = signed_event(retired_dispatch_header(), b"payload");
        let bundle_path = write_test_bundle(
            "retired-dispatch-label",
            &[("events/0001.cbor", retired_event)],
        );
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let registry = || ProfileRegistry::new();

        let result = run(
            &[
                "integrity-verify".into(),
                "verify".into(),
                bundle_path.display().to_string(),
                "--format".into(),
                "json".into(),
            ],
            &mut stdout,
            &mut stderr,
            &registry,
        );
        let _ = std::fs::remove_file(&bundle_path);

        let err = result.expect_err("retired dispatch label must fail verification");
        let output = String::from_utf8(stdout).expect("stdout should be UTF-8");
        assert!(err.contains("universal_failures=1"), "{err}");
        assert!(output.contains("RetiredDispatchLabelPresent"), "{output}");
        assert!(
            output.contains("\"kind\": \"malformed_envelope\""),
            "{output}"
        );
    }

    #[test]
    fn verify_fails_when_default_verifier_fails() {
        let event = signed_event(protected_header_bytes([0xab; 16]), b"payload");
        let bundle_path = write_test_bundle("profile-failure", &[("events/0001.cbor", event)]);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let registry = || {
            let mut registry = ProfileRegistry::new();
            registry.register_default(Box::new(CliVerifier { verified: false }));
            registry
        };

        let result = run(
            &[
                "integrity-verify".into(),
                "verify".into(),
                bundle_path.display().to_string(),
                "--format".into(),
                "json".into(),
            ],
            &mut stdout,
            &mut stderr,
            &registry,
        );
        let _ = std::fs::remove_file(&bundle_path);

        let err = result.expect_err("profile verifier failure must fail the CLI");
        let output = String::from_utf8(stdout).expect("stdout should be UTF-8");
        assert!(err.contains("profile_verified=false"), "{err}");
        assert!(output.contains("\"profile_verified\": false"), "{output}");
        assert!(
            output.contains("\"verifier_id\": \"cli-default\""),
            "{output}"
        );
    }

    #[test]
    fn verify_json_uses_verifier_id() {
        let event = signed_event(protected_header_bytes([0xab; 16]), b"payload");
        let bundle_path = write_test_bundle("json-verifier-id", &[("events/0001.cbor", event)]);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let registry = || {
            let mut registry = ProfileRegistry::new();
            registry.register_default(Box::new(CliVerifier { verified: true }));
            registry
        };

        run(
            &[
                "integrity-verify".into(),
                "verify".into(),
                bundle_path.display().to_string(),
                "--format".into(),
                "json".into(),
            ],
            &mut stdout,
            &mut stderr,
            &registry,
        )
        .expect("verified event should pass");
        let _ = std::fs::remove_file(&bundle_path);

        let output = String::from_utf8(stdout).expect("stdout should be UTF-8");
        assert!(
            output.contains("\"verifier_id\": \"cli-default\""),
            "{output}"
        );
        assert!(!output.contains("retired_dispatch"), "{output}");
    }
}
