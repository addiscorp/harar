//! Wave 1 Security Gates for addiscorp/harar (Gate 1 + Gate 4):
//!   - Broker fail-closed HTTP client (.max_redirects(0), .proxy(None)) & O_NOFOLLOW file loading
//!   - AuditChain fail-closed Result open + O_NOFOLLOW
//!   - Primary cross-zone broker enforcement, UnauthBrokerLimiter, and strict HTTP header framing
//!   - Addis Rule #4 workflow check (no pull_request_target, no PRs on signer runners/groups)
//!   - Source secret hygiene scan across server/src and client/src

use std::fs;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("server/ lives directly under repo root")
        .to_path_buf()
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

#[test]
fn gate1_broker_audit_and_primary_fail_closed_invariants() {
    let root = repo_root();

    let broker = fs::read_to_string(root.join("server/src/broker.rs")).expect("read broker.rs");
    assert!(broker.contains(".max_redirects(0)"), "broker HTTP client must disable redirects");
    assert!(broker.contains(".proxy(None)"), "broker HTTP client must disable ambient proxy");
    assert!(broker.contains("O_NOFOLLOW"), "broker must use O_NOFOLLOW when reading key/map files");

    let audit = fs::read_to_string(root.join("server/src/audit.rs")).expect("read audit.rs");
    assert!(audit.contains("O_NOFOLLOW"), "audit log must open with O_NOFOLLOW");
    assert!(
        audit.contains("fn open(") && audit.contains("-> Result<Self>"),
        "AuditChain::open must fail closed via Result<Self>"
    );

    let primary = fs::read_to_string(root.join("server/src/primary.rs")).expect("read primary.rs");
    assert!(primary.contains("UnauthBrokerLimiter"), "primary must bound unauthenticated broker calls");
    assert!(primary.contains("\"wrong_broker\""), "primary must enforce enrolled broker zone binding");
    assert!(
        primary.to_ascii_lowercase().contains("transfer-encoding"),
        "primary HTTP framing must explicitly reject Transfer-Encoding"
    );
    assert!(primary.contains("O_NOFOLLOW"), "primary must open key/audit files with O_NOFOLLOW");
}

#[test]
fn gate2_pq_crypto_pins_and_no_new_classical_keygen() {
    let root = repo_root();

    // Canonical PQ KAT fixture exists and matches addis.pq-kat.v1.
    let kat = fs::read_to_string(root.join("server/tests/fixtures/pq-kat.v1.json")).expect("read pq-kat.v1.json");
    assert!(kat.contains("\"addis.pq-kat.v1\""));
    assert!(kat.contains("\"A6TfoW7-EmyE74rQE_yg7Ygv_TzUEZ6bFbH9-AkGQ1c\""));
    assert!(kat.contains("\"3b7e1a06c64cac9bed0e2a4b5c61b9ca249c518ec6643e4cd8ebfdc6d0c00a8e\""));

    // Exact pins on PQ crates in server/Cargo.toml.
    let cargo = fs::read_to_string(root.join("server/Cargo.toml")).expect("read server/Cargo.toml");
    assert!(cargo.contains("ml-dsa = { version = \"="), "ml-dsa must be exact-pinned");
    assert!(cargo.contains("ml-kem = { version = \"="), "ml-kem must be exact-pinned");

    // Addis Rule #5: block any NEW classical RSA/P-256/Ed25519 keygen outside explicit legacy allowlist.
    let legacy_allow = [
        "server/src/unseal.rs",
        "client/src/lib.rs",
        "client/src/oidc.rs",
    ];
    let forbidden_keygen = [
        "RsaPrivateKey::new",
        "p256::ecdsa::SigningKey::random",
        "p256::SecretKey::random",
        "ed25519_dalek::SigningKey::generate",
        "SigningKey::generate(",
    ];

    let mut files = Vec::new();
    collect_rs_files(&root.join("server/src"), &mut files);
    collect_rs_files(&root.join("client/src"), &mut files);
    for path in files {
        let rel = path.strip_prefix(&root).unwrap_or(&path).to_string_lossy().replace('\\', "/");
        if rel.ends_with("_tests.rs") || rel.ends_with("/tests.rs") || legacy_allow.contains(&rel.as_str()) {
            continue;
        }
        let text = fs::read_to_string(&path).expect("read source");
        // Ignore unit test modules at the bottom of production files.
        let prod = text.split("#[cfg(test)]").next().unwrap_or(&text);
        for pat in forbidden_keygen {
            assert!(
                !prod.contains(pat),
                "{rel}: Addis Rule #5 forbids new classical keygen ({pat})"
            );
        }
    }
}

#[test]
fn gate3_hostile_client_unauth_bounds_and_audit_hardening() {
    let root = repo_root();
    let primary = fs::read_to_string(root.join("server/src/primary.rs")).expect("read primary.rs");
    assert!(primary.contains("\"_unknown\""), "UnauthBrokerLimiter must collapse unknown brokers into bounded _unknown bucket");
    assert!(primary.contains("MAX_BROKERS"), "UnauthBrokerLimiter must cap tracked broker buckets");

    let audit = fs::read_to_string(root.join("server/src/audit.rs")).expect("read audit.rs");
    assert!(audit.contains("write_all("), "AuditChain::append must issue a single atomic write_all");
}

#[test]
fn gate5_workflows_enforce_locked_builds_and_release_sha256_manifest() {
    let wf_dir = repo_root().join(".github/workflows");
    let entries: Vec<_> = fs::read_dir(&wf_dir)
        .expect("read .github/workflows")
        .flatten()
        .map(|e| e.path())
        .filter(|p| matches!(p.extension().and_then(|e| e.to_str()), Some("yml" | "yaml")))
        .collect();
    assert!(!entries.is_empty());

    let mut saw_release = false;
    for path in entries {
        let name = path.file_name().unwrap().to_string_lossy();
        let content = fs::read_to_string(&path).expect("read workflow");
        for (idx, raw) in content.lines().enumerate() {
            let trimmed = raw.split('#').next().unwrap_or("").trim();
            if trimmed.is_empty()
                || trimmed.starts_with("name:")
                || trimmed.starts_with("- name:")
                || trimmed.starts_with("uses:")
                || trimmed.starts_with("- uses:")
            {
                continue;
            }
            if trimmed.contains("npm install") && !trimmed.contains("npm install -g") && !trimmed.contains("npm install --global") {
                panic!("{name}:{}: use `npm ci` instead of `npm install`", idx + 1);
            }
            if trimmed.contains("bun install") && !trimmed.contains("--frozen-lockfile") {
                panic!("{name}:{}: `bun install` must pass `--frozen-lockfile`", idx + 1);
            }
            for sub in ["cargo build", "cargo test", "cargo clippy", "cargo run"] {
                if trimmed.contains(sub) && !trimmed.contains("--locked") {
                    panic!("{name}:{}: `{sub}` must pass `--locked`", idx + 1);
                }
            }
        }
        if name.to_ascii_lowercase().starts_with("release") {
            saw_release = true;
            assert!(
                content.contains("sha256") && content.contains("release.json"),
                "{name}: release workflow must generate and verify SHA-256 release.json manifest"
            );
        }
    }
    assert!(saw_release, "expected release.yml workflow");
}

#[test]
fn gate4a_workflows_block_pull_request_target_and_pr_signer_runners() {
    let wf_dir = repo_root().join(".github/workflows");
    let entries: Vec<_> = fs::read_dir(&wf_dir)
        .expect("read .github/workflows")
        .flatten()
        .map(|e| e.path())
        .filter(|p| matches!(p.extension().and_then(|e| e.to_str()), Some("yml" | "yaml")))
        .collect();
    assert!(!entries.is_empty(), "expected workflow files");

    for path in entries {
        let name = path.file_name().unwrap().to_string_lossy();
        let content = fs::read_to_string(&path).expect("read workflow");
        let mut has_pr = false;
        for line in content.lines() {
            let trimmed = line.split('#').next().unwrap_or("").trim();
            assert!(
                !trimmed.starts_with("pull_request_target"),
                "{name}: pull_request_target is forbidden"
            );
            if trimmed == "pull_request:" || trimmed.starts_with("pull_request:") {
                has_pr = true;
            }
        }
        if has_pr {
            for forbidden in ["mirab-signer", "simien-signer", "group: ci-release", "group: signer"] {
                assert!(
                    !content.contains(forbidden),
                    "{name}: PR workflow must never target {forbidden} (Addis Rule #4)"
                );
            }
        }
    }
}

#[test]
fn gate4b_rust_sources_contain_no_leaked_secrets() {
    let root = repo_root();
    let mut files = Vec::new();
    collect_rs_files(&root.join("server/src"), &mut files);
    collect_rs_files(&root.join("client/src"), &mut files);
    assert!(!files.is_empty(), "expected Rust source files");

    let pem_header = concat!("-----BEGIN ", "PRIVATE KEY-----");
    let rsa_pem = concat!("-----BEGIN ", "RSA PRIVATE KEY-----");
    let openssh_pem = concat!("-----BEGIN ", "OPENSSH PRIVATE KEY-----");
    let pem_markers = [pem_header, rsa_pem, openssh_pem];
    let token_prefixes = [("ghp_", 36usize), ("github_pat_", 22), ("sk_live_", 20), ("rk_live_", 20), ("mrun_", 24)];

    for path in files {
        let rel = path.strip_prefix(&root).unwrap_or(&path);
        let text = fs::read_to_string(&path).expect("read source");
        for pat in pem_markers {
            assert!(
                !text.contains(pat),
                "{}: unexpected private key PEM header {pat:?}",
                rel.display()
            );
        }
        for (prefix, min_suffix) in token_prefixes {
            let mut rest = text.as_str();
            while let Some(idx) = rest.find(prefix) {
                let after = &rest[idx + prefix.len()..];
                let suffix_len = after
                    .bytes()
                    .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
                    .count();
                assert!(
                    suffix_len < min_suffix,
                    "{}: unexpected secret-like token starting with {prefix:?}",
                    rel.display()
                );
                rest = after;
            }
        }
    }
}
