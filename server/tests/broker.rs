//! End-to-end integration tests for Harar's native remote machine broker:
//! real `harar serve --broker-listen` + real `harar broker` + real `harar` CLI,
//! exercising `LOCAL_PEERCRED`/`SO_PEERCRED` attestation, ML-DSA-65 signing and
//! verification, policy evaluation against the remote machine's `zone`,
//! replay/tamper/HTTP-framing rejections, immediate revocation, and the
//! hash-chained audit trail.

use age::secrecy::ExposeSecret;
use harar::Jwks;
use harar::oidc::{self, IdentityClaims};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const ORG: &str = "com.addisresearch";
const ISSUER_URL: &str = "https://id.addisresearch.com";
const OWNER: &str = "com.addisresearch.human.sami";
const GIT_AUD: &str = "https://git.addisresearch.com";

struct ChildGuard {
    child: Child,
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct PrimaryHarness {
    _guard: ChildGuard,
    socket: PathBuf,
    public_addr: String,
    broker_addr: String,
    audit_log: PathBuf,
    dir: tempfile::TempDir,
}

impl PrimaryHarness {
    fn start() -> Self {
        let dir = tempfile::Builder::new().prefix("hb").tempdir().unwrap();
        let state = dir.path().join("state");
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        let master = dir.path().join("master.key");
        fs::write(
            &master,
            age::x25519::Identity::generate()
                .to_string()
                .expose_secret(),
        )
        .unwrap();
        fs::set_permissions(&master, fs::Permissions::from_mode(0o400)).unwrap();

        let socket = dir.path().join("primary.sock");
        let audit_log = dir.path().join("audit.log");
        let pub_port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let brk_port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let public_addr = format!("127.0.0.1:{pub_port}");
        let broker_addr = format!("127.0.0.1:{brk_port}");

        let child = Command::new(env!("CARGO_BIN_EXE_harar"))
            .arg("serve")
            .args(["--socket", socket.to_str().unwrap()])
            .args([
                "--org",
                ORG,
                "--machine",
                "mesh",
                "--owner",
                OWNER,
                "--owner-user",
                &me(),
            ])
            .args(["--state-path", state.join("keys.age").to_str().unwrap()])
            .args(["--audit-log", audit_log.to_str().unwrap()])
            .args([
                "--signing-key-file",
                state.join("signing.key").to_str().unwrap(),
            ])
            .args(["--master-key-file", master.to_str().unwrap()])
            .args(["--issuer", ISSUER_URL])
            .args(["--public-listen", &public_addr])
            .args(["--broker-listen", &broker_addr])
            .stdout(Stdio::null())
            .stderr(fs::File::create(dir.path().join("serve.log")).unwrap())
            .spawn()
            .expect("spawn harar serve");

        let harness = Self {
            _guard: ChildGuard { child },
            socket,
            public_addr,
            broker_addr,
            audit_log,
            dir,
        };
        let deadline = Instant::now() + Duration::from_secs(30);
        while std::os::unix::net::UnixStream::connect(&harness.socket).is_err()
            || TcpStream::connect(&harness.public_addr).is_err()
            || TcpStream::connect(&harness.broker_addr).is_err()
        {
            let log = fs::read_to_string(harness.dir.path().join("serve.log")).unwrap_or_default();
            assert!(
                Instant::now() < deadline,
                "harar serve did not start: {log}"
            );
            std::thread::sleep(Duration::from_millis(25));
        }
        harness
    }

    fn cli(&self, socket: &Path, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_harar"))
            .args(args)
            .env("HARAR_SOCKET", socket)
            .output()
            .expect("run harar")
    }

    fn ok(&self, socket: &Path, args: &[&str]) -> serde_json::Value {
        let out = self.cli(socket, args);
        assert!(
            out.status.success(),
            "harar {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    }

    fn refused(&self, socket: &Path, args: &[&str], reason: &str) {
        let out = self.cli(socket, args);
        assert!(!out.status.success(), "{args:?} unexpectedly succeeded");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(reason),
            "{args:?}: expected {reason:?} in {stderr:?}"
        );
    }

    fn jwks(&self) -> Jwks {
        let (status, body) = raw_http(&self.public_addr, "GET", oidc::JWKS_PATH, None);
        assert_eq!(status, 200);
        serde_json::from_value(body).unwrap()
    }
}

fn spawn_broker(
    dir: &Path,
    socket: &Path,
    machine: &str,
    key_path: &Path,
    primary_url: &str,
    extra_args: &[&str],
) -> ChildGuard {
    let log_path = dir.join(format!("broker-{machine}.log"));
    let child = Command::new(env!("CARGO_BIN_EXE_harar"))
        .arg("broker")
        .args(["--socket", socket.to_str().unwrap()])
        .args(["--org", ORG, "--machine", machine])
        .args(["--key", key_path.to_str().unwrap()])
        .args(["--primary", primary_url])
        .args(extra_args)
        .stdout(Stdio::null())
        .stderr(fs::File::create(&log_path).unwrap())
        .spawn()
        .expect("spawn harar broker");
    let guard = ChildGuard { child };
    let deadline = Instant::now() + Duration::from_secs(20);
    while std::os::unix::net::UnixStream::connect(socket).is_err() {
        let log = fs::read_to_string(&log_path).unwrap_or_default();
        assert!(
            Instant::now() < deadline,
            "harar broker did not start: {log}"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    guard
}

fn raw_http(addr: &str, method: &str, path: &str, body: Option<&[u8]>) -> (u16, serde_json::Value) {
    let mut stream = TcpStream::connect(addr).unwrap();
    match body {
        Some(bytes) => {
            write!(
                stream,
                "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                bytes.len()
            )
            .unwrap();
            let _ = stream.write_all(bytes);
        }
        None => {
            write!(
                stream,
                "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
        }
    }
    let mut response = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => response.extend_from_slice(&chunk[..n]),
            // When the server rejects an oversized body (413) and closes the
            // socket without draining unread request bytes, TCP sends RST
            // after delivering the 413 response.
            Err(err)
                if err.kind() == std::io::ErrorKind::ConnectionReset && !response.is_empty() =>
            {
                break;
            }
            Err(err) => panic!("read HTTP response: {err}"),
        }
    }
    let response = String::from_utf8(response).unwrap();
    let (head, resp_body) = response.split_once("\r\n\r\n").unwrap();
    let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    (status, serde_json::from_str(resp_body).unwrap())
}

fn me() -> String {
    let out = Command::new("id").arg("-un").output().unwrap();
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Independent hash-chain verifier matching `server/src/audit.rs`.
fn verify_audit_chain(log: &str) -> Vec<serde_json::Value> {
    const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
    fn push_str(h: &mut Sha256, s: &str) {
        h.update((s.len() as u32).to_be_bytes());
        h.update(s.as_bytes());
    }
    fn push_opt_str(h: &mut Sha256, opt: Option<&str>) {
        match opt {
            None => h.update([0u8]),
            Some(s) => {
                h.update([1u8]);
                push_str(h, s);
            }
        }
    }

    let mut entries = Vec::new();
    let mut expected_prev = GENESIS.to_string();
    for (expected_seq, line) in (1u64..).zip(log.lines().filter(|l| !l.trim().is_empty())) {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(v["seq"].as_u64().unwrap(), expected_seq);
        assert_eq!(v["prev_hash"].as_str().unwrap(), expected_prev);

        let mut h = Sha256::new();
        h.update(b"harar.audit.v1\0");
        push_str(&mut h, v["prev_hash"].as_str().unwrap());
        h.update(v["seq"].as_u64().unwrap().to_be_bytes());
        h.update(v["at"].as_u64().unwrap().to_be_bytes());
        push_opt_str(&mut h, v["txn"].as_str());
        match v["uid"].as_u64() {
            None => h.update([0u8]),
            Some(uid) => {
                h.update([1u8]);
                h.update((uid as u32).to_be_bytes());
            }
        }
        match v["pid"].as_i64() {
            None => h.update([0u8]),
            Some(pid) => {
                h.update([1u8]);
                h.update((pid as i32).to_be_bytes());
            }
        }
        push_opt_str(&mut h, v["os_user"].as_str());
        push_opt_str(&mut h, v["actor"].as_str());
        push_str(&mut h, v["zone"].as_str().unwrap());
        push_opt_str(&mut h, v["via"].as_str());
        push_str(&mut h, v["op"].as_str().unwrap());
        push_opt_str(&mut h, v["subject"].as_str());
        push_opt_str(&mut h, v["by_role"].as_str());
        push_str(&mut h, v["result"].as_str().unwrap());
        let expected_hash: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(v["hash"].as_str().unwrap(), expected_hash);

        expected_prev = expected_hash;
        entries.push(v);
    }
    entries
}

#[test]
fn serve_refuses_unspecified_broker_listen_addresses() {
    let dir = tempfile::Builder::new().prefix("hbu").tempdir().unwrap();
    let master = dir.path().join("master.key");
    fs::write(
        &master,
        age::x25519::Identity::generate()
            .to_string()
            .expose_secret(),
    )
    .unwrap();
    fs::set_permissions(&master, fs::Permissions::from_mode(0o400)).unwrap();

    for bad in ["0.0.0.0:8442", "[::]:8442"] {
        let out = Command::new(env!("CARGO_BIN_EXE_harar"))
            .arg("serve")
            .args(["--socket", dir.path().join("s.sock").to_str().unwrap()])
            .args([
                "--org",
                ORG,
                "--machine",
                "mesh",
                "--owner",
                OWNER,
                "--owner-user",
                &me(),
            ])
            .args([
                "--state-path",
                dir.path().join("state/keys.age").to_str().unwrap(),
            ])
            .args([
                "--audit-log",
                dir.path().join("audit.log").to_str().unwrap(),
            ])
            .args([
                "--signing-key-file",
                dir.path().join("state/signing.key").to_str().unwrap(),
            ])
            .args(["--master-key-file", master.to_str().unwrap()])
            .args(["--broker-listen", bad])
            .output()
            .expect("run harar serve");
        assert!(!out.status.success(), "{bad} should be refused");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("refusing --broker-listen"),
            "{bad}: {stderr}"
        );
    }
}

#[test]
fn remote_broker_end_to_end_cli_peercred_mldsa_and_audit() {
    let primary = PrimaryHarness::start();
    let jwks = primary.jwks();

    // 1. Generate ML-DSA-65 machine broker keypair via CLI and verify 0400 perms.
    let key_path = primary.dir.path().join("imac.key");
    let keygen_out = primary.ok(
        &primary.socket,
        &["broker", "keygen", "--out", key_path.to_str().unwrap()],
    );
    assert_eq!(keygen_out["algorithm"], "ml-dsa-65");
    let pk = keygen_out["public_key"].as_str().unwrap().to_string();
    assert_eq!(pk.len(), 1952 * 2);
    assert_eq!(
        fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
        0o400
    );

    let pubkey_out = primary.ok(
        &primary.socket,
        &["broker", "pubkey", "--key", key_path.to_str().unwrap()],
    );
    assert_eq!(pubkey_out["public_key"], pk);
    assert_eq!(pubkey_out["fingerprint"], keygen_out["fingerprint"]);

    // 2. Enroll `imac` pinned to its ML-DSA-65 public key on the primary.
    let enrolled = primary.ok(
        &primary.socket,
        &["policy", "broker", "enroll", "imac", "--public-key", &pk],
    );
    assert_eq!(enrolled["broker"]["zone"], "com.addisresearch.zone.imac");
    assert_eq!(
        enrolled["broker"]["broker"],
        "com.addisresearch.broker.imac"
    );
    let listed = primary.ok(&primary.socket, &["policy", "broker", "list"]);
    assert_eq!(listed["brokers"].as_array().unwrap().len(), 1);

    // 3. Configure role and bind `com.addisresearch.agent.dalia` to `imac`'s zone only.
    primary.ok(
        &primary.socket,
        &[
            "policy",
            "role",
            "set",
            "com.addisresearch.role.git-forge",
            "--token",
            &format!("{GIT_AUD} git:read git:push"),
        ],
    );
    primary.ok(
        &primary.socket,
        &[
            "policy",
            "bind",
            "com.addisresearch.agent.dalia",
            "--role",
            "com.addisresearch.role.git-forge",
            "--zone",
            "com.addisresearch.zone.imac",
        ],
    );
    let tested = primary.ok(
        &primary.socket,
        &[
            "policy",
            "test",
            "--actor",
            "com.addisresearch.agent.dalia",
            "--zone",
            "com.addisresearch.zone.imac",
            "--token",
            &format!("{GIT_AUD} git:push"),
        ],
    );
    assert_eq!(
        tested["decision"],
        "allow by com.addisresearch.role.git-forge"
    );

    // 4. Start real `harar broker` mapping current OS user -> `com.addisresearch.agent.dalia`.
    let broker_sock = primary.dir.path().join("broker.sock");
    let primary_url = format!("http://{}", primary.broker_addr);
    let map_arg = format!("{}=com.addisresearch.agent.dalia", me());
    let _broker = spawn_broker(
        primary.dir.path(),
        &broker_sock,
        "imac",
        &key_path,
        &primary_url,
        &["--map", &map_arg],
    );
    assert_eq!(
        fs::metadata(&broker_sock).unwrap().permissions().mode() & 0o777,
        0o666
    );

    // 5. Standard `harar token --socket <broker.sock>` works transparently via LOCAL_PEERCRED/SO_PEERCRED!
    let token_out = primary.ok(
        &broker_sock,
        &["token", "--aud", GIT_AUD, "--scope", "git:push"],
    );
    let token_str = token_out["token"].as_str().unwrap();
    let claims: IdentityClaims =
        oidc::verify_identity(&jwks, token_str, ISSUER_URL, GIT_AUD, now()).unwrap();
    assert_eq!(claims.sub, "com.addisresearch.agent.dalia");
    assert_eq!(claims.extra["org"], ORG);
    assert_eq!(claims.extra["zone"], "com.addisresearch.zone.imac");
    assert_eq!(claims.extra["via"], "com.addisresearch.broker.imac");
    let issued_txn = claims.extra["txn"].as_str().unwrap().to_string();
    assert_eq!(issued_txn.len(), 26);
    assert!(claims.has_scope("git:push"));
    assert_eq!(claims.exp - claims.iat, oidc::DEFAULT_TTL_SECONDS);

    // `--raw` works identically for git credential helpers and `Authorization: Bearer $(harar token ...)`.
    let raw_out = primary.cli(
        &broker_sock,
        &["token", "--aud", GIT_AUD, "--scope", "git:read", "--raw"],
    );
    assert!(
        raw_out.status.success(),
        "{}",
        String::from_utf8_lossy(&raw_out.stderr)
    );
    let raw_token = String::from_utf8(raw_out.stdout).unwrap();
    let raw_claims =
        oidc::verify_identity(&jwks, raw_token.trim(), ISSUER_URL, GIT_AUD, now()).unwrap();
    assert_eq!(raw_claims.sub, "com.addisresearch.agent.dalia");
    assert!(raw_claims.has_scope("git:read"));

    // 6. Policy denials and vault-op refusals propagate cleanly.
    primary.refused(
        &broker_sock,
        &["token", "--aud", GIT_AUD, "--scope", "git:admin"],
        "no_binding",
    );
    primary.refused(&broker_sock, &["get", "prod/secret"], "broker_token_only");

    // 7. Unmapped OS user is refused locally by the broker (`unknown_caller`).
    let unmapped_sock = primary.dir.path().join("broker-unmapped.sock");
    let _broker_unmapped = spawn_broker(
        primary.dir.path(),
        &unmapped_sock,
        "imac",
        &key_path,
        &primary_url,
        &["--map", "someone-else-not-me=com.addisresearch.agent.dalia"],
    );
    primary.refused(
        &unmapped_sock,
        &["token", "--aud", GIT_AUD, "--scope", "git:push"],
        "unknown_caller",
    );

    // 8. HTTP-level hardening on `--broker-listen`.
    assert_eq!(
        raw_http(&primary.broker_addr, "GET", "/healthz", None).0,
        200
    );
    assert_eq!(
        raw_http(&primary.broker_addr, "GET", "/v1/broker/token", None).0,
        405
    );
    assert_eq!(
        raw_http(&primary.broker_addr, "POST", "/v1/unknown", Some(b"{}")).0,
        404
    );
    assert_eq!(
        raw_http(
            &primary.broker_addr,
            "POST",
            "/v1/broker/token",
            Some(b"not-json")
        )
        .0,
        400
    );
    let oversized = vec![b'a'; 33 * 1024];
    assert_eq!(
        raw_http(
            &primary.broker_addr,
            "POST",
            "/v1/broker/token",
            Some(&oversized)
        )
        .0,
        413
    );
    for raw_bad in [
        "POST /v1/broker/token HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        "POST /v1/broker/token HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
    ] {
        let mut s = TcpStream::connect(&primary.broker_addr).unwrap();
        s.write_all(raw_bad.as_bytes()).unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 400 "), "{resp:?}");
    }

    // 8b. `--public-key-file` (JSON from keygen) + `--map-file` (0666 refused, 0600 accepted).
    let simien_key = primary.dir.path().join("simien.key");
    let simien_keygen = primary.ok(
        &primary.socket,
        &["broker", "keygen", "--out", simien_key.to_str().unwrap()],
    );
    let simien_pk_file = primary.dir.path().join("simien.pub.json");
    fs::write(&simien_pk_file, serde_json::to_vec(&simien_keygen).unwrap()).unwrap();
    let enrolled_simien = primary.ok(
        &primary.socket,
        &[
            "policy",
            "broker",
            "enroll",
            "simien",
            "--public-key-file",
            simien_pk_file.to_str().unwrap(),
        ],
    );
    assert_eq!(
        enrolled_simien["broker"]["zone"],
        "com.addisresearch.zone.simien"
    );
    primary.ok(
        &primary.socket,
        &[
            "policy",
            "bind",
            "com.addisresearch.agent.dalia",
            "--role",
            "com.addisresearch.role.git-forge",
            "--zone",
            "com.addisresearch.zone.simien",
        ],
    );
    let map_file = primary.dir.path().join("map.json");
    fs::write(
        &map_file,
        serde_json::to_vec(&serde_json::json!({
            "users": { me(): "com.addisresearch.agent.dalia" }
        }))
        .unwrap(),
    )
    .unwrap();
    fs::set_permissions(&map_file, fs::Permissions::from_mode(0o666)).unwrap();
    let bad_map_out = Command::new(env!("CARGO_BIN_EXE_harar"))
        .arg("broker")
        .args([
            "--socket",
            primary.dir.path().join("simien-bad.sock").to_str().unwrap(),
        ])
        .args(["--org", ORG, "--machine", "simien"])
        .args(["--key", simien_key.to_str().unwrap()])
        .args(["--primary", &primary_url])
        .args(["--map-file", map_file.to_str().unwrap()])
        .output()
        .expect("run harar broker with 0666 map file");
    assert!(!bad_map_out.status.success());
    assert!(String::from_utf8_lossy(&bad_map_out.stderr).contains("refusing --map-file"));

    fs::set_permissions(&map_file, fs::Permissions::from_mode(0o600)).unwrap();
    let simien_sock = primary.dir.path().join("simien.sock");
    let _simien_broker = spawn_broker(
        primary.dir.path(),
        &simien_sock,
        "simien",
        &simien_key,
        &primary_url,
        &["--map-file", map_file.to_str().unwrap()],
    );
    let simien_tok = primary.ok(
        &simien_sock,
        &["token", "--aud", GIT_AUD, "--scope", "git:push"],
    );
    let simien_claims = oidc::verify_identity(
        &jwks,
        simien_tok["token"].as_str().unwrap(),
        ISSUER_URL,
        GIT_AUD,
        now(),
    )
    .unwrap();
    assert_eq!(simien_claims.extra["zone"], "com.addisresearch.zone.simien");
    assert_eq!(
        simien_claims.extra["via"],
        "com.addisresearch.broker.simien"
    );

    // 9. Revoking `imac` on the primary takes effect immediately.
    primary.ok(&primary.socket, &["policy", "broker", "revoke", "imac"]);
    primary.refused(
        &broker_sock,
        &["token", "--aud", GIT_AUD, "--scope", "git:push"],
        "broker_revoked",
    );

    // 10. Audit log hash chain verifies cleanly and records allow, policy deny, and revocation.
    let audit_text = fs::read_to_string(&primary.audit_log).unwrap();
    let entries = verify_audit_chain(&audit_text);
    assert!(entries.iter().any(|e| {
        e["op"] == "broker_token"
            && e["result"] == "ok"
            && e["zone"] == "com.addisresearch.zone.imac"
            && e["via"] == "com.addisresearch.broker.imac"
            && e["os_user"] == me()
            && e["txn"] == issued_txn
    }));
    assert!(
        entries
            .iter()
            .any(|e| e["op"] == "broker_token" && e["result"] == "no_binding")
    );
    assert!(
        entries
            .iter()
            .any(|e| e["op"] == "broker_token" && e["result"] == "broker_revoked")
    );
}
