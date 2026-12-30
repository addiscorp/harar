//! Native remote machine broker (`harar broker`) and shared broker helpers
//! (architecture, §1, §4, §5).
//!
//! A remote machine broker runs on a fleet host (e.g. `imac`, `simien`),
//! listens on a local Unix socket (`0666`) speaking Harar's standard
//! `PrimaryRequest`/`PrimaryResponse` protocol, attests callers via kernel
//! peer credentials (`LOCAL_PEERCRED` on macOS / `SO_PEERCRED` on Linux),
//! maps the caller's OS username to a Harar actor, signs the token ask with
//! the machine's post-quantum ML-DSA-65 key (FIPS 204), and forwards it to
//! `harar serve --broker-listen`.

use crate::common::{
    PeerCred, bind_unix_socket, now_epoch_seconds, peer_credentials, read_request_bytes,
};
use crate::mldsa;
use anyhow::{Context, Result, anyhow};
use clap::{Args, Subcommand};
use harar::model::{Kind, Name, Org};
use harar::primary::{
    BROKER_TOKEN_CONTEXT, BrokerTokenPayload, PrimaryRequest, PrimaryResponse,
    SignedBrokerTokenRequest,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;
use zeroize::Zeroizing;

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Nonce retention window in the primary's replay cache (strictly > 2 * 30s skew).
pub(crate) const REPLAY_TTL_SECONDS: u64 = 90;
/// Maximum entries kept in the primary's replay cache (bounded memory).
pub(crate) const MAX_REPLAY_ENTRIES: usize = 65_536;
/// Maximum number of scopes accepted in a broker token request.
pub(crate) const MAX_BROKER_SCOPES: usize = 32;
/// Maximum size of a signed broker request body (32 KiB; an ML-DSA-65 request is ~7.5 KiB).
pub(crate) const MAX_BROKER_BODY_BYTES: usize = 32 * 1024;
/// Maximum response bytes read from the primary broker listener.
const MAX_PRIMARY_REPLY_BYTES: usize = 64 * 1024;
/// Timeout for the HTTP round-trip from remote broker to primary.
const PRIMARY_HTTP_TIMEOUT: Duration = Duration::from_secs(10);
/// Local Unix socket limits for `harar broker`.
const BROKER_LOCAL_CONNECTIONS: usize = 64;
const BROKER_CONNECTIONS_PER_UID: usize = 8;
const BROKER_LOCAL_IO_TIMEOUT: Duration = Duration::from_secs(2);

/// Generates a 128-bit random lowercase hex nonce (32 chars) from the OS CSPRNG.
pub(crate) fn generate_nonce() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    mldsa::encode_hex(&bytes)
}

/// Validates a broker request nonce: 32..=64 ASCII hex chars (at least 128 bits).
pub(crate) fn valid_nonce(nonce: &str) -> bool {
    (32..=64).contains(&nonce.len()) && nonce.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Generates a 26-character lowercase Crockford Base32 ULID for `txn` tracing
/// (architecture, §5, §8): 48-bit Unix epoch milliseconds + 80 bits CSPRNG.
pub(crate) fn generate_txn() -> String {
    const CROCKFORD: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock is after 1970")
        .as_millis() as u64;
    let mut rand_bytes = [0u8; 10];
    OsRng.fill_bytes(&mut rand_bytes);

    let mut raw = [0u8; 16];
    raw[0] = ((millis >> 40) & 0xff) as u8;
    raw[1] = ((millis >> 32) & 0xff) as u8;
    raw[2] = ((millis >> 24) & 0xff) as u8;
    raw[3] = ((millis >> 16) & 0xff) as u8;
    raw[4] = ((millis >> 8) & 0xff) as u8;
    raw[5] = (millis & 0xff) as u8;
    raw[6..16].copy_from_slice(&rand_bytes);

    let value = u128::from_be_bytes(raw);
    let mut out = [0u8; 26];
    for (i, slot) in out.iter_mut().enumerate() {
        let shift = (25 - i) * 5;
        let idx = ((value >> shift) & 0x1f) as usize;
        *slot = CROCKFORD[idx];
    }
    String::from_utf8(out.to_vec()).expect("Crockford base32 is ASCII")
}

/// Validates a transaction ID: 10..=64 lowercase ASCII alphanumerics, `-`, or `_`.
pub(crate) fn valid_txn(txn: &str) -> bool {
    (10..=64).contains(&txn.len())
        && txn
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// Validates a remote OS username: 1..=64 printable ASCII chars, no whitespace or NUL.
pub(crate) fn valid_os_user(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= 64
        && user
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
}

/// Parses `--broker-listen <ip:port>` and refuses unspecified addresses (`0.0.0.0` / `::`).
pub(crate) fn parse_broker_listen(address: &str) -> Result<SocketAddr> {
    let addr: SocketAddr = address.parse().with_context(|| {
        format!(
            "--broker-listen {address:?}: expected an explicit <ip:port> (e.g. 100.94.165.20:8442)"
        )
    })?;
    if addr.ip().is_unspecified() {
        return Err(anyhow!(
            "refusing --broker-listen {address}: bind to an explicit address (e.g. tailnet IP or 127.0.0.1), never 0.0.0.0 or ::"
        ));
    }
    Ok(addr)
}

/// Bounded in-memory replay nonce cache for verified broker requests.
/// Always called AFTER ML-DSA-65 signature verification so unauthenticated
/// callers can never poison or fill it.
#[derive(Default)]
pub(crate) struct ReplayCache {
    seen: std::sync::Mutex<HashMap<(String, String), u64>>,
}

impl ReplayCache {
    pub(crate) fn check_and_record(
        &self,
        broker: &str,
        nonce: &str,
        now: u64,
    ) -> std::result::Result<(), &'static str> {
        let mut seen = self.seen.lock().unwrap_or_else(|p| p.into_inner());
        let key = (broker.to_string(), nonce.to_ascii_lowercase());
        if let Some(&recorded_at) = seen.get(&key)
            && now.saturating_sub(recorded_at) <= REPLAY_TTL_SECONDS
        {
            return Err("replay_detected");
        }
        if seen.len() >= MAX_REPLAY_ENTRIES {
            seen.retain(|_, &mut recorded_at| {
                now.saturating_sub(recorded_at) <= REPLAY_TTL_SECONDS
            });
            if seen.len() >= MAX_REPLAY_ENTRIES {
                return Err("replay_cache_full");
            }
        }
        seen.insert(key, now);
        Ok(())
    }
}

/// Loads a machine's ML-DSA-65 private seed from a private file (`0400` or
/// `0600`, owned by the current effective UID, never a symlink).
pub(crate) fn load_broker_secret_key(path: &Path) -> Result<Zeroizing<[u8; mldsa::SEED_BYTES]>> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("open ML-DSA-65 broker key {}", path.display()))?;
    let meta = file.metadata()?;
    // SAFETY: geteuid has no preconditions.
    if !meta.is_file()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.permissions().mode() & 0o077 != 0
    {
        return Err(anyhow!(
            "refusing broker key {} that is not a 0400/0600 regular file owned by this user",
            path.display()
        ));
    }
    let mut text = Zeroizing::new(String::new());
    file.read_to_string(&mut text)
        .with_context(|| format!("read ML-DSA-65 broker key {}", path.display()))?;
    mldsa::decode_stored(text.trim())
        .map_err(|err| anyhow!("decode ML-DSA-65 broker key {}: {err}", path.display()))
}

/// Writes a fresh ML-DSA-65 machine seed to `path` (mode `0400`, never
/// overwriting an existing file).
pub(crate) fn write_broker_secret_key(path: &Path, seed: &[u8; mldsa::SEED_BYTES]) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }
    let encoded = mldsa::encode_stored(seed);
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o400)
        .open(path)
        .with_context(|| format!("create ML-DSA-65 broker key {}", path.display()))?;
    file.write_all(encoded.as_bytes())
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.set_permissions(fs::Permissions::from_mode(0o400)))
        .and_then(|()| file.sync_all())
        .with_context(|| format!("write ML-DSA-65 broker key {}", path.display()))?;
    Ok(())
}

/// JSON allowlist file format for `--map-file`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct MapFile {
    #[serde(default)]
    pub users: BTreeMap<String, Name>,
    #[serde(default)]
    pub agent_prefix: Option<String>,
}

/// Maps local kernel-attested OS usernames to Harar actors in one org.
/// Fail-closed: any OS user not matched by `users` or `agent_prefix` is refused.
#[derive(Clone, Debug)]
pub(crate) struct UserMap {
    org: Org,
    users: BTreeMap<String, Name>,
    agent_prefix: Option<String>,
}

impl UserMap {
    pub(crate) fn new(
        org: Org,
        users: BTreeMap<String, Name>,
        agent_prefix: Option<String>,
    ) -> Result<Self> {
        for (os_user, actor) in &users {
            if !valid_os_user(os_user) {
                return Err(anyhow!(
                    "invalid OS username in broker mapping: {os_user:?}"
                ));
            }
            if actor.org() != &org || !actor.kind().is_actor() || actor.kind() == Kind::User {
                return Err(anyhow!(
                    "mapped actor {actor} for OS user {os_user:?} must be a non-user actor of {org}"
                ));
            }
        }
        if let Some(prefix) = &agent_prefix
            && (prefix.is_empty() || !valid_os_user(prefix))
        {
            return Err(anyhow!("invalid --agent-prefix {prefix:?}"));
        }
        Ok(Self {
            org,
            users,
            agent_prefix,
        })
    }

    pub(crate) fn resolve(&self, os_user: &str) -> Option<Name> {
        if !valid_os_user(os_user) {
            return None;
        }
        if let Some(actor) = self.users.get(os_user) {
            return Some(actor.clone());
        }
        if let Some(prefix) = &self.agent_prefix
            && let Some(handle) = os_user.strip_prefix(prefix.as_str())
        {
            return Name::new(&self.org, Kind::Agent, handle).ok();
        }
        None
    }
}

/// Parses a `USER=ACTOR` flag value.
pub(crate) fn parse_user_map_entry(spec: &str) -> Result<(String, Name)> {
    let (user, actor) = spec
        .split_once('=')
        .ok_or_else(|| anyhow!("expected USER=ACTOR, got {spec:?}"))?;
    if !valid_os_user(user) {
        return Err(anyhow!("invalid OS username {user:?} in {spec:?}"));
    }
    let actor: Name = actor
        .parse()
        .map_err(|err| anyhow!("invalid actor {actor:?} in {spec:?}: {err}"))?;
    Ok((user.to_string(), actor))
}

/// Run a remote machine broker daemon, or manage its ML-DSA-65 machine key.
#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct BrokerCmd {
    #[command(subcommand)]
    pub command: Option<BrokerSubcommand>,

    /// Local Unix socket callers on this host talk to (mode 0666).
    #[arg(long, default_value = "/var/run/harar.sock")]
    pub socket: PathBuf,

    /// The Harar org this machine belongs to (e.g. com.addisresearch).
    /// May be omitted if `--map` / `--map-file` actors unambiguously name one org.
    #[arg(long)]
    pub org: Option<String>,

    /// This machine's short name (e.g. imac): zone is <org>.zone.<machine>,
    /// broker identity is <org>.broker.<machine>.
    #[arg(long)]
    pub machine: Option<String>,

    /// Path to this machine's ML-DSA-65 private key file (0400/0600, owned by this user).
    #[arg(long)]
    pub key: Option<PathBuf>,

    /// Primary broker listener URL (e.g. http://100.94.165.20:8442).
    #[arg(long)]
    pub primary: Option<String>,

    /// Map a local OS username to a Harar actor: USER=ACTOR (may repeat).
    #[arg(long = "map", value_name = "USER=ACTOR")]
    pub maps: Vec<String>,

    /// Optional JSON file mapping OS users to Harar actors:
    /// {"users":{"sami":"com.addisresearch.human.sami"},"agent_prefix":"agent-"}.
    #[arg(long)]
    pub map_file: Option<PathBuf>,

    /// Optional OS username prefix mapped to <org>.agent.<handle> (e.g. `agent-`).
    #[arg(long)]
    pub agent_prefix: Option<String>,
}

#[derive(Debug, Subcommand)]
pub enum BrokerSubcommand {
    /// Generate a new post-quantum ML-DSA-65 machine broker keypair (0400) and
    /// print its public key and enrollment fingerprint (never the private seed).
    Keygen {
        /// Where to write the 0400 ML-DSA-65 private key file (refuses to overwrite).
        #[arg(long)]
        out: PathBuf,
    },
    /// Print the ML-DSA-65 public key and fingerprint of an existing machine broker key.
    Pubkey {
        /// Path to the 0400/0600 ML-DSA-65 machine broker key file.
        #[arg(long)]
        key: PathBuf,
    },
}

struct BrokerDaemon {
    zone: Name,
    broker: Name,
    seed: Zeroizing<[u8; mldsa::SEED_BYTES]>,
    primary_url: String,
    user_map: UserMap,
    http: ureq::Agent,
}

#[derive(Default)]
struct PerUid(std::sync::Mutex<HashMap<u32, usize>>);

struct UidSlot<'a> {
    per_uid: &'a PerUid,
    uid: u32,
}

impl PerUid {
    fn take(&self, uid: u32) -> Option<UidSlot<'_>> {
        let mut open = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let count = open.entry(uid).or_insert(0);
        if *count >= BROKER_CONNECTIONS_PER_UID {
            return None;
        }
        *count += 1;
        Some(UidSlot { per_uid: self, uid })
    }
}

impl Drop for UidSlot<'_> {
    fn drop(&mut self) {
        let mut open = self.per_uid.0.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(count) = open.get_mut(&self.uid) {
            *count -= 1;
            if *count == 0 {
                open.remove(&self.uid);
            }
        }
    }
}

pub async fn run(cmd: BrokerCmd) -> Result<()> {
    match cmd.command {
        Some(BrokerSubcommand::Keygen { out }) => keygen(&out),
        Some(BrokerSubcommand::Pubkey { key }) => pubkey(&key),
        None => serve(cmd).await,
    }
}

fn keygen(out: &Path) -> Result<()> {
    crate::agent::disable_core_dumps()?;
    let seed = mldsa::generate_seed();
    write_broker_secret_key(out, &seed)?;
    let public_key = mldsa::public_key_hex(&seed);
    let fingerprint = mldsa::public_key_fingerprint(&public_key)
        .map_err(|err| anyhow!("compute fingerprint: {err}"))?;
    println!(
        "{}",
        serde_json::to_string(&serde_json::json!({
            "ok": true,
            "algorithm": mldsa::ALGORITHM,
            "public_key": public_key,
            "fingerprint": fingerprint,
            "path": out,
        }))?
    );
    Ok(())
}

fn pubkey(key: &Path) -> Result<()> {
    crate::agent::disable_core_dumps()?;
    let seed = load_broker_secret_key(key)?;
    let public_key = mldsa::public_key_hex(&seed);
    let fingerprint = mldsa::public_key_fingerprint(&public_key)
        .map_err(|err| anyhow!("compute fingerprint: {err}"))?;
    println!(
        "{}",
        serde_json::to_string(&serde_json::json!({
            "ok": true,
            "algorithm": mldsa::ALGORITHM,
            "public_key": public_key,
            "fingerprint": fingerprint,
        }))?
    );
    Ok(())
}

fn validate_primary_url(url: &str) -> Result<String> {
    let trimmed = url.trim().trim_end_matches('/');
    let rest = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .ok_or_else(|| anyhow!("--primary {url:?}: expected an http:// or https:// URL"))?;
    if rest.is_empty() || rest.contains(char::is_whitespace) {
        return Err(anyhow!("--primary {url:?}: invalid URL"));
    }
    Ok(trimmed.to_string())
}

fn build_http_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .tls_config(harar::edge::tls_config().build())
        .max_redirects(0)
        .proxy(None)
        .timeout_global(Some(PRIMARY_HTTP_TIMEOUT))
        .http_status_as_error(false)
        .build()
        .into()
}

async fn serve(cmd: BrokerCmd) -> Result<()> {
    crate::agent::disable_core_dumps()?;
    let machine = cmd
        .machine
        .as_deref()
        .ok_or_else(|| anyhow!("harar broker requires --machine <name>"))?;
    let key_path = cmd
        .key
        .as_deref()
        .ok_or_else(|| anyhow!("harar broker requires --key <mldsa-sk>"))?;
    let primary_raw = cmd
        .primary
        .as_deref()
        .ok_or_else(|| anyhow!("harar broker requires --primary <url>"))?;
    let primary_url = validate_primary_url(primary_raw)?;

    let mut users = BTreeMap::new();
    let mut agent_prefix = None;
    if let Some(map_file) = &cmd.map_file {
        let parsed = load_map_file(map_file)?;
        users.extend(parsed.users);
        agent_prefix = parsed.agent_prefix;
    }
    for spec in &cmd.maps {
        let (user, actor) = parse_user_map_entry(spec)?;
        users.insert(user, actor);
    }
    if cmd.agent_prefix.is_some() {
        agent_prefix = cmd.agent_prefix.clone();
    }

    let org: Org = match &cmd.org {
        Some(text) => text.parse().map_err(|err| anyhow!("--org {text}: {err}"))?,
        None => {
            let mut inferred = users.values().map(|a| a.org().clone());
            let first = inferred.next().ok_or_else(|| {
                anyhow!("harar broker requires --org <org> (e.g. com.addisresearch) or at least one --map entry")
            })?;
            if inferred.any(|other| other != first) {
                return Err(anyhow!(
                    "mapped actors span multiple orgs; pass --org explicitly"
                ));
            }
            first
        }
    };

    let zone = Name::new(&org, Kind::Zone, machine)
        .map_err(|err| anyhow!("--machine {machine}: {err}"))?;
    let broker = Name::new(&org, Kind::Broker, machine)?;
    let user_map = UserMap::new(org.clone(), users, agent_prefix)?;
    let seed = load_broker_secret_key(key_path)?;
    let public_key = mldsa::public_key_hex(&seed);
    let fingerprint = mldsa::public_key_fingerprint(&public_key)
        .map_err(|err| anyhow!("compute fingerprint: {err}"))?;

    let listener = bind_unix_socket(&cmd.socket)?;
    let daemon = Arc::new(BrokerDaemon {
        zone: zone.clone(),
        broker: broker.clone(),
        seed,
        primary_url: primary_url.clone(),
        user_map,
        http: build_http_agent(),
    });
    eprintln!(
        "harar broker {broker} for {zone} (ml-dsa-65 {fingerprint}) on {} -> {primary_url}",
        cmd.socket.display()
    );

    let slots = Arc::new(tokio::sync::Semaphore::new(BROKER_LOCAL_CONNECTIONS));
    let per_uid = Arc::new(PerUid::default());
    loop {
        let slot = Arc::clone(&slots)
            .acquire_owned()
            .await
            .expect("semaphore is never closed");
        let (stream, _) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(err) => {
                eprintln!("harar broker: accept failed: {err}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let daemon = Arc::clone(&daemon);
        let per_uid = Arc::clone(&per_uid);
        tokio::spawn(async move {
            let _slot = slot;
            if let Err(err) = handle_connection(stream, &daemon, &per_uid).await {
                eprintln!("harar broker connection error: {err:#}");
            }
        });
    }
}

async fn handle_connection(
    mut stream: UnixStream,
    daemon: &Arc<BrokerDaemon>,
    per_uid: &PerUid,
) -> Result<()> {
    let peer = peer_credentials(&stream).context("read caller credentials")?;
    let Some(_uid_slot) = per_uid.take(peer.uid) else {
        let reply = serde_json::to_vec(&PrimaryResponse::error("too_many_connections"))?;
        let _ = tokio::time::timeout(BROKER_LOCAL_IO_TIMEOUT, stream.write_all(&reply)).await;
        return Ok(());
    };
    let bytes = tokio::time::timeout(BROKER_LOCAL_IO_TIMEOUT, read_request_bytes(&mut stream))
        .await
        .map_err(|_| anyhow!("caller sent nothing in time"))??;
    let response = match serde_json::from_slice::<PrimaryRequest>(&bytes) {
        Ok(request) => handle_request(daemon, &peer, request).await,
        Err(_) => PrimaryResponse::error("bad_request"),
    };
    let reply = serde_json::to_vec(&response)?;
    tokio::time::timeout(BROKER_LOCAL_IO_TIMEOUT, stream.write_all(&reply))
        .await
        .map_err(|_| anyhow!("caller read nothing in time"))?
        .context("write broker response")
}

async fn handle_request(
    daemon: &Arc<BrokerDaemon>,
    peer: &PeerCred,
    request: PrimaryRequest,
) -> PrimaryResponse {
    match request {
        PrimaryRequest::Health => PrimaryResponse {
            version: Some(VERSION.into()),
            ..PrimaryResponse::ok()
        },
        PrimaryRequest::Token(ask) => {
            if ask.act.is_some() {
                return PrimaryResponse::error("act_not_supported");
            }
            let Some(os_user) = peer.username.as_deref() else {
                return PrimaryResponse::error("unknown_caller");
            };
            let Some(actor) = daemon.user_map.resolve(os_user) else {
                return PrimaryResponse::error("unknown_caller");
            };
            let payload = BrokerTokenPayload {
                zone: daemon.zone.clone(),
                broker: daemon.broker.clone(),
                os_user: os_user.to_string(),
                actor,
                ask,
                ts: now_epoch_seconds(),
                nonce: generate_nonce(),
                txn: Some(generate_txn()),
            };
            let canonical = payload.canonical_bytes();
            let signature =
                match mldsa::sign_deterministic(&daemon.seed, &canonical, BROKER_TOKEN_CONTEXT) {
                    Ok(sig) => sig,
                    Err(err) => return PrimaryResponse::error(err),
                };
            let signed = SignedBrokerTokenRequest {
                payload,
                algorithm: mldsa::ALGORITHM.into(),
                signature,
            };
            let daemon = Arc::clone(daemon);
            match tokio::task::spawn_blocking(move || forward_to_primary(&daemon, &signed)).await {
                Ok(Ok(reply)) => reply,
                Ok(Err(err)) => {
                    eprintln!("harar broker: primary request failed: {err:#}");
                    PrimaryResponse::error("primary_unreachable")
                }
                Err(err) => {
                    eprintln!("harar broker: worker task failed: {err:#}");
                    PrimaryResponse::error("broker_error")
                }
            }
        }
        _ => PrimaryResponse::error("broker_token_only"),
    }
}

fn forward_to_primary(
    daemon: &BrokerDaemon,
    signed: &SignedBrokerTokenRequest,
) -> Result<PrimaryResponse> {
    let url = format!("{}/v1/broker/token", daemon.primary_url);
    let body = serde_json::to_vec(signed).context("encode broker request")?;
    let mut response = daemon
        .http
        .post(&url)
        .header("content-type", "application/json")
        .send(&body)
        .with_context(|| format!("POST {url}"))?;
    let status = response.status().as_u16();
    let mut reply_bytes = Vec::new();
    response
        .body_mut()
        .as_reader()
        .take((MAX_PRIMARY_REPLY_BYTES + 1) as u64)
        .read_to_end(&mut reply_bytes)
        .context("read primary response")?;
    if reply_bytes.len() > MAX_PRIMARY_REPLY_BYTES {
        return Err(anyhow!(
            "primary response exceeded {MAX_PRIMARY_REPLY_BYTES} bytes"
        ));
    }
    let parsed: PrimaryResponse = serde_json::from_slice(&reply_bytes).with_context(|| {
        format!(
            "decode primary response (HTTP {status}): {}",
            String::from_utf8_lossy(&reply_bytes)
        )
    })?;
    if status != 200 && parsed.ok {
        return Err(anyhow!(
            "primary returned HTTP {status} with ok=true; refusing inconsistent response"
        ));
    }
    Ok(parsed)
}

/// Loads `--map-file` safely: refuses symlinks (`O_NOFOLLOW`), non-regular
/// files, files owned by neither root nor the current euid, and any
/// group- or world-writable file (`mode & 0o022 != 0`).
pub(crate) fn load_map_file(path: &Path) -> Result<MapFile> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("open --map-file {}", path.display()))?;
    let meta = file.metadata()?;
    // SAFETY: geteuid has no preconditions.
    let euid = unsafe { libc::geteuid() };
    if !meta.is_file()
        || (meta.uid() != euid && meta.uid() != 0)
        || meta.permissions().mode() & 0o022 != 0
    {
        return Err(anyhow!(
            "refusing --map-file {} that is not a non-group/world-writable regular file owned by this user or root",
            path.display()
        ));
    }
    let mut raw = String::new();
    file.read_to_string(&mut raw)
        .with_context(|| format!("read --map-file {}", path.display()))?;
    serde_json::from_str(&raw).with_context(|| format!("parse --map-file {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::Cli;
    use clap::Parser;

    #[test]
    fn broker_listen_rejects_unspecified_addresses() {
        for bad in ["0.0.0.0:8442", "[::]:8442", "localhost:8442", "not-an-addr"] {
            assert!(
                parse_broker_listen(bad).is_err(),
                "expected refusal for {bad}"
            );
        }
        for good in ["127.0.0.1:8442", "100.94.165.20:8442", "[::1]:8442"] {
            assert!(
                parse_broker_listen(good).is_ok(),
                "expected accept for {good}"
            );
        }
    }

    #[test]
    fn nonce_and_txn_generators_satisfy_validators() {
        let n1 = generate_nonce();
        let n2 = generate_nonce();
        assert_ne!(n1, n2);
        assert_eq!(n1.len(), 32);
        assert!(valid_nonce(&n1));
        assert!(!valid_nonce("short"));
        assert!(!valid_nonce(&"g".repeat(32)));

        let t1 = generate_txn();
        let t2 = generate_txn();
        assert_ne!(t1, t2);
        assert_eq!(t1.len(), 26);
        assert!(valid_txn(&t1));
        assert!(!valid_txn("short"));
        assert!(!valid_txn("bad txn with space"));
    }

    #[test]
    fn replay_cache_rejects_reuse_and_expires_old_entries() {
        let cache = ReplayCache::default();
        let nonce = generate_nonce();
        assert!(
            cache
                .check_and_record("com.addisresearch.broker.imac", &nonce, 1000)
                .is_ok()
        );
        assert_eq!(
            cache.check_and_record(
                "com.addisresearch.broker.imac",
                &nonce,
                1000 + REPLAY_TTL_SECONDS
            ),
            Err("replay_detected")
        );
        // Case-insensitive hex matching: uppercase variant is the same nonce.
        assert_eq!(
            cache.check_and_record(
                "com.addisresearch.broker.imac",
                &nonce.to_ascii_uppercase(),
                1000 + 10
            ),
            Err("replay_detected")
        );
        // Distinct broker namespace does not collide.
        assert!(
            cache
                .check_and_record("com.addisresearch.broker.simien", &nonce, 1000 + 10)
                .is_ok()
        );
        // After retention window passes, the nonce expires.
        assert!(
            cache
                .check_and_record(
                    "com.addisresearch.broker.imac",
                    &nonce,
                    1000 + REPLAY_TTL_SECONDS + 1
                )
                .is_ok()
        );
    }

    #[test]
    fn user_map_resolves_explicit_and_prefix_and_fails_closed() {
        let org: Org = "com.addisresearch".parse().unwrap();
        let mut explicit = BTreeMap::new();
        explicit.insert(
            "sami".into(),
            "com.addisresearch.human.sami".parse().unwrap(),
        );
        let map = UserMap::new(org, explicit, Some("agent-".into())).unwrap();

        assert_eq!(
            map.resolve("sami").unwrap().to_string(),
            "com.addisresearch.human.sami"
        );
        assert_eq!(
            map.resolve("agent-dalia").unwrap().to_string(),
            "com.addisresearch.agent.dalia"
        );
        assert_eq!(
            map.resolve("agent-khalid").unwrap().to_string(),
            "com.addisresearch.agent.khalid"
        );
        assert!(map.resolve("root").is_none());
        assert!(map.resolve("mallory").is_none());
        assert!(map.resolve("agent-").is_none());
        assert!(map.resolve("agent-UPPER").is_none());
        assert!(map.resolve("agent-bad.dot").is_none());
    }

    #[test]
    fn broker_secret_key_round_trips_and_enforces_0400_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("broker.key");
        let seed = mldsa::generate_seed();
        write_broker_secret_key(&path, &seed).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o400
        );
        // Never overwrites an existing key file.
        assert!(write_broker_secret_key(&path, &seed).is_err());

        let loaded = load_broker_secret_key(&path).unwrap();
        assert_eq!(*loaded, *seed);

        // Group/world-readable key files are refused.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_broker_secret_key(&path).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(load_broker_secret_key(&path).is_ok());
    }

    #[test]
    fn broker_cli_parses_daemon_and_subcommands() {
        assert!(
            Cli::try_parse_from([
                "harar",
                "broker",
                "--socket",
                "/var/run/harar.sock",
                "--org",
                "com.addisresearch",
                "--machine",
                "imac",
                "--key",
                "/etc/harar/broker.key",
                "--primary",
                "http://100.94.165.20:8442",
                "--map",
                "sami=com.addisresearch.human.sami",
                "--agent-prefix",
                "agent-",
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "harar",
                "broker",
                "keygen",
                "--out",
                "/etc/harar/broker.key"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "harar",
                "broker",
                "pubkey",
                "--key",
                "/etc/harar/broker.key"
            ])
            .is_ok()
        );
    }
}
