//! The per-user agent: one per signed-in user, holding that user's vault.
//!
//! It speaks the daemon's socket protocol for `get`, `put`, `list` and
//! `delete`, so `harar::VaultClient` works against it unchanged, and
//! adds `status`, `unlock` and `lock`.
//!
//! - Only the user who started the agent may talk to it (kernel-reported uid).
//! - It starts locked. The first request opens the master key, which on a
//!   Secure Enclave key needs the person at the Mac; that approval also covers
//!   the terminal session that asked.
//! - Any other terminal session needs its own approval, which asks again.
//! - After `idle_lock` without use it forgets the key and every approval, and
//!   on macOS it does the same within 15 seconds of the screen locking.

use crate::common::{PeerCred, load_keys, peer_credentials, read_request_bytes, write_encrypted_keys};
use crate::mldsa;
use anyhow::{Context, Result, anyhow};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use harar::primary::{PrimaryResponse as VaultResponse, SignatureReply, SigningKeyInfo};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::net::{UnixListener, UnixStream};
use zeroize::Zeroize;

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "lowercase")]
pub(crate) enum AgentRequest {
    Get { key: String },
    Put { key: String, value: String },
    List,
    Delete { key: String },
    Status,
    Unlock,
    Lock,
    /// Where `key` may go (`harar hosts allow`), as the primary answers it.
    Hosts { key: String },
    /// The value of `key`, for a request to `host` only.
    Send { key: String, host: String },
    #[serde(rename = "allow_host")]
    AllowHost { key: String, host: String },
    #[serde(rename = "revoke_host")]
    RevokeHost { key: String, host: String },
    #[serde(rename = "sign_keygen")]
    SignKeygen { name: String },
    #[serde(rename = "sign_pubkey")]
    SignPubkey { name: String },
    #[serde(rename = "sign_list")]
    SignList,
    Sign {
        name: String,
        message_b64: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        context_b64: String,
    },
}

/// The vault keeps for itself, out of reach of get, put, delete, list, hosts
/// and send: each secret's hosts (`harar:hosts`) and ML-DSA-65 signing key
/// seeds (`harar:mldsa65:<name>`).
const RESERVED_PREFIX: &str = "harar:";
const HOSTS_KEY: &str = "harar:hosts";

fn reserved(key: &str) -> bool {
    key.starts_with(RESERVED_PREFIX)
}

/// Each secret, and the host patterns it may go to. A list that doesn't read
/// is an error, never an empty list a change would write over.
fn hosts_of(keys: &HashMap<String, String>) -> Result<std::collections::BTreeMap<String, Vec<String>>, &'static str> {
    match keys.get(HOSTS_KEY) {
        None => Ok(Default::default()),
        Some(text) => serde_json::from_str(text).map_err(|_| "hosts_unreadable"),
    }
}

/// `next` without `key`'s hosts: a secret removed or replaced goes nowhere
/// until the owner says again, so a new value never inherits an old one's hosts.
fn forget_hosts(next: &mut HashMap<String, String>, key: &str) -> Result<(), &'static str> {
    let mut all = hosts_of(next)?;
    if all.remove(key).is_some() {
        next.insert(HOSTS_KEY.into(), serde_json::to_string(&all).expect("hosts serialize"));
    }
    Ok(())
}

#[derive(Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct AgentStatus {
    pub unlocked: bool,
    pub approved_sessions: usize,
    /// "secure-enclave" when approvals ask the person; "none" when the master
    /// key is a plain file and nothing can ask.
    pub approvals: String,
}

/// Opens the master key. On a Secure Enclave key this asks the person.
pub(crate) type Unlock = Box<dyn Fn() -> Result<age::x25519::Identity> + Send>;
/// Asks the person to approve a terminal session. Ok(()) means approved.
pub(crate) type Approve = Box<dyn Fn() -> Result<()> + Send>;

struct Unlocked {
    identity: age::x25519::Identity,
    keys: HashMap<String, String>,
}

impl Drop for Unlocked {
    fn drop(&mut self) {
        for value in self.keys.values_mut() {
            value.zeroize();
        }
    }
}

pub(crate) struct VaultConfig {
    pub state_path: PathBuf,
    pub owner_uid: u32,
    /// Forget the key after this long without any request.
    pub idle_lock: Duration,
    /// Ask a terminal again after this long without a request from it.
    pub session_idle: Duration,
    /// What `status` reports approvals as ("secure-enclave" or "none").
    pub approvals: &'static str,
}

pub(crate) struct Vault {
    state_path: PathBuf,
    owner_uid: u32,
    idle_lock: Duration,
    session_idle: Duration,
    unlock: Unlock,
    approve: Approve,
    approvals: &'static str,
    unlocked: Option<Unlocked>,
    sessions: HashMap<i32, Instant>,
    last_use: Instant,
}

impl Vault {
    pub(crate) fn new(config: VaultConfig, unlock: Unlock, approve: Approve, now: Instant) -> Self {
        Self {
            state_path: config.state_path,
            owner_uid: config.owner_uid,
            idle_lock: config.idle_lock,
            session_idle: config.session_idle,
            unlock,
            approve,
            approvals: config.approvals,
            unlocked: None,
            sessions: HashMap::new(),
            last_use: now,
        }
    }

    /// Forgets the key once the agent has been idle for `idle_lock`, and
    /// approvals of sessions idle for `session_idle`.
    pub(crate) fn expire(&mut self, now: Instant) {
        if self.unlocked.is_some() && now.duration_since(self.last_use) >= self.idle_lock {
            self.lock();
        }
        let session_idle = self.session_idle;
        self.sessions
            .retain(|_, last| now.duration_since(*last) < session_idle);
    }

    pub(crate) fn lock(&mut self) {
        self.unlocked = None;
        self.sessions.clear();
    }

    pub(crate) fn status(&self) -> AgentStatus {
        AgentStatus {
            unlocked: self.unlocked.is_some(),
            approved_sessions: self.sessions.len(),
            approvals: self.approvals.to_string(),
        }
    }

    /// Unlocks if needed and makes sure `session` is approved.
    fn admit(&mut self, session: i32, now: Instant) -> Result<()> {
        if self.unlocked.is_none() {
            let identity = (self.unlock)()?;
            let keys = load_keys(&self.state_path, &identity)?;
            self.unlocked = Some(Unlocked { identity, keys });
            self.sessions.clear();
        } else if !self.sessions.contains_key(&session) {
            (self.approve)()?;
        }
        self.sessions.insert(session, now);
        self.last_use = now;
        Ok(())
    }

    /// The vault's entries, for a caller who is the owner and whose terminal
    /// is approved (asking if needed). Used by the SSH agent.
    pub(crate) fn entries_for(
        &mut self,
        peer: &PeerCred,
        session: i32,
        now: Instant,
    ) -> Result<&HashMap<String, String>> {
        if peer.uid != self.owner_uid {
            return Err(anyhow!("not_owner"));
        }
        self.expire(now);
        self.admit(session, now)?;
        Ok(&self.unlocked.as_ref().expect("admit unlocked the vault").keys)
    }

    pub(crate) fn handle(
        &mut self,
        peer: &PeerCred,
        session: i32,
        request: AgentRequest,
        now: Instant,
    ) -> AgentReply {
        if peer.uid != self.owner_uid {
            return AgentReply::Vault(Box::new(VaultResponse::error("not_owner")));
        }
        self.expire(now);
        match request {
            AgentRequest::Status => return AgentReply::Status(self.status()),
            AgentRequest::Lock => {
                self.lock();
                return AgentReply::Vault(Box::new(VaultResponse::ok()));
            }
            _ => {}
        }
        if let Err(err) = self.admit(session, now) {
            return AgentReply::Vault(Box::new(VaultResponse::error(format!("not_approved: {err:#}"))));
        }
        let unlocked = self.unlocked.as_mut().expect("admit unlocked the vault");
        let response = match request {
            AgentRequest::Unlock => VaultResponse::ok(),
            AgentRequest::Get { key }
            | AgentRequest::Put { key, .. }
            | AgentRequest::Delete { key }
            | AgentRequest::Hosts { key }
            | AgentRequest::Send { key, .. }
            | AgentRequest::AllowHost { key, .. }
            | AgentRequest::RevokeHost { key, .. }
                if reserved(&key) =>
            {
                VaultResponse::error("reserved_key")
            }
            AgentRequest::Get { key } => match unlocked.keys.get(&key) {
                Some(value) => VaultResponse { value: Some(value.clone()), ..VaultResponse::ok() },
                None => VaultResponse::error("not_found"),
            },
            AgentRequest::Hosts { key } => match hosts_of(&unlocked.keys) {
                Ok(mut all) => VaultResponse { hosts: Some(all.remove(&key).unwrap_or_default()), ..VaultResponse::ok() },
                Err(reason) => VaultResponse::error(reason),
            },
            AgentRequest::Send { key, host } => {
                let allowed = harar::model::valid_host(&host)
                    && hosts_of(&unlocked.keys).is_ok_and(|all| all.get(&key).is_some_and(|hosts| hosts.iter().any(|pattern| harar::model::host_matches(pattern, &host))));
                match unlocked.keys.get(&key) {
                    _ if !allowed => VaultResponse::error("not_allowed"),
                    Some(value) => VaultResponse { value: Some(value.clone()), ..VaultResponse::ok() },
                    None => VaultResponse::error("not_found"),
                }
            }
            AgentRequest::AllowHost { key, host } => {
                if !harar::model::valid_secret_path(&key) || !harar::model::valid_host_pattern(&host) {
                    return AgentReply::Vault(Box::new(VaultResponse::error("bad_host")));
                }
                let mut all = match hosts_of(&unlocked.keys) {
                    Ok(all) => all,
                    Err(reason) => return AgentReply::Vault(Box::new(VaultResponse::error(reason))),
                };
                let hosts = all.entry(key).or_default();
                if !hosts.contains(&host) {
                    hosts.push(host);
                    hosts.sort();
                }
                let mut next = unlocked.keys.clone();
                next.insert(HOSTS_KEY.into(), serde_json::to_string(&all).expect("hosts serialize"));
                self.persist(next)
            }
            AgentRequest::RevokeHost { key, host } => {
                let mut all = match hosts_of(&unlocked.keys) {
                    Ok(all) => all,
                    Err(reason) => return AgentReply::Vault(Box::new(VaultResponse::error(reason))),
                };
                let Some(hosts) = all.get_mut(&key).filter(|hosts| hosts.contains(&host)) else {
                    return AgentReply::Vault(Box::new(VaultResponse::error("not_found")));
                };
                hosts.retain(|other| other != &host);
                if hosts.is_empty() {
                    all.remove(&key);
                }
                let mut next = unlocked.keys.clone();
                next.insert(HOSTS_KEY.into(), serde_json::to_string(&all).expect("hosts serialize"));
                self.persist(next)
            }
            AgentRequest::List => {
                let mut keys: Vec<String> = unlocked.keys.keys().filter(|key| !reserved(key)).cloned().collect();
                keys.sort();
                VaultResponse { keys: Some(keys), ..VaultResponse::ok() }
            }
            AgentRequest::Put { key, value } => {
                let mut next = unlocked.keys.clone();
                // A new value starts with nowhere to go; the same one keeps its hosts.
                if next.get(&key) != Some(&value)
                    && let Err(reason) = forget_hosts(&mut next, &key)
                {
                    return AgentReply::Vault(Box::new(VaultResponse::error(reason)));
                }
                next.insert(key, value);
                self.persist(next)
            }
            AgentRequest::Delete { key } => {
                let mut next = unlocked.keys.clone();
                if next.remove(&key).is_none() {
                    return AgentReply::Vault(Box::new(VaultResponse::error("not_found")));
                }
                if let Err(reason) = forget_hosts(&mut next, &key) {
                    return AgentReply::Vault(Box::new(VaultResponse::error(reason)));
                }
                self.persist(next)
            }
            AgentRequest::SignKeygen { name } => {
                if !mldsa::valid_name(&name) {
                    return AgentReply::Vault(Box::new(VaultResponse::error("invalid_key_name")));
                }
                let vault_key = mldsa::vault_key(&name);
                if unlocked.keys.contains_key(&vault_key) {
                    return AgentReply::Vault(Box::new(VaultResponse::error("already_exists")));
                }
                let seed = mldsa::generate_seed();
                let ml_dsa_65 = mldsa::public_key_hex(&seed);
                let stored = mldsa::encode_stored(&seed);
                let mut next = unlocked.keys.clone();
                next.insert(vault_key, (*stored).clone());
                let persisted = self.persist(next);
                if !persisted.ok {
                    return AgentReply::Vault(Box::new(persisted));
                }
                VaultResponse {
                    signing_key: Some(SigningKeyInfo { name, algorithm: mldsa::ALGORITHM.into(), ml_dsa_65 }),
                    ..VaultResponse::ok()
                }
            }
            AgentRequest::SignPubkey { name } => {
                if !mldsa::valid_name(&name) {
                    return AgentReply::Vault(Box::new(VaultResponse::error("invalid_key_name")));
                }
                let Some(raw) = unlocked.keys.get(&mldsa::vault_key(&name)) else {
                    return AgentReply::Vault(Box::new(VaultResponse::error("not_found")));
                };
                let seed = match mldsa::decode_stored(raw) {
                    Ok(seed) => seed,
                    Err(reason) => return AgentReply::Vault(Box::new(VaultResponse::error(reason))),
                };
                VaultResponse {
                    signing_key: Some(SigningKeyInfo {
                        name,
                        algorithm: mldsa::ALGORITHM.into(),
                        ml_dsa_65: mldsa::public_key_hex(&seed),
                    }),
                    ..VaultResponse::ok()
                }
            }
            AgentRequest::SignList => {
                let mut entries: Vec<(&str, &str)> = unlocked
                    .keys
                    .iter()
                    .filter_map(|(k, v)| Some((k.strip_prefix(mldsa::VAULT_PREFIX)?, v.as_str())))
                    .collect();
                entries.sort_by_key(|(name, _)| *name);
                let mut keys = Vec::with_capacity(entries.len());
                for (name, raw) in entries {
                    let seed = match mldsa::decode_stored(raw) {
                        Ok(seed) => seed,
                        Err(reason) => return AgentReply::Vault(Box::new(VaultResponse::error(reason))),
                    };
                    keys.push(SigningKeyInfo {
                        name: name.to_string(),
                        algorithm: mldsa::ALGORITHM.into(),
                        ml_dsa_65: mldsa::public_key_hex(&seed),
                    });
                }
                VaultResponse { signing_keys: Some(keys), ..VaultResponse::ok() }
            }
            AgentRequest::Sign { name, message_b64, context_b64 } => {
                if !mldsa::valid_name(&name) {
                    return AgentReply::Vault(Box::new(VaultResponse::error("invalid_key_name")));
                }
                let Ok(message) = BASE64.decode(&message_b64) else {
                    return AgentReply::Vault(Box::new(VaultResponse::error("invalid_message")));
                };
                if message.len() > mldsa::MAX_MESSAGE_BYTES {
                    return AgentReply::Vault(Box::new(VaultResponse::error("message_too_large")));
                }
                let Ok(context) = BASE64.decode(&context_b64) else {
                    return AgentReply::Vault(Box::new(VaultResponse::error("invalid_context")));
                };
                if context.len() > mldsa::MAX_CONTEXT_BYTES {
                    return AgentReply::Vault(Box::new(VaultResponse::error("context_too_long")));
                }
                let Some(raw) = unlocked.keys.get(&mldsa::vault_key(&name)) else {
                    return AgentReply::Vault(Box::new(VaultResponse::error("not_found")));
                };
                let seed = match mldsa::decode_stored(raw) {
                    Ok(seed) => seed,
                    Err(reason) => return AgentReply::Vault(Box::new(VaultResponse::error(reason))),
                };
                match mldsa::sign_deterministic(&seed, &message, &context) {
                    Ok(ml_dsa_65) => VaultResponse {
                        signature: Some(SignatureReply { algorithm: mldsa::ALGORITHM.into(), ml_dsa_65 }),
                        ..VaultResponse::ok()
                    },
                    Err(reason) => VaultResponse::error(reason),
                }
            }
            AgentRequest::Status | AgentRequest::Lock => unreachable!("answered above"),
        };
        AgentReply::Vault(Box::new(response))
    }

    /// Writes first, then swaps memory, so memory never holds what disk lacks.
    fn persist(&mut self, next: HashMap<String, String>) -> VaultResponse {
        let unlocked = self.unlocked.as_mut().expect("persist runs unlocked");
        match write_encrypted_keys(&self.state_path, &unlocked.identity.to_public(), &next) {
            Ok(()) => {
                let mut previous = std::mem::replace(&mut unlocked.keys, next);
                for value in previous.values_mut() {
                    value.zeroize();
                }
                VaultResponse::ok()
            }
            Err(err) => VaultResponse::error(format!("persist_failed: {err:#}")),
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
pub(crate) enum AgentReply {
    Vault(Box<VaultResponse>),
    Status(AgentStatus),
}

/// The terminal session a process belongs to. Every process started from one
/// terminal window shares the session of that window's shell.
pub(crate) fn session_of(pid: i32) -> i32 {
    // SAFETY: getsid has no memory-safety preconditions.
    let sid = unsafe { libc::getsid(pid) };
    if sid > 0 { sid } else { pid }
}

/// Default agent socket: the client's (`harar::vault()` finds the agent there).
pub(crate) fn default_socket_path() -> PathBuf {
    harar::default_agent_socket()
}

pub(crate) fn default_ssh_socket_path() -> PathBuf {
    harar::agent_dir().join("ssh.sock")
}

/// The encrypted vault, in the state folder: it outlives a logout and a reboot.
pub(crate) fn default_state_path() -> PathBuf {
    crate::common::state_dir().join("vault.age")
}

/// Where the vault was kept before #100: beside the sockets, which on Linux is
/// `$XDG_RUNTIME_DIR/harar`, emptied at logout. On macOS it is the same file
/// as `default_state_path()`.
pub(crate) fn old_state_path() -> PathBuf {
    harar::agent_dir().join("vault.age")
}

/// Makes the vault's folder private, and moves a vault found at `old` to
/// `state` when `state` has none. Returns whether it moved one. A vault at
/// both is an error that touches neither: only the person knows which one
/// holds their secrets.
///
/// The state folder is made 0700 however it was made (`harar edge` may have
/// made it first); a folder named with --state is created 0700 when missing
/// and otherwise left as the person has it.
pub(crate) fn prepare_state(state: &Path, old: Option<&Path>) -> Result<bool> {
    if let Some(parent) = state.parent().filter(|parent| !parent.as_os_str().is_empty()) {
        if parent == crate::common::state_dir() {
            crate::common::ensure_state_dir()?;
        } else {
            crate::common::create_private_dir(parent)?;
        }
    }
    let Some(old) = old.filter(|old| *old != state) else {
        return Ok(false);
    };
    if !file_exists(old)? {
        return Ok(false);
    }
    if file_exists(state)? {
        return Err(anyhow!(
            "there are two vaults, {} (where an older harar kept it) and {}; harar won't choose between them and has touched neither. Keep the one you want at {}, move the other one away, and start the agent again",
            old.display(),
            state.display(),
            state.display()
        ));
    }
    move_file(old, state)?;
    Ok(true)
}

fn file_exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err).with_context(|| format!("inspect {}", path.display())),
    }
}

/// Renames `from` to `to` (0600). From a tmpfs to a disk the rename fails with
/// EXDEV, so then it copies to a temporary file beside `to`, syncs it, renames
/// it into place and syncs the folder, and only then removes `from`.
fn move_file(from: &Path, to: &Path) -> Result<()> {
    let parent = to.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or(Path::new("."));
    match fs::rename(from, to) {
        Ok(()) => {}
        Err(err) if err.raw_os_error() == Some(libc::EXDEV) => return copy_across_filesystems(from, to, parent),
        Err(err) => return Err(err).with_context(|| format!("move {} to {}", from.display(), to.display())),
    }
    fs::set_permissions(to, fs::Permissions::from_mode(0o600)).with_context(|| format!("chmod 0600 {}", to.display()))?;
    sync_dir(parent)
}

fn copy_across_filesystems(from: &Path, to: &Path, parent: &Path) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let bytes = fs::read(from).with_context(|| format!("read {}", from.display()))?;
    let tmp = to.with_extension(format!("age.moving.{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let copied = (|| -> Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .with_context(|| format!("create {}", tmp.display()))?;
        file.write_all(&bytes).with_context(|| format!("write {}", tmp.display()))?;
        file.sync_all().with_context(|| format!("sync {}", tmp.display()))?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600)).with_context(|| format!("chmod 0600 {}", tmp.display()))?;
        fs::rename(&tmp, to).with_context(|| format!("rename {} to {}", tmp.display(), to.display()))?;
        sync_dir(parent)
    })();
    if copied.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    copied?;
    fs::remove_file(from).with_context(|| {
        format!("the vault is now at {}, but the old copy {} could not be removed; remove it by hand", to.display(), from.display())
    })
}

fn sync_dir(dir: &Path) -> Result<()> {
    fs::File::open(dir).and_then(|dir| dir.sync_all()).with_context(|| format!("sync {}", dir.display()))
}

pub(crate) fn disable_core_dumps() -> Result<()> {
    let limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: `limit` is a valid rlimit for the duration of the call.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) } != 0 {
        return Err(anyhow!("disable core dumps: {}", std::io::Error::last_os_error()));
    }
    Ok(())
}

pub(crate) fn bind(socket_path: &Path) -> Result<UnixListener> {
    let parent = socket_path
        .parent()
        .ok_or_else(|| anyhow!("socket path {} has no parent", socket_path.display()))?;
    fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("restrict {}", parent.display()))?;
    if std::os::unix::net::UnixStream::connect(socket_path).is_ok() {
        return Err(anyhow!("an agent is already listening on {}", socket_path.display()));
    }
    // Nothing answers, so any file there is a stale socket from an earlier run.
    let _ = fs::remove_file(socket_path);
    let listener = UnixListener::bind(socket_path)
        .with_context(|| format!("bind {}", socket_path.display()))?;
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("chmod 0600 {}", socket_path.display()))?;
    Ok(listener)
}

pub(crate) async fn serve(listener: UnixListener, ssh: UnixListener, vault: Vault) -> Result<()> {
    let vault = Arc::new(Mutex::new(vault));
    tokio::spawn(crate::ssh::serve(ssh, Arc::clone(&vault)));
    let mut tick = tokio::time::interval(Duration::from_secs(15));
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, _) = accepted.context("accept agent connection")?;
                let vault = Arc::clone(&vault);
                tokio::spawn(async move {
                    if let Err(err) = handle_connection(stream, vault).await {
                        eprintln!("harar agent connection error: {err:#}");
                    }
                });
            }
            _ = tick.tick() => {
                let mut vault = vault.lock().expect("agent state lock");
                if crate::screen::is_locked() == Some(true) {
                    vault.lock();
                } else {
                    vault.expire(Instant::now());
                }
            }
        }
    }
}

async fn handle_connection(mut stream: UnixStream, vault: Arc<Mutex<Vault>>) -> Result<()> {
    let peer = peer_credentials(&stream)?;
    let bytes = read_request_bytes(&mut stream).await?;
    let reply = match serde_json::from_slice::<AgentRequest>(&bytes) {
        Err(_) => AgentReply::Vault(Box::new(VaultResponse::error("bad_request"))),
        Ok(request) => {
            let session = session_of(peer.pid);
            // Unlocking and approving can wait on the person, so keep that
            // off the async workers.
            tokio::task::spawn_blocking(move || {
                vault
                    .lock()
                    .expect("agent state lock")
                    .handle(&peer, session, request, Instant::now())
            })
            .await
            .context("agent request task")?
        }
    };
    let mut out = serde_json::to_vec(&reply).context("encode agent reply")?;
    out.push(b'\n');
    stream.write_all(&out).await.context("write agent reply")?;
    Ok(())
}

/// A LaunchAgent that starts `harar agent` at login and restarts it if it
/// exits. Printed, never installed behind the user's back.
pub(crate) fn launch_agent_plist(program: &Path) -> String {
    let program = xml_escape(&program.display().to_string());
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>dev.harar.agent</string>
  <key>ProgramArguments</key>
  <array>
    <string>{program}</string>
    <string>agent</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ProcessType</key>
  <string>Interactive</string>
</dict>
</plist>
"#
    )
}

fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Harness {
        vault: Vault,
        unlocks: Arc<AtomicUsize>,
        approvals: Arc<AtomicUsize>,
        _dir: tempfile::TempDir,
        start: Instant,
    }

    const OWNER: u32 = 501;

    fn harness(approve_ok: bool) -> Harness {
        let dir = tempfile::tempdir().unwrap();
        let identity = age::x25519::Identity::generate();
        let unlocks = Arc::new(AtomicUsize::new(0));
        let approvals = Arc::new(AtomicUsize::new(0));
        let (u, a) = (Arc::clone(&unlocks), Arc::clone(&approvals));
        let start = Instant::now();
        let vault = Vault::new(
            VaultConfig {
                state_path: dir.path().join("vault.age"),
                owner_uid: OWNER,
                idle_lock: Duration::from_secs(600),
                session_idle: Duration::from_secs(120),
                approvals: "secure-enclave",
            },
            Box::new(move || {
                u.fetch_add(1, Ordering::SeqCst);
                Ok(identity.clone())
            }),
            Box::new(move || {
                a.fetch_add(1, Ordering::SeqCst);
                if approve_ok { Ok(()) } else { Err(anyhow!("declined")) }
            }),
            start,
        );
        Harness { vault, unlocks, approvals, _dir: dir, start }
    }

    fn peer(uid: u32) -> PeerCred {
        PeerCred { uid, pid: 4242, username: None }
    }

    fn put(h: &mut Harness, session: i32, key: &str, value: &str, at: Duration) -> serde_json::Value {
        reply(h, session, AgentRequest::Put { key: key.into(), value: value.into() }, at)
    }

    fn reply(h: &mut Harness, session: i32, request: AgentRequest, at: Duration) -> serde_json::Value {
        let reply = h.vault.handle(&peer(OWNER), session, request, h.start + at);
        serde_json::to_value(reply).unwrap()
    }

    #[test]
    fn a_secret_goes_only_to_the_hosts_the_owner_allowed_and_the_list_is_out_of_reach() {
        let mut h = harness(true);
        let t = Duration::ZERO;
        put(&mut h, 10, "prod/shop/STRIPE_KEY", "sk_live_real", t);
        let ask = |h: &mut Harness, request| reply(h, 10, request, Duration::from_secs(1));
        let send = |host: &str| AgentRequest::Send { key: "prod/shop/STRIPE_KEY".into(), host: host.into() };
        assert_eq!(ask(&mut h, send("api.stripe.com"))["error"], "not_allowed", "nowhere until the owner says");
        assert_eq!(ask(&mut h, AgentRequest::AllowHost { key: "prod/shop/STRIPE_KEY".into(), host: "*.stripe.com".into() })["ok"], true);
        assert_eq!(ask(&mut h, AgentRequest::AllowHost { key: "prod/shop/STRIPE_KEY".into(), host: "10.0.0.1".into() })["error"], "bad_host");
        assert_eq!(ask(&mut h, AgentRequest::Hosts { key: "prod/shop/STRIPE_KEY".into() })["hosts"], serde_json::json!(["*.stripe.com"]));
        assert_eq!(ask(&mut h, send("api.stripe.com"))["value"], "sk_live_real");
        assert_eq!(ask(&mut h, send("stripe.com"))["error"], "not_allowed", "not the apex");
        assert_eq!(ask(&mut h, send("evil.example.com"))["error"], "not_allowed");
        // The list itself can't be read, rewritten, removed or listed.
        assert_eq!(ask(&mut h, AgentRequest::Get { key: HOSTS_KEY.into() })["error"], "reserved_key");
        assert_eq!(ask(&mut h, AgentRequest::Put { key: HOSTS_KEY.into(), value: "{}".into() })["error"], "reserved_key");
        assert_eq!(ask(&mut h, AgentRequest::Delete { key: HOSTS_KEY.into() })["error"], "reserved_key");
        assert_eq!(ask(&mut h, AgentRequest::List)["keys"], serde_json::json!(["prod/shop/STRIPE_KEY"]));
        assert_eq!(ask(&mut h, AgentRequest::RevokeHost { key: "prod/shop/STRIPE_KEY".into(), host: "*.stripe.com".into() })["ok"], true);
        assert_eq!(ask(&mut h, send("api.stripe.com"))["error"], "not_allowed");
        assert_eq!(ask(&mut h, AgentRequest::RevokeHost { key: "prod/shop/STRIPE_KEY".into(), host: "*.stripe.com".into() })["error"], "not_found");
        // A secret replaced or removed takes its hosts with it.
        ask(&mut h, AgentRequest::AllowHost { key: "prod/shop/STRIPE_KEY".into(), host: "api.stripe.com".into() });
        assert_eq!(ask(&mut h, AgentRequest::Put { key: "prod/shop/STRIPE_KEY".into(), value: "sk_live_real".into() })["ok"], true);
        assert_eq!(ask(&mut h, send("api.stripe.com"))["value"], "sk_live_real", "the same value keeps them");
        assert_eq!(ask(&mut h, AgentRequest::Put { key: "prod/shop/STRIPE_KEY".into(), value: "something else".into() })["ok"], true);
        assert_eq!(ask(&mut h, send("api.stripe.com"))["error"], "not_allowed", "a new value goes nowhere yet");
        ask(&mut h, AgentRequest::AllowHost { key: "prod/shop/STRIPE_KEY".into(), host: "api.stripe.com".into() });
        assert_eq!(ask(&mut h, AgentRequest::Delete { key: "prod/shop/STRIPE_KEY".into() })["ok"], true);
        assert_eq!(ask(&mut h, AgentRequest::Hosts { key: "prod/shop/STRIPE_KEY".into() })["hosts"], serde_json::json!([]));
    }

    #[test]
    fn first_request_unlocks_and_approves_its_terminal() {
        let mut h = harness(true);
        assert_eq!(put(&mut h, 10, "dev/a", "1", Duration::ZERO)["ok"], true);
        assert_eq!(reply(&mut h, 10, AgentRequest::Get { key: "dev/a".into() }, Duration::from_secs(1))["value"], "1");

        assert_eq!(h.unlocks.load(Ordering::SeqCst), 1);
        assert_eq!(h.approvals.load(Ordering::SeqCst), 0, "unlocking counts as approving that terminal");
    }

    #[test]
    fn another_terminal_must_be_approved_once() {
        let mut h = harness(true);
        put(&mut h, 10, "dev/a", "1", Duration::ZERO);
        for second in 1..4 {
            let r = reply(&mut h, 20, AgentRequest::Get { key: "dev/a".into() }, Duration::from_secs(second));
            assert_eq!(r["value"], "1");
        }
        assert_eq!(h.approvals.load(Ordering::SeqCst), 1);
        assert_eq!(h.unlocks.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn declined_terminal_gets_nothing() {
        let mut h = harness(false);
        put(&mut h, 10, "dev/a", "1", Duration::ZERO);
        let r = reply(&mut h, 20, AgentRequest::Get { key: "dev/a".into() }, Duration::from_secs(1));

        assert_eq!(r["ok"], false);
        assert!(r.get("value").is_none());
        assert!(r["error"].as_str().unwrap().starts_with("not_approved"));
    }

    #[test]
    fn another_user_is_refused_before_anything_unlocks() {
        let mut h = harness(true);
        let r = serde_json::to_value(h.vault.handle(&peer(OWNER + 1), 10, AgentRequest::List, h.start)).unwrap();

        assert_eq!(r["error"], "not_owner");
        assert_eq!(h.unlocks.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn idle_agent_forgets_the_key_and_approvals() {
        let mut h = harness(true);
        put(&mut h, 10, "dev/a", "1", Duration::ZERO);
        h.vault.expire(h.start + Duration::from_secs(601));
        assert_eq!(h.vault.status(), AgentStatus { unlocked: false, approved_sessions: 0, approvals: "secure-enclave".into() });

        let r = reply(&mut h, 10, AgentRequest::Get { key: "dev/a".into() }, Duration::from_secs(602));
        assert_eq!(r["value"], "1", "state survives on disk");
        assert_eq!(h.unlocks.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn idle_terminal_needs_approval_again() {
        let mut h = harness(true);
        put(&mut h, 10, "dev/a", "1", Duration::ZERO);
        reply(&mut h, 20, AgentRequest::List, Duration::from_secs(1));
        // Session 10 keeps the agent busy; session 20 goes quiet past session_idle.
        reply(&mut h, 10, AgentRequest::List, Duration::from_secs(100));
        reply(&mut h, 20, AgentRequest::List, Duration::from_secs(200));

        assert_eq!(h.approvals.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn lock_forgets_everything_and_status_never_unlocks() {
        let mut h = harness(true);
        put(&mut h, 10, "dev/a", "1", Duration::ZERO);
        assert_eq!(reply(&mut h, 10, AgentRequest::Lock, Duration::from_secs(1))["ok"], true);
        let status = reply(&mut h, 10, AgentRequest::Status, Duration::from_secs(2));

        assert_eq!(status["unlocked"], false);
        assert_eq!(h.unlocks.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn state_on_disk_is_encrypted() {
        let mut h = harness(true);
        put(&mut h, 10, "dev/cloudflare", "cf-secret-value-123", Duration::ZERO);
        let bytes = fs::read(&h.vault.state_path).unwrap();

        assert!(!bytes.windows(19).any(|w| w == b"cf-secret-value-123"));
        assert_eq!(fs::metadata(&h.vault.state_path).unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn delete_removes_and_list_is_sorted() {
        let mut h = harness(true);
        put(&mut h, 10, "dev/b", "2", Duration::ZERO);
        put(&mut h, 10, "dev/a", "1", Duration::ZERO);
        assert_eq!(reply(&mut h, 10, AgentRequest::List, Duration::ZERO)["keys"], serde_json::json!(["dev/a", "dev/b"]));
        reply(&mut h, 10, AgentRequest::Delete { key: "dev/a".into() }, Duration::ZERO);
        assert_eq!(reply(&mut h, 10, AgentRequest::List, Duration::ZERO)["keys"], serde_json::json!(["dev/b"]));
        assert_eq!(reply(&mut h, 10, AgentRequest::Delete { key: "dev/a".into() }, Duration::ZERO)["error"], "not_found");
    }

    #[test]
    fn plist_runs_the_agent_at_login() {
        let plist = launch_agent_plist(Path::new("/opt/harar & co/bin/harar"));
        assert!(plist.contains("<string>/opt/harar &amp; co/bin/harar</string>\n    <string>agent</string>"));
        assert!(plist.contains("<key>RunAtLoad</key>\n  <true/>"));
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    /// An old vault (0600, as the agent wrote it) in `<dir>/run/harar`, and
    /// where the state folder would be, `<dir>/home/.local/state/harar`.
    fn old_vault(dir: &Path, bytes: &[u8]) -> (PathBuf, PathBuf) {
        let old = dir.join("run/harar/vault.age");
        fs::create_dir_all(old.parent().unwrap()).unwrap();
        fs::write(&old, bytes).unwrap();
        fs::set_permissions(&old, fs::Permissions::from_mode(0o600)).unwrap();
        (old, dir.join("home/.local/state/harar/vault.age"))
    }

    #[test]
    fn a_vault_left_in_the_runtime_folder_moves_to_the_state_folder_intact() {
        let dir = tempfile::tempdir().unwrap();
        let (old, state) = old_vault(dir.path(), b"age-encryption.org/v1 sealed bytes");

        assert!(prepare_state(&state, Some(&old)).unwrap(), "reports the move");
        assert_eq!(fs::read(&state).unwrap(), b"age-encryption.org/v1 sealed bytes");
        assert_eq!(mode(&state), 0o600);
        assert_eq!(mode(state.parent().unwrap()), 0o700, "the state folder harar made is private");
        assert!(!old.exists(), "the old copy is gone");
        assert!(!prepare_state(&state, Some(&old)).unwrap(), "nothing left to move");
    }

    #[test]
    fn two_vaults_refuse_to_start_and_neither_is_touched() {
        let dir = tempfile::tempdir().unwrap();
        let (old, state) = old_vault(dir.path(), b"the old vault");
        fs::create_dir_all(state.parent().unwrap()).unwrap();
        fs::write(&state, b"the new vault").unwrap();

        let err = format!("{:#}", prepare_state(&state, Some(&old)).unwrap_err());
        assert!(err.contains(&old.display().to_string()) && err.contains(&state.display().to_string()), "{err}");
        assert_eq!(fs::read(&old).unwrap(), b"the old vault");
        assert_eq!(fs::read(&state).unwrap(), b"the new vault");
    }

    #[test]
    fn without_an_old_vault_the_state_folder_is_made_private_and_nothing_moves() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("home/.local/state/harar/vault.age");
        assert!(!prepare_state(&state, Some(&dir.path().join("run/harar/vault.age"))).unwrap());
        assert_eq!(mode(state.parent().unwrap()), 0o700);
        assert!(!state.exists());
        // On macOS the old place is the new one: nothing to move.
        fs::write(&state, b"vault").unwrap();
        assert!(!prepare_state(&state, Some(&state)).unwrap());
        assert_eq!(fs::read(&state).unwrap(), b"vault");
    }

    #[test]
    fn the_copy_used_across_filesystems_keeps_the_bytes_and_leaves_nothing_behind() {
        let dir = tempfile::tempdir().unwrap();
        let (old, state) = old_vault(dir.path(), b"sealed");
        fs::set_permissions(&old, fs::Permissions::from_mode(0o644)).unwrap();
        crate::common::create_private_dir(state.parent().unwrap()).unwrap();

        copy_across_filesystems(&old, &state, state.parent().unwrap()).unwrap();
        assert_eq!(fs::read(&state).unwrap(), b"sealed");
        assert_eq!(mode(&state), 0o600, "0600 whatever the old file was");
        assert!(!old.exists());
        let left: Vec<_> = fs::read_dir(state.parent().unwrap()).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(left, ["vault.age"], "no temporary file left");
    }

    /// For real across filesystems: /dev/shm is a tmpfs, as $XDG_RUNTIME_DIR is,
    /// and the test's temporary folder is on disk.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_vault_on_a_tmpfs_moves_to_disk() {
        use std::os::unix::fs::MetadataExt;
        let shm = tempfile::tempdir_in("/dev/shm").expect("a folder in /dev/shm, the tmpfs every Linux has");
        let disk = tempfile::tempdir().unwrap();
        assert_ne!(
            fs::metadata(shm.path()).unwrap().dev(),
            fs::metadata(disk.path()).unwrap().dev(),
            "TMPDIR must be on another filesystem than /dev/shm for this test"
        );
        let (old, _) = old_vault(shm.path(), b"sealed on tmpfs");
        let state = disk.path().join("state/harar/vault.age");
        fs::create_dir_all(state.parent().unwrap()).unwrap();
        assert_eq!(fs::rename(&old, &state).unwrap_err().raw_os_error(), Some(libc::EXDEV), "a plain rename can't cross");
        assert!(prepare_state(&state, Some(&old)).unwrap());
        assert_eq!(fs::read(&state).unwrap(), b"sealed on tmpfs");
        assert_eq!(mode(&state), 0o600);
        assert!(!old.exists());
    }

    #[test]
    fn mldsa65_keygen_custody_signing_and_persistence() {
        use ml_dsa::{MlDsa65, Signature, VerifyingKey};

        let mut h = harness(true);
        let t = Duration::ZERO;
        put(&mut h, 10, "dev/secret", "hello", t);

        let made = reply(&mut h, 10, AgentRequest::SignKeygen { name: "gild-root".into() }, Duration::from_secs(1));
        assert_eq!(made["ok"], true);
        let pk_hex = made["signing_key"]["ml_dsa_65"].as_str().unwrap().to_string();
        assert_eq!(made["signing_key"]["name"], "gild-root");
        assert_eq!(made["signing_key"]["algorithm"], "ml-dsa-65");
        assert_eq!(pk_hex.len(), mldsa::PUBLIC_KEY_BYTES * 2);

        // Vault custody invariant: the raw reserved key can never be read, overwritten, deleted, sent, or listed.
        let raw_key = mldsa::vault_key("gild-root");
        assert_eq!(reply(&mut h, 10, AgentRequest::Get { key: raw_key.clone() }, Duration::from_secs(2))["error"], "reserved_key");
        assert_eq!(reply(&mut h, 10, AgentRequest::Put { key: raw_key.clone(), value: "overwrite".into() }, Duration::from_secs(2))["error"], "reserved_key");
        assert_eq!(reply(&mut h, 10, AgentRequest::Delete { key: raw_key.clone() }, Duration::from_secs(2))["error"], "reserved_key");
        assert_eq!(reply(&mut h, 10, AgentRequest::Hosts { key: raw_key.clone() }, Duration::from_secs(2))["error"], "reserved_key");
        assert_eq!(reply(&mut h, 10, AgentRequest::Send { key: raw_key.clone(), host: "api.example.com".into() }, Duration::from_secs(2))["error"], "reserved_key");
        assert_eq!(reply(&mut h, 10, AgentRequest::AllowHost { key: raw_key.clone(), host: "api.example.com".into() }, Duration::from_secs(2))["error"], "reserved_key");
        assert_eq!(reply(&mut h, 10, AgentRequest::RevokeHost { key: raw_key, host: "api.example.com".into() }, Duration::from_secs(2))["error"], "reserved_key");
        assert_eq!(reply(&mut h, 10, AgentRequest::List, Duration::from_secs(2))["keys"], serde_json::json!(["dev/secret"]));

        // Export public key & list signing keys (sorted, never exposing seed).
        let pubkey = reply(&mut h, 10, AgentRequest::SignPubkey { name: "gild-root".into() }, Duration::from_secs(2));
        assert_eq!(pubkey["signing_key"]["ml_dsa_65"], pk_hex);
        assert!(reply(&mut h, 10, AgentRequest::SignKeygen { name: "agent-a".into() }, Duration::from_secs(2))["ok"] == true);
        let listed = reply(&mut h, 10, AgentRequest::SignList, Duration::from_secs(2));
        let listed_names: Vec<&str> = listed["signing_keys"].as_array().unwrap().iter().map(|k| k["name"].as_str().unwrap()).collect();
        assert_eq!(listed_names, ["agent-a", "gild-root"]);
        assert!(!listed.to_string().contains("seed_b64"), "list reply never includes seed");

        // Sign deterministically with context and verify with VerifyingKey::verify_with_context.
        let msg = b"canonical gild entry";
        let ctx = b"gild-trust/v1/entry";
        let sign_req = AgentRequest::Sign {
            name: "gild-root".into(),
            message_b64: BASE64.encode(msg),
            context_b64: BASE64.encode(ctx),
        };
        let sig_reply = reply(&mut h, 10, sign_req.clone(), Duration::from_secs(3));
        assert_eq!(sig_reply["ok"], true);
        assert_eq!(sig_reply["signature"]["algorithm"], "ml-dsa-65");
        let sig_hex = sig_reply["signature"]["ml_dsa_65"].as_str().unwrap().to_string();
        assert_eq!(sig_hex.len(), mldsa::SIGNATURE_BYTES * 2);

        let pk_arr = mldsa::decode_hex(&pk_hex).unwrap().as_slice().try_into().unwrap();
        let vk = VerifyingKey::<MlDsa65>::decode(&pk_arr);
        let sig_arr = mldsa::decode_hex(&sig_hex).unwrap().as_slice().try_into().unwrap();
        let sig = Signature::<MlDsa65>::decode(&sig_arr).unwrap();
        assert!(vk.verify_with_context(msg, ctx, &sig));
        assert!(!vk.verify_with_context(msg, b"wrong-context", &sig));
        assert!(!vk.verify_with_context(b"tampered", ctx, &sig));

        // Lock and reload from encrypted vault on disk: same public key and deterministic signature.
        assert_eq!(reply(&mut h, 10, AgentRequest::Lock, Duration::from_secs(4))["ok"], true);
        assert!(!h.vault.status().unlocked);
        let pubkey_after = reply(&mut h, 10, AgentRequest::SignPubkey { name: "gild-root".into() }, Duration::from_secs(5));
        assert_eq!(pubkey_after["signing_key"]["ml_dsa_65"], pk_hex);
        let sig_after = reply(&mut h, 10, sign_req, Duration::from_secs(5));
        assert_eq!(sig_after["signature"]["ml_dsa_65"], sig_hex, "reloaded vault produces identical deterministic signature");
        assert_eq!(h.unlocks.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn mldsa65_rejects_duplicates_invalid_names_missing_keys_and_bad_inputs() {
        let mut h = harness(true);
        let t = Duration::ZERO;
        assert_eq!(reply(&mut h, 10, AgentRequest::SignKeygen { name: "gild-root".into() }, t)["ok"], true);
        assert_eq!(reply(&mut h, 10, AgentRequest::SignKeygen { name: "gild-root".into() }, t)["error"], "already_exists");

        for bad_name in ["", "a/b", "..", ".hidden", "-bad", "a..b", "bad name", "harar:x"] {
            assert_eq!(reply(&mut h, 10, AgentRequest::SignKeygen { name: bad_name.into() }, t)["error"], "invalid_key_name", "{bad_name:?}");
            assert_eq!(reply(&mut h, 10, AgentRequest::SignPubkey { name: bad_name.into() }, t)["error"], "invalid_key_name", "{bad_name:?}");
            assert_eq!(
                reply(&mut h, 10, AgentRequest::Sign { name: bad_name.into(), message_b64: String::new(), context_b64: String::new() }, t)["error"],
                "invalid_key_name",
                "{bad_name:?}"
            );
        }

        assert_eq!(reply(&mut h, 10, AgentRequest::SignPubkey { name: "missing".into() }, t)["error"], "not_found");
        assert_eq!(
            reply(&mut h, 10, AgentRequest::Sign { name: "missing".into(), message_b64: BASE64.encode(b"hi"), context_b64: String::new() }, t)["error"],
            "not_found"
        );
        assert_eq!(
            reply(&mut h, 10, AgentRequest::Sign { name: "gild-root".into(), message_b64: BASE64.encode(b"hi"), context_b64: BASE64.encode([0u8; 256]) }, t)["error"],
            "context_too_long"
        );
        assert_eq!(
            reply(&mut h, 10, AgentRequest::Sign { name: "gild-root".into(), message_b64: BASE64.encode(vec![0u8; mldsa::MAX_MESSAGE_BYTES + 1]), context_b64: String::new() }, t)["error"],
            "message_too_large"
        );
        assert_eq!(
            reply(&mut h, 10, AgentRequest::Sign { name: "gild-root".into(), message_b64: "!!!".into(), context_b64: String::new() }, t)["error"],
            "invalid_message"
        );
        assert_eq!(
            reply(&mut h, 10, AgentRequest::Sign { name: "gild-root".into(), message_b64: String::new(), context_b64: "!!!".into() }, t)["error"],
            "invalid_context"
        );
    }

    #[test]
    fn mldsa65_enforces_owner_uid_and_session_approval() {
        let mut h = harness(false);
        // Another OS user is refused before anything unlocks.
        for req in [
            AgentRequest::SignKeygen { name: "gild-root".into() },
            AgentRequest::SignPubkey { name: "gild-root".into() },
            AgentRequest::SignList,
            AgentRequest::Sign { name: "gild-root".into(), message_b64: BASE64.encode(b"hi"), context_b64: String::new() },
        ] {
            let r = serde_json::to_value(h.vault.handle(&peer(OWNER + 1), 10, req, h.start)).unwrap();
            assert_eq!(r["error"], "not_owner");
        }
        assert_eq!(h.unlocks.load(Ordering::SeqCst), 0);

        // Session 10 unlocks and generates the key.
        assert_eq!(reply(&mut h, 10, AgentRequest::SignKeygen { name: "gild-root".into() }, Duration::ZERO)["ok"], true);

        // Unapproved session 20 is declined for keygen, sign, pubkey, and list.
        for req in [
            AgentRequest::SignKeygen { name: "other".into() },
            AgentRequest::Sign { name: "gild-root".into(), message_b64: BASE64.encode(b"hi"), context_b64: String::new() },
            AgentRequest::SignPubkey { name: "gild-root".into() },
            AgentRequest::SignList,
        ] {
            let r = reply(&mut h, 20, req, Duration::from_secs(1));
            assert_eq!(r["ok"], false);
            assert!(r["error"].as_str().unwrap().starts_with("not_approved"));
        }
        assert_eq!(h.approvals.load(Ordering::SeqCst), 4);
    }
}
