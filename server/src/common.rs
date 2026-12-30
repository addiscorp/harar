//! What the primary and the per-user agent share: who is on the other end of
//! a local socket, reading one request from it, the encrypted key file, and
//! the folder this user's state lives in.

use anyhow::{Context, Result, anyhow};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use tokio::io::AsyncReadExt;
use tokio::net::{UnixListener, UnixStream};

/// Requests larger than this are not read.
pub(crate) const MAX_REQUEST_BYTES: usize = 64 * 1024;

/// Who is calling, as the kernel reports it. A caller can't choose any of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PeerCred {
    pub uid: u32,
    pub pid: i32,
    pub username: Option<String>,
}

pub(crate) fn peer_credentials(stream: &UnixStream) -> Result<PeerCred> {
    let (uid, pid) = peer_uid_pid(stream.as_raw_fd())?;
    Ok(PeerCred { uid, pid, username: username_for_uid(uid) })
}

#[cfg(target_os = "linux")]
fn peer_uid_pid(fd: std::os::fd::RawFd) -> Result<(u32, i32)> {
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `cred` and `len` are valid for writes and sized for SO_PEERCRED.
    let rc = unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_PEERCRED, &mut cred as *mut _ as *mut libc::c_void, &mut len) };
    if rc != 0 {
        return Err(anyhow!(std::io::Error::last_os_error()));
    }
    Ok((cred.uid, cred.pid))
}

#[cfg(target_os = "macos")]
fn peer_uid_pid(fd: std::os::fd::RawFd) -> Result<(u32, i32)> {
    let mut uid: libc::uid_t = 0;
    let mut gid: libc::gid_t = 0;
    // SAFETY: `uid` and `gid` are valid out-pointers for getpeereid.
    if unsafe { libc::getpeereid(fd, &mut uid, &mut gid) } != 0 {
        return Err(anyhow!(std::io::Error::last_os_error()));
    }
    let mut pid: libc::pid_t = 0;
    let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: `pid` and `len` are valid for writes and sized for LOCAL_PEERPID.
    let rc = unsafe { libc::getsockopt(fd, libc::SOL_LOCAL, libc::LOCAL_PEERPID, &mut pid as *mut _ as *mut libc::c_void, &mut len) };
    if rc != 0 {
        return Err(anyhow!(std::io::Error::last_os_error()));
    }
    Ok((uid, pid))
}

/// Looks the account up through the system user database, so it also finds
/// macOS accounts, which are not listed in /etc/passwd.
pub(crate) fn username_for_uid(uid: u32) -> Option<String> {
    let mut buf = vec![0 as libc::c_char; 4096];
    // SAFETY: an all-zero passwd is a valid out-parameter for getpwuid_r.
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: every pointer is valid and `buf` outlives the call and the read of `pw_name`.
    let rc = unsafe { libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut result) };
    if rc != 0 || result.is_null() || pwd.pw_name.is_null() {
        return None;
    }
    // SAFETY: on success `pw_name` points to a NUL-terminated string inside `buf`.
    let name = unsafe { std::ffi::CStr::from_ptr(pwd.pw_name) };
    Some(name.to_string_lossy().into_owned())
}

/// Whether `name` is a user on this machine, through the system user
/// database (so macOS accounts count too).
pub(crate) fn user_exists(name: &str) -> bool {
    let Ok(name) = std::ffi::CString::new(name) else { return false };
    let mut buf = vec![0 as libc::c_char; 4096];
    // SAFETY: an all-zero passwd is a valid out-parameter for getpwnam_r.
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: every pointer is valid for the call.
    let rc = unsafe { libc::getpwnam_r(name.as_ptr(), &mut pwd, buf.as_mut_ptr(), buf.len(), &mut result) };
    rc == 0 && !result.is_null()
}

/// Takes an exclusive lock on `path` (made 0600 if missing), or fails at once
/// if another process holds it. The lock lasts as long as the file is open.
pub(crate) fn lock_exclusive(path: &Path) -> Result<fs::File> {
    let file = OpenOptions::new().create(true).truncate(false).write(true).mode(0o600).open(path).with_context(|| format!("open {}", path.display()))?;
    // SAFETY: the descriptor is open for the whole call.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(anyhow!("{} is locked: {}", path.display(), std::io::Error::last_os_error()));
    }
    Ok(file)
}

/// Binds a shared Unix socket (`0666`) after verifying no live process is
/// already listening on it and refusing non-socket paths.
pub(crate) fn bind_unix_socket(path: &Path) -> Result<UnixListener> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_socket() => match std::os::unix::net::UnixStream::connect(path) {
            Ok(_) => return Err(anyhow!("another harar is serving on {}", path.display())),
            Err(err) if err.kind() == std::io::ErrorKind::ConnectionRefused => {
                fs::remove_file(path).with_context(|| format!("remove the stale {}", path.display()))?
            }
            Err(err) => return Err(anyhow!("can't tell whether {} is in use ({err}); remove it if no harar is running", path.display())),
        },
        Ok(_) => return Err(anyhow!("{} exists and is not a socket", path.display())),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err).with_context(|| format!("stat {}", path.display())),
    }
    let listener = UnixListener::bind(path).with_context(|| format!("bind {}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o666)).with_context(|| format!("chmod {}", path.display()))?;
    Ok(listener)
}

/// Reads one JSON request. Clients don't always half-close the socket, so a
/// complete JSON value ends it too.
pub(crate) async fn read_request_bytes(stream: &mut UnixStream) -> Result<Vec<u8>> {
    let mut request = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let read = stream.read(&mut chunk).await.context("read request")?;
        if read == 0 {
            break;
        }
        request.extend_from_slice(&chunk[..read]);
        if request.len() > MAX_REQUEST_BYTES || serde_json::from_slice::<serde_json::Value>(&request).is_ok() {
            break;
        }
    }
    Ok(request)
}

/// The encrypted key file: a JSON map, encrypted with age to the master key.
pub(crate) fn load_keys(path: &Path, identity: &age::x25519::Identity) -> Result<HashMap<String, String>> {
    match fs::read(path) {
        Ok(bytes) if bytes.is_empty() => Ok(HashMap::new()),
        Ok(bytes) => {
            let plaintext = zeroize::Zeroizing::new(
                age::decrypt(identity, &bytes)
                    .with_context(|| format!("decrypt {}; refusing to start on state that can't be read", path.display()))?,
            );
            serde_json::from_slice(&plaintext).with_context(|| format!("decode {}", path.display()))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(HashMap::new()),
        Err(err) => Err(err).with_context(|| format!("read {}", path.display())),
    }
}

/// Encrypts `keys` to `recipient` and atomically replaces `path` (mode 0600).
pub(crate) fn write_encrypted_keys(path: &Path, recipient: &age::x25519::Recipient, keys: &HashMap<String, String>) -> Result<()> {
    let Some(parent) = path.parent() else {
        return Err(anyhow!("the state path must have a parent folder"));
    };
    let plaintext = zeroize::Zeroizing::new(serde_json::to_vec(keys).context("encode the key file")?);
    let ciphertext = age::encrypt(recipient, &plaintext).context("encrypt the key file")?;
    let tmp_path = path.with_extension(format!("age.tmp.{}", std::process::id()));
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(&tmp_path)
        .with_context(|| format!("open {}", tmp_path.display()))?;
    file.write_all(&ciphertext).context("write the key file")?;
    file.sync_all().context("sync the key file")?;
    fs::rename(&tmp_path, path).with_context(|| format!("rename {} to {}", tmp_path.display(), path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).with_context(|| format!("chmod 0600 {}", path.display()))?;
    fs::File::open(parent).and_then(|dir| dir.sync_all()).with_context(|| format!("sync {}", parent.display()))?;
    Ok(())
}

/// This user's harar state, which must outlive a logout and a reboot: the
/// agent's vault (`vault.age`) and `harar edge`'s edges and device keys. On
/// macOS it is the agent's folder (Application Support), sockets and all; on
/// Linux `~/.local/state/harar`, never the agent's `$XDG_RUNTIME_DIR/harar`,
/// a tmpfs emptied at logout that holds only its sockets.
pub(crate) fn state_dir() -> PathBuf {
    if cfg!(target_os = "macos") {
        return harar::agent_dir();
    }
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/"));
    home.join(".local/state/harar")
}

/// `state_dir()`, made private: created 0700 when missing, and set to 0700
/// when it is looser, whoever made it (an older `harar edge` made it 0755).
/// Its parents are created with the default mode and never changed.
pub(crate) fn ensure_state_dir() -> Result<PathBuf> {
    let dir = state_dir();
    make_private_dir(&dir, true)?;
    Ok(dir)
}

/// A folder of harar's own inside `state_dir()` (`edge-keys`), made private
/// the way `ensure_state_dir()` makes the state folder.
pub(crate) fn ensure_state_subdir(name: &str) -> Result<PathBuf> {
    let dir = ensure_state_dir()?.join(name);
    make_private_dir(&dir, true)?;
    Ok(dir)
}

/// Creates `dir` 0700 when missing; a folder that already exists is left as
/// it is. For a folder the person named, which harar must never chmod (#37).
pub(crate) fn create_private_dir(dir: &Path) -> Result<()> {
    make_private_dir(dir, false)
}

/// Creates `dir` 0700 when missing (its parents with the default mode), and
/// with `tighten` sets an existing folder that others can reach to 0700. Only
/// `dir` itself is ever changed, never a parent, and never through a symlink.
fn make_private_dir(dir: &Path, tighten: bool) -> Result<()> {
    if !dir.exists() {
        if let Some(up) = dir.parent() {
            fs::create_dir_all(up).with_context(|| format!("create {}", up.display()))?;
        }
        match fs::DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => {
                return fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
                    .with_context(|| format!("restrict {}", dir.display()));
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err).with_context(|| format!("create {}", dir.display())),
        }
    }
    let metadata = fs::symlink_metadata(dir).with_context(|| format!("inspect {}", dir.display()))?;
    if !tighten || metadata.file_type().is_symlink() {
        return Ok(());
    }
    // SAFETY: geteuid has no preconditions.
    if !metadata.is_dir() || metadata.uid() != unsafe { libc::geteuid() } {
        return Err(anyhow!("refusing a state folder this user doesn't own: {}", dir.display()));
    }
    if metadata.permissions().mode() & 0o077 != 0 {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).with_context(|| format!("restrict {}", dir.display()))?;
    }
    Ok(())
}

pub(crate) fn now_epoch_seconds() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("the clock is after 1970").as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_user_running_the_tests_exists_and_a_made_up_one_doesnt() {
        // SAFETY: geteuid has no preconditions.
        let me = username_for_uid(unsafe { libc::geteuid() }).unwrap();
        assert!(user_exists(&me));
        assert!(!user_exists("harar-no-such-user-7f3a"));
        assert!(!user_exists("bad\0name"));
    }

    #[test]
    fn a_state_folder_is_tightened_but_a_named_one_and_the_parents_never_are() {
        let dir = tempfile::tempdir().unwrap();
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let up = dir.path().join("state");
        let harar = up.join("harar");
        fs::create_dir_all(&harar).unwrap();
        fs::set_permissions(&up, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&harar, fs::Permissions::from_mode(0o755)).unwrap();

        create_private_dir(&harar).unwrap();
        assert_eq!(mode(&harar), 0o755, "a folder the person named is left as it is");
        make_private_dir(&harar, true).unwrap();
        assert_eq!(mode(&harar), 0o700);
        assert_eq!(mode(&up), 0o755, "never a parent");

        // Through a symlink nothing is changed.
        let elsewhere = dir.path().join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        fs::set_permissions(&elsewhere, fs::Permissions::from_mode(0o755)).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&elsewhere, &link).unwrap();
        make_private_dir(&link, true).unwrap();
        assert_eq!(mode(&elsewhere), 0o755);

        let fresh = dir.path().join("new/harar");
        create_private_dir(&fresh).unwrap();
        assert_eq!(mode(&fresh), 0o700, "created 0700");
    }

    #[test]
    fn a_lock_is_held_until_its_file_closes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("primary.lock");
        let held = lock_exclusive(&path).unwrap();
        assert!(lock_exclusive(&path).is_err());
        drop(held);
        assert!(lock_exclusive(&path).is_ok());
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }
}
