//! Starts a real `harar agent` and drives it with the CLI, as a person would.
//! Uses a file-tier master key so nothing can prompt.

use age::secrecy::ExposeSecret;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

struct Agent {
    child: Child,
    socket: PathBuf,
    ssh_socket: PathBuf,
    state: PathBuf,
    _dir: tempfile::TempDir,
}

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn harar() -> Command {
    Command::new(env!("CARGO_BIN_EXE_harar"))
}

fn start_agent() -> Agent {
    let dir = tempfile::Builder::new().prefix("ha").tempdir().unwrap();
    let key = dir.path().join("master.key");
    fs::write(&key, age::x25519::Identity::generate().to_string().expose_secret()).unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o400)).unwrap();
    let socket = dir.path().join("agent.sock");
    let ssh_socket = dir.path().join("ssh.sock");
    let state = dir.path().join("vault.age");
    let child = harar()
        .args(["agent", "--socket"])
        .arg(&socket)
        .arg("--ssh-socket")
        .arg(&ssh_socket)
        .arg("--state")
        .arg(&state)
        .arg("--key")
        .arg(&key)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn harar agent");
    let deadline = Instant::now() + Duration::from_secs(10);
    while std::os::unix::net::UnixStream::connect(&socket).is_err() {
        assert!(Instant::now() < deadline, "agent did not listen on {}", socket.display());
        std::thread::sleep(Duration::from_millis(25));
    }
    Agent { child, socket, ssh_socket, state, _dir: dir }
}

fn run(args: &[&str], socket: &Path, stdin: Option<&str>) -> Output {
    let mut child = harar()
        .args(args)
        .arg("--socket")
        .arg(socket)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(input) = stdin {
        child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
    }
    drop(child.stdin.take());
    child.wait_with_output().unwrap()
}

fn json(output: &Output) -> serde_json::Value {
    assert!(output.status.success(), "harar failed: {}", String::from_utf8_lossy(&output.stderr));
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn secrets_round_trip_through_the_agent_and_stay_encrypted() {
    let agent = start_agent();
    assert_eq!(json(&run(&["status"], &agent.socket, None))["unlocked"], false);

    json(&run(&["put", "dev/neon/url", "--secret-stdin"], &agent.socket, Some("postgres://user:hunter2-very-secret@db\n")));
    assert_eq!(json(&run(&["status"], &agent.socket, None))["unlocked"], true);
    let got = json(&run(&["get", "dev/neon/url"], &agent.socket, None));
    assert_eq!(got["value"], "postgres://user:hunter2-very-secret@db");

    let on_disk = fs::read(&agent.state).unwrap();
    assert!(!on_disk.windows(20).any(|w| w == b"hunter2-very-secret@"));

    json(&run(&["lock"], &agent.socket, None));
    assert_eq!(json(&run(&["status"], &agent.socket, None))["unlocked"], false);
    let again = json(&run(&["get", "dev/neon/url"], &agent.socket, None));
    assert_eq!(again["value"], "postgres://user:hunter2-very-secret@db", "unlocks again from disk");
}

#[test]
fn a_second_agent_on_the_same_socket_is_refused() {
    let agent = start_agent();
    let output = harar()
        .args(["agent", "--socket"])
        .arg(&agent.socket)
        .arg("--ssh-socket")
        .arg(agent.socket.with_file_name("ssh2.sock"))
        .arg("--key")
        .arg(agent.socket.with_file_name("master.key"))
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("already listening"));
}

#[test]
fn agent_refuses_to_start_without_a_master_key() {
    let dir = tempfile::tempdir().unwrap();
    let output = harar()
        .args(["agent", "--socket"])
        .arg(dir.path().join("a.sock"))
        .arg("--ssh-socket")
        .arg(dir.path().join("s.sock"))
        .arg("--key")
        .arg(dir.path().join("missing.key"))
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("harar key init"));
}

fn run_in(dir: &Path, args: &[&str], socket: &Path) -> Output {
    harar()
        .current_dir(dir)
        .args(args)
        .env("HARAR_SOCKET", socket)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

#[test]
fn run_resolves_references_and_masks_them_in_output() {
    let agent = start_agent();
    json(&run(&["put", "dev/app/db"], &agent.socket, Some("postgres://u:s3cret-pw@db\n")));
    let dir = agent.socket.parent().unwrap();
    fs::write(dir.join(".env"), "DATABASE_URL=harar://dev/app/db\nPLAIN=visible\n").unwrap();

    let masked = run_in(dir, &["run", "--env-file", ".env", "--", "sh", "-c", "echo url=$DATABASE_URL plain=$PLAIN; echo err=$DATABASE_URL >&2"], &agent.socket);
    assert!(masked.status.success());
    assert_eq!(String::from_utf8_lossy(&masked.stdout), "url=<concealed by harar> plain=visible\n");
    assert_eq!(String::from_utf8_lossy(&masked.stderr), "err=<concealed by harar>\n");

    let sees = run_in(dir, &["run", "--env-file", ".env", "--", "sh", "-c", "test \"$DATABASE_URL\" = 'postgres://u:s3cret-pw@db' && echo match"], &agent.socket);
    assert_eq!(String::from_utf8_lossy(&sees.stdout), "match\n", "the command gets the real value");

    let raw = run_in(dir, &["run", "--no-masking", "--env-file", ".env", "--", "sh", "-c", "echo $DATABASE_URL"], &agent.socket);
    assert_eq!(String::from_utf8_lossy(&raw.stdout), "postgres://u:s3cret-pw@db\n");
}

#[test]
fn run_passes_the_exit_code_through() {
    let agent = start_agent();
    json(&run(&["put", "dev/x"], &agent.socket, Some("v\n")));
    let dir = agent.socket.parent().unwrap();
    let out = run_in(dir, &["run", "--", "sh", "-c", "exit 7"], &agent.socket);
    assert_eq!(out.status.code(), Some(7));
}

#[test]
fn run_refuses_to_start_when_a_reference_is_missing() {
    let agent = start_agent();
    let dir = agent.socket.parent().unwrap();
    let marker = dir.join("started");
    fs::write(dir.join(".env"), "TOKEN=harar://dev/nope\n").unwrap();
    let out = run_in(dir, &["run", "--env-file", ".env", "--", "touch", marker.to_str().unwrap()], &agent.socket);

    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("TOKEN refers to harar://dev/nope"));
    assert!(!marker.exists(), "the command must not start");
}

#[test]
fn import_moves_values_into_the_vault_and_rewrites_the_file() {
    let agent = start_agent();
    let dir = agent.socket.parent().unwrap();
    let env = dir.join(".env");
    fs::write(&env, "# app settings\nAPI_KEY=sk_live_abc123\nexport REGION=\"us east\"\nALREADY=harar://dev/other\nEMPTY=\n").unwrap();
    fs::set_permissions(&env, fs::Permissions::from_mode(0o640)).unwrap();

    let out = json(&run_in(dir, &["import", ".env", "--prefix", "dev/site"], &agent.socket));
    assert_eq!(out["stored"], serde_json::json!(["dev/site/API_KEY", "dev/site/REGION"]));

    let text = fs::read_to_string(&env).unwrap();
    assert_eq!(text, "# app settings\nAPI_KEY=harar://dev/site/API_KEY\nexport REGION=harar://dev/site/REGION\nALREADY=harar://dev/other\nEMPTY=\n");
    assert!(!text.contains("sk_live_abc123"));
    assert_eq!(fs::metadata(&env).unwrap().permissions().mode() & 0o777, 0o640);
    assert_eq!(json(&run(&["get", "dev/site/REGION"], &agent.socket, None))["value"], "us east");
}

#[test]
fn import_leaves_the_file_alone_when_the_vault_refuses() {
    let dir = tempfile::tempdir().unwrap();
    let env = dir.path().join(".env");
    fs::write(&env, "API_KEY=sk_live_abc123\n").unwrap();
    let out = run_in(dir.path(), &["import", ".env"], &dir.path().join("no-agent.sock"));

    assert!(!out.status.success());
    assert_eq!(fs::read_to_string(&env).unwrap(), "API_KEY=sk_live_abc123\n");
}

#[test]
fn inject_fills_a_template_into_a_private_file() {
    let agent = start_agent();
    json(&run(&["put", "dev/cf/token"], &agent.socket, Some("cf-token-xyz\n")));
    let dir = agent.socket.parent().unwrap();
    fs::write(dir.join("wrangler.tpl.toml"), "name = \"site\"\napi_token = \"{{ harar://dev/cf/token }}\"\n").unwrap();
    fs::write(dir.join("wrangler.toml"), "stale").unwrap();
    fs::set_permissions(dir.join("wrangler.toml"), fs::Permissions::from_mode(0o644)).unwrap();

    let out = run_in(dir, &["inject", "-i", "wrangler.tpl.toml", "-o", "wrangler.toml"], &agent.socket);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(fs::read_to_string(dir.join("wrangler.toml")).unwrap(), "name = \"site\"\napi_token = \"cf-token-xyz\"\n");
    assert_eq!(fs::metadata(dir.join("wrangler.toml")).unwrap().permissions().mode() & 0o777, 0o600);

    fs::write(dir.join("bad.tpl"), "x = \"{{ harar://dev/missing }}\"\n").unwrap();
    let bad = run_in(dir, &["inject", "-i", "bad.tpl", "-o", "bad.out"], &agent.socket);
    assert!(!bad.status.success());
    assert!(!dir.join("bad.out").exists(), "nothing is written when a reference is missing");
}

#[test]
fn plugin_hands_the_token_to_the_tool_for_that_call_only() {
    let agent = start_agent();
    let dir = agent.socket.parent().unwrap();
    let bin = dir.join("bin");
    fs::create_dir(&bin).unwrap();
    let record = dir.join("seen");
    fs::write(bin.join("gh"), format!("#!/bin/sh\nprintf '%s|%s' \"$GH_TOKEN\" \"$*\" > {}\n", record.display())).unwrap();
    fs::set_permissions(bin.join("gh"), fs::Permissions::from_mode(0o755)).unwrap();

    let mut init = harar()
        .args(["plugin", "init", "gh", "--secret-stdin"])
        .env("HARAR_SOCKET", &agent.socket)
        .env("HOME", dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    init.stdin.take().unwrap().write_all(b"ghp_example_token\n").unwrap();
    let init = json(&init.wait_with_output().unwrap());
    assert_eq!(init["alias"], "alias gh='harar plugin run gh --'");

    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let out = harar()
        .args(["plugin", "run", "gh", "--", "pr", "list", "--limit", "5"])
        .env("HARAR_SOCKET", &agent.socket)
        .env("PATH", path)
        .env_remove("GH_TOKEN")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(fs::read_to_string(&record).unwrap(), "ghp_example_token|pr list --limit 5");
}

#[test]
fn openssh_lists_and_signs_with_a_vault_key_like_git_does() {
    let agent = start_agent();
    let dir = agent.socket.parent().unwrap();
    let made = json(&run(&["ssh", "keygen", "git-signing", "--comment", "sami@imac"], &agent.socket, None));
    let public = made["public_key"].as_str().unwrap().to_string();
    assert!(public.starts_with("ssh-ed25519 ") && public.ends_with(" sami@imac"));

    let listed = Command::new("ssh-add").arg("-L").env("SSH_AUTH_SOCK", &agent.ssh_socket).output().unwrap();
    assert!(listed.status.success(), "{}", String::from_utf8_lossy(&listed.stderr));
    assert_eq!(String::from_utf8_lossy(&listed.stdout).trim(), public);

    // `git commit -S` with gpg.format=ssh runs exactly this.
    let pubkey = dir.join("signing.pub");
    fs::write(&pubkey, format!("{public}\n")).unwrap();
    let message = dir.join("commit.txt");
    fs::write(&message, "tree 4b825dc\n\nsigned by harar\n").unwrap();
    let signed = Command::new("ssh-keygen")
        .args(["-Y", "sign", "-n", "git", "-f"])
        .arg(&pubkey)
        .arg(&message)
        .env("SSH_AUTH_SOCK", &agent.ssh_socket)
        .output()
        .unwrap();
    assert!(signed.status.success(), "{}", String::from_utf8_lossy(&signed.stderr));

    let allowed = dir.join("allowed_signers");
    fs::write(&allowed, format!("sami@imac {public}\n")).unwrap();
    let verified = Command::new("ssh-keygen")
        .args(["-Y", "verify", "-n", "git", "-I", "sami@imac", "-f"])
        .arg(&allowed)
        .arg("-s")
        .arg(message.with_extension("txt.sig"))
        .stdin(fs::File::open(&message).unwrap())
        .output()
        .unwrap();
    assert!(verified.status.success(), "{}", String::from_utf8_lossy(&verified.stderr));
    assert!(String::from_utf8_lossy(&verified.stdout).contains("Good \"git\" signature for sami@imac"));
}

/// `harar agent` as a person runs it: no --socket or --state, so every path is
/// the default one, in `<dir>/home` and, on Linux, `<dir>/run` for
/// `$XDG_RUNTIME_DIR`.
fn harar_as_user(dir: &Path) -> Command {
    let mut command = harar();
    command.env("HOME", dir.join("home")).env("XDG_RUNTIME_DIR", dir.join("run"));
    command
}

fn default_of(help: &str, flag: &str) -> PathBuf {
    let after = &help[help.find(flag).unwrap_or_else(|| panic!("{flag} in:\n{help}"))..];
    let start = after.find("[default: ").unwrap() + "[default: ".len();
    // clap quotes a default with a space in it (Application Support).
    PathBuf::from(after[start..start + after[start..].find(']').unwrap()].trim_matches('"'))
}

#[test]
fn the_vault_is_never_kept_in_xdg_runtime_dir() {
    let dir = tempfile::Builder::new().prefix("ha").tempdir().unwrap();
    let help = harar_as_user(dir.path()).args(["agent", "--help"]).output().unwrap();
    assert!(help.status.success());
    let help = String::from_utf8(help.stdout).unwrap();
    let vault = default_of(&help, "--state");
    assert!(vault.starts_with(dir.path().join("home")), "{}", vault.display());
    assert!(!vault.starts_with(dir.path().join("run")), "the vault would be emptied at logout: {}", vault.display());
    if cfg!(target_os = "linux") {
        assert_eq!(vault, dir.path().join("home/.local/state/harar/vault.age"));
        assert_eq!(default_of(&help, "--socket"), dir.path().join("run/harar/agent.sock"), "sockets stay in the runtime folder");
        assert_eq!(default_of(&help, "--ssh-socket"), dir.path().join("run/harar/ssh.sock"));
    }
    if cfg!(target_os = "macos") {
        assert_eq!(vault, dir.path().join("home/Library/Application Support/harar/vault.age"), "nothing moves on a Mac");
    }
}

/// Starts `harar agent` with only --key, waits for its socket, and returns it.
#[cfg(target_os = "linux")]
fn start_default_agent(dir: &Path, key: &Path) -> Child {
    let socket = dir.join("run/harar/agent.sock");
    let child = harar_as_user(dir)
        .arg("agent")
        .arg("--key")
        .arg(key)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn harar agent");
    let deadline = Instant::now() + Duration::from_secs(10);
    while std::os::unix::net::UnixStream::connect(&socket).is_err() {
        assert!(Instant::now() < deadline, "agent did not listen on {}", socket.display());
        std::thread::sleep(Duration::from_millis(25));
    }
    // The socket takes connections from the moment it is bound, before the
    // vault is moved; an answer means the agent is past that.
    json(&run(&["status"], &socket, None));
    child
}

#[cfg(target_os = "linux")]
fn stop(mut child: Child) -> String {
    use std::io::Read;
    child.kill().unwrap();
    child.wait().unwrap();
    let mut stderr = String::new();
    child.stderr.take().unwrap().read_to_string(&mut stderr).unwrap();
    stderr
}

#[cfg(target_os = "linux")]
#[test]
fn an_older_agents_vault_moves_out_of_the_runtime_folder_and_still_opens() {
    let dir = tempfile::Builder::new().prefix("ha").tempdir().unwrap();
    let key = dir.path().join("master.key");
    fs::write(&key, age::x25519::Identity::generate().to_string().expose_secret()).unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o400)).unwrap();
    let old = dir.path().join("run/harar/vault.age");
    let socket = dir.path().join("run/harar/agent.sock");

    // An agent that keeps its vault where an older harar did:
    // $XDG_RUNTIME_DIR/harar/vault.age, written 0600.
    let older = harar_as_user(dir.path())
        .arg("agent")
        .arg("--state")
        .arg(&old)
        .arg("--key")
        .arg(&key)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while std::os::unix::net::UnixStream::connect(&socket).is_err() {
        assert!(Instant::now() < deadline, "agent did not listen on {}", socket.display());
        std::thread::sleep(Duration::from_millis(25));
    }
    json(&run(&["put", "dev/neon/url", "--secret-stdin"], &socket, Some("postgres://kept-across-the-move\n")));
    let older_said = stop(older);
    assert!(!older_said.contains("moved the vault"), "a vault named with --state is never moved: {older_said}");
    let sealed = fs::read(&old).unwrap();
    assert_eq!(fs::metadata(&old).unwrap().permissions().mode() & 0o777, 0o600);

    // This harar, started the way a person starts it.
    let agent = start_default_agent(dir.path(), &key);
    let state = dir.path().join("home/.local/state/harar/vault.age");
    assert_eq!(fs::read(&state).unwrap(), sealed, "the same bytes, in the state folder");
    assert_eq!(fs::metadata(&state).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(fs::metadata(state.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);
    assert!(!old.exists(), "nothing left in the runtime folder");
    let got = json(&run(&["get", "dev/neon/url"], &socket, None));
    assert_eq!(got["value"], "postgres://kept-across-the-move");
    let said = stop(agent);
    assert_eq!(
        said.lines().filter(|line| line.contains("moved the vault")).collect::<Vec<_>>(),
        [format!("harar agent moved the vault from {} to {}", old.display(), state.display())],
        "one line says so: {said}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn an_agent_with_a_vault_in_both_places_refuses_to_start_and_touches_neither() {
    let dir = tempfile::Builder::new().prefix("ha").tempdir().unwrap();
    let key = dir.path().join("master.key");
    fs::write(&key, age::x25519::Identity::generate().to_string().expose_secret()).unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o400)).unwrap();
    let old = dir.path().join("run/harar/vault.age");
    let state = dir.path().join("home/.local/state/harar/vault.age");
    for (path, bytes) in [(&old, "the older vault"), (&state, "the newer vault")] {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let mut child = harar_as_user(dir.path())
        .arg("agent")
        .arg("--key")
        .arg(&key)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            let said = stop(child);
            panic!("the agent started with a vault in both places: {said}");
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let output = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains(&old.display().to_string()) && stderr.contains(&state.display().to_string()), "names both: {stderr}");
    assert_eq!(fs::read_to_string(&old).unwrap(), "the older vault");
    assert_eq!(fs::read_to_string(&state).unwrap(), "the newer vault");
}

/// Where `harar_as_user(dir)` keeps its state.
fn state_folder(dir: &Path) -> PathBuf {
    if cfg!(target_os = "macos") {
        dir.join("home/Library/Application Support/harar")
    } else {
        dir.join("home/.local/state/harar")
    }
}

fn mode_of(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn harar_edge_keeps_the_state_folder_private_whoever_made_it() {
    // A port nothing listens on: the pair fails after the device key is made.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    for made_loose_before in [false, true] {
        let dir = tempfile::Builder::new().prefix("ha").tempdir().unwrap();
        let state = state_folder(dir.path());
        let up = state.parent().unwrap().to_path_buf();
        if made_loose_before {
            // As an older `harar edge` left it: 0755, in a 0755 parent.
            fs::create_dir_all(&state).unwrap();
            fs::set_permissions(&up, fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(&state, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let mut pair = harar_as_user(dir.path())
            .args(["edge", "pair", &format!("http://127.0.0.1:{closed}"), "--file-key", "--name", "t", "--secret-stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        pair.stdin.take().unwrap().write_all(b"ABCD-EFGH\n").unwrap();
        let pair = pair.wait_with_output().unwrap();
        assert!(!pair.status.success(), "nothing listens on {closed}");

        assert_eq!(mode_of(&state), 0o700, "the state folder (made loose before: {made_loose_before})");
        assert_eq!(mode_of(&state.join("edge-keys")), 0o700, "edge-keys (made loose before: {made_loose_before})");
        if made_loose_before {
            assert_eq!(mode_of(&up), 0o755, "a parent of the state folder is never changed");
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn an_agent_makes_a_state_folder_harar_edge_left_open_private() {
    let dir = tempfile::Builder::new().prefix("ha").tempdir().unwrap();
    let key = dir.path().join("master.key");
    fs::write(&key, age::x25519::Identity::generate().to_string().expose_secret()).unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o400)).unwrap();
    let state = state_folder(dir.path());
    fs::create_dir_all(&state).unwrap();
    fs::set_permissions(state.parent().unwrap(), fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o755)).unwrap();

    let agent = start_default_agent(dir.path(), &key);
    assert_eq!(mode_of(&state), 0o700);
    assert_eq!(mode_of(state.parent().unwrap()), 0o755, "never a parent");
    stop(agent);
}

fn decode_hex(text: &str) -> Vec<u8> {
    let (pairs, remainder) = text.as_bytes().as_chunks::<2>();
    assert!(remainder.is_empty());
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn verify_mldsa65(pk_hex: &str, message: &[u8], context: &[u8], sig_hex: &str) -> bool {
    use ml_dsa::{MlDsa65, Signature, VerifyingKey};
    let pk_bytes = decode_hex(pk_hex);
    let pk_arr = pk_bytes.as_slice().try_into().unwrap();
    let vk = VerifyingKey::<MlDsa65>::decode(&pk_arr);
    let sig_bytes = decode_hex(sig_hex);
    let sig_arr = sig_bytes.as_slice().try_into().unwrap();
    let sig = Signature::<MlDsa65>::decode(&sig_arr).unwrap();
    vk.verify_with_context(message, context, &sig)
}

#[test]
fn mldsa65_signing_end_to_end_via_cli_and_vault_client() {
    let agent = start_agent();
    let dir = agent.socket.parent().unwrap();

    // Generate key inside the agent.
    let made = json(&run(&["sign", "keygen", "gild-root"], &agent.socket, None));
    assert_eq!(made["name"], "gild-root");
    assert_eq!(made["algorithm"], "ml-dsa-65");
    let pk_hex = made["ml_dsa_65"].as_str().unwrap().to_string();
    assert_eq!(pk_hex.len(), 1952 * 2);

    // Duplicate keygen is refused.
    let dup = run(&["sign", "keygen", "gild-root"], &agent.socket, None);
    assert!(!dup.status.success());
    assert!(String::from_utf8_lossy(&dup.stderr).contains("already_exists"));

    // Export public key in default JSON (gild-trust root-keys.json shape) and raw hex.
    let pub_json = json(&run(&["sign", "pubkey", "gild-root"], &agent.socket, None));
    assert_eq!(pub_json, serde_json::json!({ "ml_dsa_65": pk_hex }));
    let pub_hex_out = run(&["sign", "pubkey", "gild-root", "--format", "hex"], &agent.socket, None);
    assert!(pub_hex_out.status.success());
    assert_eq!(String::from_utf8_lossy(&pub_hex_out.stdout).trim(), pk_hex);

    // Raw reserved vault key cannot be read via `harar get`.
    let leaked = run(&["get", "harar:mldsa65:gild-root"], &agent.socket, None);
    assert!(!leaked.status.success());
    assert!(String::from_utf8_lossy(&leaked.stderr).contains("reserved_key"));

    // Sign via stdin, --in <path>, and --hex with FIPS 204 context.
    let msg = b"gild root trust entry";
    let ctx = b"gild-trust/v1/entry";
    let sig_stdin = json(&run(
        &["sign", "message", "gild-root", "--context", "gild-trust/v1/entry"],
        &agent.socket,
        Some("gild root trust entry"),
    ));
    assert_eq!(sig_stdin["algorithm"], "ml-dsa-65");
    let sig_hex = sig_stdin["ml_dsa_65"].as_str().unwrap().to_string();
    assert_eq!(sig_hex.len(), 3309 * 2);
    assert!(verify_mldsa65(&pk_hex, msg, ctx, &sig_hex));
    assert!(!verify_mldsa65(&pk_hex, msg, b"wrong-ctx", &sig_hex));

    let msg_file = dir.join("entry.bin");
    fs::write(&msg_file, msg).unwrap();
    let sig_file = json(&run(
        &["sign", "message", "gild-root", "--context", "gild-trust/v1/entry", "--in", msg_file.to_str().unwrap()],
        &agent.socket,
        None,
    ));
    assert_eq!(sig_file["ml_dsa_65"], sig_hex);

    let sig_hex_input = json(&run(
        &["sign", "message", "gild-root", "--context-hex", "67696c642d74727573742f76312f656e747279", "--hex", "67696c6420726f6f7420747275737420656e747279"],
        &agent.socket,
        None,
    ));
    assert_eq!(sig_hex_input["ml_dsa_65"], sig_hex);

    // Lock and reload from encrypted vault on disk, then verify via VaultClient over Unix socket.
    json(&run(&["lock"], &agent.socket, None));
    assert_eq!(json(&run(&["status"], &agent.socket, None))["unlocked"], false);

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let client = harar::VaultClient::from_socket_path(&agent.socket);
        let pub_after = client.sign_pubkey("gild-root").await.unwrap();
        assert_eq!(pub_after.ml_dsa_65, pk_hex);
        let sig_after = client.sign("gild-root", msg, ctx).await.unwrap();
        assert_eq!(sig_after.ml_dsa_65, sig_hex);

        let agent_key = client.sign_keygen("agent-ava").await.unwrap();
        assert_eq!(agent_key.algorithm, "ml-dsa-65");
        let list = client.sign_list().await.unwrap();
        let names: Vec<&str> = list.iter().map(|k| k.name.as_str()).collect();
        assert_eq!(names, ["agent-ava", "gild-root"]);
    });
}
