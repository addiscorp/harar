use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

pub mod agent;
pub mod approve;
pub mod edge;
pub mod get;
pub mod hosts;
pub mod identity;
pub mod key;
pub mod plugin;
pub mod put;
pub mod run;
pub mod secret_input;
pub mod sign;
pub mod ssh;
pub mod version;

const DEFAULT_SOCKET_PATH: &str = "/run/harar.sock";

#[derive(Debug, Parser)]
#[command(name = "harar", version, about = "Harar vault and token administration")]
pub struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run an org's primary: its policy, secrets and identity tokens.
    Serve(crate::primary::Serve),
    /// Run a remote machine broker (or manage its ML-DSA-65 machine key).
    Broker(crate::broker::BrokerCmd),
    Agent(agent::Agent),
    Unlock(agent::Unlock),
    Lock(agent::Lock),
    Status(agent::Status),
    Run(run::Run),
    Import(run::Import),
    Inject(run::Inject),
    Plugin(plugin::Plugin),
    Sign(sign::Sign),
    Ssh(ssh::Ssh),
    Get(get::Get),
    /// Where a secret may go.
    Hosts(hosts::Hosts),
    Put(put::Put),
    Token(identity::Token),
    Policy(identity::PolicyCmd),
    /// Your approver devices at a primary.
    Device(approve::DeviceCmd),
    Approvals(approve::Approvals),
    Approve(approve::Approve),
    Deny(approve::Deny),
    RecoveryCodes(approve::RecoveryCodes),
    Key(key::Key),
    /// harar edge: an optional, always-on member in your own Cloudflare, Vercel or Supabase account.
    Edge(edge::Edge),
    Version(version::Version),
}

#[derive(Debug, Args)]
pub struct SocketArgs {
    #[arg(long, env = "HARAR_SOCKET", default_value_os_t = default_socket())]
    socket: PathBuf,
}

/// On macOS harar runs as the signed-in user, so commands talk to that user's
/// agent; elsewhere to the system daemon.
fn default_socket() -> PathBuf {
    if cfg!(target_os = "macos") {
        crate::agent::default_socket_path()
    } else {
        PathBuf::from(DEFAULT_SOCKET_PATH)
    }
}

pub async fn run() -> anyhow::Result<()> {
    match Cli::parse().command {
        Command::Serve(cmd) => crate::primary::run(cmd).await,
        Command::Broker(cmd) => crate::broker::run(cmd).await,
        Command::Agent(cmd) => agent::run(cmd).await,
        Command::Unlock(cmd) => agent::unlock(cmd).await,
        Command::Lock(cmd) => agent::lock(cmd).await,
        Command::Status(cmd) => agent::status(cmd).await,
        Command::Run(cmd) => run::run(cmd).await,
        Command::Import(cmd) => run::import(cmd).await,
        Command::Inject(cmd) => run::inject(cmd).await,
        Command::Plugin(cmd) => plugin::run(cmd).await,
        Command::Sign(cmd) => sign::run(cmd).await,
        Command::Ssh(cmd) => ssh::run(cmd).await,
        Command::Get(cmd) => get::run(cmd).await,
        Command::Hosts(cmd) => hosts::run(cmd).await,
        Command::Put(cmd) => put::run(cmd).await,
        Command::Token(cmd) => identity::token(cmd).await,
        Command::Policy(cmd) => identity::policy(cmd).await,
        Command::Device(cmd) => approve::device(cmd).await,
        Command::Approvals(cmd) => approve::approvals(cmd).await,
        Command::Approve(cmd) => approve::approve(cmd).await,
        Command::Deny(cmd) => approve::deny(cmd).await,
        Command::RecoveryCodes(cmd) => approve::recovery_codes(cmd).await,
        Command::Key(cmd) => key::run(cmd).await,
        Command::Edge(cmd) => edge::run(cmd).await,
        Command::Version(cmd) => version::run(cmd),
    }
}

fn print_json<T: serde::Serialize>(value: &T) -> anyhow::Result<()> {
    println!("{}", serde_json::to_string(value)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn harar_dash_dash_version_says_what_harar_version_says() {
        let err = Cli::try_parse_from(["harar", "--version"]).expect_err("--version prints and stops");
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayVersion);
        assert_eq!(err.to_string().trim(), format!("harar {}", env!("CARGO_PKG_VERSION")));
    }

    #[test]
    fn socket_arg_defaults_to_daemon_socket_without_flag() {
        let _guard = ENV_LOCK.lock().unwrap();
        let previous = std::env::var_os("HARAR_SOCKET");
        restore_env("HARAR_SOCKET", None);

        let cli = SocketOnly::try_parse_from(["harar"]).unwrap();

        assert_eq!(cli.socket.socket, default_socket());
        restore_env("HARAR_SOCKET", previous);
    }

    #[test]
    fn socket_arg_honors_harar_socket_env_without_flag() {
        let _guard = ENV_LOCK.lock().unwrap();
        let previous = std::env::var_os("HARAR_SOCKET");
        let socket = "/tmp/harar-test.sock";
        restore_env("HARAR_SOCKET", Some(OsString::from(socket)));

        let cli = SocketOnly::try_parse_from(["harar"]).unwrap();

        assert_eq!(cli.socket.socket, PathBuf::from(socket));
        restore_env("HARAR_SOCKET", previous);
    }

    #[test]
    fn credential_commands_reject_secret_values_in_argv() {
        assert!(Cli::try_parse_from(["harar", "put", "DATABASE_URL", "postgres://secret@db"]).is_err());
    }

    #[derive(Debug, Parser)]
    struct SocketOnly {
        #[command(flatten)]
        socket: SocketArgs,
    }

    fn restore_env(key: &str, value: Option<OsString>) {
        // SAFETY: tests in this module serialize HARAR_SOCKET mutations with
        // ENV_LOCK and restore the original value before returning.
        unsafe {
            if let Some(value) = value {
                std::env::set_var(key, value);
            } else {
                std::env::remove_var(key);
            }
        }
    }
}
