use crate::cli::{SocketArgs, print_json};
use crate::mldsa;
use anyhow::{Context, Result, anyhow};
use clap::{Args, Subcommand, ValueEnum};
use harar::VaultClient;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

/// ML-DSA-65 (FIPS 204) signing keys kept in `harar agent`.
#[derive(Debug, Args)]
pub struct Sign {
    #[command(subcommand)]
    command: SignCommand,
}

#[derive(Debug, Subcommand)]
enum SignCommand {
    /// Generate a new ML-DSA-65 key inside `harar agent` and print its public key.
    Keygen(Keygen),
    /// Export an ML-DSA-65 public key without exposing its private seed.
    Pubkey(Pubkey),
    /// List ML-DSA-65 signing keys held in `harar agent`.
    List(List),
    /// Deterministically sign a message with an ML-DSA-65 key inside `harar agent`.
    #[command(alias = "data")]
    Message(Message),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum OutputFormat {
    Json,
    Hex,
}

#[derive(Debug, Args)]
struct Keygen {
    #[command(flatten)]
    socket: SocketArgs,
    /// Name of the signing key (stored inside the agent under a reserved prefix).
    name: String,
}

#[derive(Debug, Args)]
struct Pubkey {
    #[command(flatten)]
    socket: SocketArgs,
    /// Name of the signing key.
    name: String,
    /// Output format: `json` prints `{"ml_dsa_65":"..."}` (gild-trust root-keys.json shape);
    /// `hex` prints the raw 3904-char lowercase hex public key.
    #[arg(long, value_enum, default_value_t = OutputFormat::Json)]
    format: OutputFormat,
}

#[derive(Debug, Args)]
struct List {
    #[command(flatten)]
    socket: SocketArgs,
}

#[derive(Debug, Args)]
struct Message {
    #[command(flatten)]
    socket: SocketArgs,
    /// Name of the signing key.
    name: String,
    /// FIPS 204 context string (UTF-8, at most 255 bytes). Default: empty.
    #[arg(long, value_name = "UTF8", conflicts_with = "context_hex")]
    context: Option<String>,
    /// FIPS 204 context bytes as hex (at most 255 bytes). Default: empty.
    #[arg(long, value_name = "HEX", conflicts_with = "context")]
    context_hex: Option<String>,
    /// Read raw message bytes from PATH, or `-` for stdin (default: stdin).
    #[arg(long = "in", value_name = "PATH", conflicts_with = "hex")]
    input: Option<PathBuf>,
    /// Provide message bytes as hex.
    #[arg(long, value_name = "HEX", conflicts_with = "input")]
    hex: Option<String>,
    /// Output format: `json` prints `{"algorithm":"ml-dsa-65","ml_dsa_65":"..."}`;
    /// `hex` prints the raw 6618-char lowercase hex signature.
    #[arg(long, value_enum, default_value_t = OutputFormat::Json)]
    format: OutputFormat,
}

pub async fn run(cmd: Sign) -> Result<()> {
    match cmd.command {
        SignCommand::Keygen(cmd) => keygen(cmd).await,
        SignCommand::Pubkey(cmd) => pubkey(cmd).await,
        SignCommand::List(cmd) => list(cmd).await,
        SignCommand::Message(cmd) => message(cmd).await,
    }
}

async fn keygen(cmd: Keygen) -> Result<()> {
    if !mldsa::valid_name(&cmd.name) {
        return Err(anyhow!(
            "invalid signing key name {:?}: use 1-{} ASCII letters, digits, '.', '_' or '-', starting with a letter or digit and without '..'",
            cmd.name,
            mldsa::MAX_NAME_LEN
        ));
    }
    let key = VaultClient::from_socket_path(cmd.socket.socket)
        .sign_keygen(&cmd.name)
        .await
        .with_context(|| format!("generate ML-DSA-65 signing key {}", cmd.name))?;
    print_json(&key)
}

async fn pubkey(cmd: Pubkey) -> Result<()> {
    if !mldsa::valid_name(&cmd.name) {
        return Err(anyhow!("invalid signing key name {:?}", cmd.name));
    }
    let key = VaultClient::from_socket_path(cmd.socket.socket)
        .sign_pubkey(&cmd.name)
        .await
        .with_context(|| format!("export public key for {}", cmd.name))?;
    match cmd.format {
        OutputFormat::Json => print_json(&serde_json::json!({ "ml_dsa_65": key.ml_dsa_65 })),
        OutputFormat::Hex => {
            println!("{}", key.ml_dsa_65);
            Ok(())
        }
    }
}

async fn list(cmd: List) -> Result<()> {
    let keys = VaultClient::from_socket_path(cmd.socket.socket)
        .sign_list()
        .await?;
    print_json(&keys)
}

async fn message(cmd: Message) -> Result<()> {
    if !mldsa::valid_name(&cmd.name) {
        return Err(anyhow!("invalid signing key name {:?}", cmd.name));
    }
    let context = read_context(cmd.context, cmd.context_hex)?;
    let payload = read_message(cmd.input, cmd.hex)?;
    let signature = VaultClient::from_socket_path(cmd.socket.socket)
        .sign(&cmd.name, &payload, &context)
        .await
        .with_context(|| format!("sign with ML-DSA-65 key {}", cmd.name))?;
    match cmd.format {
        OutputFormat::Json => print_json(&signature),
        OutputFormat::Hex => {
            println!("{}", signature.ml_dsa_65);
            Ok(())
        }
    }
}

fn read_context(utf8: Option<String>, hex: Option<String>) -> Result<Vec<u8>> {
    let bytes = match (utf8, hex) {
        (Some(text), None) => text.into_bytes(),
        (None, Some(hex)) => {
            mldsa::decode_hex(hex.trim()).map_err(|err| anyhow!("invalid --context-hex: {err}"))?
        }
        (None, None) => Vec::new(),
        (Some(_), Some(_)) => unreachable!("clap rejects both --context and --context-hex"),
    };
    if bytes.len() > mldsa::MAX_CONTEXT_BYTES {
        return Err(anyhow!(
            "FIPS 204 context must be at most {} bytes (got {})",
            mldsa::MAX_CONTEXT_BYTES,
            bytes.len()
        ));
    }
    Ok(bytes)
}

fn read_message(input: Option<PathBuf>, hex: Option<String>) -> Result<Vec<u8>> {
    let bytes = if let Some(hex) = hex {
        mldsa::decode_hex(hex.trim()).map_err(|err| anyhow!("invalid --hex: {err}"))?
    } else if let Some(path) = input.filter(|path| path != Path::new("-")) {
        let file = File::open(&path).with_context(|| format!("open {}", path.display()))?;
        read_bounded(file).with_context(|| format!("read {}", path.display()))?
    } else {
        read_bounded(std::io::stdin()).context("read message from stdin")?
    };
    if bytes.len() > mldsa::MAX_MESSAGE_BYTES {
        return Err(anyhow!(
            "message exceeds {} bytes limit",
            mldsa::MAX_MESSAGE_BYTES
        ));
    }
    Ok(bytes)
}

fn read_bounded(reader: impl Read) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let limit = (mldsa::MAX_MESSAGE_BYTES + 1) as u64;
    reader.take(limit).read_to_end(&mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::Cli;
    use clap::Parser;

    #[test]
    fn sign_cli_flags_and_conflicts_parse_as_expected() {
        assert!(Cli::try_parse_from(["harar", "sign", "keygen", "gild-root"]).is_ok());
        assert!(Cli::try_parse_from(["harar", "sign", "pubkey", "gild-root"]).is_ok());
        assert!(
            Cli::try_parse_from(["harar", "sign", "pubkey", "gild-root", "--format", "hex"])
                .is_ok()
        );
        assert!(Cli::try_parse_from(["harar", "sign", "list"]).is_ok());
        assert!(
            Cli::try_parse_from([
                "harar",
                "sign",
                "message",
                "gild-root",
                "--context",
                "gild-trust/v1/entry",
                "--hex",
                "deadbeef"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "harar",
                "sign",
                "data",
                "gild-root",
                "--context-hex",
                "0102",
                "--in",
                "-"
            ])
            .is_ok()
        );

        // Mutually exclusive flags must be rejected.
        assert!(
            Cli::try_parse_from([
                "harar",
                "sign",
                "message",
                "gild-root",
                "--context",
                "a",
                "--context-hex",
                "61"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "harar",
                "sign",
                "message",
                "gild-root",
                "--in",
                "file.bin",
                "--hex",
                "61"
            ])
            .is_err()
        );
    }

    #[test]
    fn context_and_message_helpers_enforce_limits() {
        assert_eq!(
            read_context(Some("gild-trust/v1/entry".into()), None).unwrap(),
            b"gild-trust/v1/entry"
        );
        assert_eq!(
            read_context(None, Some("0a0b".into())).unwrap(),
            vec![0x0a, 0x0b]
        );
        assert!(read_context(Some("x".repeat(mldsa::MAX_CONTEXT_BYTES + 1)), None).is_err());
        assert!(read_context(None, Some("zz".into())).is_err());
        assert_eq!(
            read_message(None, Some("".into())).unwrap(),
            Vec::<u8>::new()
        );
        assert_eq!(
            read_message(None, Some("deadbeef".into())).unwrap(),
            vec![0xde, 0xad, 0xbe, 0xef]
        );
        assert!(read_message(None, Some("00".repeat(mldsa::MAX_MESSAGE_BYTES + 1))).is_err());
    }
}
