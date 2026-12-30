mod agent;
mod audit;
mod broker;
mod cli;
mod common;
mod dotenv;
#[cfg(target_os = "macos")]
mod enclave;
mod mask;
mod master_key;
mod mldsa;
mod primary;
mod screen;
mod ssh;
mod store;
mod template;
#[allow(dead_code)] // the seal lands before harar serves the Simien unseal protocol; the handler will call it
mod unseal;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    cli::run().await
}
