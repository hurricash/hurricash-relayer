#![forbid(unsafe_code)]
use anyhow::{Context, Result};
use hurricash_server::{http, proxy::Proxy};
use std::path::Path;
use tokio::net::TcpListener;

#[tokio::main(worker_threads = 2)]
async fn main() -> Result<()> {
    let path =
        std::env::var_os("HC_HELIUS_KEY_FILE").context("Missing Mainnet RPC credential file.")?;
    let port = std::env::var("HC_RPC_PORT")
        .unwrap_or_else(|_| "19462".to_owned())
        .parse::<u16>()?;
    let proxy = Proxy::from_file(Path::new(&path))?;
    let listener = TcpListener::bind(("127.0.0.1", port)).await?;
    http::serve(listener, proxy.router(), 5, http::shutdown()?).await
}
