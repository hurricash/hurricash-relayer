#![forbid(unsafe_code)]
use anyhow::{Result, ensure};
use hurricash_server::{wire::Signer, worker::Service};
use std::path::Path;

#[tokio::main(worker_threads = 3)]
async fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [] => Service::load().await?.run().await,
        [cmd] if cmd == "check" => {
            println!("{}", Service::load().await?.check().await?);
            Ok(())
        }
        [cmd, path] if cmd == "provision" => {
            let path = Path::new(path);
            if !path.try_exists()? {
                Signer::generate_new(path)?;
            }
            let meta = path.symlink_metadata()?;
            use std::os::unix::fs::MetadataExt;
            ensure!(
                meta.is_file() && meta.mode() & 0o777 == 0o600 && meta.nlink() == 1,
                "Unexpected worker key permissions."
            );
            println!("{}", Signer::load(path)?.address());
            Ok(())
        }
        _ => anyhow::bail!("Usage: hc-relayer [check | provision KEYPAIR_PATH]"),
    }
}
