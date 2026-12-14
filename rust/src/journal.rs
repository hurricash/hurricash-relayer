//! Persist intent before broadcasting. Rename and sync the parent directory so
//! reopening a worker after an interruption sees either complete record.
use anyhow::{Context, Result, ensure};
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::Path,
};

pub fn private_directory(path: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(path)?;
    ensure!(
        path.symlink_metadata()?.is_dir(),
        "Invalid state directory."
    );
    Ok(())
}

pub async fn persist(path: &Path, data: &[u8]) -> Result<()> {
    let path = path.to_owned();
    let data = data.to_vec();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let parent = path.parent().context("Missing journal directory.")?;
        private_directory(parent)?;
        let mut nonce = [0; 16];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| anyhow::anyhow!("No randomness."))?;
        let tmp = parent.join(format!(".hc-{}.tmp", hex::encode(nonce)));
        let mut f = OpenOptions::new()
            .create_new(true)
            .mode(0o600)
            .write(true)
            .open(&tmp)?;
        let result = (|| -> Result<()> {
            f.write_all(&data)?;
            f.sync_all()?;
            fs::rename(&tmp, &path)?;
            File::open(parent)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result
    })
    .await?
}

pub async fn remove(path: &Path) -> Result<()> {
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || -> Result<()> {
        match fs::remove_file(&path) {
            Ok(()) => {
                File::open(path.parent().context("Missing journal directory.")?)?.sync_all()?
            }
            Err(e) if e.kind() == ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
        Ok(())
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;
    #[tokio::test]
    async fn replaces_complete_record_with_owner_only_access() -> Result<()> {
        let root = tempfile::tempdir()?;
        let file = root.path().join("jobs/payout.json");
        persist(&file, b"first").await?;
        persist(&file, b"second").await?;
        assert_eq!(fs::read(&file)?, b"second");
        assert_eq!(fs::metadata(&file)?.mode() & 0o777, 0o600);
        remove(&file).await?;
        remove(&file).await?;
        assert!(!file.exists());
        Ok(())
    }
}
