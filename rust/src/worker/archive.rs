//! Optional v1 verification receipts. Payment authorization always uses Solana.
use crate::journal;
use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use std::{
    path::Path,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

pub(super) struct Archive(Option<Mutex<Connection>>);

pub(super) struct Receipt {
    pub id: String,
    pub genesis: String,
    pub pool: String,
    pub recipient: String,
    pub fee: String,
    pub expiry: u64,
}

impl Receipt {
    pub fn as_json(&self) -> Value {
        json!({"id":self.id,"state":"proof_verified","genesis":self.genesis,"pool":self.pool,"recipient":self.recipient,
            "feeLamports":self.fee,"expirySlot":self.expiry,"settlementSignature":null})
    }
}

impl Archive {
    fn open(path: &Path) -> Result<Connection> {
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            journal::private_directory(dir)?;
        }
        let db = Connection::open(path)?;
        db.execute_batch(
            "PRAGMA journal_mode=WAL;
          CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY, genesis TEXT NOT NULL,
          pool TEXT NOT NULL, recipient TEXT NOT NULL, fee TEXT NOT NULL, expires INTEGER NOT NULL,
          created INTEGER NOT NULL);",
        )?;
        Ok(db)
    }

    pub fn new(file: Option<&Path>) -> Self {
        let db = file.and_then(|p| {
            Self::open(p)
                .map_err(|_| {
                    eprintln!("Optional receipt storage unavailable.");
                })
                .ok()
        });
        Self(db.map(Mutex::new))
    }

    pub fn get(&self, id: &str, genesis: &str) -> Result<Option<Receipt>> {
        let Some(db) = &self.0 else {
            return Ok(None);
        };
        let db = db.lock().unwrap_or_else(|p| p.into_inner());
        Ok(db
            .query_row(
                "SELECT id,genesis,pool,recipient,fee,expires FROM jobs WHERE id=? AND genesis=?",
                params![id, genesis],
                |row| {
                    let expiry: i64 = row.get(5)?;
                    Ok(Receipt {
                        id: row.get(0)?,
                        genesis: row.get(1)?,
                        pool: row.get(2)?,
                        recipient: row.get(3)?,
                        fee: row.get(4)?,
                        expiry: u64::try_from(expiry)
                            .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(5, expiry))?,
                    })
                },
            )
            .optional()?)
    }

    pub fn store(&self, job: &Receipt) -> u16 {
        if let Some(db) = &self.0 {
            let Ok(expiry) = i64::try_from(job.expiry) else {
                eprintln!("Receipt expiry outside the archive range.");
                return 201;
            };
            let db = db.lock().unwrap_or_else(|p| p.into_inner());
            match db.execute(
                "INSERT OR IGNORE INTO jobs VALUES (?,?,?,?,?,?,?)",
                params![
                    job.id,
                    job.genesis,
                    job.pool,
                    job.recipient,
                    job.fee,
                    expiry,
                    now()
                ],
            ) {
                Ok(0) => return 200,
                Ok(_) => (),
                Err(_) => eprintln!("Could not archive the verification receipt."),
            }
        }
        201
    }

    pub fn expire(&self) {
        if let Some(db) = &self.0 {
            let db = db.lock().unwrap_or_else(|p| p.into_inner());
            let _ = db.execute(
                "DELETE FROM jobs WHERE created < ?",
                [now().saturating_sub(30 * 86400000)],
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn receipt_scope_and_restart() -> Result<()> {
        let d = tempfile::tempdir()?;
        let file = d.path().join("archive.sqlite");
        let job = Receipt {
            id: "a".repeat(64),
            genesis: "test".to_owned(),
            pool: "1".to_owned(),
            recipient: "test-payer".to_owned(),
            fee: "100".to_owned(),
            expiry: 2345,
        };
        let db = Archive::new(Some(&file));
        assert_eq!(db.store(&job), 201);
        assert_eq!(db.store(&job), 200);
        assert!(db.get(&job.id, "other")?.is_none());
        drop(db);
        let reopened = Archive::new(Some(&file));
        let received = reopened
            .get(&job.id, "test")?
            .ok_or_else(|| anyhow::anyhow!("Missing receipt"))?;
        assert_eq!(received.as_json(), job.as_json());
        let stateless = Archive::new(None);
        assert_eq!(stateless.store(&job), 201);
        assert!(stateless.get(&job.id, "test")?.is_none());
        let unrepresentable = Receipt {
            id: "b".repeat(64),
            expiry: u64::MAX,
            ..job
        };
        reopened.store(&unrepresentable);
        assert!(reopened.get(&unrepresentable.id, "test")?.is_none());
        Ok(())
    }
}
