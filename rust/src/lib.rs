#![forbid(unsafe_code)]

pub const MAINNET: &str = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d";
pub const DEVNET: &str = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG";
pub const CLASSIC: &str = "3WoU976rjkWaXLMAaBDMRdHGogdxZLxXChrSbqfWt1ks";
pub const POOL: &str = "3U99wa39kqXSvK2ni5MtAUUqjuWdU9brKZoRwmP7CcNL";
pub const SYSTEM: &str = "11111111111111111111111111111111";
pub const COMPUTE: &str = "ComputeBudget111111111111111111111111111111";

use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use solana_pubkey::Pubkey;
use std::{path::Path, str::FromStr, time::Duration};
use zeroize::Zeroizing;

pub fn helius_url(path: &Path) -> Result<url::Url> {
    let token =
        Zeroizing::new(std::fs::read_to_string(path).context("RPC credential unavailable")?);
    let secret = token.trim();
    ensure!(
        (16..=128).contains(&secret.len())
            && secret
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
        "Invalid Helius credential."
    );
    let mut url = url::Url::parse("https://mainnet.helius-rpc.com/")?;
    url.query_pairs_mut().append_pair("api-key", secret);
    Ok(url)
}

pub fn http_client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(20))
        .build()?)
}

pub fn key(value: &str) -> Result<[u8; 32]> {
    Ok(Pubkey::from_str(value)
        .context("Invalid public key")?
        .to_bytes())
}

pub fn pda(program: &str, seeds: &[&[u8]]) -> Result<String> {
    ensure!(
        seeds.len() < 16 && seeds.iter().all(|s| s.len() <= 32),
        "Invalid PDA seeds"
    );
    Ok(
        Pubkey::try_find_program_address(seeds, &Pubkey::from_str(program)?)
            .context("Invalid program address")?
            .0
            .to_string(),
    )
}

pub fn disc(kind: &str, name: &str) -> [u8; 8] {
    let mut out = [0; 8];
    out.copy_from_slice(&Sha256::digest(format!("{kind}:{name}"))[..8]);
    out
}

pub fn signature_bytes(s: &str) -> Result<[u8; 64]> {
    let mut out = [0_u8; 64];
    ensure!(
        (64..=88).contains(&s.len()) && bs58::decode(s).onto(&mut out)? == out.len(),
        "Invalid signature"
    );
    Ok(out)
}

pub mod chain;
pub mod classic;
mod guards;
pub mod http;
pub mod journal;
pub mod prepared;
pub mod proxy;
pub mod sponsor;
pub mod staged;
pub mod transport;
pub mod wire;
pub mod worker;
