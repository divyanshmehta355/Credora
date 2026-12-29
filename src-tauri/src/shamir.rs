use std::collections::HashSet;

use sharks::{Share, Sharks};
use zeroize::Zeroizing;

use crate::crypto::{b64_decode, b64_encode};
use crate::error::{CredoraError, Result};
use crate::merkle::blake3_hex;

const SHARE_PREFIX: &str = "CREDORA-SHARE-v1";
const EXPECTED_SECRET_LEN: usize = 32;

fn share_checksum(set_id: &str, threshold: u8, total: u8, share_b64: &str) -> String {
    let payload = format!("{SHARE_PREFIX}.{set_id}.{threshold}.{total}.{share_b64}");
    blake3_hex(payload.as_bytes())[..16].to_string()
}

pub struct GeneratedShares {
    pub set_id: String,
    pub threshold: u8,
    pub total: u8,
    pub shares: Vec<String>,
}

/// Splits a 256-bit secret (VEK) into `total` shares requiring `threshold` to reconstruct.
pub fn split_secret(
    secret: &[u8; EXPECTED_SECRET_LEN],
    set_id: &str,
    threshold: u8,
    total: u8,
) -> Result<GeneratedShares> {
    if threshold < 2 || threshold > total || total > 15 {
        return Err(CredoraError::InvalidInput(
            "Threshold recovery requires 2 <= threshold <= total <= 15.".into(),
        ));
    }

    let sharks = Sharks(threshold);
    let dealer = sharks.dealer(secret);
    let raw_shares: Vec<Share> = dealer.take(total as usize).collect();

    let mut shares = Vec::with_capacity(raw_shares.len());
    for share in raw_shares {
        let bytes = Zeroizing::new(Vec::from(&share));
        let b64 = b64_encode(&bytes);
        let csum = share_checksum(set_id, threshold, total, &b64);
        shares.push(format!("{SHARE_PREFIX}.{set_id}.{threshold}.{total}.{b64}.{csum}"));
    }

    Ok(GeneratedShares {
        set_id: set_id.to_string(),
        threshold,
        total,
        shares,
    })
}

pub struct ParsedShare {
    pub set_id: String,
    pub threshold: u8,
    pub total: u8,
    pub index: u8,
    pub share: Share,
}

pub fn parse_and_validate_share(raw: &str) -> Result<ParsedShare> {
    let cleaned = raw.trim();
    let parts: Vec<&str> = cleaned.split('.').collect();
    if parts.len() != 6 || parts[0] != SHARE_PREFIX {
        return Err(CredoraError::InvalidInput(
            "Invalid Credora recovery share format.".into(),
        ));
    }

    let set_id = parts[1];
    let threshold: u8 = parts[2]
        .parse()
        .map_err(|_| CredoraError::InvalidInput("Invalid share threshold.".into()))?;
    let total: u8 = parts[3]
        .parse()
        .map_err(|_| CredoraError::InvalidInput("Invalid share total.".into()))?;
    let b64 = parts[4];
    let csum = parts[5];

    if threshold < 2 || threshold > total || total > 15 {
        return Err(CredoraError::InvalidInput("Invalid share parameters.".into()));
    }

    let expected = share_checksum(set_id, threshold, total, b64);
    if expected != csum {
        return Err(CredoraError::InvalidInput(
            "Recovery share checksum mismatch — share may be corrupted.".into(),
        ));
    }

    let bytes = Zeroizing::new(b64_decode(b64)?);
    let share = Share::try_from(bytes.as_slice())
        .map_err(|_| CredoraError::InvalidInput("Corrupted recovery share payload.".into()))?;
    let index = share.x.0;

    Ok(ParsedShare {
        set_id: set_id.to_string(),
        threshold,
        total,
        index,
        share,
    })
}

/// Validates compatibility and reconstructs the 256-bit secret when threshold is met.
pub fn recover_secret(share_strings: &[String]) -> Result<(String, Zeroizing<[u8; EXPECTED_SECRET_LEN]>)> {
    if share_strings.is_empty() {
        return Err(CredoraError::InvalidInput("No recovery shares provided.".into()));
    }

    let mut set_id: Option<String> = None;
    let mut threshold: u8 = 0;
    let mut total: u8 = 0;
    let mut seen_indices = HashSet::new();
    let mut parsed_shares = Vec::new();

    for raw in share_strings {
        if raw.trim().is_empty() {
            continue;
        }
        let ps = parse_and_validate_share(raw)?;
        match &set_id {
            None => {
                set_id = Some(ps.set_id.clone());
                threshold = ps.threshold;
                total = ps.total;
            }
            Some(existing) if existing != &ps.set_id || threshold != ps.threshold || total != ps.total => {
                return Err(CredoraError::InvalidInput(
                    "Recovery shares belong to different share sets.".into(),
                ));
            }
            _ => {}
        }
        if !seen_indices.insert(ps.index) {
            return Err(CredoraError::InvalidInput(
                "Duplicate recovery share detected.".into(),
            ));
        }
        parsed_shares.push(ps.share);
    }

    let set_id = set_id.ok_or_else(|| CredoraError::InvalidInput("No valid shares provided.".into()))?;
    if parsed_shares.len() < threshold as usize {
        return Err(CredoraError::InvalidInput(format!(
            "Need at least {threshold} distinct valid shares (received {}).",
            parsed_shares.len()
        )));
    }

    let sharks = Sharks(threshold);
    let recovered = Zeroizing::new(
        sharks
            .recover(parsed_shares.iter())
            .map_err(|_| CredoraError::InvalidRecoveryKey)?,
    );
    if recovered.len() != EXPECTED_SECRET_LEN {
        return Err(CredoraError::InvalidRecoveryKey);
    }

    let mut out = Zeroizing::new([0u8; EXPECTED_SECRET_LEN]);
    out.copy_from_slice(&recovered);
    Ok((set_id, out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shamir_3_of_5_roundtrip_and_failure_modes() {
        let secret = [0x5Au8; 32];
        let gen = split_secret(&secret, "set-abc", 3, 5).unwrap();
        assert_eq!(gen.shares.len(), 5);

        // Any 3 shares reconstruct the exact secret.
        let (sid, rec) = recover_secret(&[
            gen.shares[0].clone(),
            gen.shares[2].clone(),
            gen.shares[4].clone(),
        ])
        .unwrap();
        assert_eq!(sid, "set-abc");
        assert_eq!(*rec, secret);

        // Fewer than threshold fails cleanly.
        assert!(recover_secret(&gen.shares[..2]).is_err());

        // Duplicate share rejected.
        assert!(recover_secret(&[
            gen.shares[0].clone(),
            gen.shares[0].clone(),
            gen.shares[1].clone(),
        ])
        .is_err());

        // Corrupted checksum detected.
        let mut bad = gen.shares[0].clone();
        bad.push('0');
        assert!(parse_and_validate_share(&bad).is_err());

        // Shares from a different set are rejected.
        let other = split_secret(&secret, "set-xyz", 3, 5).unwrap();
        assert!(recover_secret(&[
            gen.shares[0].clone(),
            gen.shares[1].clone(),
            other.shares[2].clone(),
        ])
        .is_err());
    }
}
