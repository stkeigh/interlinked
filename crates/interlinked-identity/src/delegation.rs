//! Bounded Ed25519 capability delegation chains with monotonic scope and expiry attenuation.

use std::fmt;

use interlinked_crypto::{ct_eq, ed25519_public_key, ed25519_sign, ed25519_verify};

/// Maximum permitted number of hops in a [`DelegatedLease`] chain.
pub const MAX_DELEGATION_DEPTH: u8 = 4;

const DELEGATED_LEASE_DOMAIN: &[u8] = b"interlinked-identity:delegated-lease:v1\0";
const DELEGATED_LEASE_MSG_LEN: usize = DELEGATED_LEASE_DOMAIN.len() + 1 + 32 + 32 + 8 + 8 + 16;

/// Signed capability lease binding an issuer Ed25519 key to a subject Ed25519 key with a bounded
/// scope bitmask and millisecond expiry timestamp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegatedLease {
    pub depth: u8,
    pub issuer_pub: [u8; 32],
    pub subject_pub: [u8; 32],
    pub scope_mask: u64,
    pub expires_at_ms: u64,
    pub nonce: [u8; 16],
    pub signature: [u8; 64],
}

/// Errors emitted while validating a [`DelegatedLease`] chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DelegationError {
    EmptyChain,
    DepthExceeded,
    BrokenIssuerLink,
    ScopeEscalation,
    ExpiryEscalation,
    LeaseExpired,
    InvalidSignature,
}

impl fmt::Display for DelegationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyChain => f.write_str("Delegation chain must not be empty"),
            Self::DepthExceeded => write!(
                f,
                "Delegation chain depth exceeds maximum ({MAX_DELEGATION_DEPTH}) or is out of sequence"
            ),
            Self::BrokenIssuerLink => {
                f.write_str("Delegation lease issuer does not match expected parent subject")
            }
            Self::ScopeEscalation => {
                f.write_str("Delegation lease widens scope_mask beyond parent lease")
            }
            Self::ExpiryEscalation => {
                f.write_str("Delegation lease extends expires_at_ms beyond parent lease")
            }
            Self::LeaseExpired => f.write_str("Delegation lease is expired at verification time"),
            Self::InvalidSignature => f.write_str("Invalid Ed25519 signature on delegated lease"),
        }
    }
}

impl std::error::Error for DelegationError {}

/// Builds the domain-separated canonical signing message bytes for a delegated lease.
fn signing_message(
    depth: u8,
    issuer_pub: &[u8; 32],
    subject_pub: &[u8; 32],
    scope_mask: u64,
    expires_at_ms: u64,
    nonce: &[u8; 16],
) -> [u8; DELEGATED_LEASE_MSG_LEN] {
    let mut msg = [0u8; DELEGATED_LEASE_MSG_LEN];
    msg[0..40].copy_from_slice(DELEGATED_LEASE_DOMAIN);
    msg[40] = depth;
    msg[41..73].copy_from_slice(issuer_pub);
    msg[73..105].copy_from_slice(subject_pub);
    msg[105..113].copy_from_slice(&scope_mask.to_le_bytes());
    msg[113..121].copy_from_slice(&expires_at_ms.to_le_bytes());
    msg[121..137].copy_from_slice(nonce);
    msg
}

/// Signs a [`DelegatedLease`] from `issuer_seed` to `subject_pub`.
#[must_use]
pub fn sign_delegated_lease(
    issuer_seed: &[u8; 32],
    subject_pub: [u8; 32],
    depth: u8,
    scope_mask: u64,
    expires_at_ms: u64,
    nonce: [u8; 16],
) -> DelegatedLease {
    let issuer_pub = ed25519_public_key(issuer_seed);
    let msg = signing_message(
        depth,
        &issuer_pub,
        &subject_pub,
        scope_mask,
        expires_at_ms,
        &nonce,
    );
    let signature = ed25519_sign(issuer_seed, &msg);
    DelegatedLease {
        depth,
        issuer_pub,
        subject_pub,
        scope_mask,
        expires_at_ms,
        nonce,
        signature,
    }
}

fn verify_lease_hop(
    idx: usize,
    lease: &DelegatedLease,
    expected_issuer: &[u8; 32],
    parent_bounds: Option<(u64, u64)>,
    now_ms: u64,
) -> Result<(), DelegationError> {
    if usize::from(lease.depth) != idx {
        return Err(DelegationError::DepthExceeded);
    }
    if !ct_eq(&lease.issuer_pub, expected_issuer) {
        return Err(DelegationError::BrokenIssuerLink);
    }
    let msg = signing_message(
        lease.depth,
        &lease.issuer_pub,
        &lease.subject_pub,
        lease.scope_mask,
        lease.expires_at_ms,
        &lease.nonce,
    );
    if !ed25519_verify(&lease.issuer_pub, &msg, &lease.signature) {
        return Err(DelegationError::InvalidSignature);
    }
    if lease.expires_at_ms <= now_ms {
        return Err(DelegationError::LeaseExpired);
    }
    if let Some((parent_scope, parent_expiry)) = parent_bounds {
        if (lease.scope_mask & !parent_scope) != 0 {
            return Err(DelegationError::ScopeEscalation);
        }
        if lease.expires_at_ms > parent_expiry {
            return Err(DelegationError::ExpiryEscalation);
        }
    }
    Ok(())
}

/// Verifies a bounded, monotonically attenuated [`DelegatedLease`] chain anchored at `root_pub`
/// and returns the final attenuated `scope_mask`.
pub fn verify_delegation_chain(
    root_pub: &[u8; 32],
    chain: &[DelegatedLease],
    now_ms: u64,
) -> Result<u64, DelegationError> {
    if chain.is_empty() {
        return Err(DelegationError::EmptyChain);
    }
    if chain.len() > usize::from(MAX_DELEGATION_DEPTH) {
        return Err(DelegationError::DepthExceeded);
    }

    let mut expected_issuer = root_pub;
    let mut parent_bounds: Option<(u64, u64)> = None;
    let mut final_scope = 0u64;

    for (idx, lease) in chain.iter().enumerate() {
        verify_lease_hop(idx, lease, expected_issuer, parent_bounds, now_ms)?;
        expected_issuer = &lease.subject_pub;
        parent_bounds = Some((lease.scope_mask, lease.expires_at_ms));
        final_scope = lease.scope_mask;
    }

    Ok(final_scope)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key_seed(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    fn nonce_byte(byte: u8) -> [u8; 16] {
        [byte; 16]
    }

    fn three_hop_chain() -> ([u8; 32], Vec<DelegatedLease>) {
        let root_seed = key_seed(0x01);
        let hop1_seed = key_seed(0x02);
        let hop2_seed = key_seed(0x03);
        let leaf_seed = key_seed(0x04);

        let root_pub = ed25519_public_key(&root_seed);
        let hop1_pub = ed25519_public_key(&hop1_seed);
        let hop2_pub = ed25519_public_key(&hop2_seed);
        let leaf_pub = ed25519_public_key(&leaf_seed);

        let l0 = sign_delegated_lease(&root_seed, hop1_pub, 0, 0b1111, 10_000, nonce_byte(1));
        let l1 = sign_delegated_lease(&hop1_seed, hop2_pub, 1, 0b0111, 8_000, nonce_byte(2));
        let l2 = sign_delegated_lease(&hop2_seed, leaf_pub, 2, 0b0011, 5_000, nonce_byte(3));
        (root_pub, vec![l0, l1, l2])
    }

    #[test]
    fn valid_one_two_three_hop_chains() -> Result<(), DelegationError> {
        let (root_pub, chain) = three_hop_chain();
        assert_eq!(
            verify_delegation_chain(&root_pub, &chain[..1], 1_000)?,
            0b1111
        );
        assert_eq!(
            verify_delegation_chain(&root_pub, &chain[..2], 1_000)?,
            0b0111
        );
        assert_eq!(verify_delegation_chain(&root_pub, &chain, 1_000)?, 0b0011);
        Ok(())
    }

    #[test]
    fn valid_max_depth_four_hop_chain() -> Result<(), DelegationError> {
        let (root_pub, mut chain) = three_hop_chain();
        let hop3_seed = key_seed(0x04);
        let leaf_pub = ed25519_public_key(&key_seed(0x05));
        chain.push(sign_delegated_lease(
            &hop3_seed,
            leaf_pub,
            3,
            0b0001,
            4_000,
            nonce_byte(4),
        ));
        assert_eq!(verify_delegation_chain(&root_pub, &chain, 1_000)?, 0b0001);
        Ok(())
    }

    #[test]
    fn rejects_empty_chain() {
        let root_pub = ed25519_public_key(&key_seed(0x01));
        assert_eq!(
            verify_delegation_chain(&root_pub, &[], 1_000),
            Err(DelegationError::EmptyChain)
        );
    }

    #[test]
    fn rejects_depth_exceeded_and_out_of_sequence() {
        let (root_pub, mut chain) = three_hop_chain();
        let hop3_seed = key_seed(0x04);
        let hop4_seed = key_seed(0x05);
        let hop4_pub = ed25519_public_key(&hop4_seed);
        let leaf_pub = ed25519_public_key(&key_seed(0x06));

        chain.push(sign_delegated_lease(
            &hop3_seed,
            hop4_pub,
            3,
            0b0011,
            5_000,
            nonce_byte(4),
        ));
        chain.push(sign_delegated_lease(
            &hop4_seed,
            leaf_pub,
            4,
            0b0001,
            4_000,
            nonce_byte(5),
        ));
        assert_eq!(
            verify_delegation_chain(&root_pub, &chain, 1_000),
            Err(DelegationError::DepthExceeded)
        );

        let bad_depth = sign_delegated_lease(
            &key_seed(0x01),
            ed25519_public_key(&key_seed(0x02)),
            1,
            0b0001,
            5_000,
            nonce_byte(9),
        );
        assert_eq!(
            verify_delegation_chain(&root_pub, &[bad_depth], 1_000),
            Err(DelegationError::DepthExceeded)
        );
    }

    #[test]
    fn rejects_broken_issuer_link() {
        let (root_pub, mut chain) = three_hop_chain();
        let rogue_pub = ed25519_public_key(&key_seed(0x99));
        assert_eq!(
            verify_delegation_chain(&rogue_pub, &chain, 1_000),
            Err(DelegationError::BrokenIssuerLink)
        );

        let rogue_seed = key_seed(0x88);
        let hop2_pub = ed25519_public_key(&key_seed(0x03));
        chain[1] = sign_delegated_lease(&rogue_seed, hop2_pub, 1, 0b0111, 8_000, nonce_byte(2));
        assert_eq!(
            verify_delegation_chain(&root_pub, &chain, 1_000),
            Err(DelegationError::BrokenIssuerLink)
        );
    }

    #[test]
    fn rejects_scope_escalation() {
        let (root_pub, mut chain) = three_hop_chain();
        let hop1_seed = key_seed(0x02);
        let hop2_pub = ed25519_public_key(&key_seed(0x03));
        chain[1] = sign_delegated_lease(&hop1_seed, hop2_pub, 1, 0b1_1111, 8_000, nonce_byte(2));
        assert_eq!(
            verify_delegation_chain(&root_pub, &chain, 1_000),
            Err(DelegationError::ScopeEscalation)
        );
    }

    #[test]
    fn rejects_expiry_escalation() {
        let (root_pub, mut chain) = three_hop_chain();
        let hop1_seed = key_seed(0x02);
        let hop2_pub = ed25519_public_key(&key_seed(0x03));
        chain[1] = sign_delegated_lease(&hop1_seed, hop2_pub, 1, 0b0111, 10_001, nonce_byte(2));
        assert_eq!(
            verify_delegation_chain(&root_pub, &chain, 1_000),
            Err(DelegationError::ExpiryEscalation)
        );
    }

    #[test]
    fn rejects_expired_lease() {
        let (root_pub, chain) = three_hop_chain();
        assert_eq!(
            verify_delegation_chain(&root_pub, &chain, 5_000),
            Err(DelegationError::LeaseExpired)
        );
        assert_eq!(
            verify_delegation_chain(&root_pub, &chain, 6_000),
            Err(DelegationError::LeaseExpired)
        );
    }

    #[test]
    fn rejects_tampered_signature_and_payload() {
        let (root_pub, mut chain) = three_hop_chain();
        chain[1].signature[0] ^= 0x01;
        assert_eq!(
            verify_delegation_chain(&root_pub, &chain, 1_000),
            Err(DelegationError::InvalidSignature)
        );

        let (root_pub, mut chain) = three_hop_chain();
        chain[2].nonce[0] ^= 0xff;
        assert_eq!(
            verify_delegation_chain(&root_pub, &chain, 1_000),
            Err(DelegationError::InvalidSignature)
        );
    }

    #[test]
    fn error_display_is_non_empty() {
        let all = [
            DelegationError::EmptyChain,
            DelegationError::DepthExceeded,
            DelegationError::BrokenIssuerLink,
            DelegationError::ScopeEscalation,
            DelegationError::ExpiryEscalation,
            DelegationError::LeaseExpired,
            DelegationError::InvalidSignature,
        ];
        for err in all {
            assert!(!err.to_string().is_empty());
        }
    }
}
