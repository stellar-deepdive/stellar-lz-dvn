//! secp256k1 M-of-N multisig over Ethereum-style signer addresses.
//!
//! Signers are 20-byte Ethereum addresses, and signatures are raw 65-byte
//! `r ‖ s ‖ v`. Verification recovers the address from each signature and
//! requires the recovered set to be strictly ascending, which simultaneously
//! enforces ordering and rejects duplicates — a single signer cannot be counted
//! twice toward the threshold.

use crate::{errors::DvnError, storage};
use soroban_sdk::{panic_with_error, Bytes, BytesN, Env, Vec};

/// Recovers the Ethereum-style signer address from a 65-byte signature.
///
/// `address = keccak256(uncompressed_pubkey[1..65])[12..32]`, with `v`
/// normalized from Ethereum's 27–30 range.
pub fn recover_signer(env: &Env, digest: &BytesN<32>, signature: &BytesN<65>) -> BytesN<20> {
    let sig_bytes: Bytes = signature.into();

    let v = sig_bytes.get(64).unwrap();
    let recovery_id = if (27..=30).contains(&v) { v - 27 } else { v };

    let sig_rs: BytesN<64> = sig_bytes.slice(0..64).try_into().unwrap();
    let public_key = env.crypto_hazmat().secp256k1_recover(digest, &sig_rs, recovery_id as u32);

    let pubkey_body: Bytes = Bytes::from(public_key).slice(1..65);
    let hash: Bytes = env.crypto().keccak256(&pubkey_body).into();
    hash.slice(12..32).try_into().unwrap()
}

/// Verifies signatures against the configured threshold.
///
/// Returns `Err` rather than panicking so that `__check_auth` can surface a
/// precise contract error for each distinct rejection reason.
pub fn verify_signatures(env: &Env, digest: &BytesN<32>, signatures: &Vec<BytesN<65>>) -> Result<(), DvnError> {
    verify_n_signatures(env, digest, signatures, storage::threshold(env))
}

/// Verifies signatures against an explicit threshold.
///
/// Requires strictly ascending recovered signer addresses. Every signature
/// supplied must belong to a registered signer — extra signatures are not
/// tolerated, so a caller cannot pad the list with junk.
pub fn verify_n_signatures(
    env: &Env,
    digest: &BytesN<32>,
    signatures: &Vec<BytesN<65>>,
    threshold: u32,
) -> Result<(), DvnError> {
    if threshold == 0 {
        return Err(DvnError::ZeroThreshold);
    }
    if signatures.len() < threshold {
        return Err(DvnError::SignatureError);
    }

    let signers = storage::signers(env);
    let mut last: Option<BytesN<20>> = None;

    for signature in signatures.iter() {
        let signer = recover_signer(env, digest, &signature);

        // Strictly ascending: enforces canonical ordering and rejects duplicates.
        if let Some(prev) = last.as_ref() {
            if &signer <= prev {
                return Err(DvnError::UnsortedSigners);
            }
        }
        if !signers.iter().any(|s| s == signer) {
            return Err(DvnError::SignerNotFound);
        }

        last = Some(signer);
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Signer-set administration
// ---------------------------------------------------------------------------

pub fn init(env: &Env, signers: &Vec<BytesN<20>>, threshold: u32) {
    if !storage::signers(env).is_empty() {
        panic_with_error!(env, DvnError::MultiSigAlreadyInitialized);
    }
    if signers.len() > storage::MAX_SIGNERS {
        panic_with_error!(env, DvnError::SignerSetTooLarge);
    }

    let mut set: Vec<BytesN<20>> = Vec::new(env);
    for signer in signers.iter() {
        assert_addable(env, &set, &signer);
        set.push_back(signer);
    }
    storage::set_signers(env, &set);
    set_threshold(env, threshold);
}

pub fn add_signer(env: &Env, signer: &BytesN<20>) {
    let mut signers = storage::signers(env);
    if signers.len() >= storage::MAX_SIGNERS {
        panic_with_error!(env, DvnError::SignerSetTooLarge);
    }
    assert_addable(env, &signers, signer);
    signers.push_back(signer.clone());
    storage::set_signers(env, &signers);
}

pub fn remove_signer(env: &Env, signer: &BytesN<20>) {
    let mut signers = storage::signers(env);
    let Some(index) = signers.first_index_of(signer) else {
        panic_with_error!(env, DvnError::SignerNotFound);
    };
    signers.remove(index);

    // Removing a signer must not strand the contract below its own threshold.
    if signers.len() < storage::threshold(env) {
        panic_with_error!(env, DvnError::TotalSignersLessThanThreshold);
    }
    storage::set_signers(env, &signers);
}

pub fn set_threshold(env: &Env, threshold: u32) {
    if threshold == 0 {
        panic_with_error!(env, DvnError::ZeroThreshold);
    }
    if storage::signers(env).len() < threshold {
        panic_with_error!(env, DvnError::TotalSignersLessThanThreshold);
    }
    storage::set_threshold_raw(env, threshold);
}

fn assert_addable(env: &Env, signers: &Vec<BytesN<20>>, signer: &BytesN<20>) {
    if signer == &BytesN::from_array(env, &[0u8; 20]) {
        panic_with_error!(env, DvnError::InvalidSigner);
    }
    if signers.iter().any(|s| &s == signer) {
        panic_with_error!(env, DvnError::SignerAlreadyExists);
    }
}
