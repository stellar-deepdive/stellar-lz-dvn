//! Signer-set, threshold, and bounds invariants.
//!
//! These run with `mock_all_auths`, so they exercise the administrative rules
//! rather than the authorization path (which `auth.rs` covers).

extern crate std;

use super::helpers::*;
use crate::{storage::MAX_SIGNERS, StellarDvn, StellarDvnClient};
use soroban_sdk::{testutils::Address as _, vec, Address, BytesN, Env, Vec};

fn client(f: &Fixture) -> StellarDvnClient<'_> {
    StellarDvnClient::new(&f.env, &f.dvn)
}

#[test]
fn constructor_registers_signers_threshold_and_admin() {
    let f = Fixture::new(3, 2);
    let c = client(&f);

    assert_eq!(c.vid(), VID);
    assert_eq!(c.threshold(), 2);
    assert_eq!(c.get_signers().len(), 3);
    assert!(c.is_signer(&f.signers[0].signer_bytes(&f.env)));
    assert!(c.is_admin(&f.admin.address(&f.env)));
    assert!(!c.is_paused());
}

#[test]
fn adds_and_removes_signers() {
    let f = Fixture::new(3, 2);
    let c = client(&f);
    let newcomer = Secp256k1Signer::from_seed(&f.env, 50).signer_bytes(&f.env);

    c.set_signer(&newcomer, &true);
    assert_eq!(c.get_signers().len(), 4);
    assert!(c.is_signer(&newcomer));

    c.set_signer(&newcomer, &false);
    assert_eq!(c.get_signers().len(), 3);
    assert!(!c.is_signer(&newcomer));
}

#[test]
#[should_panic(expected = "Error(Contract, #14)")] // SignerAlreadyExists
fn rejects_duplicate_signer_registration() {
    let f = Fixture::new(3, 2);
    client(&f).set_signer(&f.signers[0].signer_bytes(&f.env), &true);
}

#[test]
#[should_panic(expected = "Error(Contract, #15)")] // InvalidSigner
fn rejects_zero_address_signer() {
    let f = Fixture::new(3, 2);
    client(&f).set_signer(&BytesN::from_array(&f.env, &[0u8; 20]), &true);
}

#[test]
#[should_panic(expected = "Error(Contract, #13)")] // SignerNotFound
fn rejects_removing_unknown_signer() {
    let f = Fixture::new(3, 2);
    let stranger = Secp256k1Signer::from_seed(&f.env, 77).signer_bytes(&f.env);
    client(&f).set_signer(&stranger, &false);
}

/// Removing a signer must never leave the set below its own threshold, which
/// would brick the contract by making quorum unreachable.
#[test]
#[should_panic(expected = "Error(Contract, #16)")] // TotalSignersLessThanThreshold
fn rejects_removal_that_strands_threshold() {
    let f = Fixture::new(2, 2);
    client(&f).set_signer(&f.signers[0].signer_bytes(&f.env), &false);
}

#[test]
#[should_panic(expected = "Error(Contract, #10)")] // ZeroThreshold
fn rejects_zero_threshold() {
    let f = Fixture::new(3, 2);
    client(&f).set_threshold(&0);
}

#[test]
#[should_panic(expected = "Error(Contract, #16)")] // TotalSignersLessThanThreshold
fn rejects_threshold_above_signer_count() {
    let f = Fixture::new(3, 2);
    client(&f).set_threshold(&4);
}

#[test]
fn threshold_can_equal_signer_count() {
    let f = Fixture::new(3, 2);
    let c = client(&f);
    c.set_threshold(&3);
    assert_eq!(c.threshold(), 3);
}

/// Read-budget guard: the signer set is bounded so the attestation path's cost
/// cannot grow without limit.
#[test]
#[should_panic(expected = "Error(Contract, #22)")] // SignerSetTooLarge
fn enforces_signer_cap_at_construction() {
    let env = Env::default();
    env.mock_all_auths();

    let mut signers: Vec<BytesN<20>> = Vec::new(&env);
    for i in 0..(MAX_SIGNERS + 1) {
        signers.push_back(Secp256k1Signer::from_seed(&env, (i + 1) as u8).signer_bytes(&env));
    }

    let admins: Vec<Address> = vec![&env, Address::generate(&env)];
    let dst: Vec<crate::types::DstConfigParam> = Vec::new(&env);
    env.register(StellarDvn, (VID, signers, 1u32, admins, dst));
}

#[test]
fn admin_and_pause_toggle() {
    let f = Fixture::new(3, 2);
    let c = client(&f);
    let newcomer = Address::generate(&f.env);

    assert!(!c.is_admin(&newcomer));
    c.set_admin(&newcomer, &true);
    assert!(c.is_admin(&newcomer));
    c.set_admin(&newcomer, &false);
    assert!(!c.is_admin(&newcomer));

    c.set_paused(&true);
    assert!(c.is_paused());
}

/// A paused DVN must not dispatch attestations.
#[test]
#[should_panic(expected = "Error(Contract, #21)")] // Paused
fn paused_dvn_refuses_execute_transaction() {
    let f = Fixture::new(3, 2);
    let c = client(&f);
    c.set_paused(&true);
    c.execute_transaction(&vec![&f.env, f.self_call("set_paused")]);
}

#[test]
fn dst_config_roundtrips() {
    let f = Fixture::new(3, 2);
    let c = client(&f);
    let cfg = crate::types::DstConfig { gas: 200_000, multiplier_bps: 12_000, floor_margin_usd: 5 };

    c.set_dst_config(
        &f.admin.address(&f.env),
        &vec![&f.env, crate::types::DstConfigParam { dst_eid: 30101, config: cfg.clone() }],
    );

    assert_eq!(c.dst_config(&30101), Some(cfg));
    assert_eq!(c.dst_config(&30102), None);
}

/// `hash_call_data` must bind vid, expiration, and calls — changing any one
/// must change the digest, or signatures would be transplantable between calls.
#[test]
fn digest_binds_vid_expiration_and_calls() {
    let f = Fixture::new(3, 2);
    let a = vec![&f.env, f.self_call("set_paused")];
    let b = vec![&f.env, f.self_call("set_threshold")];

    let base = f.hash_call_data(VID, 1_000, &a);

    assert_eq!(base, f.hash_call_data(VID, 1_000, &a), "must be deterministic");
    assert_ne!(base, f.hash_call_data(VID + 1, 1_000, &a), "vid must bind");
    assert_ne!(base, f.hash_call_data(VID, 1_001, &a), "expiration must bind");
    assert_ne!(base, f.hash_call_data(VID, 1_000, &b), "calls must bind");
}
