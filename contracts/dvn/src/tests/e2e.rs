//! End-to-end: our DVN attesting into the **real** LayerZero ULN302.
//!
//! `testdata/uln302.wasm` is compiled from the LayerZero V2 Stellar
//! implementation (see `docs/ALIGNMENT.md` for provenance). Testing against the
//! real message library rather than a mock is the point: a mock would happily
//! accept whatever argument encoding we invented, which is exactly the failure
//! mode a chain adapter needs to rule out.

extern crate std;

use super::helpers::*;
use crate::{types::Call, StellarDvnClient};
use soroban_sdk::{
    testutils::{Address as _, AuthorizedFunction, Events as _},
    vec, Address, Bytes, BytesN, Env, IntoVal, Symbol, Val, Vec,
};

mod uln302 {
    soroban_sdk::contractimport!(file = "testdata/uln302.wasm");
}

/// A representative LayerZero packet header and payload hash.
fn packet(env: &Env) -> (Bytes, BytesN<32>) {
    // Header layout is opaque to the DVN — it is forwarded verbatim. Using
    // arbitrary-but-fixed bytes keeps the test focused on the attestation path.
    let header = Bytes::from_slice(env, &[0xA5u8; 81]);
    let payload_hash = BytesN::from_array(env, &[0x42u8; 32]);
    (header, payload_hash)
}

struct E2e {
    env: Env,
    dvn: Address,
    uln: Address,
}

fn setup() -> E2e {
    let env = Env::default();
    env.mock_all_auths();

    let owner = Address::generate(&env);
    let endpoint = Address::generate(&env);
    let treasury = Address::generate(&env);
    let uln = env.register(uln302::WASM, (&owner, &endpoint, &treasury));

    let f = Fixture::new(3, 2);
    // Re-register our DVN in this env so both contracts share one ledger.
    let signers = {
        let mut v: Vec<BytesN<20>> = Vec::new(&env);
        for i in 0..3u8 {
            v.push_back(Secp256k1Signer::from_seed(&env, i + 1).signer_bytes(&env));
        }
        v
    };
    let admins: Vec<Address> = vec![&env, AdminKey::from_seed(1).address(&env)];
    let dst: Vec<crate::types::DstConfigParam> = Vec::new(&env);
    let dvn = env.register(crate::StellarDvn, (VID, signers, 2u32, admins, dst));
    drop(f);

    E2e { env, dvn, uln }
}

/// The full attestation: `execute_transaction` → real `uln302.verify`, and the
/// confirmation is readable back from the real library's storage.
#[test]
fn attestation_lands_in_real_uln302() {
    let e = setup();
    let (header, payload_hash) = packet(&e.env);
    let confirmations: u64 = 15;

    let dvn_client = StellarDvnClient::new(&e.env, &e.dvn);
    let uln_client = uln302::Client::new(&e.env, &e.uln);

    // Nothing attested yet.
    let header_hash: BytesN<32> = e.env.crypto().keccak256(&header).into();
    assert_eq!(uln_client.confirmations(&e.dvn, &header_hash, &payload_hash), None);

    let args: Vec<Val> = vec![
        &e.env,
        e.dvn.into_val(&e.env),
        header.into_val(&e.env),
        payload_hash.into_val(&e.env),
        confirmations.into_val(&e.env),
    ];
    let call = Call { to: e.uln.clone(), func: Symbol::new(&e.env, "verify"), args };

    dvn_client.execute_transaction(&vec![&e.env, call]);

    // The real ULN302 recorded our attestation.
    assert_eq!(
        uln_client.confirmations(&e.dvn, &header_hash, &payload_hash),
        Some(confirmations),
        "real ULN302 must record the DVN's confirmations"
    );
}

/// A second attestation with more confirmations overwrites the first, which is
/// how a DVN reports deeper finality for the same packet.
#[test]
fn attestation_can_be_updated() {
    let e = setup();
    let (header, payload_hash) = packet(&e.env);
    let dvn_client = StellarDvnClient::new(&e.env, &e.dvn);
    let uln_client = uln302::Client::new(&e.env, &e.uln);
    let header_hash: BytesN<32> = e.env.crypto().keccak256(&header).into();

    for conf in [5u64, 20u64] {
        let args: Vec<Val> = vec![
            &e.env,
            e.dvn.into_val(&e.env),
            header.clone().into_val(&e.env),
            payload_hash.into_val(&e.env),
            conf.into_val(&e.env),
        ];
        dvn_client
            .execute_transaction(&vec![&e.env, Call { to: e.uln.clone(), func: Symbol::new(&e.env, "verify"), args }]);
    }

    assert_eq!(uln_client.confirmations(&e.dvn, &header_hash, &payload_hash), Some(20));
}

/// Records the shape of the authorization tree Soroban builds for the
/// attestation path.
///
/// Context: the reference DVN's `__check_auth` accepts only 1 or 3 auth
/// contexts, and `execute_transaction` is never exercised by the reference's own
/// Rust tests. If the nested `uln302.verify` contributed a second context for
/// the DVN address, the attestation path would be unauthorizable.
///
/// **This test narrows the question but does not settle it.** It runs under
/// `mock_all_auths`, so `__check_auth` is bypassed entirely; what it shows is
/// that Soroban records one top-level DVN authorization rooted at
/// `execute_transaction`, and that the nested `verify` does not become a second
/// top-level entry. Whether that nested call contributes an additional *context*
/// to `__check_auth` is only observable under real authorization.
///
/// That was settled separately by a live testnet attestation via
/// `verifier-adapter/scripts/attest.ts`: the 1-context path authorizes
/// successfully, so the nested call adds no DVN context. See `docs/FINDINGS.md` §5.
#[test]
fn attestation_auth_tree_has_single_dvn_context() {
    let e = setup();
    let (header, payload_hash) = packet(&e.env);

    let args: Vec<Val> = vec![
        &e.env,
        e.dvn.into_val(&e.env),
        header.into_val(&e.env),
        payload_hash.into_val(&e.env),
        1u64.into_val(&e.env),
    ];
    StellarDvnClient::new(&e.env, &e.dvn)
        .execute_transaction(&vec![&e.env, Call { to: e.uln.clone(), func: Symbol::new(&e.env, "verify"), args }]);

    // Count the top-level authorizations attributed to the DVN address.
    let dvn_auths: std::vec::Vec<_> = e.env.auths().into_iter().filter(|(addr, _)| addr == &e.dvn).collect();

    assert_eq!(dvn_auths.len(), 1, "DVN should require exactly one top-level authorization");

    let (_, invocation) = &dvn_auths[0];
    match &invocation.function {
        AuthorizedFunction::Contract((contract, fn_name, _)) => {
            assert_eq!(contract, &e.dvn);
            assert_eq!(fn_name, &Symbol::new(&e.env, "execute_transaction"));
        }
        other => panic!("unexpected authorized function: {:?}", other),
    }

    // The nested uln302.verify appears as a sub-invocation, not a second
    // top-level entry. Recorded explicitly so a regression is visible.
    std::println!("auth sub-invocations under execute_transaction: {}", invocation.sub_invocations.len());
}

/// A paused DVN must not be able to attest, even with valid authorization.
#[test]
#[should_panic(expected = "Error(Contract, #21)")] // Paused
fn paused_dvn_cannot_attest() {
    let e = setup();
    let (header, payload_hash) = packet(&e.env);
    let dvn_client = StellarDvnClient::new(&e.env, &e.dvn);

    dvn_client.set_paused(&true);

    let args: Vec<Val> = vec![
        &e.env,
        e.dvn.into_val(&e.env),
        header.into_val(&e.env),
        payload_hash.into_val(&e.env),
        1u64.into_val(&e.env),
    ];
    dvn_client
        .execute_transaction(&vec![&e.env, Call { to: e.uln.clone(), func: Symbol::new(&e.env, "verify"), args }]);
}

/// The call cap bounds how much work one authorized transaction can do.
#[test]
#[should_panic(expected = "Error(Contract, #23)")] // TooManyCalls
fn rejects_oversized_call_batch() {
    let e = setup();
    let (header, payload_hash) = packet(&e.env);
    let dvn_client = StellarDvnClient::new(&e.env, &e.dvn);

    let mut calls: Vec<Call> = Vec::new(&e.env);
    for _ in 0..(crate::storage::MAX_CALLS + 1) {
        let args: Vec<Val> = vec![
            &e.env,
            e.dvn.into_val(&e.env),
            header.clone().into_val(&e.env),
            payload_hash.into_val(&e.env),
            1u64.into_val(&e.env),
        ];
        calls.push_back(Call { to: e.uln.clone(), func: Symbol::new(&e.env, "verify"), args });
    }

    dvn_client.execute_transaction(&calls);
}

/// The real ULN302 emits `PayloadVerified` on a successful attestation — the
/// event an off-chain monitor keys on.
#[test]
fn attestation_emits_uln302_event() {
    let e = setup();
    let (header, payload_hash) = packet(&e.env);

    let args: Vec<Val> = vec![
        &e.env,
        e.dvn.into_val(&e.env),
        header.into_val(&e.env),
        payload_hash.into_val(&e.env),
        9u64.into_val(&e.env),
    ];
    StellarDvnClient::new(&e.env, &e.dvn)
        .execute_transaction(&vec![&e.env, Call { to: e.uln.clone(), func: Symbol::new(&e.env, "verify"), args }]);

    let uln_events = e.env.events().all().filter_by_contract(&e.uln);
    assert!(!uln_events.events().is_empty(), "real ULN302 should emit a verification event");
}
