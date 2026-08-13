//! `__check_auth` behaviour: every accept and reject path, asserted independently.

extern crate std;

use super::helpers::*;
use crate::{
    types::{Call, Sender},
    DvnError,
};
use soroban_sdk::{
    auth::{Context, ContractContext},
    testutils::{Address as _, Ledger as _},
    vec, Address, Symbol, Vec,
};

/// Baseline: a correctly assembled 2-of-3 authorization is accepted.
#[test]
fn accepts_valid_quorum() {
    let f = Fixture::new(3, 2);
    let call = f.self_call("set_paused");
    let calls = vec![&f.env, call.clone()];
    let exp = f.future();

    let digest = f.hash_call_data(VID, exp, &calls);
    let sigs = sorted_signatures(&f.env, &f.signer_refs(2), &digest);
    let pl = payload(&f.env, 0xAA);

    let auth = auth_data(VID, exp, sigs, f.admin.sender(&f.env, &pl));
    assert!(f.check_auth(&pl, &auth, &f.self_context(&call)).is_ok());
}

/// More signatures than the threshold is fine, so long as all are valid signers.
#[test]
fn accepts_more_signatures_than_threshold() {
    let f = Fixture::new(3, 2);
    let call = f.self_call("set_paused");
    let calls = vec![&f.env, call.clone()];
    let exp = f.future();

    let digest = f.hash_call_data(VID, exp, &calls);
    let sigs = sorted_signatures(&f.env, &f.signer_refs(3), &digest);
    let pl = payload(&f.env, 0xAB);

    let auth = auth_data(VID, exp, sigs, f.admin.sender(&f.env, &pl));
    assert!(f.check_auth(&pl, &auth, &f.self_context(&call)).is_ok());
}

#[test]
fn rejects_wrong_vid() {
    let f = Fixture::new(3, 2);
    let call = f.self_call("set_paused");
    let calls = vec![&f.env, call.clone()];
    let exp = f.future();

    let digest = f.hash_call_data(VID + 1, exp, &calls);
    let sigs = sorted_signatures(&f.env, &f.signer_refs(2), &digest);
    let pl = payload(&f.env, 0x01);

    let auth = auth_data(VID + 1, exp, sigs, f.admin.sender(&f.env, &pl));
    let err = f.check_auth(&pl, &auth, &f.self_context(&call)).unwrap_err();
    assert_eq!(err, DvnError::InvalidVid);
}

#[test]
fn rejects_expired_authorization() {
    let f = Fixture::new(3, 2);
    f.env.ledger().with_mut(|l| l.timestamp = 10_000);

    let call = f.self_call("set_paused");
    let calls = vec![&f.env, call.clone()];
    let exp = 9_999; // already past

    let digest = f.hash_call_data(VID, exp, &calls);
    let sigs = sorted_signatures(&f.env, &f.signer_refs(2), &digest);
    let pl = payload(&f.env, 0x02);

    let auth = auth_data(VID, exp, sigs, f.admin.sender(&f.env, &pl));
    let err = f.check_auth(&pl, &auth, &f.self_context(&call)).unwrap_err();
    assert_eq!(err, DvnError::AuthDataExpired);
}

/// Expiration is exclusive: equal to the current timestamp is already expired.
#[test]
fn rejects_expiration_equal_to_now() {
    let f = Fixture::new(3, 2);
    f.env.ledger().with_mut(|l| l.timestamp = 10_000);

    let call = f.self_call("set_paused");
    let calls = vec![&f.env, call.clone()];
    let exp = 10_000;

    let digest = f.hash_call_data(VID, exp, &calls);
    let sigs = sorted_signatures(&f.env, &f.signer_refs(2), &digest);
    let pl = payload(&f.env, 0x03);

    let auth = auth_data(VID, exp, sigs, f.admin.sender(&f.env, &pl));
    let err = f.check_auth(&pl, &auth, &f.self_context(&call)).unwrap_err();
    assert_eq!(err, DvnError::AuthDataExpired);
}

/// The core replay guard: the same authorization cannot be consumed twice.
#[test]
fn rejects_replayed_authorization() {
    let f = Fixture::new(3, 2);
    let call = f.self_call("set_paused");
    let calls = vec![&f.env, call.clone()];
    let exp = f.future();

    let digest = f.hash_call_data(VID, exp, &calls);
    let sigs = sorted_signatures(&f.env, &f.signer_refs(2), &digest);
    let pl = payload(&f.env, 0x04);
    let auth = auth_data(VID, exp, sigs, f.admin.sender(&f.env, &pl));

    assert!(f.check_auth(&pl, &auth, &f.self_context(&call)).is_ok());

    let err = f.check_auth(&pl, &auth, &f.self_context(&call)).unwrap_err();
    assert_eq!(err, DvnError::HashAlreadyUsed);
}

/// The replay marker must survive as persistent state, not expire with the call.
#[test]
fn replay_marker_is_recorded() {
    let f = Fixture::new(3, 2);
    let call = f.self_call("set_paused");
    let calls = vec![&f.env, call.clone()];
    let exp = f.future();

    let digest = f.hash_call_data(VID, exp, &calls);
    let sigs = sorted_signatures(&f.env, &f.signer_refs(2), &digest);
    let pl = payload(&f.env, 0x05);
    let auth = auth_data(VID, exp, sigs, f.admin.sender(&f.env, &pl));

    let client = crate::StellarDvnClient::new(&f.env, &f.dvn);
    assert!(!client.is_hash_used(&digest));

    assert!(f.check_auth(&pl, &auth, &f.self_context(&call)).is_ok());
    assert!(client.is_hash_used(&digest));
}

#[test]
fn rejects_below_threshold() {
    let f = Fixture::new(3, 2);
    let call = f.self_call("set_paused");
    let calls = vec![&f.env, call.clone()];
    let exp = f.future();

    let digest = f.hash_call_data(VID, exp, &calls);
    let sigs = sorted_signatures(&f.env, &f.signer_refs(1), &digest);
    let pl = payload(&f.env, 0x06);

    let auth = auth_data(VID, exp, sigs, f.admin.sender(&f.env, &pl));
    let err = f.check_auth(&pl, &auth, &f.self_context(&call)).unwrap_err();
    assert_eq!(err, DvnError::SignatureError);
}

/// Descending order must be rejected — ordering is what makes dedup work.
#[test]
fn rejects_unsorted_signatures() {
    let f = Fixture::new(3, 2);
    let call = f.self_call("set_paused");
    let calls = vec![&f.env, call.clone()];
    let exp = f.future();

    let digest = f.hash_call_data(VID, exp, &calls);
    let sorted = sorted_signatures(&f.env, &f.signer_refs(2), &digest);

    // Reverse a known-good ordering.
    let mut reversed: Vec<soroban_sdk::BytesN<65>> = Vec::new(&f.env);
    reversed.push_back(sorted.get(1).unwrap());
    reversed.push_back(sorted.get(0).unwrap());

    let pl = payload(&f.env, 0x07);
    let auth = auth_data(VID, exp, reversed, f.admin.sender(&f.env, &pl));
    let err = f.check_auth(&pl, &auth, &f.self_context(&call)).unwrap_err();
    assert_eq!(err, DvnError::UnsortedSigners);
}

/// One signer must not satisfy a 2-of-3 by signing twice.
#[test]
fn rejects_duplicate_signer() {
    let f = Fixture::new(3, 2);
    let call = f.self_call("set_paused");
    let calls = vec![&f.env, call.clone()];
    let exp = f.future();

    let digest = f.hash_call_data(VID, exp, &calls);
    let one = f.signers[0].sign(&f.env, &digest);

    let mut dup: Vec<soroban_sdk::BytesN<65>> = Vec::new(&f.env);
    dup.push_back(one.clone());
    dup.push_back(one);

    let pl = payload(&f.env, 0x08);
    let auth = auth_data(VID, exp, dup, f.admin.sender(&f.env, &pl));
    let err = f.check_auth(&pl, &auth, &f.self_context(&call)).unwrap_err();
    assert_eq!(err, DvnError::UnsortedSigners);
}

/// A valid signature from a key that is not in the signer set is not enough.
#[test]
fn rejects_unregistered_signer() {
    let f = Fixture::new(3, 2);
    let outsider = Secp256k1Signer::from_seed(&f.env, 99);

    let call = f.self_call("set_paused");
    let calls = vec![&f.env, call.clone()];
    let exp = f.future();
    let digest = f.hash_call_data(VID, exp, &calls);

    let sigs = sorted_signatures(&f.env, &[&f.signers[0], &outsider], &digest);
    let pl = payload(&f.env, 0x09);

    let auth = auth_data(VID, exp, sigs, f.admin.sender(&f.env, &pl));
    let err = f.check_auth(&pl, &auth, &f.self_context(&call)).unwrap_err();
    assert_eq!(err, DvnError::SignerNotFound);
}

/// Signatures over a different digest must not authorize this call.
#[test]
fn rejects_signatures_over_wrong_calls() {
    let f = Fixture::new(3, 2);
    let call = f.self_call("set_paused");
    let other = f.self_call("set_threshold");
    let exp = f.future();

    // Sign the *other* call, then present it against `call`.
    let wrong_digest = f.hash_call_data(VID, exp, &vec![&f.env, other]);
    let sigs = sorted_signatures(&f.env, &f.signer_refs(2), &wrong_digest);
    let pl = payload(&f.env, 0x0A);

    let auth = auth_data(VID, exp, sigs, f.admin.sender(&f.env, &pl));
    let err = f.check_auth(&pl, &auth, &f.self_context(&call)).unwrap_err();
    // Recovery over the wrong digest yields addresses that are not signers.
    assert_eq!(err, DvnError::SignerNotFound);
}

// ---------------------------------------------------------------------------
// Admin factor
// ---------------------------------------------------------------------------

/// Quorum alone is insufficient: the admin factor is mandatory.
#[test]
fn rejects_missing_admin_sender() {
    let f = Fixture::new(3, 2);
    let call = f.self_call("set_paused");
    let calls = vec![&f.env, call.clone()];
    let exp = f.future();

    let digest = f.hash_call_data(VID, exp, &calls);
    let sigs = sorted_signatures(&f.env, &f.signer_refs(2), &digest);
    let pl = payload(&f.env, 0x0B);

    let auth = auth_data(VID, exp, sigs, Sender::None);
    let err = f.check_auth(&pl, &auth, &f.self_context(&call)).unwrap_err();
    assert_eq!(err, DvnError::OnlyAdmin);
}

#[test]
fn rejects_unregistered_admin() {
    let f = Fixture::new(3, 2);
    let stranger = AdminKey::from_seed(42);

    let call = f.self_call("set_paused");
    let calls = vec![&f.env, call.clone()];
    let exp = f.future();

    let digest = f.hash_call_data(VID, exp, &calls);
    let sigs = sorted_signatures(&f.env, &f.signer_refs(2), &digest);
    let pl = payload(&f.env, 0x0C);

    let auth = auth_data(VID, exp, sigs, stranger.sender(&f.env, &pl));
    let err = f.check_auth(&pl, &auth, &f.self_context(&call)).unwrap_err();
    assert_eq!(err, DvnError::OnlyAdmin);
}

/// `set_admin` is the deliberate exemption: a quorum can restore admin control
/// even with every admin key lost.
#[test]
fn set_admin_bypasses_admin_factor() {
    let f = Fixture::new(3, 2);
    let call = f.self_call("set_admin");
    let calls = vec![&f.env, call.clone()];
    let exp = f.future();

    let digest = f.hash_call_data(VID, exp, &calls);
    let sigs = sorted_signatures(&f.env, &f.signer_refs(2), &digest);
    let pl = payload(&f.env, 0x0D);

    // Sender::None would fail for any other function.
    let auth = auth_data(VID, exp, sigs, Sender::None);
    assert!(f.check_auth(&pl, &auth, &f.self_context(&call)).is_ok());
}

// ---------------------------------------------------------------------------
// Auth-context shape
// ---------------------------------------------------------------------------

/// Arity other than 1 or 3 is refused rather than interpreted.
#[test]
fn rejects_two_contexts() {
    let f = Fixture::new(3, 2);
    let call = f.self_call("set_paused");
    let exp = f.future();

    let mut contexts: Vec<Context> = f.self_context(&call);
    contexts.push_back(Context::Contract(ContractContext {
        contract: f.dvn.clone(),
        fn_name: Symbol::new(&f.env, "set_threshold"),
        args: Vec::new(&f.env),
    }));

    let digest = f.hash_call_data(VID, exp, &vec![&f.env, call]);
    let sigs = sorted_signatures(&f.env, &f.signer_refs(2), &digest);
    let pl = payload(&f.env, 0x0E);

    let auth = auth_data(VID, exp, sigs, f.admin.sender(&f.env, &pl));
    let err = f.check_auth(&pl, &auth, &contexts).unwrap_err();
    assert_eq!(err, DvnError::InvalidAuthContext);
}

/// A single context must target this contract, not an arbitrary one.
#[test]
fn rejects_foreign_single_context() {
    let f = Fixture::new(3, 2);
    let foreign = Address::generate(&f.env);
    let exp = f.future();

    let call = Call { to: foreign.clone(), func: Symbol::new(&f.env, "verify"), args: Vec::new(&f.env) };
    let contexts = f.self_context(&call);

    let digest = f.hash_call_data(VID, exp, &vec![&f.env, call]);
    let sigs = sorted_signatures(&f.env, &f.signer_refs(2), &digest);
    let pl = payload(&f.env, 0x0F);

    let auth = auth_data(VID, exp, sigs, f.admin.sender(&f.env, &pl));
    let err = f.check_auth(&pl, &auth, &contexts).unwrap_err();
    assert_eq!(err, DvnError::InvalidAuthContext);
}

/// Upgrade requires a registered upgrader; without one it cannot be authorized.
#[test]
fn rejects_upgrade_without_upgrader() {
    let f = Fixture::new(3, 2);
    let exp = f.future();

    let contexts: Vec<Context> = vec![
        &f.env,
        Context::Contract(ContractContext {
            contract: Address::generate(&f.env),
            fn_name: Symbol::new(&f.env, "upgrade_contract"),
            args: Vec::new(&f.env),
        }),
        Context::Contract(ContractContext {
            contract: f.dvn.clone(),
            fn_name: Symbol::new(&f.env, "upgrade"),
            args: Vec::new(&f.env),
        }),
        Context::Contract(ContractContext {
            contract: f.dvn.clone(),
            fn_name: Symbol::new(&f.env, "migrate"),
            args: Vec::new(&f.env),
        }),
    ];

    let digest = f.hash_call_data(VID, exp, &vec![&f.env, f.self_call("upgrade")]);
    let sigs = sorted_signatures(&f.env, &f.signer_refs(2), &digest);
    let pl = payload(&f.env, 0x10);

    let auth = auth_data(VID, exp, sigs, f.admin.sender(&f.env, &pl));
    let err = f.check_auth(&pl, &auth, &contexts).unwrap_err();
    assert_eq!(err, DvnError::UpgraderNotSet);
}
