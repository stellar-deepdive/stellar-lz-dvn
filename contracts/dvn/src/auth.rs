//! Abstract Account authorization (`__check_auth`).
//!
//! Soroban prohibits reentrancy, so the EVM pattern of a contract calling back
//! into itself to check authorization is illegal here. Instead the DVN *is* its
//! own account: privileged entrypoints call `require_auth()` on the contract's
//! own address, which routes into `__check_auth` below.
//!
//! Authorization is two-factor:
//!
//! 1. an **Ed25519 signature from a registered admin** over the Soroban auth
//!    payload — proves a legitimate operator submitted this specific transaction;
//! 2. a **secp256k1 M-of-N quorum** over `hash_call_data(vid, expiration, calls)`
//!    — proves the verifier network approved this specific call.
//!
//! Neither alone suffices. The admin factor binds to Soroban's nonce/expiry
//! machinery (replay-protected by the protocol); the quorum factor binds to the
//! call semantics and is replay-protected by our own `UsedHash` marker.
//!
//! Ordering note: the replay marker is written *before* signature verification,
//! matching the reference. Recovery is the expensive step, so consuming the hash
//! first means a replayed payload is rejected cheaply.

use crate::{
    contract::{StellarDvn, StellarDvnArgs, StellarDvnClient},
    errors::DvnError,
    multisig, storage,
    types::{Call, Sender, TransactionAuthData},
};
use soroban_sdk::{
    address_payload::AddressPayload,
    auth::{Context, CustomAccountInterface},
    contractimpl,
    crypto::Hash,
    vec, Address, Env, Symbol, Vec,
};

#[contractimpl]
impl CustomAccountInterface for StellarDvn {
    type Signature = TransactionAuthData;
    type Error = DvnError;

    fn __check_auth(
        env: Env,
        signature_payload: Hash<32>,
        auth_data: Self::Signature,
        auth_contexts: Vec<Context>,
    ) -> Result<(), Self::Error> {
        check_auth_inner(&env, &signature_payload.into(), auth_data, &auth_contexts)
    }
}

/// The authorization decision, as a plain function.
///
/// The host forbids invoking `__check_auth` directly, so keeping the logic here
/// is what makes each rejection path independently testable (run it inside
/// `env.as_contract` to get the contract's storage context). It also means every
/// rejection is an explicit `Err` rather than a panic.
pub(crate) fn check_auth_inner(
    env: &Env,
    signature_payload: &soroban_sdk::BytesN<32>,
    auth_data: TransactionAuthData,
    auth_contexts: &Vec<Context>,
) -> Result<(), DvnError> {
    let TransactionAuthData { vid, expiration, signatures, sender } = auth_data;

    // 1. Bind to this DVN instance and reject stale authorizations.
    if vid != storage::vid(env) {
        return Err(DvnError::InvalidVid);
    }
    if expiration <= env.ledger().timestamp() {
        return Err(DvnError::AuthDataExpired);
    }

    // 2. Reconstruct the authorized calls from the auth tree.
    //
    // Arity is constrained deliberately: 1 context for an ordinary self-call,
    // or exactly 3 for the upgrade sequence. Any other shape means the auth
    // tree is not one we know how to bound, so we refuse rather than guess.
    let (calls, is_set_admin) = match auth_contexts.len() {
        1 => {
            let call = extract_single_self_call(env, auth_contexts)?;
            let is_set_admin = call.func == Symbol::new(env, "set_admin");
            (vec![env, call], is_set_admin)
        }
        3 => (extract_upgrade_calls(env, auth_contexts)?, false),
        _ => return Err(DvnError::InvalidAuthContext),
    };

    // 3. Admin factor. `set_admin` is exempt so that a quorum can always
    //    recover admin control even if every admin key is lost.
    if !is_set_admin {
        verify_admin_signature(env, &sender, signature_payload)?;
    }

    // 4. Replay protection, consumed before the expensive step.
    let hash = StellarDvn::hash_call_data(env, vid, expiration, &calls);
    if storage::is_hash_used(env, &hash) {
        return Err(DvnError::HashAlreadyUsed);
    }
    storage::mark_hash_used(env, &hash);

    // 5. Quorum factor (most expensive — one secp256k1 recovery per signature).
    multisig::verify_signatures(env, &hash, &signatures)?;

    Ok(())
}

/// Verifies the submitting admin's Ed25519 signature over the Soroban auth payload.
fn verify_admin_signature(
    env: &Env,
    sender: &Sender,
    signature_payload: &soroban_sdk::BytesN<32>,
) -> Result<(), DvnError> {
    let Sender::Admin(public_key, signature) = sender else {
        return Err(DvnError::OnlyAdmin);
    };

    let admin_address = Address::from_payload(env, AddressPayload::AccountIdPublicKeyEd25519(public_key.clone()));
    if !storage::is_admin(env, &admin_address) {
        return Err(DvnError::OnlyAdmin);
    }

    // Host function: panics on mismatch rather than returning, consistent with
    // the reference. A forged signature aborts the transaction outright.
    env.crypto().ed25519_verify(public_key, &signature_payload.clone().into(), signature);

    Ok(())
}

/// Extracts a single contract call that must target this contract.
fn extract_single_self_call(env: &Env, auth_contexts: &Vec<Context>) -> Result<Call, DvnError> {
    let Context::Contract(ctx) = auth_contexts.get(0).unwrap() else {
        return Err(DvnError::NonContractInvoke);
    };
    if ctx.contract != env.current_contract_address() {
        return Err(DvnError::InvalidAuthContext);
    }
    Ok(Call { to: ctx.contract, func: ctx.fn_name, args: ctx.args })
}

/// Extracts the 3-context upgrade sequence, validated positionally:
/// `[0]` the registered upgrader, `[1]` self `upgrade`, `[2]` self `migrate`.
fn extract_upgrade_calls(env: &Env, auth_contexts: &Vec<Context>) -> Result<Vec<Call>, DvnError> {
    let self_addr = env.current_contract_address();
    let upgrader_addr = storage::upgrader(env).ok_or(DvnError::UpgraderNotSet)?;

    let Context::Contract(ctx0) = auth_contexts.get(0).unwrap() else {
        return Err(DvnError::NonContractInvoke);
    };
    if ctx0.contract != upgrader_addr {
        return Err(DvnError::InvalidUpgradeContext);
    }

    let Context::Contract(ctx1) = auth_contexts.get(1).unwrap() else {
        return Err(DvnError::NonContractInvoke);
    };
    if ctx1.contract != self_addr || ctx1.fn_name != Symbol::new(env, "upgrade") {
        return Err(DvnError::InvalidUpgradeContext);
    }

    let Context::Contract(ctx2) = auth_contexts.get(2).unwrap() else {
        return Err(DvnError::NonContractInvoke);
    };
    if ctx2.contract != self_addr || ctx2.fn_name != Symbol::new(env, "migrate") {
        return Err(DvnError::InvalidUpgradeContext);
    }

    Ok(vec![
        env,
        Call { to: ctx0.contract, func: ctx0.fn_name, args: ctx0.args },
        Call { to: ctx1.contract, func: ctx1.fn_name, args: ctx1.args },
        Call { to: ctx2.contract, func: ctx2.fn_name, args: ctx2.args },
    ])
}
