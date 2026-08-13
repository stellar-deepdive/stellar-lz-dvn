//! The Stellar DVN contract.
//!
//! Conforms to the LayerZero V2 Stellar DVN shape resolved in `docs/ALIGNMENT.md`.
//! Attestations are not a bespoke entrypoint: the off-chain verifier authorizes a
//! `Call` into the destination message library's `verify`, and `execute_transaction`
//! dispatches it. That indirection is what the reference does, and it is why this
//! contract carries no `verify` function of its own.

use crate::{
    errors::DvnError,
    events, multisig, storage,
    types::{Call, DstConfig, DstConfigParam},
};
use soroban_sdk::{contract, contractimpl, panic_with_error, xdr::ToXdr, Address, Bytes, BytesN, Env, Val, Vec};

#[contract]
pub struct StellarDvn;

#[contractimpl]
impl StellarDvn {
    /// Initializes the DVN.
    ///
    /// * `vid` — verifier ID, bound into every multisig digest
    /// * `signers` — 20-byte Ethereum-style signer addresses
    /// * `threshold` — quorum required
    /// * `admins` — addresses permitted to submit authorized transactions
    /// * `dst_configs` — initial per-destination fee configuration
    pub fn __constructor(
        env: &Env,
        vid: u32,
        signers: Vec<BytesN<20>>,
        threshold: u32,
        admins: Vec<Address>,
        dst_configs: Vec<DstConfigParam>,
    ) {
        storage::set_vid(env, vid);
        storage::set_paused(env, false);
        multisig::init(env, &signers, threshold);

        for admin in admins.iter() {
            storage::set_admin(env, &admin, true);
        }
        for param in dst_configs.iter() {
            storage::set_dst_config(env, param.dst_eid, &param.config);
        }
        storage::extend_instance(env);
    }

    // -----------------------------------------------------------------------
    // Attestation path
    // -----------------------------------------------------------------------

    /// Dispatches quorum-authorized external calls.
    ///
    /// This is the attestation entrypoint. To attest, the off-chain verifier
    /// authorizes a single call of the form:
    ///
    /// ```text
    /// Call { to: <uln302>, func: "verify",
    ///        args: [dvn_address, packet_header, payload_hash, confirmations] }
    /// ```
    ///
    /// Authorization runs in `__check_auth`; by the time the body executes, the
    /// admin signature, quorum, and replay check have all passed.
    pub fn execute_transaction(env: &Env, calls: Vec<Call>) {
        if storage::is_paused(env) {
            panic_with_error!(env, DvnError::Paused);
        }
        // Read-budget guard: bound the work a single authorized transaction can do.
        if calls.len() > storage::MAX_CALLS {
            panic_with_error!(env, DvnError::TooManyCalls);
        }

        env.current_contract_address().require_auth();
        storage::extend_instance(env);

        for call in calls.iter() {
            env.invoke_contract::<Val>(&call.to, &call.func, call.args);
        }
    }

    /// Computes the digest the multisig quorum signs.
    ///
    /// `keccak256(vid_be ‖ expiration_be ‖ xdr(calls))`.
    ///
    /// Off-chain signers call this (or reproduce it) to derive what to sign.
    /// The encoding is wire-critical: big-endian scalars, then the XDR of the
    /// call vector with no length prefix of its own.
    pub fn hash_call_data(env: &Env, vid: u32, expiration: u64, calls: &Vec<Call>) -> BytesN<32> {
        let mut data = Bytes::new(env);
        data.extend_from_array(&vid.to_be_bytes());
        data.extend_from_array(&expiration.to_be_bytes());
        data.append(&calls.clone().to_xdr(env));
        env.crypto().keccak256(&data).into()
    }

    // -----------------------------------------------------------------------
    // Signer / quorum administration (quorum-authorized)
    // -----------------------------------------------------------------------

    pub fn set_signer(env: &Env, signer: BytesN<20>, active: bool) {
        env.current_contract_address().require_auth();
        match active {
            true => multisig::add_signer(env, &signer),
            false => multisig::remove_signer(env, &signer),
        }
        events::signer_set(env, &signer, active);
    }

    pub fn set_threshold(env: &Env, threshold: u32) {
        env.current_contract_address().require_auth();
        multisig::set_threshold(env, threshold);
        events::threshold_set(env, threshold);
    }

    /// Adds or removes an admin.
    ///
    /// Exempt from the admin-signature factor in `__check_auth`, so a quorum can
    /// restore admin control without a working admin key.
    pub fn set_admin(env: &Env, admin: Address, active: bool) {
        env.current_contract_address().require_auth();
        storage::set_admin(env, &admin, active);
        events::admin_set(env, &admin, active);
    }

    pub fn set_paused(env: &Env, paused: bool) {
        env.current_contract_address().require_auth();
        storage::set_paused(env, paused);
        events::paused_set(env, paused);
    }

    pub fn set_upgrader(env: &Env, upgrader: Option<Address>) {
        env.current_contract_address().require_auth();
        storage::set_upgrader(env, &upgrader);
    }

    /// Sets destination fee configuration. Admin-authorized, not quorum —
    /// fee tuning is operational and must not require assembling a quorum.
    pub fn set_dst_config(env: &Env, admin: Address, params: Vec<DstConfigParam>) {
        admin.require_auth();
        if !storage::is_admin(env, &admin) {
            panic_with_error!(env, DvnError::NotAdmin);
        }
        for param in params.iter() {
            storage::set_dst_config(env, param.dst_eid, &param.config);
        }
        storage::extend_instance(env);
    }

    // -----------------------------------------------------------------------
    // Views
    // -----------------------------------------------------------------------

    pub fn vid(env: &Env) -> u32 {
        storage::vid(env)
    }

    pub fn threshold(env: &Env) -> u32 {
        storage::threshold(env)
    }

    pub fn get_signers(env: &Env) -> Vec<BytesN<20>> {
        storage::signers(env)
    }

    pub fn is_signer(env: &Env, signer: BytesN<20>) -> bool {
        storage::signers(env).iter().any(|s| s == signer)
    }

    pub fn is_admin(env: &Env, admin: Address) -> bool {
        storage::is_admin(env, &admin)
    }

    pub fn is_paused(env: &Env) -> bool {
        storage::is_paused(env)
    }

    pub fn upgrader(env: &Env) -> Option<Address> {
        storage::upgrader(env)
    }

    pub fn dst_config(env: &Env, dst_eid: u32) -> Option<DstConfig> {
        storage::dst_config(env, dst_eid)
    }

    /// Whether a given authorization digest has already been consumed.
    pub fn is_hash_used(env: &Env, hash: BytesN<32>) -> bool {
        storage::is_hash_used(env, &hash)
    }
}
