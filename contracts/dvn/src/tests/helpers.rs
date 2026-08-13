//! Test helpers: real secp256k1 and Ed25519 keys.
//!
//! Signatures here are genuinely produced and genuinely recovered. Mocking them
//! would make the multisig tests assert nothing — the whole point is that the
//! on-chain recovery agrees with an independent off-chain implementation.

extern crate std;

use crate::{
    types::{Call, Sender, TransactionAuthData},
    StellarDvn,
};
use ed25519_dalek::{Signer as _, SigningKey as EdSigningKey};
use k256::ecdsa::{RecoveryId, Signature as K256Signature, SigningKey};
use soroban_sdk::{
    address_payload::AddressPayload,
    auth::{Context, ContractContext},
    vec, Address, Bytes, BytesN, Env, Symbol, Vec,
};
use std::vec::Vec as StdVec;

pub const VID: u32 = 7;

// ---------------------------------------------------------------------------
// secp256k1 multisig signer
// ---------------------------------------------------------------------------

pub struct Secp256k1Signer {
    key: SigningKey,
    pub address: [u8; 20],
}

impl Secp256k1Signer {
    /// Deterministic from a seed so failures are reproducible.
    pub fn from_seed(env: &Env, seed: u8) -> Self {
        let mut bytes = [1u8; 32];
        bytes[31] = seed;
        let key = SigningKey::from_bytes(&bytes.into()).unwrap();

        // address = keccak256(uncompressed_pubkey[1..65])[12..32]
        let verifying = key.verifying_key();
        let uncompressed = verifying.to_encoded_point(false);
        let body = Bytes::from_slice(env, &uncompressed.as_bytes()[1..]);
        let hash: Bytes = env.crypto().keccak256(&body).into();

        let mut address = [0u8; 20];
        for (i, slot) in address.iter_mut().enumerate() {
            *slot = hash.get(12 + i as u32).unwrap();
        }
        Self { key, address }
    }

    pub fn signer_bytes(&self, env: &Env) -> BytesN<20> {
        BytesN::from_array(env, &self.address)
    }

    /// Signs a 32-byte digest, returning `r ‖ s ‖ v` with `v` in Ethereum's 27..=28 range.
    pub fn sign(&self, env: &Env, digest: &BytesN<32>) -> BytesN<65> {
        let digest_bytes = digest.to_array();
        let (sig, recid): (K256Signature, RecoveryId) = self.key.sign_prehash_recoverable(&digest_bytes).unwrap();

        let mut out = [0u8; 65];
        out[..64].copy_from_slice(&sig.to_bytes());
        out[64] = 27 + recid.to_byte();
        BytesN::from_array(env, &out)
    }
}

/// Builds a signer set plus signatures sorted ascending by recovered address,
/// which is what the contract requires.
pub fn sorted_signatures(env: &Env, signers: &[&Secp256k1Signer], digest: &BytesN<32>) -> Vec<BytesN<65>> {
    let mut pairs: StdVec<([u8; 20], BytesN<65>)> = signers.iter().map(|s| (s.address, s.sign(env, digest))).collect();
    pairs.sort_by(|a, b| a.0.cmp(&b.0));

    let mut out = Vec::new(env);
    for (_, sig) in pairs {
        out.push_back(sig);
    }
    out
}

// ---------------------------------------------------------------------------
// Ed25519 admin
// ---------------------------------------------------------------------------

pub struct AdminKey {
    key: EdSigningKey,
    pub public: [u8; 32],
}

impl AdminKey {
    pub fn from_seed(seed: u8) -> Self {
        let mut bytes = [3u8; 32];
        bytes[31] = seed;
        let key = EdSigningKey::from_bytes(&bytes);
        let public = key.verifying_key().to_bytes();
        Self { key, public }
    }

    pub fn address(&self, env: &Env) -> Address {
        Address::from_payload(env, AddressPayload::AccountIdPublicKeyEd25519(BytesN::from_array(env, &self.public)))
    }

    /// Signs the Soroban auth payload.
    pub fn sender(&self, env: &Env, payload: &BytesN<32>) -> Sender {
        let sig = self.key.sign(&payload.to_array()).to_bytes();
        Sender::Admin(BytesN::from_array(env, &self.public), BytesN::from_array(env, &sig))
    }
}

// ---------------------------------------------------------------------------
// Fixture
// ---------------------------------------------------------------------------

pub struct Fixture {
    pub env: Env,
    pub dvn: Address,
    pub signers: StdVec<Secp256k1Signer>,
    pub admin: AdminKey,
}

impl Fixture {
    /// Registers a DVN with `signer_count` signers and the given threshold.
    pub fn new(signer_count: u8, threshold: u32) -> Self {
        let env = Env::default();
        env.mock_all_auths();

        let signers: StdVec<Secp256k1Signer> =
            (0..signer_count).map(|i| Secp256k1Signer::from_seed(&env, i + 1)).collect();

        let mut signer_bytes: Vec<BytesN<20>> = Vec::new(&env);
        for s in &signers {
            signer_bytes.push_back(s.signer_bytes(&env));
        }

        let admin = AdminKey::from_seed(1);
        let admins: Vec<Address> = vec![&env, admin.address(&env)];
        let dst_configs: Vec<crate::types::DstConfigParam> = Vec::new(&env);

        let dvn = env.register(StellarDvn, (VID, signer_bytes, threshold, admins, dst_configs));

        Self { env, dvn, signers, admin }
    }

    pub fn signer_refs(&self, count: usize) -> StdVec<&Secp256k1Signer> {
        self.signers.iter().take(count).collect()
    }

    /// A no-op self-call, used wherever the specific call does not matter.
    pub fn self_call(&self, func: &str) -> Call {
        Call { to: self.dvn.clone(), func: Symbol::new(&self.env, func), args: Vec::new(&self.env) }
    }

    /// The auth context matching a self-call, as Soroban would present it.
    pub fn self_context(&self, call: &Call) -> Vec<Context> {
        vec![
            &self.env,
            Context::Contract(ContractContext {
                contract: call.to.clone(),
                fn_name: call.func.clone(),
                args: call.args.clone(),
            }),
        ]
    }

    pub fn hash_call_data(&self, vid: u32, expiration: u64, calls: &Vec<Call>) -> BytesN<32> {
        self.env.as_contract(&self.dvn, || StellarDvn::hash_call_data(&self.env, vid, expiration, calls))
    }

    /// A future expiration relative to the current ledger timestamp.
    pub fn future(&self) -> u64 {
        self.env.ledger().timestamp() + 3600
    }

    /// Invokes `__check_auth` directly, returning the contract error on failure.
    ///
    /// Calling it directly is what lets us assert on each rejection path
    /// independently; going through a real auth entry would conflate them.
    pub fn check_auth(
        &self,
        payload: &BytesN<32>,
        auth: &TransactionAuthData,
        contexts: &Vec<Context>,
    ) -> Result<(), crate::DvnError> {
        // The host forbids invoking `__check_auth` directly, so exercise the
        // extracted decision function inside the contract's storage context.
        self.env.as_contract(&self.dvn, || crate::auth::check_auth_inner(&self.env, payload, auth.clone(), contexts))
    }
}

/// A payload distinct from any call digest, standing in for Soroban's auth hash.
pub fn payload(env: &Env, seed: u8) -> BytesN<32> {
    BytesN::from_array(env, &[seed; 32])
}

pub fn auth_data(vid: u32, expiration: u64, signatures: Vec<BytesN<65>>, sender: Sender) -> TransactionAuthData {
    TransactionAuthData { vid, expiration, signatures, sender }
}
