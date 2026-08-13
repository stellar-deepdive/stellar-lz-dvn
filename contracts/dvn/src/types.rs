//! Wire-compatible type layouts.
//!
//! Every type here mirrors the LayerZero V2 Stellar reference DVN exactly. Field
//! order and types are load-bearing: `TransactionAuthData` is decoded from the
//! Soroban auth entry, and `Call` is XDR-serialized into the multisig digest, so
//! any divergence silently breaks signature verification rather than failing loudly.
//!
//! See `docs/ALIGNMENT.md` for how each layout was resolved.

use soroban_sdk::{contracttype, Address, BytesN, Symbol, Val, Vec};

/// Entity submitting the transaction.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Sender {
    /// No explicit sender (permissionless execution).
    None,
    /// A registered admin submitting the transaction, as `(ed25519_public_key, signature)`.
    /// The signature covers the Soroban auth payload, *not* the multisig digest.
    Admin(BytesN<32>, BytesN<64>),
}

/// Authentication data supplied as the custom-account signature.
///
/// This is `CustomAccountInterface::Signature` — Soroban decodes it from the auth
/// entry before `__check_auth` runs.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransactionAuthData {
    /// Verifier ID; must equal this DVN's configured VID.
    pub vid: u32,
    /// Ledger-timestamp expiry. Authorization is invalid once reached.
    pub expiration: u64,
    /// secp256k1 signatures over the multisig digest, 65 bytes each (`r ‖ s ‖ v`).
    /// Must be sorted strictly ascending by recovered signer address.
    pub signatures: Vec<BytesN<65>>,
    /// The submitting entity.
    pub sender: Sender,
}

/// A single contract invocation authorized by the multisig quorum.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Call {
    pub to: Address,
    pub func: Symbol,
    pub args: Vec<Val>,
}

/// Per-destination fee parameters.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DstConfig {
    /// Gas for verification on the destination chain.
    pub gas: u128,
    /// Fee multiplier in basis points (10000 = 100%). 0 means "use the worker default".
    pub multiplier_bps: u32,
    /// Minimum fee margin in USD.
    pub floor_margin_usd: u128,
}

/// Parameter for setting one destination's configuration.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DstConfigParam {
    pub dst_eid: u32,
    pub config: DstConfig,
}
