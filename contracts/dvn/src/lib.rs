#![no_std]
//! Stellar-compatible LayerZero V2 DVN.
//!
//! A Soroban DVN contract conforming to the interfaces resolved in
//! `docs/ALIGNMENT.md`. The trust mechanism (secp256k1 M-of-N) is deliberately
//! identical to the reference verifier: cross-pathway consistency is what OApps
//! depend on, so only the chain adapter differs, never the security model.

pub mod auth;
pub mod contract;
pub mod errors;
pub mod events;
pub mod multisig;
pub mod storage;
pub mod types;

pub use contract::{StellarDvn, StellarDvnArgs, StellarDvnClient};
pub use errors::DvnError;
pub use types::{Call, DstConfig, DstConfigParam, Sender, TransactionAuthData};

#[cfg(test)]
mod tests;
