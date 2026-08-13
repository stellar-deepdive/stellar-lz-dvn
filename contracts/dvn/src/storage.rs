//! Storage keys, durability classification, and TTL management.
//!
//! Soroban entries expire. Losing a signer set or a replay marker is a
//! correctness/security failure, not a cache miss, so durability is chosen
//! per-entry rather than applied as one blanket policy:
//!
//! | State | Durability | Why |
//! | --- | --- | --- |
//! | `Vid`, `Threshold`, `Upgrader`, `Paused` | instance | Small, always needed; rides the contract's own TTL |
//! | `Signers` | persistent | Security-critical; must outlive any single call pattern |
//! | `DstConfig` | persistent | Per-EID, unbounded in count, independently bumped |
//! | `UsedHash` | persistent | **Replay markers must never expire while a signature is still valid** |
//! | `Admin` | persistent | Security-critical |
//!
//! `UsedHash` deserves emphasis. The build scaffold proposed temporary storage
//! "sized to the validity window". That is unsafe: if a marker is evicted while
//! its `expiration` is still in the future, the authorization becomes replayable.
//! The reference implementation uses persistent storage, and so do we.

use crate::types::DstConfig;
use soroban_sdk::{contracttype, Address, BytesN, Env, Vec};

/// ~30 days at 5s ledgers. Persistent entries are bumped to this on access.
pub const PERSISTENT_TTL: u32 = 518_400;
/// Bump when remaining TTL drops below ~10 days.
pub const PERSISTENT_TTL_THRESHOLD: u32 = 172_800;

pub const INSTANCE_TTL: u32 = 518_400;
pub const INSTANCE_TTL_THRESHOLD: u32 = 172_800;

/// Upper bound on the signer set.
///
/// Read-budget guard (scaffold hazard #3): `__check_auth` reads the signer Vec
/// once and recovers one key per signature. Capping the set keeps the attestation
/// path's cost bounded and independent of configuration.
pub const MAX_SIGNERS: u32 = 16;

/// Upper bound on calls per `execute_transaction`, for the same reason.
pub const MAX_CALLS: u32 = 8;

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Vid,
    Upgrader,
    Paused,
    Threshold,
    Signers,
    Admin(Address),
    DstConfig(u32),
    UsedHash(BytesN<32>),
}

// ---------------------------------------------------------------------------
// Instance state
// ---------------------------------------------------------------------------

pub fn extend_instance(env: &Env) {
    env.storage().instance().extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL);
}

pub fn set_vid(env: &Env, vid: u32) {
    env.storage().instance().set(&DataKey::Vid, &vid);
}

pub fn vid(env: &Env) -> u32 {
    env.storage().instance().get(&DataKey::Vid).unwrap_or(0)
}

pub fn set_upgrader(env: &Env, upgrader: &Option<Address>) {
    match upgrader {
        Some(a) => env.storage().instance().set(&DataKey::Upgrader, a),
        None => env.storage().instance().remove(&DataKey::Upgrader),
    }
}

pub fn upgrader(env: &Env) -> Option<Address> {
    env.storage().instance().get(&DataKey::Upgrader)
}

pub fn set_paused(env: &Env, paused: bool) {
    env.storage().instance().set(&DataKey::Paused, &paused);
}

pub fn is_paused(env: &Env) -> bool {
    env.storage().instance().get(&DataKey::Paused).unwrap_or(false)
}

pub fn set_threshold_raw(env: &Env, threshold: u32) {
    env.storage().instance().set(&DataKey::Threshold, &threshold);
}

pub fn threshold(env: &Env) -> u32 {
    env.storage().instance().get(&DataKey::Threshold).unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Persistent state
// ---------------------------------------------------------------------------

pub fn set_signers(env: &Env, signers: &Vec<BytesN<20>>) {
    env.storage().persistent().set(&DataKey::Signers, signers);
    bump(env, &DataKey::Signers);
}

pub fn signers(env: &Env) -> Vec<BytesN<20>> {
    let key = DataKey::Signers;
    match env.storage().persistent().get::<_, Vec<BytesN<20>>>(&key) {
        Some(s) => {
            bump(env, &key);
            s
        }
        None => Vec::new(env),
    }
}

pub fn set_admin(env: &Env, admin: &Address, active: bool) {
    let key = DataKey::Admin(admin.clone());
    match active {
        true => {
            env.storage().persistent().set(&key, &true);
            bump(env, &key);
        }
        false => env.storage().persistent().remove(&key),
    }
}

pub fn is_admin(env: &Env, admin: &Address) -> bool {
    let key = DataKey::Admin(admin.clone());
    if env.storage().persistent().has(&key) {
        bump(env, &key);
        true
    } else {
        false
    }
}

pub fn set_dst_config(env: &Env, dst_eid: u32, config: &DstConfig) {
    let key = DataKey::DstConfig(dst_eid);
    env.storage().persistent().set(&key, config);
    bump(env, &key);
}

pub fn dst_config(env: &Env, dst_eid: u32) -> Option<DstConfig> {
    let key = DataKey::DstConfig(dst_eid);
    let cfg = env.storage().persistent().get(&key);
    if cfg.is_some() {
        bump(env, &key);
    }
    cfg
}

/// Replay markers. Persistent by design — see the module note.
pub fn is_hash_used(env: &Env, hash: &BytesN<32>) -> bool {
    env.storage().persistent().has(&DataKey::UsedHash(hash.clone()))
}

pub fn mark_hash_used(env: &Env, hash: &BytesN<32>) {
    let key = DataKey::UsedHash(hash.clone());
    env.storage().persistent().set(&key, &true);
    bump(env, &key);
}

fn bump(env: &Env, key: &DataKey) {
    env.storage().persistent().extend_ttl(key, PERSISTENT_TTL_THRESHOLD, PERSISTENT_TTL);
}
