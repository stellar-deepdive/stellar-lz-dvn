//! Contract events.
//!
//! These are the operator's audit trail: signer-set and threshold changes are
//! exactly what a reviewer or monitoring system needs to reconstruct the
//! contract's security posture over time.

use soroban_sdk::{contractevent, Address, BytesN, Env};

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignerSet {
    #[topic]
    pub signer: BytesN<20>,
    pub active: bool,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ThresholdSet {
    pub threshold: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdminSet {
    #[topic]
    pub admin: Address,
    pub active: bool,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PausedSet {
    pub paused: bool,
}

pub fn signer_set(env: &Env, signer: &BytesN<20>, active: bool) {
    SignerSet { signer: signer.clone(), active }.publish(env);
}

pub fn threshold_set(env: &Env, threshold: u32) {
    ThresholdSet { threshold }.publish(env);
}

pub fn admin_set(env: &Env, admin: &Address, active: bool) {
    AdminSet { admin: admin.clone(), active }.publish(env);
}

pub fn paused_set(env: &Env, paused: bool) {
    PausedSet { paused }.publish(env);
}
