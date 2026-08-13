//! Emits cross-implementation test vectors.
//!
//! The off-chain adapter reimplements `hash_call_data` in TypeScript. If the two
//! encodings disagree by even one byte, every quorum signature is computed over
//! the wrong digest and authorization fails on-chain with a misleading
//! `SignerNotFound` — the recovered addresses are simply garbage.
//!
//! Rather than assume the encodings agree, this test writes the canonical
//! digests to `testdata/digest_vectors.json`, which the adapter's test suite
//! asserts against. Running `cargo test` regenerates them.

extern crate std;

use crate::{types::Call, StellarDvn};
use soroban_sdk::{vec, Address, BytesN, Env, IntoVal, String as SorobanString, Symbol, Val, Vec};
use std::{format, string::String, vec::Vec as StdVec};

/// A fixed contract address, so the adapter can build the identical call.
const FIXTURE_CONTRACT: &str = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

#[test]
fn emit_digest_vectors() {
    let env = Env::default();
    let dvn_addr = Address::from_string(&SorobanString::from_str(&env, FIXTURE_CONTRACT));

    let mut entries: StdVec<String> = StdVec::new();

    // Vector 1: a no-arg self call.
    {
        let calls =
            vec![&env, Call { to: dvn_addr.clone(), func: Symbol::new(&env, "set_paused"), args: Vec::new(&env) }];
        let digest = StellarDvn::hash_call_data(&env, 7, 1_700_000_000, &calls);
        entries.push(format!(
            r#"{{"name":"no_arg_self_call","vid":7,"expiration":"1700000000","calls":[{{"to":"{}","func":"set_paused","args":[]}}],"digest":"{}"}}"#,
            FIXTURE_CONTRACT,
            hex(&digest.to_array())
        ));
    }

    // Vector 2: the real attestation shape — uln302.verify(dvn, header, payload_hash, confirmations).
    {
        let header = soroban_sdk::Bytes::from_slice(&env, &[0xA5u8; 8]);
        let payload_hash = BytesN::<32>::from_array(&env, &[0x42u8; 32]);
        let args: Vec<Val> = vec![
            &env,
            dvn_addr.clone().into_val(&env),
            header.into_val(&env),
            payload_hash.into_val(&env),
            15u64.into_val(&env),
        ];
        let calls = vec![&env, Call { to: dvn_addr.clone(), func: Symbol::new(&env, "verify"), args }];
        let digest = StellarDvn::hash_call_data(&env, 7, 1_700_000_000, &calls);
        entries.push(format!(
            r#"{{"name":"attestation_verify","vid":7,"expiration":"1700000000","calls":[{{"to":"{}","func":"verify","args":[{{"type":"address","value":"{}"}},{{"type":"bytes","value":"a5a5a5a5a5a5a5a5"}},{{"type":"bytes","value":"{}"}},{{"type":"u64","value":"15"}}]}}],"digest":"{}"}}"#,
            FIXTURE_CONTRACT,
            FIXTURE_CONTRACT,
            hex(&[0x42u8; 32]),
            hex(&digest.to_array())
        ));
    }

    let json = format!("[\n  {}\n]\n", entries.join(",\n  "));
    std::fs::write("testdata/digest_vectors.json", json).expect("write digest vectors");
}
