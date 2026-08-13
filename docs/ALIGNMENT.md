# Reference-Alignment Pass (Phase 0)

The build scaffold marked every LayerZero-facing signature `// CONFIRM` and stated that
Phase 0's alignment pass is "the true unlock — until the `// CONFIRM` interfaces are
pinned against the real implementation, Phase 1 is scaffolding only."

This document is that pass. Every row was resolved by reading the LayerZero V2 Stellar
source, not by inference.

## Source of truth

The Code4rena repo named in the scaffold (`code-423n4/2026-04-layerzero`) is **private as of
2026-08-11** — cloning returns "Repository not found". Resolution used two public mirrors of
the same audit snapshot:

| Mirror | What it carries |
| --- | --- |
| `LucaFront-End/layerzero-stellar-audit` | `contracts/` only (no workspace manifest) |
| `grass-dev-pa/2026-04-layerzero-006` | Full workspace: `Cargo.toml`, `sdk/`, `docs/` |

Relevant paths, both mirrors identical where they overlap:

- `contracts/protocol/stellar/contracts/workers/dvn/` — reference `LzDVN`
- `contracts/protocol/stellar/contracts/workers/worker/` — shared `Worker` base
- `contracts/protocol/stellar/contracts/message-libs/uln-302/` — `Uln302`
- `contracts/protocol/stellar/contracts/utils/src/multisig.rs` — secp256k1 multisig
- `contracts/protocol/stellar/sdk/test/` — off-chain signing + a real e2e DVN verify test

> Because these are third-party mirrors rather than the upstream repo, treat the snapshot as
> *authoritative for structure and semantics* but re-verify against LayerZero's published
> release before mainnet. See [Residual risk](#residual-risk).

## Resolved `// CONFIRM` table

| # | Scaffold assumed | Actual | Impact |
| --- | --- | --- | --- |
| 1 | `fn verify(env, packet_header, payload_hash, confirmations)` is a **DVN entrypoint** | **No such entrypoint exists.** The DVN dispatches `execute_transaction(calls)`, which invokes `uln302.verify(dvn, packet_header, payload_hash, confirmations)` as an ordinary cross-contract call | **Architectural.** The scaffold's `verify.rs` design is wrong |
| 2 | `get_fee(env, dst_eid, confirmations, sender, options) -> i128` | `get_fee(env, send_lib, sender, dst_eid, packet_header, payload_hash, confirmations, options) -> i128` | 4 extra params |
| 3 | `assign_job(env, param: JobParam, options) -> i128` | `assign_job(env, send_lib, sender, dst_eid, packet_header, payload_hash, confirmations, options) -> FeeRecipient` | No `JobParam` type exists; return type differs |
| 4 | `set_signers(env, signers: Vec<BytesN<33>>, quorum: u32)` | `set_signer(env, signer: &BytesN<20>, active: bool)` + `set_threshold(env, u32)` | Signers are **20-byte Ethereum addresses**, not 33-byte compressed pubkeys. Singular, not batch |
| 5 | `signatures: Vec<Secp256k1Sig>` (custom struct) | `Vec<BytesN<65>>`, raw `r ‖ s ‖ v` | No wrapper struct |
| 6 | signature ordering unspecified | Signatures **must be sorted strictly ascending by recovered signer address** | Unsorted → `UnsortedSigners`. Strictness also dedups |
| 7 | `__check_auth(signature_payload: BytesN<32>, signatures: Vec<..>, _auth_contexts)` | `type Signature = TransactionAuthData`; `__check_auth(env, signature_payload: Hash<32>, auth_data, auth_contexts)` | `Hash<32>` not `BytesN<32>`; auth payload is a struct |
| 8 | `TODO replay guard: mark consumed (temporary TTL)` | Real: `UsedHash { hash }` in **persistent** storage, written *before* signature verification | Scaffold's "temporary TTL" guess is wrong and would be a **replay vulnerability** |
| 9 | quorum terminology | `threshold` throughout | Naming |
| 10 | `bytes32 <-> Stellar address codec` as a hand-rolled module | `Address::from_payload(env, AddressPayload::AccountIdPublicKeyEd25519(..))`; packet decoding via `message_lib_common::packet_codec_v1` | Do not hand-roll; SDK provides it |
| 11 | DVN is a standalone verifier contract | DVN **extends `Worker`**: ACL, pause, `price_feed`, `worker_fee_lib`, `deposit_address`, `default_multiplier_bps`, plus `vid` and `upgrader` | Much larger surface than scaffolded |
| 12 | auth contexts unconstrained | Exactly **1** (single self-call) or **3** (upgrade: upgrader → `upgrade` → `migrate`). Anything else → `InvalidAuthContext` | Hard constraint |
| 13 | multisig alone authorizes | Multisig **plus** an Ed25519 admin signature over the Soroban auth payload — except `set_admin`, which bypasses the admin check | Two-factor |

## The attestation flow, as it actually works

Confirmed against a real passing e2e test (`sdk/test/counter-uln.test.ts`, "DVN B Verifies
Message on Chain B"):

```
off-chain verifier decides the packet is valid
  └─ build Call { to: <uln302>, func: "verify",
                  args: [dvn_address, packet_header, payload_hash, confirmations] }
  └─ dvn.execute_transaction({ calls: [thatCall] })
       ├─ #[only_auth] → env.current_contract_address().require_auth()
       │    └─ __check_auth(TransactionAuthData { vid, expiration, signatures, sender })
       │         1. vid matches, expiration > ledger timestamp
       │         2. auth_contexts.len() == 1, targets self
       │         3. admin Ed25519 sig over the Soroban auth payload
       │         4. replay: keccak(vid ‖ expiration ‖ calls.to_xdr()) unused → mark used
       │         5. multisig: recover each secp256k1 signer, ascending, ≥ threshold
       └─ env.invoke_contract(uln302, "verify", args)
            └─ uln302.verify → dvn.require_auth() → stores confirmations, emits PayloadVerified
```

Commitment is separate and permissionless: anyone may call
`uln302.commit_verification(packet_header, payload_hash)` once `verifiable()` is true.

### Multisig digest

`hash_call_data(vid, expiration, calls)` = `keccak256(u32 vid ‖ u64 expiration ‖ calls.to_xdr())`,
big-endian via `BufferWriter`. This is the digest signers sign — **not** the payload hash and
**not** the Soroban auth payload. Three distinct hashes are in play:

1. `signature_payload` — Soroban auth hash; signed by the **admin, Ed25519**.
2. `hash_call_data(...)` — signed by the **multisig quorum, secp256k1**.
3. `payload_hash` — the LayerZero message payload hash; **signed by neither**, merely an argument.

Point 3 is the security-relevant subtlety: on-chain multisig authorizes *the call*, so payload
correctness rests entirely on the off-chain verifier core. The chain does not re-derive it.

### Signer recovery

`recover_signer` = `keccak256(secp256k1_recover(digest, r‖s, v)[1..65])[12..32]`, with `v`
normalized from Ethereum's 27–30 range. Standard Ethereum address derivation.

## Residual risk

- **Mirror provenance.** Upstream is private; mirrors are unverified third-party copies.
  Re-confirm against LayerZero's published release before mainnet.
- ~~**Auth-context arity on the verify path.**~~ **Resolved.** A live testnet attestation
  succeeded through the 1-context path, so the nested `uln302.verify` → `dvn.require_auth()`
  does not contribute a second DVN auth context. Note this could only be settled on a real
  network: in-process tests run under `mock_all_auths`, which bypasses `__check_auth`
  entirely. See `docs/FINDINGS.md` §5.
- **`expiration` derivation.** The SDK helper approximates it as
  `validUntilLedgerSeq * 5 + now`, explicitly commented as rough. Production must derive it
  from real ledger timing, not copy this.
