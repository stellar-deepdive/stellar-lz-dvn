# stellar-lz-dvn

A Stellar-compatible LayerZero V2 DVN: a Soroban DVN contract plus the Stellar edge of an
off-chain verifier, built from the Path 1 build scaffold.

**Status:** working testnet deployment with a live, on-chain-verified attestation.
Not audited. Not production.

## What works today

| | |
| --- | --- |
| Soroban DVN contract | Deployed to testnet, 40 passing tests |
| Attestation into the real ULN302 | Verified in-process **and** live on testnet |
| Verifier adapter | 32 passing tests, clean typecheck |
| Digest conformance Rust ↔ TypeScript | Verified against contract-generated vectors |
| `PacketSent` listener + normalizer | Built; polls live testnet RPC, parses macro-generated event XDR |
| Verifier pipeline + telemetry | Built and runnable (`scripts/run-verifier.ts`), `/metrics` + `/health` |
| Verification core | **Boundary only, by design** — the mechanism is the operator's |
| Security audit | **Not performed** |

### Live testnet deployment

| | |
| --- | --- |
| Network | Stellar testnet |
| DVN | `CBOVNTB37QAKTWOJCWCFI2V4TOFE7RPO7LFQ44LTNXZPDMP3GQEDAGK4` |
| ULN302 (reference build) | `CC6A3VIPELT3Q7346HOQR5ZBJRSLNHS57RHNFZP3CKKD5WF2M4IRE2UQ` |
| Attestation tx | `946777e6eaaf0b23ca04e9684477a4229bebf000d3c62a26a807e24103d1697d` |
| Configuration | VID 7, 2-of-3 secp256k1 quorum |
| Result | `uln302.confirmations(...) == 15` |

That transaction passed real authorization: admin Ed25519 signature, 2-of-3 secp256k1
quorum, replay marker, and auth-context arity all enforced by the network.

## Layout

```
contracts/dvn/            Soroban DVN contract (Rust)
  src/types.rs            Wire-compatible type layouts
  src/auth.rs             __check_auth — the two-factor authorization decision
  src/multisig.rs         secp256k1 M-of-N over Ethereum-style signer addresses
  src/storage.rs          Durability classification + TTL policy
  src/contract.rs         Entrypoints, incl. execute_transaction (attestation)
  testdata/               Real uln302.wasm + generated digest vectors
verifier-adapter/         Stellar edge of the off-chain verifier (TypeScript)
  src/listener.ts         PacketSent watcher (topic `packet_sent`), cursor + backoff
  src/normalizer.ts       81-byte header decode, payload-hash derivation
  src/coreClient.ts       Boundary to the operator's verification core
  src/signer.ts           secp256k1 signing, address derivation, canonical ordering
  src/authEntry.ts        Digest computation + auth-entry assembly
  src/submitter.ts        Simulate → authorize → re-simulate → submit
  src/pipeline.ts         detect → verify → attest loop
  src/telemetry.ts        served / error rate / latency p50-p95-p99, Prometheus
  scripts/run-verifier.ts Runnable verifier with a telemetry endpoint
docs/ALIGNMENT.md         Every // CONFIRM resolved against the real implementation
docs/FINDINGS.md          What was corrected, and what the live run exposed
```

## Start here

Read [docs/ALIGNMENT.md](docs/ALIGNMENT.md) first. The scaffold this was built from marked
every LayerZero-facing signature `// CONFIRM`, and several of those guesses were wrong in
ways that change the architecture — most importantly, **attestation is not a `verify`
entrypoint**. Then read [docs/FINDINGS.md](docs/FINDINGS.md).

## How attestation works

```
off-chain verifier decides a packet is valid
  └─ dvn.execute_transaction([ Call{ to: uln302, func: "verify",
                                     args: [dvn, header, payload_hash, confirmations] } ])
       ├─ requires the DVN's own address to authorize → __check_auth
       │    1. vid matches, expiration in the future
       │    2. exactly 1 auth context, targeting self
       │    3. admin Ed25519 signature over the Soroban auth payload
       │    4. replay: keccak(vid ‖ expiration ‖ xdr(calls)) unused → mark used
       │    5. quorum: recover secp256k1 signers, strictly ascending, ≥ threshold
       └─ invokes uln302.verify → records confirmations, emits PayloadVerified
```

Commitment is separate and permissionless: anyone may call
`uln302.commit_verification(header, payload_hash)` once `verifiable()` is true.

## Running it

```bash
# Contract: build, test
cargo test
cargo build --release --target wasm32v1-none -p stellar-dvn

# Adapter: install, test
cd verifier-adapter && pnpm install && pnpm vitest run
```

Deploying and attesting:

```bash
# Derive signer addresses (test networks may use seeds; real deployments must not)
cd verifier-adapter
DVN_SIGNER_SEEDS=1,2,3 node scripts/derive-signers.mjs

stellar contract deploy --wasm ../target/wasm32v1-none/release/stellar_dvn.wasm \
  --source <identity> --network testnet -- \
  --vid 7 --signers '[...]' --threshold 2 --admins '["G..."]' --dst_configs '[]'

DVN_CONTRACT=C... ULN302_CONTRACT=C... ADMIN_SECRET=S... DVN_SIGNER_KEYS=<hex,hex> \
  pnpm tsx scripts/attest.ts
```

Running the verifier loop (detect → verify → attest), with telemetry on `:9090`:

```bash
DVN_CONTRACT=C... ULN302_CONTRACT=C... ENDPOINT_CONTRACT=C... \
ADMIN_SECRET=S... DVN_SIGNER_KEYS=<hex,hex> \
VERIFICATION_CORE_URL=https://core.internal \
  pnpm tsx scripts/run-verifier.ts

curl localhost:9090/metrics   # Prometheus
curl localhost:9090/health    # listener position
```

`DVN_SIGNER_SEEDS` derives keys deterministically for local testing and prints a warning.
Never use it anywhere real — the keys are trivially guessable. Production signer material
belongs in an HSM or KMS, not an environment variable.

## Security posture

This is pre-audit software handling a security-critical function. Known gaps are listed in
[docs/FINDINGS.md](docs/FINDINGS.md#open-items); the significant ones are that the
source-chain listener does not exist, no audit has been performed, and interface alignment
was done against third-party mirrors of a now-private audit repository.

On-chain authorization covers *the call*, not the packet: the payload hash is an argument
that no signature commits to. Payload correctness therefore rests entirely on the off-chain
verifier core, which is exactly where a real operator's verification mechanism lives.
