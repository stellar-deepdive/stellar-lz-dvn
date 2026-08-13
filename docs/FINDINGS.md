# Findings

What the build established, what it corrected, and what remains open.

## 1. The scaffold's attestation architecture was wrong

The build scaffold modelled attestation as a DVN entrypoint:

```rust
fn verify(env: Env, packet_header: Bytes, payload_hash: BytesN<32>, confirmations: u64);
```

No such entrypoint exists in the LayerZero V2 Stellar DVN. Attestation goes through a
**generic call dispatcher**:

```
dvn.execute_transaction([ Call { to: uln302, func: "verify",
                                 args: [dvn, header, payload_hash, confirmations] } ])
```

This is not cosmetic. It means the DVN never names the message library in its own interface,
authorization is over *an arbitrary call*, and the payload hash is never itself signed — it
is only an argument. A `verify`-shaped implementation would not have interoperated with the
real ULN302 at all.

Full signature-by-signature corrections are in [ALIGNMENT.md](./ALIGNMENT.md).

## 2. The scaffold's replay guard would have been a vulnerability

The scaffold proposed:

```rust
// TODO replay guard: mark signature_payload consumed (temporary TTL)
```

Temporary storage is the wrong durability class. If a replay marker is evicted while its
authorization's `expiration` is still in the future, the authorization becomes replayable —
the marker's whole purpose is to outlive the window it protects. The reference uses
**persistent** storage, and so does this implementation
([storage.rs](../contracts/dvn/src/storage.rs)).

Covered by `rejects_replayed_authorization` and `replay_marker_is_recorded`.

## 3. Authorization is two-factor, not just multisig

The scaffold described a multisig. The real scheme requires **both**:

1. an Ed25519 signature from a registered admin over the Soroban auth payload, and
2. a secp256k1 M-of-N quorum over `keccak256(vid ‖ expiration ‖ xdr(calls))`.

Three distinct hashes are in play and they are easy to conflate; see the header comment in
[authEntry.ts](../verifier-adapter/src/authEntry.ts).

One deliberate exemption: `set_admin` bypasses the admin factor, so a quorum can restore
admin control if every admin key is lost. Without it, losing the admin keys would brick the
contract permanently.

## 4. Signature ordering is a security property, not a convention

`verify_signatures` requires recovered signer addresses to be **strictly** ascending. Strict
ordering is what makes deduplication work: without it, one signer could satisfy a 2-of-3 by
signing twice. Covered by `rejects_duplicate_signer` and `rejects_unsorted_signatures`.

## 5. Auth-context arity — resolved empirically

This was flagged as an open risk during alignment. The reference `__check_auth` accepts only
**1** auth context (a self-call) or **3** (the upgrade sequence), and `execute_transaction`
is never exercised anywhere in the reference's own Rust tests. If the nested
`uln302.verify` → `dvn.require_auth()` contributed a second context, the attestation path
would have been unauthorizable — a latent dead end in the reference design.

It does not. A live testnet attestation succeeded with the 1-context path, so the nested
`verify` does not add a DVN auth context. **Resolved.**

Note that the in-process test alone could not settle this: it runs under `mock_all_auths`,
which bypasses `__check_auth` entirely. Only the live run under real authorization was
conclusive.

## 6. Two bugs only the live run could expose

Both passed every in-process test and both would have shipped.

### 6a. Recording-mode simulation under-declares the footprint

The natural submission flow — simulate, attach auth, submit — silently produces an
**under-resourced transaction**. Soroban's first simulation runs in *recording-auth* mode,
which never invokes `__check_auth`. So the resulting footprint accounts for neither:

- the two secp256k1 recoveries and the Ed25519 verification, nor
- the `UsedHash` persistent ledger **write** that authorization performs.

The failure mode is nasty: the transaction is not rejected with a clear error, it is
**dropped**. `getTransaction` returns `NOT_FOUND` forever, with nothing to diagnose.

Fix: simulate the *authorized* transaction and take the footprint and fee from that
simulation ([submitter.ts](../verifier-adapter/src/submitter.ts), step 3). This doubles as
validation — a bad quorum or expired authorization now surfaces as a readable error before
any fee is paid, instead of an opaque on-chain `invokeHostFunctionTrapped`.

### 6b. `expiration` and `signatureExpirationLedger` are different clocks

The contract compares `expiration` against the **ledger timestamp** (wall-clock seconds),
while the auth entry's `signatureExpirationLedger` is a **ledger sequence number**. The
reference SDK helper conflates them (`validUntilLedgerSeq * 5 + now`, commented as a rough
approximation). They are tracked separately here.

## 7. Cross-implementation digest conformance is verified, not assumed

The adapter reimplements `hash_call_data` in TypeScript. A one-byte divergence would make
every attestation fail on-chain as `SignerNotFound` — because signatures over a wrong digest
recover to plausible-looking but unregistered addresses, so the error points at the signer
set rather than at the encoding.

Rather than assume the two agree, the contract **emits** canonical digests
([vectors.rs](../contracts/dvn/src/tests/vectors.rs) → `testdata/digest_vectors.json`) and the
adapter asserts against them ([digest.test.ts](../verifier-adapter/test/digest.test.ts)),
including for the real attestation call shape. `cargo test` regenerates the vectors, so the
two implementations cannot drift silently.

## 8. The event topic is not the struct name

`#[contractevent] struct PacketSent` emits topic **`packet_sent`** — the macro
snake_cases it — and the fields arrive as an ScVal **map** keyed by field name, not a
positional vec.

A listener filtering on `PacketSent` matches nothing. That is the worst available failure
mode for a verifier: it stays up, reports healthy, consumes no errors, and verifies nothing.
Nothing in the code would look wrong.

As with the digest, this is pinned by a vector generated from the real macro rather than
assumed: [event_vectors.rs](../contracts/dvn/src/tests/event_vectors.rs) emits actual event
XDR to `testdata/packet_sent_event.json`, and the listener tests parse that XDR. One test
asserts the topic is *not* `PacketSent`, so a regression is loud.

## 9. `startLedger: 0` fails only the first poll

Found by running the verifier, not by testing it. With no cursor and no configured start
ledger, the listener sent `startLedger: 0`, which the RPC rejects.

The shape of the bug is what matters: only the *first* poll fails. Backoff then retries
forever, the process stays up, and the health endpoint reports fine — a listener that looks
alive and is permanently stuck at ledger zero. It now anchors on the current ledger, and
back-filling history is an explicit choice rather than a silent default.

## Open items

| Item | Status |
| --- | --- |
| Upstream provenance | Code4rena repo is private; alignment used public mirrors. Re-verify against LayerZero's published release before mainnet. |
| Security audit | Not performed. Nothing here has been audited. |
| Live replay test | Replay is covered by unit tests, not yet exercised against testnet. |
| Fee/worker surface | `get_fee` / `assign_job` (the send-side worker interface) are not implemented — this contract covers the receive/attestation path only. |
| Listener vs. a real `PacketSent` | The listener polls live testnet RPC cleanly and parses macro-generated event XDR, but has not yet consumed a genuine endpoint-emitted `PacketSent` — no LayerZero endpoint is deployed on our testnet setup. |
| Verification core | Only the HTTP client boundary exists, by design. The mechanism itself is the operator's and is deliberately not implemented here. |
| Cursor durability | The listener resumes from an in-memory cursor. A restart re-anchors to the current ledger; persisting `listener.position` is left to the supervisor. |
