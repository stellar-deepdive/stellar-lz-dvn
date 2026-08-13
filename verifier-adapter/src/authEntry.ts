import { Address, hash, nativeToScVal, xdr } from '@stellar/stellar-sdk';
import { keccak_256 } from '@noble/hashes/sha3';
import { Secp256k1Signer, sortSignatures } from './signer.js';

/**
 * Building and signing DVN authorization entries.
 *
 * Three distinct hashes are in play, and conflating them is the single easiest
 * way to produce a signature that verifies nowhere:
 *
 * 1. **Soroban auth payload** — `sha256(HashIdPreimage::SorobanAuthorization{..})`.
 *    Signed by the *admin*, Ed25519. Replay-protected by Soroban's own nonce.
 * 2. **Call digest** — `keccak256(vid ‖ expiration ‖ xdr(calls))`.
 *    Signed by the *multisig quorum*, secp256k1. Replay-protected by the
 *    contract's `UsedHash` marker.
 * 3. **Payload hash** — the LayerZero message payload hash. Signed by neither;
 *    it is only an argument to `verify`.
 *
 * See `docs/ALIGNMENT.md`.
 */

/** A single contract invocation, matching the contract's `Call` type. */
export interface Call {
    to: string;
    func: string;
    args: xdr.ScVal[];
}

/** Converts a `Call` to the ScVal map the contract's XDR encoding expects. */
export function callToScVal(call: Call): xdr.ScVal {
    // Field order must be alphabetical: Soroban maps are sorted by key, and the
    // contract's `Vec<Call>.to_xdr()` produces that ordering. Emitting a
    // different order yields a different digest and a silent quorum failure.
    return xdr.ScVal.scvMap([
        new xdr.ScMapEntry({
            key: nativeToScVal('args', { type: 'symbol' }),
            val: xdr.ScVal.scvVec(call.args),
        }),
        new xdr.ScMapEntry({
            key: nativeToScVal('func', { type: 'symbol' }),
            val: nativeToScVal(call.func, { type: 'symbol' }),
        }),
        new xdr.ScMapEntry({
            key: nativeToScVal('to', { type: 'symbol' }),
            val: nativeToScVal(Address.fromString(call.to), { type: 'address' }),
        }),
    ]);
}

/**
 * Computes the digest the multisig quorum signs.
 *
 * Must match the contract's `hash_call_data` byte for byte:
 * `keccak256(u32be(vid) ‖ u64be(expiration) ‖ xdr(Vec<Call>))`.
 */
export function computeCallDigest(vid: number, expiration: bigint, calls: Call[]): Uint8Array {
    const vidBytes = new Uint8Array(4);
    new DataView(vidBytes.buffer).setUint32(0, vid, false);

    const expBytes = new Uint8Array(8);
    new DataView(expBytes.buffer).setBigUint64(0, expiration, false);

    const callsXdr = xdr.ScVal.scvVec(calls.map(callToScVal)).toXDR();

    const buf = new Uint8Array(vidBytes.length + expBytes.length + callsXdr.length);
    buf.set(vidBytes, 0);
    buf.set(expBytes, vidBytes.length);
    buf.set(callsXdr, vidBytes.length + expBytes.length);

    return keccak_256(buf);
}

/**
 * Computes the Soroban authorization payload the admin signs.
 *
 * This is the protocol-level hash binding network, nonce, expiry, and the exact
 * invocation tree.
 */
export function computeSorobanAuthPayload(
    networkPassphrase: string,
    nonce: xdr.Int64,
    signatureExpirationLedger: number,
    invocation: xdr.SorobanAuthorizedInvocation,
): Buffer {
    const preimage = xdr.HashIdPreimage.envelopeTypeSorobanAuthorization(
        new xdr.HashIdPreimageSorobanAuthorization({
            networkId: hash(Buffer.from(networkPassphrase)),
            nonce,
            signatureExpirationLedger,
            invocation,
        }),
    );
    return hash(preimage.toXDR());
}

/**
 * Extracts the `Call` list from an authorization invocation tree.
 *
 * The contract reconstructs calls from `auth_contexts`, and it accepts either a
 * single self-call or the 3-context upgrade sequence. We mirror that: when the
 * root targets the DVN itself, the root *is* the authorized call and nested
 * invocations are not separately signed.
 */
export function collectCalls(
    invocation: xdr.SorobanAuthorizedInvocation,
    dvnAddress: string,
): Call[] {
    const root = invocationToCall(invocation);
    if (root && root.to === dvnAddress) {
        return [root];
    }

    const out: Call[] = [];
    const walk = (node: xdr.SorobanAuthorizedInvocation) => {
        const call = invocationToCall(node);
        if (call) out.push(call);
        node.subInvocations().forEach(walk);
    };
    walk(invocation);
    return out;
}

function invocationToCall(invocation: xdr.SorobanAuthorizedInvocation): Call | null {
    const fn = invocation.function();
    if (fn.switch() !== xdr.SorobanAuthorizedFunctionType.sorobanAuthorizedFunctionTypeContractFn()) {
        return null;
    }
    const args = fn.contractFn();
    return {
        to: Address.fromScAddress(args.contractAddress()).toString(),
        func: args.functionName().toString(),
        args: args.args(),
    };
}

export interface AdminSigner {
    /** Raw 32-byte Ed25519 public key. */
    publicKey(): Buffer;
    /** Signs the 32-byte Soroban auth payload. */
    sign(payload: Buffer): Buffer;
}

/**
 * Builds the `TransactionAuthData` ScVal supplied as the custom-account signature.
 *
 * Field order is alphabetical, matching the contract's struct encoding.
 */
export function buildTransactionAuthData(params: {
    vid: number;
    expiration: bigint;
    signatures: Uint8Array[];
    adminPublicKey: Buffer;
    adminSignature: Buffer;
}): xdr.ScVal {
    const { vid, expiration, signatures, adminPublicKey, adminSignature } = params;

    // Sender::Admin(public_key, signature) — an enum variant with payload is
    // encoded as a vec of [symbol, ...fields].
    const sender = xdr.ScVal.scvVec([
        nativeToScVal('Admin', { type: 'symbol' }),
        xdr.ScVal.scvBytes(adminPublicKey),
        xdr.ScVal.scvBytes(adminSignature),
    ]);

    return xdr.ScVal.scvMap([
        new xdr.ScMapEntry({
            key: nativeToScVal('expiration', { type: 'symbol' }),
            val: nativeToScVal(expiration, { type: 'u64' }),
        }),
        new xdr.ScMapEntry({
            key: nativeToScVal('sender', { type: 'symbol' }),
            val: sender,
        }),
        new xdr.ScMapEntry({
            key: nativeToScVal('signatures', { type: 'symbol' }),
            val: xdr.ScVal.scvVec(signatures.map((s) => xdr.ScVal.scvBytes(Buffer.from(s)))),
        }),
        new xdr.ScMapEntry({
            key: nativeToScVal('vid', { type: 'symbol' }),
            val: nativeToScVal(vid, { type: 'u32' }),
        }),
    ]);
}

/**
 * Signs a DVN authorization entry in place, producing a fully-authorized entry.
 *
 * Both factors are applied: the admin Ed25519 signature over the Soroban auth
 * payload, and the secp256k1 quorum over the call digest.
 */
export function signAuthEntry(params: {
    entry: xdr.SorobanAuthorizationEntry;
    dvnAddress: string;
    vid: number;
    expiration: bigint;
    networkPassphrase: string;
    admin: AdminSigner;
    signers: Secp256k1Signer[];
}): xdr.SorobanAuthorizationEntry {
    const { entry, dvnAddress, vid, expiration, networkPassphrase, admin, signers } = params;

    const credentials = entry.credentials();
    if (credentials.switch() !== xdr.SorobanCredentialsType.sorobanCredentialsAddress()) {
        throw new Error('DVN auth entry must use address credentials');
    }

    const addressCred = credentials.address();
    const credentialAddress = Address.fromScAddress(addressCred.address()).toString();
    if (credentialAddress !== dvnAddress) {
        throw new Error(
            `auth entry credential address ${credentialAddress} does not match DVN ${dvnAddress}`,
        );
    }

    const invocation = entry.rootInvocation();

    // Factor 1: admin Ed25519 over the Soroban auth payload.
    const authPayload = computeSorobanAuthPayload(
        networkPassphrase,
        addressCred.nonce(),
        addressCred.signatureExpirationLedger(),
        invocation,
    );
    const adminSignature = admin.sign(authPayload);

    // Factor 2: secp256k1 quorum over the call digest.
    const calls = collectCalls(invocation, dvnAddress);
    const digest = computeCallDigest(vid, expiration, calls);
    const signatures = sortSignatures(
        digest,
        signers.map((s) => s.sign(digest)),
    );

    addressCred.signature(
        buildTransactionAuthData({
            vid,
            expiration,
            signatures,
            adminPublicKey: admin.publicKey(),
            adminSignature,
        }),
    );

    return entry;
}
