import { secp256k1 } from '@noble/curves/secp256k1';
import { keccak_256 } from '@noble/hashes/sha3';

/**
 * A secp256k1 signer in the DVN multisig.
 *
 * The on-chain contract identifies signers by Ethereum-style address, so the
 * derivation here is load-bearing: `keccak256(uncompressed_pubkey[1..])[12..]`.
 * If this disagrees with the contract's `recover_signer`, every signature is
 * attributed to the wrong address and quorum silently fails.
 */
export class Secp256k1Signer {
    private readonly privateKey: Uint8Array;
    /** 20-byte Ethereum-style address. */
    public readonly address: Uint8Array;

    constructor(privateKey: Uint8Array | string) {
        this.privateKey =
            typeof privateKey === 'string'
                ? hexToBytes(privateKey.startsWith('0x') ? privateKey.slice(2) : privateKey)
                : privateKey;

        if (this.privateKey.length !== 32) {
            throw new Error(`private key must be 32 bytes, got ${this.privateKey.length}`);
        }
        this.address = deriveAddress(this.privateKey);
    }

    get addressHex(): string {
        return bytesToHex(this.address);
    }

    /**
     * Signs a 32-byte digest, returning 65 bytes `r ‖ s ‖ v`.
     *
     * `v` is emitted in Ethereum's 27/28 form. The contract normalizes 27..=30
     * back to a 0/1 recovery id, so both conventions verify — but we emit the
     * Ethereum form to match the reference implementation.
     *
     * Signatures are low-s normalized by @noble/curves, which matters because
     * a high-s variant would recover a different address.
     */
    sign(digest: Uint8Array): Uint8Array {
        if (digest.length !== 32) {
            throw new Error(`digest must be 32 bytes, got ${digest.length}`);
        }
        const sig = secp256k1.sign(digest, this.privateKey, { lowS: true });

        const out = new Uint8Array(65);
        out.set(sig.toCompactRawBytes(), 0);
        out[64] = 27 + sig.recovery;
        return out;
    }
}

/** Derives the Ethereum-style address for a private key. */
export function deriveAddress(privateKey: Uint8Array): Uint8Array {
    const uncompressed = secp256k1.getPublicKey(privateKey, false);
    return keccak_256(uncompressed.slice(1)).slice(12);
}

/**
 * Recovers the signer address from a 65-byte signature.
 *
 * Mirrors the contract's `recover_signer`, and exists so the adapter can sort
 * signatures by the address the *contract* will compute rather than the one it
 * assumes.
 */
export function recoverAddress(digest: Uint8Array, signature: Uint8Array): Uint8Array {
    if (signature.length !== 65) {
        throw new Error(`signature must be 65 bytes, got ${signature.length}`);
    }
    const v = signature[64]!;
    const recovery = v >= 27 && v <= 30 ? v - 27 : v;

    const sig = secp256k1.Signature.fromCompact(signature.slice(0, 64)).addRecoveryBit(recovery);
    const point = sig.recoverPublicKey(digest);
    return keccak_256(point.toRawBytes(false).slice(1)).slice(12);
}

/**
 * Sorts signatures ascending by recovered signer address.
 *
 * The contract requires *strictly* ascending order and rejects anything else,
 * so this must run over the recovered addresses — not over the signer objects —
 * to stay correct even if a caller passes signatures from an unknown source.
 */
export function sortSignatures(digest: Uint8Array, signatures: Uint8Array[]): Uint8Array[] {
    return [...signatures]
        .map((sig) => ({ sig, addr: recoverAddress(digest, sig) }))
        .sort((a, b) => compareBytes(a.addr, b.addr))
        .map(({ sig }) => sig);
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
    for (let i = 0; i < Math.min(a.length, b.length); i++) {
        if (a[i]! !== b[i]!) return a[i]! - b[i]!;
    }
    return a.length - b.length;
}

export function hexToBytes(hex: string): Uint8Array {
    const clean = hex.startsWith('0x') ? hex.slice(2) : hex;
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i++) {
        out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
}

export function bytesToHex(bytes: Uint8Array): string {
    return Array.from(bytes)
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
}
