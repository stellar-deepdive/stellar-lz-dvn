#!/usr/bin/env node
/**
 * Derives the DVN multisig signer addresses from private keys.
 *
 * Keys come from DVN_SIGNER_KEYS (comma-separated hex). For local testnet work
 * only, DVN_SIGNER_SEEDS accepts small integers and derives deterministic keys
 * matching the Rust test fixtures — never use that path anywhere real, since the
 * keys are trivially guessable.
 */
import { secp256k1 } from '@noble/curves/secp256k1';
import { keccak_256 } from '@noble/hashes/sha3';

function deriveAddress(privateKey) {
    const uncompressed = secp256k1.getPublicKey(privateKey, false);
    return keccak_256(uncompressed.slice(1)).slice(12);
}

function hex(bytes) {
    return Array.from(bytes)
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
}

function seedKey(seed) {
    const bytes = new Uint8Array(32).fill(1);
    bytes[31] = seed;
    return bytes;
}

const keysEnv = process.env.DVN_SIGNER_KEYS;
const seedsEnv = process.env.DVN_SIGNER_SEEDS;

let privateKeys;
if (keysEnv) {
    privateKeys = keysEnv.split(',').map((k) => {
        const clean = k.trim().replace(/^0x/, '');
        return Uint8Array.from(Buffer.from(clean, 'hex'));
    });
} else if (seedsEnv) {
    console.error('[warn] deriving signer keys from seeds — test networks only');
    privateKeys = seedsEnv.split(',').map((s) => seedKey(Number(s.trim())));
} else {
    console.error('set DVN_SIGNER_KEYS (hex, comma-separated) or DVN_SIGNER_SEEDS (test only)');
    process.exit(1);
}

const addresses = privateKeys.map((k) => hex(deriveAddress(k)));
process.stdout.write(JSON.stringify(addresses) + '\n');
