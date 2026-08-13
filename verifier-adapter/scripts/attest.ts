#!/usr/bin/env tsx
/**
 * Submits a live DVN attestation and reads it back from the message library.
 *
 * This is the end-to-end proof: unlike the in-process tests, authorization here
 * is genuinely enforced by the network — the admin Ed25519 signature, the
 * secp256k1 quorum, the replay marker, and the auth-context arity all have to be
 * right or the transaction fails.
 *
 * Required env:
 *   DVN_CONTRACT, ULN302_CONTRACT, ADMIN_SECRET, DVN_SIGNER_SEEDS (or _KEYS)
 */
import { Address, Keypair, nativeToScVal, rpc, scValToNative, xdr } from '@stellar/stellar-sdk';
import { keccak_256 } from '@noble/hashes/sha3';
import { AttestationSubmitter } from '../src/submitter.js';
import { Secp256k1Signer, bytesToHex } from '../src/signer.js';

const RPC_URL = process.env.STELLAR_RPC ?? 'https://soroban-testnet.stellar.org';
const NETWORK = process.env.STELLAR_NETWORK_PASSPHRASE ?? 'Test SDF Network ; September 2015';
const VID = Number(process.env.DVN_VID ?? 7);

function required(name: string): string {
    const value = process.env[name];
    if (!value) throw new Error(`missing required env var ${name}`);
    return value;
}

function loadSigners(): Secp256k1Signer[] {
    const keys = process.env.DVN_SIGNER_KEYS;
    if (keys) {
        return keys.split(',').map((k) => new Secp256k1Signer(k.trim()));
    }
    const seeds = process.env.DVN_SIGNER_SEEDS;
    if (!seeds) throw new Error('set DVN_SIGNER_KEYS or DVN_SIGNER_SEEDS');
    console.warn('[warn] deriving signer keys from seeds — test networks only');
    return seeds.split(',').map((s) => {
        const bytes = new Uint8Array(32).fill(1);
        bytes[31] = Number(s.trim());
        return new Secp256k1Signer(bytes);
    });
}

async function readConfirmations(
    server: rpc.Server,
    admin: Keypair,
    uln: string,
    dvn: string,
    headerHash: Uint8Array,
    payloadHash: Uint8Array,
): Promise<bigint | null> {
    const { Operation, TransactionBuilder, BASE_FEE } = await import('@stellar/stellar-sdk');
    const account = await server.getAccount(admin.publicKey());
    const tx = new TransactionBuilder(account, { fee: BASE_FEE, networkPassphrase: NETWORK })
        .addOperation(
            Operation.invokeContractFunction({
                contract: uln,
                function: 'confirmations',
                args: [
                    nativeToScVal(Address.fromString(dvn), { type: 'address' }),
                    xdr.ScVal.scvBytes(Buffer.from(headerHash)),
                    xdr.ScVal.scvBytes(Buffer.from(payloadHash)),
                ],
            }),
        )
        .setTimeout(30)
        .build();

    const sim = await server.simulateTransaction(tx);
    if (rpc.Api.isSimulationError(sim)) throw new Error(`confirmations sim failed: ${sim.error}`);
    const value = sim.result?.retval ? scValToNative(sim.result.retval) : null;
    return value === null || value === undefined ? null : BigInt(value);
}

async function main() {
    const dvn = required('DVN_CONTRACT');
    const uln = required('ULN302_CONTRACT');
    const admin = Keypair.fromSecret(required('ADMIN_SECRET'));
    const signers = loadSigners();

    // A representative packet. In production these come from the source-chain
    // listener + normalizer, not from constants.
    const packetHeader = new Uint8Array(81).fill(0xa5);
    const payloadHash = new Uint8Array(32).fill(0x42);
    const confirmations = BigInt(process.env.CONFIRMATIONS ?? 15);
    const headerHash = keccak_256(packetHeader);

    const server = new rpc.Server(RPC_URL, { allowHttp: RPC_URL.startsWith('http://') });

    console.log('DVN        ', dvn);
    console.log('ULN302     ', uln);
    console.log('admin      ', admin.publicKey());
    console.log('signers    ', signers.map((s) => s.addressHex).join(', '));
    console.log('header hash', bytesToHex(headerHash));

    const before = await readConfirmations(server, admin, uln, dvn, headerHash, payloadHash);
    console.log('\nconfirmations before:', before);

    const submitter = new AttestationSubmitter(
        { rpcUrl: RPC_URL, networkPassphrase: NETWORK, vid: VID },
        admin,
        // A 2-of-3 quorum: supply exactly the threshold to prove partial
        // quorums authorize, rather than always signing with everyone.
        signers.slice(0, 2),
    );

    console.log('\nsubmitting attestation…');
    const result = await submitter.attest({
        dvn,
        messageLib: uln,
        packetHeader,
        payloadHash,
        confirmations,
    });
    console.log('tx     ', result.hash);
    console.log('status ', result.status);

    const after = await readConfirmations(server, admin, uln, dvn, headerHash, payloadHash);
    console.log('\nconfirmations after:', after);

    if (after !== confirmations) {
        throw new Error(`expected ${confirmations} confirmations on-chain, read ${after}`);
    }
    console.log('\n✅ attestation verified on-chain by the real ULN302');
}

main().catch((err) => {
    console.error("\n❌", err);
    process.exit(1);
});
