#!/usr/bin/env tsx
/**
 * Runs the Stellar verifier edge: detect → verify → attest, with a telemetry
 * endpoint alongside.
 *
 * Required env:
 *   DVN_CONTRACT, ULN302_CONTRACT, ENDPOINT_CONTRACT, ADMIN_SECRET,
 *   DVN_SIGNER_KEYS, VERIFICATION_CORE_URL
 *
 * Optional:
 *   DVN_VID (7), START_LEDGER, TELEMETRY_PORT (9090), DST_EID_FILTER,
 *   STELLAR_RPC, STELLAR_NETWORK_PASSPHRASE, CORE_AUTH_TOKEN
 */
import { createServer } from 'node:http';
import { Keypair } from '@stellar/stellar-sdk';
import { AttestationSubmitter } from '../src/submitter.js';
import { HttpVerificationCore } from '../src/coreClient.js';
import { PacketSentListener } from '../src/listener.js';
import { VerifierPipeline } from '../src/pipeline.js';
import { Secp256k1Signer } from '../src/signer.js';
import { Telemetry } from '../src/telemetry.js';

const RPC_URL = process.env.STELLAR_RPC ?? 'https://soroban-testnet.stellar.org';
const NETWORK = process.env.STELLAR_NETWORK_PASSPHRASE ?? 'Test SDF Network ; September 2015';

function required(name: string): string {
    const value = process.env[name];
    if (!value) throw new Error(`missing required env var ${name}`);
    return value;
}

function loadSigners(): Secp256k1Signer[] {
    const keys = process.env.DVN_SIGNER_KEYS;
    if (keys) return keys.split(',').map((k) => new Secp256k1Signer(k.trim()));

    const seeds = process.env.DVN_SIGNER_SEEDS;
    if (!seeds) throw new Error('set DVN_SIGNER_KEYS (or DVN_SIGNER_SEEDS on a test network)');
    console.warn('[warn] deriving signer keys from seeds — test networks only');
    return seeds.split(',').map((s) => {
        const bytes = new Uint8Array(32).fill(1);
        bytes[31] = Number(s.trim());
        return new Secp256k1Signer(bytes);
    });
}

async function main() {
    const dvn = required('DVN_CONTRACT');
    const messageLib = required('ULN302_CONTRACT');
    const endpointContract = required('ENDPOINT_CONTRACT');
    const admin = Keypair.fromSecret(required('ADMIN_SECRET'));
    const signers = loadSigners();

    const telemetry = new Telemetry();

    const listener = new PacketSentListener({
        rpcUrl: RPC_URL,
        endpointContract,
        startLedger: process.env.START_LEDGER ? Number(process.env.START_LEDGER) : undefined,
    });

    const pipeline = new VerifierPipeline(
        {
            dvn,
            messageLib,
            dstEidFilter: process.env.DST_EID_FILTER ? Number(process.env.DST_EID_FILTER) : undefined,
        },
        {
            listener,
            core: new HttpVerificationCore({
                endpoint: required('VERIFICATION_CORE_URL'),
                authToken: process.env.CORE_AUTH_TOKEN,
            }),
            submitter: new AttestationSubmitter(
                { rpcUrl: RPC_URL, networkPassphrase: NETWORK, vid: Number(process.env.DVN_VID ?? 7) },
                admin,
                signers,
            ),
            telemetry,
        },
    );

    // Public telemetry endpoint — an RFP deliverable, and what an operator's
    // uptime/latency claims should be checkable against.
    const port = Number(process.env.TELEMETRY_PORT ?? 9090);
    const server = createServer((req, res) => {
        if (req.url === '/metrics') {
            res.writeHead(200, { 'content-type': 'text/plain; version=0.0.4' });
            res.end(telemetry.toPrometheus());
            return;
        }
        if (req.url === '/health') {
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ ok: true, position: listener.position }));
            return;
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify(telemetry.snapshot(), null, 2));
    });
    server.listen(port, () => console.log(`[dvn] telemetry on :${port}`));

    const controller = new AbortController();
    for (const signal of ['SIGINT', 'SIGTERM'] as const) {
        process.on(signal, () => {
            console.log(`\n[dvn] ${signal} — draining`);
            listener.stop();
            controller.abort();
            server.close();
        });
    }

    console.log(`[dvn] watching ${endpointContract} → attesting via ${dvn}`);
    await pipeline.run(controller.signal);
    console.log('[dvn] stopped');
}

main().catch((err) => {
    console.error('\n❌', err);
    process.exit(1);
});
