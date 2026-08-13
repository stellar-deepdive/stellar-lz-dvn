import {
    Address,
    BASE_FEE,
    Keypair,
    Operation,
    TransactionBuilder,
    nativeToScVal,
    rpc,
    xdr,
} from '@stellar/stellar-sdk';
import { callToScVal, signAuthEntry, type AdminSigner, type Call } from './authEntry.js';
import type { Secp256k1Signer } from './signer.js';

/**
 * Submits DVN attestations to Stellar.
 *
 * The attestation is a `Call` into the destination message library's `verify`,
 * dispatched through the DVN's `execute_transaction`. Authorization is applied
 * to the simulated auth entry before the transaction is rebuilt for submission.
 */

export interface AttestationParams {
    /** DVN contract address. */
    dvn: string;
    /** Destination message library (ULN302) address. */
    messageLib: string;
    /** Raw LayerZero packet header. */
    packetHeader: Uint8Array;
    /** 32-byte payload hash. */
    payloadHash: Uint8Array;
    /** Block confirmations observed on the source chain. */
    confirmations: bigint;
}

export interface SubmitterConfig {
    rpcUrl: string;
    networkPassphrase: string;
    vid: number;
    /** Seconds an authorization stays valid. Keep short — it bounds replay exposure. */
    authValiditySeconds?: number;
}

export interface AttestationResult {
    hash: string;
    status: string;
    latestLedger: number;
}

const DEFAULT_AUTH_VALIDITY_SECONDS = 300;

/** Ledgers close about every 5 seconds on Stellar. */
const SECONDS_PER_LEDGER = 5;

export class AttestationSubmitter {
    private readonly server: rpc.Server;

    constructor(
        private readonly config: SubmitterConfig,
        private readonly admin: Keypair,
        private readonly signers: Secp256k1Signer[],
    ) {
        this.server = new rpc.Server(config.rpcUrl, {
            allowHttp: config.rpcUrl.startsWith('http://'),
        });
    }

    /** Builds the `verify` call the DVN will dispatch. */
    buildVerifyCall(params: AttestationParams): Call {
        if (params.payloadHash.length !== 32) {
            throw new Error(`payload hash must be 32 bytes, got ${params.payloadHash.length}`);
        }
        return {
            to: params.messageLib,
            func: 'verify',
            args: [
                nativeToScVal(Address.fromString(params.dvn), { type: 'address' }),
                xdr.ScVal.scvBytes(Buffer.from(params.packetHeader)),
                xdr.ScVal.scvBytes(Buffer.from(params.payloadHash)),
                nativeToScVal(params.confirmations, { type: 'u64' }),
            ],
        };
    }

    /**
     * Attests to a packet: simulate, authorize, submit, confirm.
     */
    async attest(params: AttestationParams): Promise<AttestationResult> {
        const call = this.buildVerifyCall(params);
        const args = [xdr.ScVal.scvVec([callToScVal(call)])];

        const buildOp = (auth?: xdr.SorobanAuthorizationEntry[]) =>
            Operation.invokeContractFunction({
                contract: params.dvn,
                function: 'execute_transaction',
                args,
                ...(auth ? { auth } : {}),
            });

        // 1. Simulate to obtain the auth entry (with its host-assigned nonce)
        //    and the resource footprint.
        const account = await this.server.getAccount(this.admin.publicKey());
        const probe = new TransactionBuilder(account, {
            fee: BASE_FEE,
            networkPassphrase: this.config.networkPassphrase,
        })
            .addOperation(buildOp())
            .setTimeout(60)
            .build();

        const sim = await this.server.simulateTransaction(probe);
        if (rpc.Api.isSimulationError(sim)) {
            throw new Error(`simulation failed: ${sim.error}`);
        }
        if (!sim.result?.auth?.length) {
            throw new Error('simulation returned no auth entries — DVN did not require authorization');
        }

        // 2. Authorize the DVN's entry.
        const validity = this.config.authValiditySeconds ?? DEFAULT_AUTH_VALIDITY_SECONDS;
        const expirationLedger = sim.latestLedger + Math.ceil(validity / SECONDS_PER_LEDGER);

        // The contract compares `expiration` against the *ledger timestamp*, so
        // it must be a wall-clock deadline, not a ledger number. These are two
        // different clocks and conflating them is why the reference SDK helper
        // carries a "rough approximation" caveat; we keep them separate.
        const latest = await this.server.getLatestLedger();
        const expiration = BigInt(Math.floor(Date.now() / 1000) + validity);

        const entry = sim.result.auth.find((e) => {
            const creds = e.credentials();
            if (creds.switch() !== xdr.SorobanCredentialsType.sorobanCredentialsAddress()) return false;
            return Address.fromScAddress(creds.address().address()).toString() === params.dvn;
        });
        if (!entry) {
            throw new Error(`no auth entry found for DVN ${params.dvn}`);
        }
        entry.credentials().address().signatureExpirationLedger(expirationLedger);

        const signed = signAuthEntry({
            entry,
            dvnAddress: params.dvn,
            vid: this.config.vid,
            expiration,
            networkPassphrase: this.config.networkPassphrase,
            admin: keypairAdmin(this.admin),
            signers: this.signers,
        });

        // 3. Re-simulate with the signed auth entry attached.
        //
        // This step is not just validation — it is where the *correct* resource
        // footprint comes from. The first simulation ran in recording-auth mode,
        // which never invokes `__check_auth`, so it accounts for neither the two
        // secp256k1 recoveries and Ed25519 verification nor the `UsedHash` ledger
        // write that authorization performs. Submitting with those resources
        // under-declared gets the transaction dropped rather than rejected, which
        // is near-impossible to diagnose from the outside.
        //
        // It also turns an opaque on-chain `invokeHostFunctionTrapped` into a
        // readable error before any fee is paid.
        const probeAccount = await this.server.getAccount(this.admin.publicKey());
        const authorized = new TransactionBuilder(probeAccount, {
            fee: BASE_FEE,
            networkPassphrase: this.config.networkPassphrase,
        })
            .addOperation(buildOp([signed]))
            .setTimeout(60)
            .build();

        const verified = await this.server.simulateTransaction(authorized);
        if (rpc.Api.isSimulationError(verified)) {
            throw new Error(`authorized simulation failed: ${verified.error}`);
        }

        // 4. Rebuild for submission using the authorized simulation's footprint.
        const freshAccount = await this.server.getAccount(this.admin.publicKey());
        const fee = (BigInt(BASE_FEE) + BigInt(verified.minResourceFee ?? '0')).toString();

        const tx = new TransactionBuilder(freshAccount, {
            fee,
            networkPassphrase: this.config.networkPassphrase,
        })
            .addOperation(buildOp([signed]))
            .setSorobanData(verified.transactionData.build())
            .setTimeout(60)
            .build();

        tx.sign(this.admin);

        // 5. Submit and wait for inclusion.
        const sent = await this.server.sendTransaction(tx);
        if (sent.status !== 'PENDING') {
            throw new Error(
                `submission not accepted (status ${sent.status}): ${JSON.stringify(sent.errorResult ?? {})}`,
            );
        }

        const result = await this.pollTransaction(sent.hash);
        return { hash: sent.hash, status: result.status, latestLedger: latest.sequence };
    }

    private async pollTransaction(hash: string, attempts = 30): Promise<rpc.Api.GetTransactionResponse> {
        for (let i = 0; i < attempts; i++) {
            const result = await this.server.getTransaction(hash);
            if (result.status !== rpc.Api.GetTransactionStatus.NOT_FOUND) {
                if (result.status === rpc.Api.GetTransactionStatus.FAILED) {
                    throw new Error(`transaction ${hash} failed: ${JSON.stringify(result.resultXdr)}`);
                }
                return result;
            }
            await new Promise((r) => setTimeout(r, 1000));
        }
        throw new Error(`transaction ${hash} not confirmed after ${attempts}s`);
    }
}

function keypairAdmin(keypair: Keypair): AdminSigner {
    return {
        publicKey: () => keypair.rawPublicKey(),
        sign: (payload: Buffer) => keypair.sign(payload),
    };
}
