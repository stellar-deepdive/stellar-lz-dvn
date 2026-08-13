import type { NormalizedPacket } from './normalizer.js';

/**
 * Boundary to the operator's verification core.
 *
 * **This is a hard boundary.** The verification mechanism — multisig, TEE, ZK,
 * K-of-N — is the operator's, and it stays identical across every chain they
 * support. Cross-pathway consistency is exactly what OApps depend on, so this
 * adapter calls the core, it never forks or reimplements it.
 *
 * Everything on the Stellar side is chain adaptation: detect the packet,
 * canonicalize it, carry the core's decision to chain.
 */

export type VerificationDecision =
    | { verified: true; confirmations: bigint }
    | { verified: false; reason: string };

export interface VerificationCore {
    /**
     * Decides whether a packet observed on Stellar is valid.
     *
     * Implementations must independently establish validity — re-reading source
     * state, checking an enclave attestation, verifying a proof — rather than
     * trusting the packet as presented.
     */
    verifyPacket(packet: NormalizedPacket): Promise<VerificationDecision>;
}

export interface HttpCoreConfig {
    /** Base URL of the operator's verification core. */
    endpoint: string;
    /** Bearer token, if the core requires one. */
    authToken?: string;
    timeoutMs?: number;
}

/**
 * Calls a verification core over HTTP.
 *
 * A deliberately thin client: it serializes the packet, asks, and reports the
 * answer. It contains no verification logic of its own, and it does not
 * second-guess a negative decision.
 */
export class HttpVerificationCore implements VerificationCore {
    constructor(private readonly config: HttpCoreConfig) {}

    async verifyPacket(packet: NormalizedPacket): Promise<VerificationDecision> {
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), this.config.timeoutMs ?? 10_000);

        try {
            const response = await fetch(`${this.config.endpoint}/verify`, {
                method: 'POST',
                headers: {
                    'content-type': 'application/json',
                    ...(this.config.authToken
                        ? { authorization: `Bearer ${this.config.authToken}` }
                        : {}),
                },
                body: JSON.stringify({
                    srcEid: packet.header.srcEid,
                    dstEid: packet.header.dstEid,
                    nonce: packet.header.nonce.toString(),
                    sender: Buffer.from(packet.header.sender).toString('hex'),
                    receiver: Buffer.from(packet.header.receiver).toString('hex'),
                    packetHeader: Buffer.from(packet.packetHeader).toString('hex'),
                    payloadHash: Buffer.from(packet.payloadHash).toString('hex'),
                    guid: Buffer.from(packet.guid).toString('hex'),
                }),
                signal: controller.signal,
            });

            if (!response.ok) {
                return { verified: false, reason: `core returned HTTP ${response.status}` };
            }

            const body = (await response.json()) as {
                verified?: boolean;
                confirmations?: number | string;
                reason?: string;
            };

            if (body.verified !== true) {
                return { verified: false, reason: body.reason ?? 'core declined to verify' };
            }
            if (body.confirmations === undefined) {
                // Refuse to invent a confirmation count: it is a security-relevant
                // claim about source-chain finality, not a formatting detail.
                return { verified: false, reason: 'core omitted confirmations' };
            }

            return { verified: true, confirmations: BigInt(body.confirmations) };
        } catch (error) {
            const reason = error instanceof Error ? error.message : String(error);
            return { verified: false, reason: `core unreachable: ${reason}` };
        } finally {
            clearTimeout(timeout);
        }
    }
}
