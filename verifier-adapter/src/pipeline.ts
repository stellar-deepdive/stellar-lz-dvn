import { PacketSentListener, packetId, type PacketSentEvent } from './listener.js';
import { Telemetry } from './telemetry.js';
import type { VerificationCore } from './coreClient.js';
import type { AttestationSubmitter } from './submitter.js';

/**
 * The verifier loop: detect → verify → attest.
 *
 * ```
 * PacketSent (Stellar)
 *   └─ normalize            recompute the payload hash ourselves
 *   └─ verification core    the operator's mechanism — unchanged
 *   └─ submit               attestation into the destination message library
 * ```
 *
 * Failure policy is deliberate. A single bad packet must never stall the
 * pathway, so per-packet failures are recorded and skipped rather than thrown;
 * only the loop itself is allowed to stop. The inverse — dying on one malformed
 * packet — takes down verification for every other message in flight.
 */

export interface PipelineConfig {
    /** DVN contract address. */
    dvn: string;
    /** Destination message library to attest into. */
    messageLib: string;
    /** Skip packets whose destination is not this EID. Omit to accept all. */
    dstEidFilter?: number;
}

export interface PipelineDeps {
    listener: PacketSentListener;
    core: VerificationCore;
    submitter: AttestationSubmitter;
    telemetry?: Telemetry;
    logger?: Pick<Console, 'info' | 'warn' | 'error'>;
    now?: () => number;
}

export interface PacketOutcome {
    id: string;
    status: 'attested' | 'declined' | 'failed' | 'skipped';
    txHash?: string;
    reason?: string;
    latencyMs?: number;
}

export class VerifierPipeline {
    private readonly telemetry: Telemetry;
    private readonly logger: Pick<Console, 'info' | 'warn' | 'error'>;
    private readonly now: () => number;
    /** Packets already attested this run, to avoid redundant on-chain writes. */
    private readonly seen = new Set<string>();

    constructor(
        private readonly config: PipelineConfig,
        private readonly deps: PipelineDeps,
    ) {
        this.telemetry = deps.telemetry ?? new Telemetry();
        this.logger = deps.logger ?? console;
        this.now = deps.now ?? Date.now;
    }

    get metrics(): Telemetry {
        return this.telemetry;
    }

    /** Processes one detected packet end to end. */
    async processPacket(event: PacketSentEvent): Promise<PacketOutcome> {
        const id = packetId(event.packet);

        if (this.config.dstEidFilter !== undefined && event.packet.header.dstEid !== this.config.dstEidFilter) {
            return { id, status: 'skipped', reason: `dstEid ${event.packet.header.dstEid} not served` };
        }
        if (this.seen.has(id)) {
            return { id, status: 'skipped', reason: 'already attested this run' };
        }

        const startedAt = this.now();

        // The core owns the security decision. A decline is a legitimate
        // outcome, not an error — it must not inflate the error rate, or a
        // correctly-rejecting verifier would look unhealthy.
        const decision = await this.deps.core.verifyPacket(event.packet);
        if (!decision.verified) {
            this.logger.warn(`[dvn] declined ${id}: ${decision.reason}`);
            this.telemetry.recordRejected(decision.reason);
            return { id, status: 'declined', reason: decision.reason };
        }

        try {
            const result = await this.deps.submitter.attest({
                dvn: this.config.dvn,
                messageLib: this.config.messageLib,
                packetHeader: event.packet.packetHeader,
                payloadHash: event.packet.payloadHash,
                confirmations: decision.confirmations,
            });

            const latencyMs = this.now() - startedAt;
            this.seen.add(id);
            this.telemetry.recordSuccess(latencyMs);
            this.logger.info(`[dvn] attested ${id} tx=${result.hash} (${latencyMs}ms)`);

            return { id, status: 'attested', txHash: result.hash, latencyMs };
        } catch (error) {
            const reason = error instanceof Error ? error.message : String(error);
            this.telemetry.recordFailure(error);
            this.logger.error(`[dvn] attestation failed for ${id}: ${reason}`);
            return { id, status: 'failed', reason };
        }
    }

    /** Runs until aborted. */
    async run(signal?: AbortSignal): Promise<void> {
        this.deps.listener.onError = (error) => {
            this.logger.error(`[dvn] listener error: ${error.message}`);
            this.telemetry.recordFailure(error);
        };

        for await (const event of this.deps.listener.stream(signal)) {
            if (signal?.aborted) break;
            await this.processPacket(event);
        }
    }
}
