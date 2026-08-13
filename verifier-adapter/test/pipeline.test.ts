import { describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { normalizePacket } from '../src/normalizer.js';
import { hexToBytes } from '../src/signer.js';
import { Telemetry } from '../src/telemetry.js';
import { VerifierPipeline } from '../src/pipeline.js';
import type { PacketSentEvent } from '../src/listener.js';
import type { VerificationCore, VerificationDecision } from '../src/coreClient.js';
import type { AttestationSubmitter } from '../src/submitter.js';

const vector = JSON.parse(
    readFileSync(
        new URL('../../contracts/dvn/testdata/packet_sent_event.json', import.meta.url),
        'utf8',
    ),
) as { encodedPacket: string; decoded: { dstEid: number } };

const DVN = 'CBOVNTB37QAKTWOJCWCFI2V4TOFE7RPO7LFQ44LTNXZPDMP3GQEDAGK4';
const ULN = 'CC6A3VIPELT3Q7346HOQR5ZBJRSLNHS57RHNFZP3CKKD5WF2M4IRE2UQ';

function event(overrides: Partial<{ encodedPacket: string }> = {}): PacketSentEvent {
    const encoded = hexToBytes(overrides.encodedPacket ?? vector.encodedPacket);
    return {
        ledger: 100,
        cursor: 'cursor-1',
        txHash: 'tx-1',
        encodedPacket: encoded,
        options: new Uint8Array([0, 3]),
        sendLibrary: ULN,
        packet: normalizePacket(encoded),
    };
}

function core(decision: VerificationDecision): VerificationCore {
    return { verifyPacket: vi.fn().mockResolvedValue(decision) };
}

function submitter(impl?: () => Promise<{ hash: string; status: string; latestLedger: number }>) {
    return {
        attest: vi.fn(impl ?? (async () => ({ hash: 'tx-hash', status: 'SUCCESS', latestLedger: 1 }))),
    } as unknown as AttestationSubmitter;
}

const silent = { info: () => {}, warn: () => {}, error: () => {} };

function build(deps: {
    core: VerificationCore;
    submitter: AttestationSubmitter;
    telemetry?: Telemetry;
    dstEidFilter?: number;
}) {
    return new VerifierPipeline(
        { dvn: DVN, messageLib: ULN, dstEidFilter: deps.dstEidFilter },
        {
            listener: {} as never,
            core: deps.core,
            submitter: deps.submitter,
            telemetry: deps.telemetry,
            logger: silent,
        },
    );
}

describe('verifier pipeline', () => {
    it('attests a verified packet with the core-supplied confirmations', async () => {
        const sub = submitter();
        const pipeline = build({ core: core({ verified: true, confirmations: 12n }), submitter: sub });

        const outcome = await pipeline.processPacket(event());

        expect(outcome.status).toBe('attested');
        expect(outcome.txHash).toBe('tx-hash');
        expect(sub.attest).toHaveBeenCalledTimes(1);

        // The confirmations attested must be the core's claim, never a local default.
        const call = (sub.attest as unknown as { mock: { calls: unknown[][] } }).mock.calls[0]![0] as {
            confirmations: bigint;
            dvn: string;
        };
        expect(call.confirmations).toBe(12n);
        expect(call.dvn).toBe(DVN);
    });

    it('does not attest when the core declines', async () => {
        const sub = submitter();
        const pipeline = build({
            core: core({ verified: false, reason: 'source state mismatch' }),
            submitter: sub,
        });

        const outcome = await pipeline.processPacket(event());

        expect(outcome.status).toBe('declined');
        expect(outcome.reason).toBe('source state mismatch');
        expect(sub.attest).not.toHaveBeenCalled();
    });

    /**
     * A declining verifier is working correctly. Counting declines as failures
     * would make a correctly-rejecting DVN look unhealthy in its own telemetry.
     */
    it('counts a decline as rejected, not as an error', async () => {
        const telemetry = new Telemetry();
        const pipeline = build({
            core: core({ verified: false, reason: 'nope' }),
            submitter: submitter(),
            telemetry,
        });

        await pipeline.processPacket(event());

        const snapshot = telemetry.snapshot();
        expect(snapshot.rejected).toBe(1);
        expect(snapshot.failures).toBe(0);
        expect(snapshot.errorRate).toBe(0);
    });

    it('records a submission failure without throwing', async () => {
        const telemetry = new Telemetry();
        const pipeline = build({
            core: core({ verified: true, confirmations: 1n }),
            submitter: submitter(async () => {
                throw new Error('rpc exploded');
            }),
            telemetry,
        });

        const outcome = await pipeline.processPacket(event());

        expect(outcome.status).toBe('failed');
        expect(outcome.reason).toContain('rpc exploded');
        expect(telemetry.snapshot().failures).toBe(1);
    });

    it('skips a packet already attested this run', async () => {
        const sub = submitter();
        const pipeline = build({ core: core({ verified: true, confirmations: 1n }), submitter: sub });

        expect((await pipeline.processPacket(event())).status).toBe('attested');
        const second = await pipeline.processPacket(event());

        expect(second.status).toBe('skipped');
        expect(sub.attest).toHaveBeenCalledTimes(1);
    });

    it('skips packets destined for an unserved endpoint', async () => {
        const sub = submitter();
        const pipeline = build({
            core: core({ verified: true, confirmations: 1n }),
            submitter: sub,
            dstEidFilter: vector.decoded.dstEid + 1,
        });

        const outcome = await pipeline.processPacket(event());

        expect(outcome.status).toBe('skipped');
        expect(sub.attest).not.toHaveBeenCalled();
    });

    it('attests the payload hash it derived, not one supplied externally', async () => {
        const sub = submitter();
        const pipeline = build({ core: core({ verified: true, confirmations: 1n }), submitter: sub });
        const ev = event();

        await pipeline.processPacket(ev);

        const call = (sub.attest as unknown as { mock: { calls: unknown[][] } }).mock.calls[0]![0] as {
            payloadHash: Uint8Array;
        };
        expect(Buffer.from(call.payloadHash)).toEqual(Buffer.from(ev.packet.payloadHash));
    });
});

describe('telemetry', () => {
    it('reports nearest-rank percentiles over observed latencies', () => {
        const t = new Telemetry();
        for (let i = 1; i <= 100; i++) t.recordSuccess(i);

        const { latencyMs } = t.snapshot();
        expect(latencyMs.p50).toBe(50);
        expect(latencyMs.p95).toBe(95);
        expect(latencyMs.p99).toBe(99);
        expect(latencyMs.max).toBe(100);
        expect(latencyMs.samples).toBe(100);
    });

    it('returns null percentiles before any sample', () => {
        const { latencyMs, errorRate } = new Telemetry().snapshot();
        expect(latencyMs.p50).toBeNull();
        expect(latencyMs.max).toBeNull();
        expect(errorRate).toBe(0);
    });

    it('computes error rate over attempts', () => {
        const t = new Telemetry();
        t.recordSuccess(10);
        t.recordSuccess(20);
        t.recordFailure(new Error('boom'));

        const s = t.snapshot();
        expect(s.verificationsServed).toBe(2);
        expect(s.failures).toBe(1);
        expect(s.errorRate).toBeCloseTo(1 / 3);
        expect(s.lastError).toBe('boom');
    });

    /** The buffer is bounded so a long-running process cannot leak. */
    it('bounds the latency window', () => {
        const t = new Telemetry(10);
        for (let i = 1; i <= 50; i++) t.recordSuccess(i);

        const { latencyMs } = t.snapshot();
        expect(latencyMs.samples).toBe(10);
        expect(latencyMs.max).toBe(50);
    });

    it('exposes Prometheus metrics', () => {
        const t = new Telemetry();
        t.recordSuccess(42);

        const text = t.toPrometheus();
        expect(text).toContain('dvn_verifications_served 1');
        expect(text).toContain('dvn_attestation_latency_ms{quantile="0.95"} 42');
        expect(text.endsWith('\n')).toBe(true);
    });
});
