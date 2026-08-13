/**
 * Operational telemetry.
 *
 * The RFP names a public telemetry endpoint as a deliverable — verifications
 * served, error rate, latency p50/p95 — and reviewers prefer third-party-verifiable
 * data over self-reported numbers. This module produces the self-reported half
 * honestly: real percentiles over a bounded window, not averages relabelled as
 * percentiles.
 *
 * Latencies are kept in a fixed-size ring buffer. An unbounded array would leak
 * for a process meant to run indefinitely, and percentiles over all-time history
 * would stop reflecting current health anyway.
 */

export interface TelemetrySnapshot {
    /** Attestations that landed on-chain. */
    verificationsServed: number;
    /** Attestations that failed for any reason. */
    failures: number;
    /** Packets detected but rejected before attestation (e.g. malformed). */
    rejected: number;
    /** failures / (served + failures), or 0 when nothing has been attempted. */
    errorRate: number;
    latencyMs: {
        p50: number | null;
        p95: number | null;
        p99: number | null;
        max: number | null;
        samples: number;
    };
    lastPacketAt: string | null;
    lastErrorAt: string | null;
    lastError: string | null;
    uptimeSeconds: number;
}

const DEFAULT_WINDOW = 1_000;

export class Telemetry {
    private served = 0;
    private failures = 0;
    private rejected = 0;
    private readonly latencies: number[] = [];
    private latencyIndex = 0;
    private lastPacketAt: number | null = null;
    private lastErrorAt: number | null = null;
    private lastError: string | null = null;

    constructor(
        private readonly windowSize = DEFAULT_WINDOW,
        private readonly now: () => number = Date.now,
        private readonly startedAt = now(),
    ) {}

    /** Records a successful attestation and its end-to-end latency. */
    recordSuccess(latencyMs: number): void {
        this.served += 1;
        this.lastPacketAt = this.now();
        this.pushLatency(latencyMs);
    }

    /** Records a failed attestation attempt. */
    recordFailure(error: unknown): void {
        this.failures += 1;
        this.lastErrorAt = this.now();
        this.lastError = error instanceof Error ? error.message : String(error);
    }

    /** Records a packet dropped before any attestation was attempted. */
    recordRejected(reason: string): void {
        this.rejected += 1;
        this.lastErrorAt = this.now();
        this.lastError = reason;
    }

    snapshot(): TelemetrySnapshot {
        const attempted = this.served + this.failures;
        return {
            verificationsServed: this.served,
            failures: this.failures,
            rejected: this.rejected,
            errorRate: attempted === 0 ? 0 : this.failures / attempted,
            latencyMs: {
                p50: this.percentile(50),
                p95: this.percentile(95),
                p99: this.percentile(99),
                max: this.latencies.length ? Math.max(...this.latencies) : null,
                samples: this.latencies.length,
            },
            lastPacketAt: this.lastPacketAt ? new Date(this.lastPacketAt).toISOString() : null,
            lastErrorAt: this.lastErrorAt ? new Date(this.lastErrorAt).toISOString() : null,
            lastError: this.lastError,
            uptimeSeconds: Math.floor((this.now() - this.startedAt) / 1000),
        };
    }

    /** Prometheus text exposition, for scraping alongside the JSON endpoint. */
    toPrometheus(prefix = 'dvn'): string {
        const s = this.snapshot();
        const lines = [
            `# HELP ${prefix}_verifications_served Attestations landed on-chain.`,
            `# TYPE ${prefix}_verifications_served counter`,
            `${prefix}_verifications_served ${s.verificationsServed}`,
            `# HELP ${prefix}_failures Failed attestation attempts.`,
            `# TYPE ${prefix}_failures counter`,
            `${prefix}_failures ${s.failures}`,
            `# HELP ${prefix}_rejected Packets dropped before attestation.`,
            `# TYPE ${prefix}_rejected counter`,
            `${prefix}_rejected ${s.rejected}`,
            `# HELP ${prefix}_error_rate Failures over attempts.`,
            `# TYPE ${prefix}_error_rate gauge`,
            `${prefix}_error_rate ${s.errorRate}`,
            `# HELP ${prefix}_uptime_seconds Process uptime.`,
            `# TYPE ${prefix}_uptime_seconds gauge`,
            `${prefix}_uptime_seconds ${s.uptimeSeconds}`,
        ];

        for (const [quantile, value] of [
            ['0.5', s.latencyMs.p50],
            ['0.95', s.latencyMs.p95],
            ['0.99', s.latencyMs.p99],
        ] as const) {
            if (value !== null) {
                lines.push(`${prefix}_attestation_latency_ms{quantile="${quantile}"} ${value}`);
            }
        }

        return lines.join('\n') + '\n';
    }

    private pushLatency(latencyMs: number): void {
        if (this.latencies.length < this.windowSize) {
            this.latencies.push(latencyMs);
        } else {
            this.latencies[this.latencyIndex] = latencyMs;
            this.latencyIndex = (this.latencyIndex + 1) % this.windowSize;
        }
    }

    /**
     * Nearest-rank percentile.
     *
     * Chosen over interpolation because it always returns a value that was
     * actually observed — a reported p95 should correspond to a real attestation,
     * not an average of two.
     */
    private percentile(p: number): number | null {
        if (this.latencies.length === 0) return null;
        const sorted = [...this.latencies].sort((a, b) => a - b);
        const rank = Math.ceil((p / 100) * sorted.length);
        return sorted[Math.max(0, rank - 1)]!;
    }
}
