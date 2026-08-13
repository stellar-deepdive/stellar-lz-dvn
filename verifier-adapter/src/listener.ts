import { rpc, scValToNative, xdr } from '@stellar/stellar-sdk';
import { normalizePacket, packetId, type NormalizedPacket } from './normalizer.js';

/**
 * Stellar-side `PacketSent` listener.
 *
 * Watches the LayerZero endpoint for outbound packets so the verifier core can
 * decide on them. This is the *detection* half of the Stellar edge; submission
 * for Stellar-origin messages happens on the destination chain through the
 * operator's existing path.
 *
 * ## The event name is not the struct name
 *
 * `#[contractevent] struct PacketSent` emits topic **`packet_sent`** — the macro
 * snake_cases it. Filtering on `PacketSent` matches nothing and fails silently,
 * which is the worst possible failure mode for a listener: it looks healthy and
 * verifies nothing. The topic below is pinned by a vector generated from the
 * real macro (`contracts/dvn/testdata/packet_sent_event.json`).
 *
 * Fields arrive as an ScVal **map** keyed by field name, not a positional vec.
 */
export const PACKET_SENT_TOPIC = 'packet_sent';

export interface PacketSentEvent {
    /** Ledger sequence the event was emitted in. */
    ledger: number;
    /** RPC paging cursor for this event. */
    cursor: string;
    txHash: string;
    encodedPacket: Uint8Array;
    options: Uint8Array;
    sendLibrary: string;
    packet: NormalizedPacket;
}

export interface ListenerConfig {
    rpcUrl: string;
    /** LayerZero endpoint contract address to watch. */
    endpointContract: string;
    /** Ledger to start from. Ignored when a cursor is supplied. */
    startLedger?: number;
    /** Resume point from a previous run. Takes precedence over startLedger. */
    cursor?: string;
    /** Max events per poll. */
    pageLimit?: number;
    /** Delay between polls, ms. */
    pollIntervalMs?: number;
}

/** Where the listener resumed from, so a supervisor can persist it. */
export interface ListenerPosition {
    cursor?: string;
    latestLedger: number;
}

const DEFAULT_PAGE_LIMIT = 100;
const DEFAULT_POLL_INTERVAL_MS = 3_000;

export class PacketSentListener {
    private readonly server: rpc.Server;
    private cursor: string | undefined;
    private running = false;

    constructor(private readonly config: ListenerConfig) {
        this.server = new rpc.Server(config.rpcUrl, {
            allowHttp: config.rpcUrl.startsWith('http://'),
        });
        this.cursor = config.cursor;
    }

    get position(): ListenerPosition {
        return { cursor: this.cursor, latestLedger: this.lastSeenLedger };
    }

    private lastSeenLedger = 0;

    /**
     * Fetches one page of `PacketSent` events and advances the cursor.
     *
     * Malformed packets are reported rather than thrown: one bad packet must not
     * stall the pathway, and a listener that dies on unexpected input is a
     * liveness failure for every other message in flight.
     */
    async poll(): Promise<{ events: PacketSentEvent[]; malformed: MalformedEvent[] }> {
        const filters = [
            {
                type: 'contract' as const,
                contractIds: [this.config.endpointContract],
                topics: [[xdr.ScVal.scvSymbol(PACKET_SENT_TOPIC).toXDR('base64')]],
            },
        ];
        const limit = this.config.pageLimit ?? DEFAULT_PAGE_LIMIT;

        // Paging is cursor-based or ledger-range-based; the RPC rejects a request
        // that mixes them, so these stay mutually exclusive.
        //
        // With neither configured, anchor on the current ledger rather than
        // sending `startLedger: 0` — the RPC rejects ledger 0, and only the
        // *first* poll would fail, so the listener would look like it was running
        // while never advancing.
        const request: rpc.Api.GetEventsRequest = this.cursor
            ? { filters, cursor: this.cursor, limit }
            : { filters, startLedger: await this.resolveStartLedger(), limit };

        const response = await this.server.getEvents(request);
        this.lastSeenLedger = response.latestLedger;

        const events: PacketSentEvent[] = [];
        const malformed: MalformedEvent[] = [];

        for (const raw of response.events) {
            try {
                events.push(parsePacketSentEvent(raw));
            } catch (error) {
                malformed.push({
                    cursor: raw.id,
                    txHash: raw.txHash,
                    reason: error instanceof Error ? error.message : String(error),
                });
            }
        }

        // Always take the response cursor. Advancing it even on an empty page is
        // what stops a quiet pathway from re-scanning the same ledger range
        // forever; falling back to the last event id keeps progress if the
        // response omits one.
        this.cursor = response.cursor || response.events.at(-1)?.id || this.cursor;

        return { events, malformed };
    }

    /**
     * Polls continuously, yielding each packet as it is detected.
     *
     * Transient RPC failures are retried with capped exponential backoff rather
     * than terminating the stream.
     */
    async *stream(signal?: AbortSignal): AsyncGenerator<PacketSentEvent> {
        this.running = true;
        let backoffMs = this.config.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS;
        const baseMs = backoffMs;
        const maxBackoffMs = 60_000;

        while (this.running && !signal?.aborted) {
            try {
                const { events } = await this.poll();
                backoffMs = baseMs;
                for (const event of events) {
                    yield event;
                }
            } catch (error) {
                backoffMs = Math.min(backoffMs * 2, maxBackoffMs);
                if (signal?.aborted) break;
                // Surfaced to the caller's logger via the error event, not swallowed.
                this.onError?.(error instanceof Error ? error : new Error(String(error)));
            }

            await sleep(backoffMs, signal);
        }
    }

    /**
     * Determines the ledger to begin from when no cursor exists.
     *
     * Explicit configuration wins. Otherwise start from the current ledger:
     * a fresh verifier attests to packets from now on, and back-filling history
     * should be a deliberate choice, not a silent default.
     */
    private async resolveStartLedger(): Promise<number> {
        if (this.config.startLedger !== undefined) return this.config.startLedger;
        if (this.lastSeenLedger > 0) return this.lastSeenLedger;

        const latest = await this.server.getLatestLedger();
        this.lastSeenLedger = latest.sequence;
        return latest.sequence;
    }

    /** Optional error sink for the streaming loop. */
    onError?: (error: Error) => void;

    stop(): void {
        this.running = false;
    }
}

export interface MalformedEvent {
    cursor: string;
    txHash: string;
    reason: string;
}

/** Minimal shape of an RPC event response, so this is unit-testable offline. */
export interface RawEventLike {
    ledger: number;
    /** Per-event cursor. Named `id` by the RPC API. */
    id: string;
    txHash: string;
    value: xdr.ScVal;
}

/**
 * Parses a `PacketSent` event into a normalized packet.
 *
 * Exported so it can be tested against vectors generated by the contract macro
 * rather than only against a live network.
 */
export function parsePacketSentEvent(raw: RawEventLike): PacketSentEvent {
    const decoded = scValToNative(raw.value) as Record<string, unknown>;

    if (decoded === null || typeof decoded !== 'object' || Array.isArray(decoded)) {
        throw new Error('PacketSent payload is not a map — event encoding changed');
    }

    const encodedPacket = asBytes(decoded['encoded_packet'], 'encoded_packet');
    const options = asBytes(decoded['options'], 'options');
    const sendLibrary = decoded['send_library'];

    if (typeof sendLibrary !== 'string') {
        throw new Error('PacketSent.send_library missing or not an address');
    }

    return {
        ledger: raw.ledger,
        cursor: raw.id,
        txHash: raw.txHash,
        encodedPacket,
        options,
        sendLibrary,
        packet: normalizePacket(encodedPacket),
    };
}

function asBytes(value: unknown, field: string): Uint8Array {
    if (value instanceof Uint8Array) return value;
    if (Buffer.isBuffer(value)) return new Uint8Array(value);
    throw new Error(`PacketSent.${field} missing or not bytes`);
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
    return new Promise((resolve) => {
        const timer = setTimeout(resolve, ms);
        signal?.addEventListener('abort', () => {
            clearTimeout(timer);
            resolve();
        }, { once: true });
    });
}

export { packetId };
