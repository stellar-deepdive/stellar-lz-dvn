import { keccak_256 } from '@noble/hashes/sha3';
import { bytesToHex } from './signer.js';

/**
 * Packet decoding and canonicalization.
 *
 * A DVN forwards the packet header verbatim and attests to a payload hash it
 * derives itself. Both derivations must match `message_lib_common::packet_codec_v1`
 * exactly — a header the destination library cannot decode, or a payload hash
 * that disagrees with the other DVNs on the pathway, means the packet never
 * reaches quorum and the message silently stalls.
 *
 * Header layout (81 bytes):
 * ```
 * [0]      version   (1)
 * [1..9]   nonce     (8, big-endian)
 * [9..13]  src_eid   (4, big-endian)
 * [13..45] sender    (32)
 * [45..49] dst_eid   (4, big-endian)
 * [49..81] receiver  (32)
 * ```
 *
 * The encoded packet is `header ‖ guid(32) ‖ message`, and
 * `payload = guid ‖ message`, so `payload_hash = keccak256(encodedPacket[81..])`.
 */

export const PACKET_VERSION = 1;
export const HEADER_LENGTH = 81;
export const GUID_LENGTH = 32;
/** Smallest valid encoded packet: header + guid, with an empty message. */
export const MIN_PACKET_LENGTH = HEADER_LENGTH + GUID_LENGTH;

export interface PacketHeader {
    version: number;
    nonce: bigint;
    srcEid: number;
    sender: Uint8Array;
    dstEid: number;
    receiver: Uint8Array;
}

export interface NormalizedPacket {
    header: PacketHeader;
    /** The raw 81-byte header, forwarded verbatim to the message library. */
    packetHeader: Uint8Array;
    /** keccak256 of the packet header — the key ULN302 stores confirmations under. */
    headerHash: Uint8Array;
    guid: Uint8Array;
    message: Uint8Array;
    /** guid ‖ message */
    payload: Uint8Array;
    /** keccak256(payload) — what the DVN attests to. */
    payloadHash: Uint8Array;
}

export class PacketDecodeError extends Error {
    constructor(message: string) {
        super(message);
        this.name = 'PacketDecodeError';
    }
}

/** Decodes the 81-byte packet header. */
export function decodePacketHeader(header: Uint8Array): PacketHeader {
    if (header.length !== HEADER_LENGTH) {
        throw new PacketDecodeError(
            `packet header must be ${HEADER_LENGTH} bytes, got ${header.length}`,
        );
    }

    const view = new DataView(header.buffer, header.byteOffset, header.byteLength);
    const version = header[0]!;
    if (version !== PACKET_VERSION) {
        throw new PacketDecodeError(`unsupported packet version ${version}, expected ${PACKET_VERSION}`);
    }

    return {
        version,
        nonce: view.getBigUint64(1, false),
        srcEid: view.getUint32(9, false),
        sender: header.slice(13, 45),
        dstEid: view.getUint32(45, false),
        receiver: header.slice(49, 81),
    };
}

/**
 * Normalizes an encoded packet into everything the attestation path needs.
 *
 * The payload hash is recomputed here rather than taken from any external
 * source — that recomputation is the DVN's actual job, and accepting a
 * hash someone else supplied would defeat the point of independent verification.
 */
export function normalizePacket(encodedPacket: Uint8Array): NormalizedPacket {
    if (encodedPacket.length < MIN_PACKET_LENGTH) {
        throw new PacketDecodeError(
            `encoded packet must be at least ${MIN_PACKET_LENGTH} bytes, got ${encodedPacket.length}`,
        );
    }

    const packetHeader = encodedPacket.slice(0, HEADER_LENGTH);
    const header = decodePacketHeader(packetHeader);

    const payload = encodedPacket.slice(HEADER_LENGTH);
    const guid = payload.slice(0, GUID_LENGTH);
    const message = payload.slice(GUID_LENGTH);

    return {
        header,
        packetHeader,
        headerHash: keccak_256(packetHeader),
        guid,
        message,
        payload,
        payloadHash: keccak_256(payload),
    };
}

/** Stable identifier for logs and deduplication. */
export function packetId(packet: NormalizedPacket): string {
    const { srcEid, dstEid, nonce } = packet.header;
    return `${srcEid}->${dstEid}#${nonce}:${bytesToHex(packet.payloadHash).slice(0, 16)}`;
}
