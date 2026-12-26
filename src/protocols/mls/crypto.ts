/**
 * MLS Crypto - Ed25519 identity keys, device certificates, link commitments.
 * Implements the cryptographic primitives from MLS ProtoXEP 0.0.7 Section 7.
 *
 * Uses @noble/ed25519 and @noble/hashes for audited, constant-time primitives.
 */

import * as ed25519 from "@noble/ed25519";
import { sha256 } from "@noble/hashes/sha256";
import { hmac } from "@noble/hashes/hmac";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils";
export { bytesToHex, hexToBytes };
import {
  DS_DEVICE_CERT,
  DS_LINK_COMMIT,
  DS_LINK_NUMBER,
  DS_LINK_DEVICE,
  DS_LINK_IDENTITY,
  SIGNATURE_SCHEME_ED25519,
  type IdentityKey,
  type DeviceKey,
  type DeviceCertificate,
  type DeviceCertificateTBS,
  type LinkCommitment,
} from "./types";

// ─── Encoding helpers ─────────────────────────────────────────────

export function bytesToBase64(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes));
}

export function base64ToBytes(b64: string): Uint8Array {
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}

function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  const total = arrays.reduce((sum, a) => sum + a.length, 0);
  const result = new Uint8Array(total);
  let offset = 0;
  for (const arr of arrays) {
    result.set(arr, offset);
    offset += arr.length;
  }
  return result;
}

function encodeString(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

/** TLS-style variable-length opaque encoding: uint16 length + data */
function encodeOpaque(data: Uint8Array): Uint8Array {
  const len = new Uint8Array(2);
  new DataView(len.buffer).setUint16(0, data.length, false);
  return concatBytes(len, data);
}

function encodeUint8(value: number): Uint8Array {
  return new Uint8Array([value]);
}

function encodeUint16(value: number): Uint8Array {
  const buf = new Uint8Array(2);
  new DataView(buf.buffer).setUint16(0, value, false);
  return buf;
}

function encodeUint64(value: bigint): Uint8Array {
  const buf = new Uint8Array(8);
  new DataView(buf.buffer).setBigUint64(0, value, false);
  return buf;
}

// ─── Identity Key (Ed25519) ───────────────────────────────────────

/** Generate a new Ed25519 identity key pair. Returns hex-encoded seed + pubkey. */
export async function generateIdentityKey(): Promise<IdentityKey> {
  const seed = ed25519.utils.randomPrivateKey();
  const publicKey = await ed25519.getPublicKeyAsync(seed);
  return {
    seed: bytesToHex(seed),
    publicKey: bytesToHex(publicKey),
  };
}

/** Restore an identity key from a hex-encoded seed. */
export async function restoreIdentityKey(seedHex: string): Promise<IdentityKey> {
  const seed = hexToBytes(seedHex);
  const publicKey = await ed25519.getPublicKeyAsync(seed);
  return { seed: seedHex, publicKey: bytesToHex(publicKey) };
}

// ─── Device Key ───────────────────────────────────────────────────

/** Generate a new device: random 16-byte device ID + MLS signature key. */
export async function generateDeviceKey(name: string): Promise<DeviceKey> {
  const deviceIdBytes = ed25519.utils.randomPrivateKey().slice(0, 16);
  const signatureSeed = ed25519.utils.randomPrivateKey();
  const signaturePublicKey = await ed25519.getPublicKeyAsync(signatureSeed);
  return {
    deviceId: bytesToHex(deviceIdBytes),
    signatureSeed: bytesToHex(signatureSeed),
    signaturePublicKey: bytesToHex(signaturePublicKey),
    name,
  };
}

export async function restoreDeviceKey(
  deviceId: string,
  signatureSeed: string,
  name: string
): Promise<DeviceKey> {
  const sigSeed = hexToBytes(signatureSeed);
  const signaturePublicKey = await ed25519.getPublicKeyAsync(sigSeed);
  return {
    deviceId,
    signatureSeed,
    signaturePublicKey: bytesToHex(signaturePublicKey),
    name,
  };
}

// ─── Device Certificate (Section 7.1) ─────────────────────────────

/**
 * Encode DeviceCertificateTBS using TLS presentation language.
 *
 * struct {
 *   uint8           version = 1;
 *   opaque          account<V>;
 *   opaque          device_id[16];
 *   SignatureScheme signature_scheme;
 *   opaque          signature_key<V>;
 *   opaque          identity_key[32];
 *   uint64          not_before;
 * } DeviceCertificateTBS;
 */
export function encodeDeviceCertificateTBS(tbs: DeviceCertificateTBS): Uint8Array {
  return concatBytes(
    encodeUint8(tbs.version),
    encodeOpaque(encodeString(tbs.account)),
    tbs.deviceId, // fixed 16 bytes
    encodeUint16(tbs.signatureScheme),
    encodeOpaque(tbs.signatureKey),
    tbs.identityKey, // fixed 32 bytes
    encodeUint64(tbs.notBefore)
  );
}

/**
 * Create and sign a device certificate.
 * Signature: Ed25519(identity_key, "XMPP-MLS DeviceCertificate v1" || 0x00 || TBS)
 */
export async function createDeviceCertificate(
  identityKey: IdentityKey,
  deviceKey: DeviceKey,
  account: string
): Promise<DeviceCertificate> {
  const tbs: DeviceCertificateTBS = {
    version: 1,
    account,
    deviceId: hexToBytes(deviceKey.deviceId),
    signatureScheme: SIGNATURE_SCHEME_ED25519,
    signatureKey: hexToBytes(deviceKey.signaturePublicKey),
    identityKey: hexToBytes(identityKey.publicKey),
    notBefore: BigInt(Math.floor(Date.now() / 1000)),
  };

  const tbsEncoded = encodeDeviceCertificateTBS(tbs);
  const message = concatBytes(
    encodeString(DS_DEVICE_CERT),
    new Uint8Array([0]),
    tbsEncoded
  );

  const identitySeed = hexToBytes(identityKey.seed);
  const signature = await ed25519.signAsync(message, identitySeed);

  return { tbs, signature };
}

/** Encode a complete DeviceCertificate for transport. */
export function encodeDeviceCertificate(cert: DeviceCertificate): Uint8Array {
  return concatBytes(encodeDeviceCertificateTBS(cert.tbs), cert.signature);
}

/** Verify a device certificate against an identity public key. */
export async function verifyDeviceCertificate(
  cert: DeviceCertificate,
  expectedIdentityPublicKey: Uint8Array
): Promise<boolean> {
  // Check not_before is not more than 1 day in the future
  const now = BigInt(Math.floor(Date.now() / 1000));
  const oneDay = 86400n;
  if (cert.tbs.notBefore > now + oneDay) return false;

  // Check identity key matches
  if (bytesToHex(cert.tbs.identityKey) !== bytesToHex(expectedIdentityPublicKey)) {
    return false;
  }

  const tbsEncoded = encodeDeviceCertificateTBS(cert.tbs);
  const message = concatBytes(
    encodeString(DS_DEVICE_CERT),
    new Uint8Array([0]),
    tbsEncoded
  );

  return ed25519.verifyAsync(
    cert.signature,
    message,
    cert.tbs.identityKey
  );
}

// ─── Device Linking - Commitment (Section 7.3.1) ──────────────────

/**
 * Encode LinkedDevice struct for commitment computation.
 *
 * struct {
 *   opaque          account<V>;
 *   opaque          device_id[16];
 *   SignatureScheme signature_scheme;
 *   opaque          signature_key<V>;
 * } LinkedDevice;
 */
export function encodeLinkedDevice(link: LinkCommitment): Uint8Array {
  return concatBytes(
    encodeOpaque(encodeString(link.account)),
    link.deviceId,
    encodeUint16(link.signatureScheme),
    encodeOpaque(link.signatureKey)
  );
}

/**
 * Compute link commitment:
 * SHA-256("XMPP-MLS Link Commit v1" || 0x00 || LinkedDevice || new_nonce)
 */
export function computeLinkCommitment(
  link: LinkCommitment,
  newNonce: Uint8Array
): Uint8Array {
  const message = concatBytes(
    encodeString(DS_LINK_COMMIT),
    new Uint8Array([0]),
    encodeLinkedDevice(link),
    newNonce
  );
  return sha256(message);
}

/**
 * Compute the 6-digit linking number:
 * hash = SHA-256("XMPP-MLS Link Number v1" || 0x00 || LinkedDevice
 *                || identity_key || new_nonce || existing_nonce)
 * number = first 8 bytes of hash, as big-endian integer, modulo 1000000
 */
export function computeLinkNumber(
  link: LinkCommitment,
  identityKey: Uint8Array,
  newNonce: Uint8Array,
  existingNonce: Uint8Array
): number {
  const message = concatBytes(
    encodeString(DS_LINK_NUMBER),
    new Uint8Array([0]),
    encodeLinkedDevice(link),
    identityKey,
    newNonce,
    existingNonce
  );
  const hash = sha256(message);
  const view = new DataView(hash.buffer, hash.byteOffset, 8);
  const first8 = view.getBigUint64(0, false);
  return Number(first8 % 1000000n);
}

/** Format a link number as 6 digits with leading zeros. */
export function formatLinkNumber(n: number): string {
  return n.toString().padStart(6, "0");
}

// ─── Device Linking - Scan Proof (Section 7.3.2) ──────────────────

/**
 * Compute HMAC-SHA-256 proof for QR code scanning:
 * proof = HMAC-SHA-256(secret, label || 0x00 || account || 0x00 || device_id || key)
 */
export function computeLinkProof(
  secret: Uint8Array,
  label: typeof DS_LINK_DEVICE | typeof DS_LINK_IDENTITY,
  account: string,
  deviceId: Uint8Array,
  key: Uint8Array
): Uint8Array {
  const message = concatBytes(
    encodeString(label),
    new Uint8Array([0]),
    encodeString(account),
    new Uint8Array([0]),
    deviceId,
    key
  );
  return hmac(sha256, secret, message);
}

// ─── Stanza Binding (Section 10.1) ────────────────────────────────

/**
 * Encode StanzaBinding for MLS authenticated data:
 * struct {
 *   uint8  version = 1;
 *   opaque stanza_id<V>;
 * } StanzaBinding;
 */
export function encodeStanzaBinding(stanzaId: string): Uint8Array {
  return concatBytes(
    encodeUint8(1),
    encodeOpaque(encodeString(stanzaId))
  );
}

// ─── Random helpers ───────────────────────────────────────────────

export function generateNonce(): Uint8Array {
  return ed25519.utils.randomPrivateKey(); // 32 bytes
}

export function generateSecret(): Uint8Array {
  return ed25519.utils.randomPrivateKey(); // 32 bytes
}
