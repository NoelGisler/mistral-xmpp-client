/**
 * MLS End-to-End Encryption - ProtoXEP 0.0.7
 * Namespace: urn:xmpp:mls:0
 *
 * Type definitions for the MLS protocol module.
 * Kept in a separate module so the protocol can be upgraded
 * independently when the draft changes.
 */

export const MLS_NS = "urn:xmpp:mls:0";
export const SCE_NS = "urn:xmpp:sce:1"; // XEP-0420 Stanza Content Encryption
export const EME_NS = "urn:xmpp:eme:0"; // XEP-0380 Explicit Message Encryption
export const HINTS_NS = "urn:xmpp:hints"; // XEP-0334 Message Processing Hints

/** MLS Ciphersuite 0x0001 (mandatory per profile) */
export const CIPHERSUITE_0x0001 = 0x0001;

/** Ed25519 signature scheme identifier */
export const SIGNATURE_SCHEME_ED25519 = 0x0807;

/** MLS extension type for device certificate (private use) */
export const EXT_DEVICE_CERTIFICATE = 0xf5a1;

/** MLS extension type for last-resort KeyPackage (private use) */
export const EXT_LAST_RESORT = 0xf5a0;

/** Domain separation strings per spec */
export const DS_DEVICE_CERT = "XMPP-MLS DeviceCertificate v1";
export const DS_LINK_COMMIT = "XMPP-MLS Link Commit v1";
export const DS_LINK_NUMBER = "XMPP-MLS Link Number v1";
export const DS_LINK_DEVICE = "XMPP-MLS Link Device";
export const DS_LINK_IDENTITY = "XMPP-MLS Link Identity";

// ─── Identity & Device ────────────────────────────────────────────

export interface IdentityKey {
  /** 32-byte Ed25519 seed (hex-encoded for storage) */
  seed: string;
  /** 32-byte Ed25519 public key (hex-encoded) */
  publicKey: string;
}

export interface DeviceKey {
  /** 16-byte random device ID (hex-encoded, 32 chars) */
  deviceId: string;
  /** MLS signature key seed (hex-encoded) */
  signatureSeed: string;
  /** MLS signature public key (hex-encoded) */
  signaturePublicKey: string;
  /** Human-readable device name */
  name: string;
}

export interface DeviceCertificateTBS {
  version: number; // always 1
  account: string; // bare JID, UTF-8, normalised
  deviceId: Uint8Array; // 16 bytes
  signatureScheme: number; // e.g. 0x0807
  signatureKey: Uint8Array; // device's MLS signature public key
  identityKey: Uint8Array; // 32-byte Ed25519 public key
  notBefore: bigint; // seconds since Unix epoch
}

export interface DeviceCertificate {
  tbs: DeviceCertificateTBS;
  signature: Uint8Array; // 64-byte Ed25519 signature
}

export type DeviceStatus = "active" | "pending" | "dormant" | "removed";

export interface DeviceInfo {
  id: string;
  status: DeviceStatus;
  name?: string;
  certificate?: string; // base64
  signatureKey?: string; // base64
  commitment?: string; // base64
}

// ─── KeyPackages ──────────────────────────────────────────────────

export interface KeyPackageInfo {
  id: string; // base64 hash identifier
  keyPackage: string; // base64 TLS-encoded KeyPackage
  isLastResort: boolean;
  createdAt: number;
}

// ─── Device Linking ───────────────────────────────────────────────

export interface LinkCommitment {
  account: string;
  deviceId: Uint8Array;
  signatureScheme: number;
  signatureKey: Uint8Array;
}

export interface LinkSession {
  deviceId: string;
  newNonce: Uint8Array; // 32 bytes, new device's nonce
  existingNonce?: Uint8Array; // 32 bytes, existing device's nonce
  commitment: Uint8Array; // SHA-256 commitment
  identityKey: Uint8Array; // 32 bytes
  signatureKey: Uint8Array;
  signatureScheme: number;
  account: string;
  createdAt: number;
  expiresAt: number;
}

// ─── MLS Group State ──────────────────────────────────────────────

export interface MlsGroupState {
  groupId: string; // base64
  conversationJid: string; // bare JID of the other account or group
  epoch: number;
  cipherSuite: number;
  members: MlsMember[];
  pendingProposals: MlsProposal[];
}

export interface MlsMember {
  account: string; // bare JID
  deviceId: string;
  leafIndex: number;
  identityKey: string; // base64
  isVerified: boolean;
}

export interface MlsProposal {
  type: "add" | "remove" | "update" | "external_init";
  proposal: string; // base64 TLS-encoded
  epoch: number;
  /** For add: the account being added. For remove: the account being removed. */
  targetAccount?: string;
  targetDeviceId?: string;
}

// ─── Messages ─────────────────────────────────────────────────────

export interface StanzaBinding {
  version: number; // always 1
  stanzaId: string;
}

export interface EncryptedMessage {
  stanzaId: string;
  encrypted: string; // base64 MLS PrivateMessage
  from: string;
  to: string;
  timestamp: Date;
}

export interface DecryptedMessage {
  stanzaId: string;
  body: string;
  from: string;
  to: string;
  timestamp: Date;
  /** Raw envelope content for extensions (reactions, replies, etc.) */
  envelopeContent: string; // XML string
}

// ─── Envelope (XEP-0420) ──────────────────────────────────────────

export interface Envelope {
  content: string; // XML string of the content payload
  from: string; // bare JID
  to: string; // bare JID
  timestamp: string; // ISO 8601
}

// ─── Errors ───────────────────────────────────────────────────────

export type MlsErrorCondition =
  | "stale-epoch"
  | "proposals-pending"
  | "invalid-commit"
  | "invalid-certificate"
  | "inactive-device";

export interface MlsError {
  condition: MlsErrorCondition;
  stanzaError: "conflict" | "bad-request" | "forbidden";
  errorType: "wait" | "cancel" | "auth";
  epoch?: number;
  groupId?: string;
  message: string;
}
