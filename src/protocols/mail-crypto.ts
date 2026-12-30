import { bareJid } from "../messages.js";
import {
  concatBytes,
  decodeBase64,
  encodeBase64,
  equalBytes,
  sha256,
} from "./binary.js";
import { padSpaces, SMALL_PADDING_LENGTHS, trimSpaces } from "./padding.js";

export const MAIL_NAMESPACE = "urn:xmpp:mail-topics:1";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function base64url(bytes: Uint8Array): string {
  return encodeBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64url(value: string): Uint8Array {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  return decodeBase64(padded);
}

export interface MailSignatureKeyPair {
  publicKey: CryptoKey;
  privateKey: CryptoKey;
  publicRaw: Uint8Array;
  privateRaw: Uint8Array;
}

export interface MailCertificate {
  version: number;
  account: string;
  deviceId: Uint8Array;
  mailSignatureKey: Uint8Array;
  identityKey: Uint8Array;
  notBefore: number;
  signature: Uint8Array;
  tbsBytes: Uint8Array;
}

export interface JwsHeader {
  alg: string;
  typ: string;
  kid?: string;
  cert?: string;
}

export async function generateMailSignatureKey(): Promise<MailSignatureKeyPair> {
  const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const publicRaw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const jwk = await crypto.subtle.exportKey("jwk", pair.privateKey) as JsonWebKey;
  const privateRaw = fromBase64url(jwk.d ?? "");
  return { publicKey: pair.publicKey, privateKey: pair.privateKey, publicRaw, privateRaw };
}

export async function importMailSignatureKey(
  privateRaw: Uint8Array,
  publicRaw: Uint8Array,
): Promise<MailSignatureKeyPair> {
  if (privateRaw.length !== 32) throw new Error("Ed25519 private key seed muss 32 Bytes haben.");
  if (publicRaw.length !== 32) throw new Error("Ed25519 public key muss 32 Bytes haben.");
  const jwk: JsonWebKey = {
    kty: "OKP",
    crv: "Ed25519",
    d: base64url(privateRaw),
    x: base64url(publicRaw),
  };
  const privateKey = await crypto.subtle.importKey("jwk", jwk, { name: "Ed25519" }, true, ["sign"]);
  const publicKey = await crypto.subtle.importKey(
    "raw",
    publicRaw.buffer as ArrayBuffer,
    { name: "Ed25519" },
    true,
    ["verify"],
  );
  return { publicKey, privateKey, publicRaw, privateRaw };
}

export async function importMailSignaturePublicKey(
  publicRaw: Uint8Array,
): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "raw",
    publicRaw.buffer as ArrayBuffer,
    { name: "Ed25519" },
    true,
    ["verify"],
  );
}

export function encodeMailCertificateTbs(input: {
  account: string;
  deviceId: Uint8Array;
  mailSignatureKey: Uint8Array;
  identityKey: Uint8Array;
  notBefore: number;
}): Uint8Array {
  const account = bareJid(input.account);
  if (!account) throw new Error("MailCertificate ohne gültige Account-JID.");
  if (input.deviceId.length !== 16) throw new Error("MailCertificate device_id muss 16 Bytes haben.");
  if (input.mailSignatureKey.length !== 32) throw new Error("MailCertificate mail_signature_key muss 32 Bytes haben.");
  if (input.identityKey.length !== 32) throw new Error("MailCertificate identity_key muss 32 Bytes haben.");
  const accountBytes = encoder.encode(account);
  const parts: Uint8Array[] = [
    new Uint8Array([1]),
    encodeTlsVector(accountBytes),
    input.deviceId,
    input.mailSignatureKey,
    input.identityKey,
    encodeUint64(input.notBefore),
  ];
  return concatBytes(...parts);
}

export function decodeMailCertificateTbs(bytes: Uint8Array): {
  version: number;
  account: string;
  deviceId: Uint8Array;
  mailSignatureKey: Uint8Array;
  identityKey: Uint8Array;
  notBefore: number;
} {
  let offset = 0;
  const version = bytes[offset++];
  if (version !== 1) throw new Error("Unbekannte MailCertificate-Version.");
  const accountLen = bytes[offset++];
  const account = decoder.decode(bytes.slice(offset, offset + accountLen));
  offset += accountLen;
  const deviceId = bytes.slice(offset, offset + 16);
  offset += 16;
  const mailSignatureKey = bytes.slice(offset, offset + 32);
  offset += 32;
  const identityKey = bytes.slice(offset, offset + 32);
  offset += 32;
  const notBefore = Number(readUint64(bytes, offset));
  offset += 8;
  if (offset !== bytes.length) throw new Error("MailCertificateTBS hat zusätzliche Daten.");
  return { version, account, deviceId, mailSignatureKey, identityKey, notBefore };
}

export async function createMailCertificate(input: {
  account: string;
  deviceId: Uint8Array;
  mailSignatureKey: MailSignatureKeyPair;
  identityPrivateKey: CryptoKey;
  identityPublicKey: Uint8Array;
  notBefore: number;
}): Promise<MailCertificate> {
  const tbsBytes = encodeMailCertificateTbs({
    account: input.account,
    deviceId: input.deviceId,
    mailSignatureKey: input.mailSignatureKey.publicRaw,
    identityKey: input.identityPublicKey,
    notBefore: input.notBefore,
  });
  const label = encoder.encode("XMPP-Mail MailCertificate v1");
  const message = concatBytes(label, new Uint8Array([0]), tbsBytes);
  const signature = new Uint8Array(
    await crypto.subtle.sign({ name: "Ed25519" }, input.identityPrivateKey, message.buffer as ArrayBuffer),
  );
  return {
    version: 1,
    account: bareJid(input.account),
    deviceId: input.deviceId,
    mailSignatureKey: input.mailSignatureKey.publicRaw,
    identityKey: input.identityPublicKey,
    notBefore: input.notBefore,
    signature,
    tbsBytes,
  };
}

export function encodeMailCertificate(cert: MailCertificate): Uint8Array {
  return concatBytes(cert.tbsBytes, cert.signature);
}

export async function decodeAndVerifyMailCertificate(
  bytes: Uint8Array,
  expectedAccount: string,
  received: Date,
): Promise<MailCertificate> {
  if (bytes.length < 1 + 1 + 16 + 32 + 32 + 8 + 64) {
    throw new Error("MailCertificate ist zu kurz.");
  }
  const tbsBytes = bytes.slice(0, bytes.length - 64);
  const signature = bytes.slice(bytes.length - 64);
  const tbs = decodeMailCertificateTbs(tbsBytes);
  const account = bareJid(expectedAccount);
  if (tbs.account !== account) throw new Error("MailCertificate Account passt nicht.");
  const maxNotBefore = Math.floor(received.getTime() / 1000) + 86400;
  if (tbs.notBefore > maxNotBefore) throw new Error("MailCertificate not_before liegt zu weit in der Zukunft.");
  const identityKey = await importMailSignaturePublicKey(tbs.identityKey);
  const label = encoder.encode("XMPP-Mail MailCertificate v1");
  const message = concatBytes(label, new Uint8Array([0]), tbsBytes);
  const valid = await crypto.subtle.verify(
    { name: "Ed25519" },
    identityKey,
    signature.buffer as ArrayBuffer,
    message.buffer as ArrayBuffer,
  );
  if (!valid) throw new Error("MailCertificate-Signatur ist ungültig.");
  return {
    version: tbs.version,
    account: tbs.account,
    deviceId: tbs.deviceId,
    mailSignatureKey: tbs.mailSignatureKey,
    identityKey: tbs.identityKey,
    notBefore: tbs.notBefore,
    signature,
    tbsBytes,
  };
}

export async function signJws(input: {
  payload: Uint8Array;
  header: JwsHeader;
  privateKey: CryptoKey;
}): Promise<string> {
  const headerJson = JSON.stringify(input.header);
  const headerB64 = base64url(encoder.encode(headerJson));
  const payloadB64 = base64url(input.payload);
  const signingInput = encoder.encode(`${headerB64}.${payloadB64}`);
  const signature = new Uint8Array(
    await crypto.subtle.sign({ name: "Ed25519" }, input.privateKey, signingInput.buffer as ArrayBuffer),
  );
  return `${headerB64}.${payloadB64}.${base64url(signature)}`;
}

export async function verifyJws(input: {
  jws: string;
  publicKey: CryptoKey;
  expectedTyp: string;
}): Promise<{ header: JwsHeader; payload: Uint8Array }> {
  const parts = input.jws.split(".");
  if (parts.length !== 3) throw new Error("JWS muss drei Teile haben.");
  const [headerB64, payloadB64, signatureB64] = parts;
  const header = JSON.parse(decoder.decode(fromBase64url(headerB64))) as JwsHeader;
  if (header.alg !== "Ed25519") throw new Error("JWS alg muss Ed25519 sein.");
  if (header.typ !== input.expectedTyp) throw new Error(`JWS typ muss ${input.expectedTyp} sein.`);
  if ("jwk" in header || "jku" in header || "x5c" in header || "x5u" in header) {
    throw new Error("JWS Header mit eingebetteten Keys ist nicht erlaubt.");
  }
  const signingInput = encoder.encode(`${headerB64}.${payloadB64}`);
  const signature = fromBase64url(signatureB64);
  const valid = await crypto.subtle.verify(
    { name: "Ed25519" },
    input.publicKey,
    signature.buffer as ArrayBuffer,
    signingInput.buffer as ArrayBuffer,
  );
  if (!valid) throw new Error("JWS-Signatur ist ungültig.");
  return { header, payload: fromBase64url(payloadB64) };
}

export async function sealAesGcm(input: {
  plaintext: Uint8Array;
  key: Uint8Array;
  associatedData?: Uint8Array;
  nonce?: Uint8Array;
}): Promise<Uint8Array> {
  if (input.key.length !== 32) throw new Error("AES-256-GCM benötigt einen 32-Byte-Key.");
  const nonce = input.nonce ?? crypto.getRandomValues(new Uint8Array(12));
  if (nonce.length !== 12) throw new Error("AES-GCM-Nonce muss 12 Bytes haben.");
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    input.key.buffer as ArrayBuffer,
    { name: "AES-GCM" },
    false,
    ["encrypt"],
  );
  const params: AesGcmParams = { name: "AES-GCM", iv: nonce.buffer as ArrayBuffer, tagLength: 128 };
  if (input.associatedData) params.additionalData = input.associatedData.buffer as ArrayBuffer;
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(params, cryptoKey, input.plaintext.buffer as ArrayBuffer),
  );
  return concatBytes(nonce, ciphertext);
}

export async function openAesGcm(input: {
  sealed: Uint8Array;
  key: Uint8Array;
  associatedData?: Uint8Array;
}): Promise<Uint8Array> {
  if (input.key.length !== 32) throw new Error("AES-256-GCM benötigt einen 32-Byte-Key.");
  if (input.sealed.length < 12 + 16) throw new Error("Sealed Data ist zu kurz.");
  const nonce = input.sealed.slice(0, 12);
  const ciphertext = input.sealed.slice(12);
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    input.key.buffer as ArrayBuffer,
    { name: "AES-GCM" },
    false,
    ["decrypt"],
  );
  const params: AesGcmParams = { name: "AES-GCM", iv: nonce.buffer as ArrayBuffer, tagLength: 128 };
  if (input.associatedData) params.additionalData = input.associatedData.buffer as ArrayBuffer;
  return new Uint8Array(
    await crypto.subtle.decrypt(params, cryptoKey, ciphertext.buffer as ArrayBuffer),
  );
}

export async function wrapKeyAesKw(input: {
  keyToWrap: Uint8Array;
  wrappingKey: Uint8Array;
}): Promise<Uint8Array> {
  if (input.keyToWrap.length !== 32) throw new Error("Zu wrappender Key muss 32 Bytes haben.");
  if (input.wrappingKey.length !== 32) throw new Error("Wrapping-Key muss 32 Bytes haben.");
  const kek = await crypto.subtle.importKey(
    "raw",
    input.wrappingKey.buffer as ArrayBuffer,
    { name: "AES-KW" },
    false,
    ["wrapKey"],
  );
  const keyToWrap = await crypto.subtle.importKey(
    "raw",
    input.keyToWrap.buffer as ArrayBuffer,
    { name: "AES-GCM" },
    true,
    ["encrypt"],
  );
  const wrapped = await crypto.subtle.wrapKey("raw", keyToWrap, kek, { name: "AES-KW" });
  return new Uint8Array(wrapped);
}

export async function unwrapKeyAesKw(input: {
  wrappedKey: Uint8Array;
  wrappingKey: Uint8Array;
}): Promise<Uint8Array> {
  if (input.wrappedKey.length !== 40) throw new Error("Gewrappter Key muss 40 Bytes haben.");
  if (input.wrappingKey.length !== 32) throw new Error("Wrapping-Key muss 32 Bytes haben.");
  const kek = await crypto.subtle.importKey(
    "raw",
    input.wrappingKey.buffer as ArrayBuffer,
    { name: "AES-KW" },
    false,
    ["unwrapKey"],
  );
  const unwrapped = await crypto.subtle.unwrapKey(
    "raw",
    input.wrappedKey.buffer as ArrayBuffer,
    kek,
    { name: "AES-KW" },
    { name: "AES-GCM" },
    true,
    ["encrypt", "decrypt"],
  );
  return new Uint8Array(await crypto.subtle.exportKey("raw", unwrapped));
}

export async function hkdfSha256(input: {
  ikm: Uint8Array;
  info: string;
  length: number;
  salt?: Uint8Array;
}): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey(
    "raw",
    input.ikm.buffer as ArrayBuffer,
    "HKDF",
    false,
    ["deriveBits"],
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: (input.salt ?? new Uint8Array()).buffer as ArrayBuffer,
      info: encoder.encode(input.info),
    },
    key,
    input.length * 8,
  );
  return new Uint8Array(bits);
}

export function generateRandomBytes(length: number): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(length));
}

export function generateMailKey(): { id: string; key: Uint8Array } {
  const key = generateRandomBytes(32);
  const idBytes = generateRandomBytes(16);
  const id = Array.from(idBytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return { id, key };
}

export async function deriveMailKeyWrappingKey(mailKey: Uint8Array): Promise<Uint8Array> {
  return hkdfSha256({ ikm: mailKey, info: "XMPP Mail Topic Keys v1", length: 32 });
}

export async function deriveMailPrivateDataKey(mailKey: Uint8Array): Promise<Uint8Array> {
  return hkdfSha256({ ikm: mailKey, info: "XMPP Mail Private Data v1", length: 32 });
}

export async function deriveMailRecoveryKey(recoveryCodeBytes: Uint8Array): Promise<Uint8Array> {
  return hkdfSha256({ ikm: recoveryCodeBytes, info: "XMPP Mail Recovery v1", length: 32 });
}

export async function deriveMailReceiptKey(topicKey: Uint8Array): Promise<Uint8Array> {
  if (topicKey.length !== 32) throw new Error("Ein Topic Key muss 32 Bytes haben.");
  return hkdfSha256({ ikm: topicKey, info: "XMPP Mail Receipts v1", length: 32 });
}

export async function sealMailReceipt(input: {
  receipt: string;
  topicKey: Uint8Array;
  topic: string;
  side?: string;
  member: string;
  version: number;
}): Promise<string> {
  if (!Number.isSafeInteger(input.version) || input.version < 1) {
    throw new Error("Ungültige Receipt-Version.");
  }
  const key = await deriveMailReceiptKey(input.topicKey);
  const plaintext = padSpaces(new TextEncoder().encode(input.receipt), undefined, SMALL_PADDING_LENGTHS);
  const sealed = await sealAesGcm({
    plaintext,
    key,
    associatedData: new TextEncoder().encode(mailReceiptAssociatedData(input)),
  });
  return encodeBase64(sealed);
}

export async function openMailReceipt(input: {
  sealed: string;
  topicKey: Uint8Array;
  topic: string;
  side?: string;
  member: string;
  version: number;
}): Promise<string> {
  if (!Number.isSafeInteger(input.version) || input.version < 1) {
    throw new Error("Ungültige Receipt-Version.");
  }
  const key = await deriveMailReceiptKey(input.topicKey);
  const plaintext = await openAesGcm({
    sealed: decodeBase64(input.sealed),
    key,
    associatedData: new TextEncoder().encode(mailReceiptAssociatedData(input)),
  });
  return new TextDecoder().decode(trimSpaces(plaintext));
}

export function mailReceiptAssociatedData(input: {
  topic: string;
  side?: string;
  member: string;
  version: number;
}): string {
  return `${bareJid(input.topic)}|${input.side ?? ""}|${bareJid(input.member)}|${input.version}`;
}

function encodeTlsVector(value: Uint8Array): Uint8Array {
  if (value.length > 255) throw new Error("TLS-Vector zu lang für 1-Byte-Längenpräfix.");
  return concatBytes(new Uint8Array([value.length]), value);
}

function encodeUint64(value: number): Uint8Array {
  const bytes = new Uint8Array(8);
  let remaining = value;
  for (let i = 7; i >= 0; i -= 1) {
    bytes[i] = remaining & 0xff;
    remaining = Math.floor(remaining / 256);
  }
  return bytes;
}

function readUint64(bytes: Uint8Array, offset: number): number {
  let value = 0;
  for (let i = 0; i < 8; i += 1) {
    value = value * 256 + bytes[offset + i];
  }
  return value;
}

export { base64url, fromBase64url, equalBytes, sha256, concatBytes, encodeBase64, decodeBase64 };
