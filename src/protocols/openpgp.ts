import * as openpgp from "openpgp";
import { bareJid } from "../messages.js";
import {
  concatBytes,
  decodeBase64,
  encodeBase64,
  equalBytes,
  sha256,
} from "./binary.js";

const CONFIG: openpgp.PartialConfig = {
  v6Keys: true,
  preferredSymmetricAlgorithm: openpgp.enums.symmetric.aes256,
  preferredAEADAlgorithm: openpgp.enums.aead.ocb,
  preferredHashAlgorithm: openpgp.enums.hash.sha256,
  preferredCompressionAlgorithm: openpgp.enums.compression.uncompressed,
  aeadProtect: true,
  allowUnauthenticatedMessages: false,
  enableParsingV5Entities: false,
};

const FULL_CONFIG: openpgp.Config = { ...openpgp.config, ...CONFIG };

const PaddingPacket = (openpgp as unknown as {
  PaddingPacket: new () => {
    createPadding(length: number): Promise<void>;
  };
}).PaddingPacket;

type Packet = openpgp.AnyPacket & {
  version?: number;
  cipherAlgorithm?: number;
  aeadAlgorithm?: number;
  hashAlgorithm?: number | null;
  publicKeyAlgorithm?: number | null;
  format?: number;
};

type ByteStream = Uint8Array | {
  getReader(): {
    read(): Promise<{ done: boolean; value?: Uint8Array }>;
  };
};

interface VerificationResult {
  keyID: openpgp.KeyID;
  verified: Promise<true>;
  signature: Promise<openpgp.Signature>;
}

export interface MailIdentity {
  account: string;
  privateKey: openpgp.PrivateKey;
  publicKey: openpgp.PublicKey;
  privateKeyArmored: string;
  certificate: string;
  fingerprint: string;
}

export interface SealedLetter {
  data: string;
  dataBytes: Uint8Array;
  keyPackets: Map<string, string>;
  keyHash: string;
  sessionKey: string;
  size: number;
  sha256: string;
  paddedPlaintextSize: number;
}

export interface OpenedLetter {
  xml: string;
  sessionKey: Uint8Array;
}

export async function generateMailIdentity(account: string, date = new Date()): Promise<MailIdentity> {
  const normalized = bareJid(account);
  const pair = await openpgp.generateKey({
    userIDs: [{ name: `xmpp:${normalized}` }],
    type: "curve25519",
    keyExpirationTime: 0,
    date,
    format: "object",
    config: CONFIG,
  });
  return identityFromPrivateKey(pair.privateKey);
}

export async function importMailIdentity(
  privateKeyArmored: string,
  account: string,
): Promise<MailIdentity> {
  const privateKey = await openpgp.readPrivateKey({
    armoredKey: privateKeyArmored,
    config: CONFIG,
  });
  if (!privateKey.isDecrypted()) throw new Error("Der private Mail-Key ist noch passwortgeschützt.");
  return identityFromPrivateKey(privateKey, bareJid(account));
}

export async function importMailCertificate(
  certificate: string,
  expectedJid: string,
): Promise<openpgp.PublicKey> {
  const key = await openpgp.readKey({
    binaryKey: decodeBase64(certificate),
    config: CONFIG,
  });
  await validateMailKey(key, expectedJid);
  return key;
}

export function mailCertificate(key: openpgp.PublicKey): string {
  return encodeBase64(key.toPublic().write());
}

export async function signMailXml(
  xml: string,
  identity: MailIdentity,
  date = new Date(),
): Promise<string> {
  const message = await openpgp.createMessage({
    binary: new TextEncoder().encode(xml),
    date,
    format: "binary",
  });
  const signed = await openpgp.sign({
    message,
    signingKeys: identity.privateKey,
    format: "object",
    date,
    config: CONFIG,
  });
  assertSignedPackets(signed.packets, false);
  return encodeBase64(await collectBytes(signed.write() as ByteStream));
}

export async function verifyMailSignature(
  signed: string,
  certificate: openpgp.PublicKey,
  expectedRoot: string,
): Promise<string> {
  const message = await openpgp.readMessage({
    binaryMessage: decodeBase64(signed),
    config: CONFIG,
  });
  assertSignedPacketPrefix(message.packets);
  const result = await openpgp.verify({
    message,
    verificationKeys: certificate,
    format: "binary",
    expectSigned: true,
    config: CONFIG,
  });
  await verifySingleSignature(result.signatures, certificate);
  const xml = new TextDecoder().decode(await collectBytes(result.data as ByteStream));
  const root = rootElementName(xml);
  if (root !== expectedRoot) throw new Error(`Erwarteter OpenPGP-Inhalt <${expectedRoot}/>.`);
  return xml;
}

export async function sealMailLetter(input: {
  letterXml: string;
  identity: MailIdentity;
  recipients: Map<string, openpgp.PublicKey>;
  date?: Date;
}): Promise<SealedLetter> {
  if (input.recipients.size === 0 || !input.recipients.has(input.identity.account)) {
    throw new Error("Der Autor benötigt ebenfalls ein Key Packet.");
  }
  const date = input.date ?? new Date();
  const message = await openpgp.createMessage({
    binary: new TextEncoder().encode(input.letterXml),
    date,
    format: "binary",
  });
  const signed = await openpgp.sign({
    message,
    signingKeys: input.identity.privateKey,
    format: "object",
    date,
    config: CONFIG,
  });
  assertSignedPackets(signed.packets, false);
  const paddedPlaintextSize = await addPadding(signed);
  assertSignedPackets(signed.packets, true);
  const encryptionKeys = Array.from(input.recipients.values());
  const sessionKey = await openpgp.generateSessionKey({
    encryptionKeys,
    date,
    config: CONFIG,
  });
  assertSessionKey(sessionKey);
  const dataBytes = await openpgp.encrypt({
    message: signed,
    sessionKey,
    format: "binary",
    date,
    config: CONFIG,
  });
  await assertDataPacket(dataBytes);
  const keyPackets = new Map<string, string>();
  for (const [jid, certificate] of input.recipients) {
    const packet = await openpgp.encryptSessionKey({
      ...sessionKey,
      encryptionKeys: certificate,
      format: "binary",
      date,
      config: CONFIG,
    });
    await assertKeyPacket(packet);
    keyPackets.set(jid, encodeBase64(packet));
  }
  const digest = await sha256(dataBytes);
  return {
    data: encodeBase64(dataBytes),
    dataBytes,
    keyPackets,
    keyHash: encodeBase64(await sha256(sessionKey.data)),
    sessionKey: encodeBase64(sessionKey.data),
    size: dataBytes.length,
    sha256: encodeBase64(digest),
    paddedPlaintextSize,
  };
}

export async function openMailLetter(input: {
  keyPackets: string[];
  data: string;
  keyHash: string;
  size: number;
  sha256: string;
  identity: MailIdentity;
  authorCertificate: openpgp.PublicKey;
}): Promise<OpenedLetter> {
  const dataBytes = decodeBase64(input.data);
  if (dataBytes.length !== input.size || !equalBytes(await sha256(dataBytes), decodeBase64(input.sha256))) {
    throw new Error("Data Packet passt nicht zu Größe oder SHA-256 im Record.");
  }
  await assertDataPacket(dataBytes);
  const expectedKeyHash = decodeBase64(input.keyHash);
  if (expectedKeyHash.length !== 32) throw new Error("Der key-hash muss 32 Bytes haben.");
  let lastError: unknown = null;
  for (const encodedKeyPacket of input.keyPackets) {
    try {
      const keyBytes = decodeBase64(encodedKeyPacket);
      await assertKeyPacket(keyBytes);
      const combined = concatBytes(keyBytes, dataBytes);
      const message = await openpgp.readMessage({ binaryMessage: combined, config: CONFIG });
      const sessionKeys = await openpgp.decryptSessionKeys({
        message,
        decryptionKeys: input.identity.privateKey,
        config: CONFIG,
      });
      const session = sessionKeys.find((candidate) => candidate.data.length === 32);
      if (!session || !equalBytes(await sha256(session.data), expectedKeyHash)) {
        throw new Error("Session Key passt nicht zum key-hash.");
      }
      const unpacked = await (await openpgp.readMessage({ binaryMessage: combined, config: CONFIG })).decrypt(
        [input.identity.privateKey],
        undefined,
        undefined,
        undefined,
        FULL_CONFIG,
      );
      assertSignedPacketPrefix(unpacked.packets);
      const decrypted = await openpgp.decrypt({
        message: await openpgp.readMessage({ binaryMessage: combined, config: CONFIG }),
        decryptionKeys: input.identity.privateKey,
        verificationKeys: input.authorCertificate,
        format: "binary",
        expectSigned: true,
        config: CONFIG,
      });
      await verifySingleSignature(decrypted.signatures, input.authorCertificate);
      const xml = new TextDecoder().decode(await collectBytes(decrypted.data as ByteStream));
      if (rootElementName(xml) !== "letter") throw new Error("Entschlüsselter Inhalt ist kein <letter/>.");
      return { xml, sessionKey: session.data };
    } catch (error) {
      lastError = error;
    }
  }
  throw new Error(`Mail Letter konnte nicht geöffnet werden: ${errorMessage(lastError)}`);
}

export async function resealSessionKey(input: {
  sessionKey: string;
  certificate: openpgp.PublicKey;
  date?: Date;
}): Promise<string> {
  const keyBytes = decodeBase64(input.sessionKey);
  if (keyBytes.length !== 32) throw new Error("Mail Session Key muss 32 Bytes haben.");
  const packet = await openpgp.encryptSessionKey({
    data: keyBytes,
    algorithm: "aes256",
    aeadAlgorithm: "ocb",
    encryptionKeys: input.certificate,
    format: "binary",
    date: input.date ?? new Date(),
    config: CONFIG,
  });
  await assertKeyPacket(packet);
  return encodeBase64(packet);
}

export async function verifyDetachedMailSignature(input: {
  recordBytes: Uint8Array;
  signature: string;
  certificate: openpgp.PublicKey;
}): Promise<void> {
  const signature = await openpgp.readSignature({
    binarySignature: decodeBase64(input.signature),
    config: CONFIG,
  });
  if (signature.packets.length !== 1) throw new Error("Record benötigt genau eine Signatur.");
  assertSignaturePacket(signature.packets[0] as Packet);
  const message = await openpgp.createMessage({
    binary: Uint8Array.from(input.recordBytes),
    format: "binary",
  });
  const result = await openpgp.verify({
    message,
    verificationKeys: input.certificate,
    signature,
    format: "binary",
    expectSigned: true,
    config: CONFIG,
  });
  await verifySingleSignature(result.signatures, input.certificate);
}

export async function encryptMailBackup(
  identity: MailIdentity,
  recoveryCode: string,
): Promise<string> {
  const message = await openpgp.createMessage({
    binary: Uint8Array.from(identity.privateKey.write()),
    format: "binary",
  });
  const encrypted = await openpgp.encrypt({
    message,
    passwords: [recoveryCode],
    format: "binary",
    config: CONFIG,
  });
  const parsed = await openpgp.readMessage({ binaryMessage: encrypted, config: CONFIG });
  assertBackupPackets(parsed.packets);
  return encodeBase64(encrypted);
}

export async function decryptMailBackup(
  backup: string,
  recoveryCode: string,
  account: string,
): Promise<MailIdentity> {
  const encrypted = decodeBase64(backup);
  const parsed = await openpgp.readMessage({ binaryMessage: encrypted, config: CONFIG });
  assertBackupPackets(parsed.packets);
  const unpacked = await (await openpgp.readMessage({ binaryMessage: encrypted, config: CONFIG })).decrypt(
    undefined,
    [recoveryCode],
    undefined,
    undefined,
    FULL_CONFIG,
  );
  if (unpacked.packets.length !== 1 || packetTag(unpacked.packets[0]) !== openpgp.enums.packet.literalData ||
      (unpacked.packets[0] as Packet).format !== openpgp.enums.literal.binary) {
    throw new Error("Mail-Backup enthält kein einzelnes binäres Literal-Data-Packet oder verwendet Kompression.");
  }
  const decrypted = await openpgp.decrypt({
    message: parsed,
    passwords: [recoveryCode],
    format: "binary",
    config: CONFIG,
  });
  const binaryKey = await collectBytes(decrypted.data as ByteStream);
  const privateKey = await openpgp.readPrivateKey({ binaryKey, config: CONFIG });
  if (!privateKey.isDecrypted()) throw new Error("Der wiederhergestellte Mail-Key ist verschlüsselt.");
  return identityFromPrivateKey(privateKey, bareJid(account));
}

async function identityFromPrivateKey(
  privateKey: openpgp.PrivateKey,
  expectedAccount?: string,
): Promise<MailIdentity> {
  const userId = privateKey.getUserIDs()[0] ?? "";
  const account = expectedAccount ?? (userId.startsWith("xmpp:") ? userId.slice(5) : "");
  await validateMailKey(privateKey, account);
  const publicKey = privateKey.toPublic();
  return {
    account,
    privateKey,
    publicKey,
    privateKeyArmored: privateKey.armor(),
    certificate: mailCertificate(publicKey),
    fingerprint: publicKey.getFingerprint(),
  };
}

async function validateMailKey(key: openpgp.PublicKey, expectedJid: string): Promise<void> {
  const expected = bareJid(expectedJid);
  if (!expected) throw new Error("Mail-Zertifikat ohne erwartete JID oder Domain.");
  if (key.keyPacket.version !== 6 || key.keyPacket.algorithm !== openpgp.enums.publicKey.ed25519) {
    throw new Error("Mail-Key benötigt Version 6 und Ed25519.");
  }
  if (key.subkeys.length !== 1 || key.subkeys[0].keyPacket.version !== 6 ||
      key.subkeys[0].keyPacket.algorithm !== openpgp.enums.publicKey.x25519) {
    throw new Error("Mail-Key benötigt genau einen X25519-Subkey in Version 6.");
  }
  if (key.users.length !== 1 || !key.users[0].userID || key.users[0].userAttribute ||
      key.getUserIDs().length !== 1 || key.getUserIDs()[0] !== `xmpp:${expected}`) {
    throw new Error("Mail-Zertifikat hat eine ungültige User ID.");
  }
  if (await key.getExpirationTime() !== Infinity || await key.subkeys[0].getExpirationTime() !== Infinity) {
    throw new Error("Mail-Keys dürfen nicht ablaufen.");
  }
  await key.verifyPrimaryKey();
  await key.users[0].verify();
  await key.subkeys[0].verify();
}

function packetTag(packet: openpgp.AnyPacket): number {
  return (packet.constructor as unknown as { tag: number }).tag;
}

function assertSessionKey(key: openpgp.SessionKey): void {
  if (key.algorithm !== "aes256" || key.aeadAlgorithm !== "ocb" || key.data.length !== 32) {
    throw new Error("Mail Session Key muss AES-256 mit OCB und 32 Bytes verwenden.");
  }
}

async function assertDataPacket(bytes: Uint8Array): Promise<void> {
  const message = await openpgp.readMessage({ binaryMessage: bytes, config: CONFIG });
  if (message.packets.length !== 1) throw new Error("Data Packet enthält zusätzliche Packets.");
  const packet = message.packets[0] as Packet;
  if (packetTag(packet) !== openpgp.enums.packet.symEncryptedIntegrityProtectedData ||
      packet.version !== 2 || packet.cipherAlgorithm !== openpgp.enums.symmetric.aes256 ||
      packet.aeadAlgorithm !== openpgp.enums.aead.ocb) {
    throw new Error("Mail Data Packet muss SEIPD v2 mit AES-256 und OCB sein.");
  }
}

async function assertKeyPacket(bytes: Uint8Array): Promise<void> {
  const message = await openpgp.readMessage({ binaryMessage: bytes, config: CONFIG });
  if (message.packets.length !== 1) throw new Error("Key Packet enthält zusätzliche Packets.");
  const packet = message.packets[0] as Packet;
  if (packetTag(packet) !== openpgp.enums.packet.publicKeyEncryptedSessionKey || packet.version !== 6) {
    throw new Error("Mail Key Packet muss PKESK Version 6 sein.");
  }
}

function assertSignedPacketPrefix(packets: openpgp.PacketList<openpgp.AnyPacket>): void {
  const tags = Array.from(packets, (packet) => packetTag(packet));
  const prefix = [openpgp.enums.packet.onePassSignature, openpgp.enums.packet.literalData];
  if (tags.length < 2 || tags.length > 3 || prefix.some((tag, index) => tags[index] !== tag) ||
      (tags.length === 3 && tags[2] !== openpgp.enums.packet.signature)) {
    throw new Error("OpenPGP-Nachricht hat eine verbotene Packet-Folge oder Kompression.");
  }
  const onePass = packets[0] as Packet;
  const literal = packets[1] as Packet;
  if (onePass.version !== 6 || literal.format !== openpgp.enums.literal.binary) {
    throw new Error("OpenPGP-Signatur oder Literal Data entspricht nicht dem Mail-Profil.");
  }
  if (tags.length === 3) assertSignaturePacket(packets[2] as Packet);
}

function assertSignedPackets(packets: openpgp.PacketList<openpgp.AnyPacket>, padded: boolean): void {
  const tags = Array.from(packets, (packet) => packetTag(packet));
  const expected = padded
    ? [openpgp.enums.packet.onePassSignature, openpgp.enums.packet.literalData, openpgp.enums.packet.signature, openpgp.enums.packet.padding]
    : [openpgp.enums.packet.onePassSignature, openpgp.enums.packet.literalData, openpgp.enums.packet.signature];
  if (tags.length !== expected.length || tags.some((tag, index) => tag !== expected[index])) {
    throw new Error("OpenPGP-Nachricht hat eine verbotene Packet-Folge oder Kompression.");
  }
  const onePass = packets[0] as Packet;
  const literal = packets[1] as Packet;
  const signature = packets[2] as Packet;
  if (onePass.version !== 6 || literal.format !== openpgp.enums.literal.binary) {
    throw new Error("OpenPGP-Signatur oder Literal Data entspricht nicht dem Mail-Profil.");
  }
  assertSignaturePacket(signature);
}

function assertSignaturePacket(packet: Packet): void {
  if (packetTag(packet) !== openpgp.enums.packet.signature || packet.version !== 6 ||
      (packet.hashAlgorithm !== openpgp.enums.hash.sha256 && packet.hashAlgorithm !== openpgp.enums.hash.sha512) ||
      packet.publicKeyAlgorithm !== openpgp.enums.publicKey.ed25519) {
    throw new Error("Mail-Signatur muss Version 6, Ed25519 und SHA-256 oder SHA-512 verwenden.");
  }
}

function assertBackupPackets(packets: openpgp.PacketList<openpgp.AnyPacket>): void {
  if (packets.length < 2) throw new Error("Unvollständiges Mail-Backup.");
  const data = packets[packets.length - 1] as Packet;
  if (packetTag(data) !== openpgp.enums.packet.symEncryptedIntegrityProtectedData ||
      data.version !== 2 || data.cipherAlgorithm !== openpgp.enums.symmetric.aes256 ||
      data.aeadAlgorithm !== openpgp.enums.aead.ocb ||
      packets.some((packet) => packetTag(packet) === openpgp.enums.packet.compressedData)) {
    throw new Error("Mail-Backup entspricht nicht SEIPD v2/AES-256/OCB.");
  }
  for (const packet of packets.slice(0, -1)) {
    if (packetTag(packet) !== openpgp.enums.packet.symEncryptedSessionKey || (packet as Packet).version !== 6) {
      throw new Error("Mail-Backup benötigt SKESK Version 6.");
    }
  }
}

async function addPadding(message: openpgp.Message<any>): Promise<number> {
  const originalSize = (await collectBytes(message.packets.write() as ByteStream)).length;
  for (let length = 0; length <= 2048 + 8; length += 1) {
    const padding = new PaddingPacket();
    await padding.createPadding(length);
    const packets = new openpgp.PacketList();
    packets.push(padding as unknown as openpgp.AnyPacket);
    const encodedSize = (await collectBytes(packets.write() as ByteStream)).length;
    const total = originalSize + encodedSize;
    if (total % 2048 === 0) {
      message.packets.push(padding as unknown as openpgp.AnyPacket);
      return total;
    }
  }
  throw new Error("OpenPGP-Padding auf 2048 Bytes konnte nicht erzeugt werden.");
}

async function verifySingleSignature(
  signatures: VerificationResult[],
  certificate: openpgp.PublicKey,
): Promise<void> {
  if (signatures.length !== 1 || signatures[0].keyID.toHex() !== certificate.getKeyID().toHex()) {
    throw new Error("Mail-Inhalt muss genau einmal mit dem Autor-Key signiert sein.");
  }
  await signatures[0].verified;
  const signature = await signatures[0].signature;
  if (signature.packets.length !== 1) throw new Error("Ungültige Mail-Signatur.");
  assertSignaturePacket(signature.packets[0] as Packet);
}

async function collectBytes(value: ByteStream): Promise<Uint8Array> {
  if (value instanceof Uint8Array) return value;
  const reader = value.getReader();
  const chunks: Uint8Array[] = [];
  while (true) {
    const { done, value: chunk } = await reader.read();
    if (done) break;
    if (chunk) chunks.push(chunk);
  }
  return concatBytes(...chunks);
}

function rootElementName(xml: string): string | null {
  const match = xml.trim().match(/^<([A-Za-z_][\w.-]*)(?=[\s>/])/);
  return match?.[1] ?? null;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
