import xml, { Element } from "@xmpp/xml";
import { bareJid } from "../messages.js";
import { native } from "../tauri.js";
import { decodeBase64, encodeBase64, sha256 } from "./binary.js";
import { parseXmlElement } from "./envelope.js";
import {
  decodeRecoveryCode,
  deriveRecoveryBits,
  formatRecoveryCode,
  generateRecoveryCode,
  normalizeRecoveryCode,
} from "./recovery.js";
import { hkdfSha256, openAesGcm, sealAesGcm } from "./mail-crypto.js";
import { padFile, padSpaces, paddedFileLength, trimFile, trimSpaces } from "./padding.js";

export const BACKUP_NAMESPACE = "urn:xmpp:backup:0";
export const BACKUP_LIBRARY = "pkg:cargo/age@0.13.0";
const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export const normalizeBackupCode = normalizeRecoveryCode;
export const formatBackupCode = formatRecoveryCode;
export const generateBackupCode = generateRecoveryCode;
export const decodeBackupCode = decodeRecoveryCode;

export interface BackupPart {
  protocol: string;
  keep?: number;
  keepFiles?: number;
}

export interface BackupState {
  id?: string;
  code?: string;
  version?: number;
  pieceSize?: number;
  used?: number;
  quota?: number;
  maxFile?: number;
  parts: BackupPart[];
  earlier?: string;
}

export interface BackupFileRef {
  id: string;
  protocol?: string;
  day?: string;
  size?: number;
  code?: string;
  library?: string;
}

export interface BackupList {
  protocol?: string;
  version: number;
  complete: boolean;
  more: boolean;
  pieces: BackupFileRef[];
  files: BackupFileRef[];
  removed: string[];
}

export async function backupCodeId(value: string): Promise<string> {
  const derived = await deriveRecoveryBits(value, "XMPP Backup Code ID v1", 128);
  return toHex(derived);
}

export async function deriveBackupEarlierCodesKey(value: string): Promise<Uint8Array> {
  return deriveRecoveryBits(value, "XMPP Backup Earlier Codes v1", 256);
}

export function encodeBackupCode(bytes: Uint8Array): string {
  if (bytes.length !== 20) throw new Error("Ein Backup-Code muss 20 Bytes haben.");
  let bits = 0;
  let bitCount = 0;
  let output = "";
  for (const byte of bytes) {
    bits = (bits << 8) | byte;
    bitCount += 8;
    while (bitCount >= 5) {
      output += ALPHABET[(bits >>> (bitCount - 5)) & 31];
      bitCount -= 5;
    }
  }
  return output;
}

export function buildBackupStateRequest(): Element {
  return xml("backup", { xmlns: BACKUP_NAMESPACE });
}

export function parseBackupState(stanza: Element): BackupState {
  const backup = child(stanza, "backup");
  if (!backup) return { parts: [] };
  const id = optionalHex(backup.attrs.id, "Backup-ID");
  const code = optionalHex(backup.attrs.code, "Backup-Code-ID");
  const pieceSize = optionalNumber(backup.attrs["piece-size"], "Piece-Größe");
  if (pieceSize !== undefined && (pieceSize < 65536 || pieceSize > 4194304)) {
    throw new Error("Ungültige Piece-Größe.");
  }
  return {
    id,
    code,
    version: optionalNumber(backup.attrs.version, "Backup-Version"),
    pieceSize,
    used: optionalNumber(backup.attrs.used, "Belegter Speicher"),
    quota: optionalNumber(backup.attrs.quota, "Speicherquote"),
    maxFile: optionalNumber(backup.attrs["max-file"], "Maximale Dateigröße"),
    parts: backup.getChildren("part", BACKUP_NAMESPACE).map(parsePart),
    earlier: backup.getChildText("earlier", BACKUP_NAMESPACE) || undefined,
  };
}

export function buildCreateBackup(code: string, parts: BackupPart[]): Element {
  assertHex(code, "Backup-Code-ID");
  if (parts.length === 0) throw new Error("Ein Backup benötigt mindestens einen Teil.");
  return xml("create-backup", { xmlns: BACKUP_NAMESPACE, code }, ...parts.map(buildPart));
}

export function buildDeleteBackup(id: string): Element {
  assertHex(id, "Backup-ID");
  return xml("delete-backup", { xmlns: BACKUP_NAMESPACE, id });
}

export function buildBackupPart(part: BackupPart): Element {
  return buildPart(part);
}

export function buildRemoveBackupPart(protocol: string): Element {
  assertProtocol(protocol);
  return xml("remove-part", { xmlns: BACKUP_NAMESPACE, protocol });
}

export function buildBackupListRequest(protocol?: string, since?: number): Element {
  if (protocol !== undefined) assertProtocol(protocol);
  if (since !== undefined) assertNumber(since, "Backup-Version");
  return xml("list", {
    xmlns: BACKUP_NAMESPACE,
    ...(protocol ? { protocol } : {}),
    ...(since !== undefined ? { since: String(since) } : {}),
  });
}

export function parseBackupList(stanza: Element): BackupList {
  const list = child(stanza, "list");
  if (!list) throw new Error("Backup-Antwort ohne Liste.");
  return {
    protocol: list.attrs.protocol,
    version: requiredNumber(list.attrs.version, "Backup-Version"),
    complete: list.attrs.complete === "true",
    more: list.attrs.more === "true",
    pieces: list.getChildren("piece", BACKUP_NAMESPACE).map(parseFileRef),
    files: list.getChildren("file", BACKUP_NAMESPACE).map(parseFileRef),
    removed: list.getChildren("removed", BACKUP_NAMESPACE).map((removed) => {
      assertHex(removed.attrs.id ?? "", "Entfernte Datei-ID");
      return removed.attrs.id;
    }),
  };
}

export function buildBackupUpload(id: string, size: number, url?: string): Element {
  assertHex(id, "Upload-ID");
  assertNumber(size, "Upload-Größe");
  if (url !== undefined) assertHttps(url);
  return xml("upload", {
    xmlns: BACKUP_NAMESPACE,
    id,
    size: String(size),
    ...(url ? { url } : {}),
  });
}

export function buildBackupDownload(id: string): Element {
  assertHex(id, "Download-ID");
  return xml("download", { xmlns: BACKUP_NAMESPACE, id });
}

export function parseBackupTransfer(stanza: Element, name: "upload" | "download"): {
  id: string;
  size: number;
  url: string;
} {
  const transfer = child(stanza, name);
  if (!transfer) throw new Error(`Backup-Antwort ohne ${name}.`);
  const id = transfer.attrs.id ?? "";
  const url = transfer.attrs.url ?? "";
  assertHex(id, "Transfer-ID");
  assertHttps(url);
  return { id, size: requiredNumber(transfer.attrs.size, "Transfer-Größe"), url };
}

export function buildBackupCommit(input: {
  base: number;
  pieces?: BackupFileRef[];
  files?: BackupFileRef[];
  removed?: string[];
}): Element {
  assertNumber(input.base, "Backup-Basisversion");
  return xml("commit", { xmlns: BACKUP_NAMESPACE, base: String(input.base) },
    ...(input.pieces ?? []).map((piece) => buildFileRef("piece", piece)),
    ...(input.files ?? []).map((file) => buildFileRef("file", file)),
    ...(input.removed ?? []).map((id) => {
      assertHex(id, "Entfernte Datei-ID");
      return xml("removed", { id });
    }),
  );
}

export function parseBackupCommit(stanza: Element): { version: number } {
  const commit = child(stanza, "commit");
  if (!commit) throw new Error("Backup-Antwort ohne Commit.");
  return { version: requiredNumber(commit.attrs.version, "Backup-Version") };
}

export function buildReplaceBackupCode(input: {
  backup: string;
  previous: string;
  code: string;
  earlier?: string;
}): Element {
  assertHex(input.backup, "Backup-ID");
  assertHex(input.previous, "Bisherige Code-ID");
  assertHex(input.code, "Neue Code-ID");
  if (input.earlier !== undefined) decodeBase64(input.earlier);
  return xml("replace-code", {
    xmlns: BACKUP_NAMESPACE,
    backup: input.backup,
    previous: input.previous,
    code: input.code,
  }, ...(input.earlier !== undefined ? [xml("earlier", {}, input.earlier)] : []));
}

export function buildBackupContent(input: {
  account: string;
  id: string;
  protocol: string;
  children: Element[];
}): Element {
  const account = bareJid(input.account);
  if (!account) throw new Error("Backup-Content ohne Account.");
  assertHex(input.id, "Piece-ID");
  assertProtocol(input.protocol);
  return xml("content", {
    xmlns: BACKUP_NAMESPACE,
    account,
    id: input.id,
    protocol: input.protocol,
  }, ...input.children);
}

export function parseBackupContent(
  element: Element,
  expected: { account: string; id: string; protocol: string },
): Element {
  if (element.getName() !== "content" || element.getNS() !== BACKUP_NAMESPACE ||
      element.attrs.account !== bareJid(expected.account) ||
      element.attrs.id !== expected.id || element.attrs.protocol !== expected.protocol) {
    throw new Error("Backup-Content passt nicht zu Account, Piece oder Protokoll.");
  }
  return element;
}

export function buildBackupEntry(input: {
  key: string;
  time: string;
  version?: number;
  content: Element;
  copies?: Element[];
}): Element {
  if (new TextEncoder().encode(input.key).length > 4096 || !input.key) {
    throw new Error("Ungültiger Backup-Entry-Key.");
  }
  if (Number.isNaN(Date.parse(input.time))) throw new Error("Ungültige Entry-Zeit.");
  if (input.version !== undefined) assertNumber(input.version, "Entry-Version");
  return xml("entry", {
    xmlns: BACKUP_NAMESPACE,
    key: input.key,
    time: input.time,
    ...(input.version !== undefined ? { version: String(input.version) } : {}),
  }, input.content, ...(input.copies ?? []));
}

export function buildBackupGone(key: string, version?: number): Element {
  if (!key || new TextEncoder().encode(key).length > 4096) throw new Error("Ungültiger Gone-Key.");
  if (version !== undefined) assertNumber(version, "Gone-Version");
  return xml("gone", {
    xmlns: BACKUP_NAMESPACE,
    key,
    ...(version !== undefined ? { version: String(version) } : {}),
  });
}

export function buildBackupCopy(input: {
  id: string;
  size: number;
  sha256: string;
  passphrase: string;
}): Element {
  assertHex(input.id, "File-Copy-ID");
  assertNumber(input.size, "File-Copy-Größe");
  if (decodeBase64(input.sha256).length !== 32) throw new Error("Ungültiger File-Hash.");
  normalizeBackupCode(input.passphrase);
  return xml("copy", {
    xmlns: BACKUP_NAMESPACE,
    id: input.id,
    size: String(input.size),
    "sha-256": input.sha256,
    passphrase: normalizeBackupCode(input.passphrase),
  });
}

export function buildBackupSecret(id: string, encryptedCode: string): Element {
  assertHex(id, "Backup-Code-ID");
  decodeBase64(encryptedCode);
  return xml("secret", { xmlns: BACKUP_NAMESPACE, id }, encryptedCode);
}

export function buildBackupWanted(id: string): Element {
  assertHex(id, "Backup-Code-ID");
  return xml("wanted", { xmlns: BACKUP_NAMESPACE, id });
}

export function buildBackupSaved(id: string): Element {
  assertHex(id, "Backup-Code-ID");
  return xml("saved", { xmlns: BACKUP_NAMESPACE, id });
}

export async function sealEarlierBackupCodes(input: {
  codes: string[];
  newCode: string;
  account: string;
}): Promise<string> {
  const normalized = input.codes.map(normalizeBackupCode);
  const plaintext = new Uint8Array(normalized.length * 20);
  normalized.forEach((code, index) => plaintext.set(decodeBackupCode(code), index * 20));
  const key = await deriveBackupEarlierCodesKey(input.newCode);
  const sealed = await sealAesGcm({
    plaintext,
    key,
    associatedData: new TextEncoder().encode(bareJid(input.account)),
  });
  return encodeBase64(sealed);
}

export async function openEarlierBackupCodes(input: {
  sealed: string;
  newCode: string;
  account: string;
}): Promise<string[]> {
  const key = await deriveBackupEarlierCodesKey(input.newCode);
  const plaintext = await openAesGcm({
    sealed: decodeBase64(input.sealed),
    key,
    associatedData: new TextEncoder().encode(bareJid(input.account)),
  });
  if (plaintext.length === 0 || plaintext.length % 20 !== 0) {
    throw new Error("Ungültige Liste früherer Backup-Codes.");
  }
  const codes: string[] = [];
  for (let offset = 0; offset < plaintext.length; offset += 20) {
    codes.push(encodeBackupCode(plaintext.slice(offset, offset + 20)));
  }
  return codes;
}

export async function sealBackupPiece(plaintext: Uint8Array, code: string): Promise<string> {
  const padded = padSpaces(plaintext, paddedFileLength(plaintext.length));
  return native.backupEncrypt(encodeBase64(padded), normalizeBackupCode(code));
}

export async function openBackupPiece(input: {
  encrypted: string;
  code: string;
  account: string;
  id: string;
  protocol: string;
}): Promise<Element> {
  const padded = decodeBase64(await native.backupDecrypt(
    input.encrypted,
    normalizeBackupCode(input.code),
  ));
  const element = parseXmlElement(new TextDecoder().decode(trimSpaces(padded)));
  return parseBackupContent(element, input);
}

export async function sealBackupFile(input: {
  file: Uint8Array;
  passphrase?: string;
}): Promise<{ encrypted: string; passphrase: string; sha256: string }> {
  const passphrase = input.passphrase ?? generateBackupCode();
  const padded = padFile(input.file);
  const encrypted = await native.backupEncrypt(encodeBase64(padded), normalizeBackupCode(passphrase));
  return {
    encrypted,
    passphrase: normalizeBackupCode(passphrase),
    sha256: encodeBase64(await sha256(input.file)),
  };
}

export async function openBackupFile(input: {
  encrypted: string;
  passphrase: string;
  length: number;
  sha256: string;
}): Promise<Uint8Array> {
  const padded = decodeBase64(await native.backupDecrypt(
    input.encrypted,
    normalizeBackupCode(input.passphrase),
  ));
  const file = trimFile(padded, input.length);
  const digest = encodeBase64(await sha256(file));
  if (digest !== input.sha256) throw new Error("Backup-Datei hat einen falschen SHA-256-Hash.");
  return file;
}

function buildPart(part: BackupPart): Element {
  assertProtocol(part.protocol);
  if (part.keep !== undefined) assertNumber(part.keep, "Backup-Aufbewahrung");
  if (part.keepFiles !== undefined) assertNumber(part.keepFiles, "Backup-Datei-Aufbewahrung");
  return xml("part", {
    xmlns: BACKUP_NAMESPACE,
    protocol: part.protocol,
    ...(part.keep !== undefined ? { keep: String(part.keep) } : {}),
    ...(part.keepFiles !== undefined ? { "keep-files": String(part.keepFiles) } : {}),
  });
}

function parsePart(element: Element): BackupPart {
  const protocol = element.attrs.protocol ?? "";
  assertProtocol(protocol);
  return {
    protocol,
    keep: optionalNumber(element.attrs.keep, "Backup-Aufbewahrung"),
    keepFiles: optionalNumber(element.attrs["keep-files"], "Backup-Datei-Aufbewahrung"),
  };
}

function parseFileRef(element: Element): BackupFileRef {
  const id = element.attrs.id ?? "";
  assertHex(id, "Backup-Datei-ID");
  const size = optionalNumber(element.attrs.size, "Backup-Dateigröße");
  return {
    id,
    protocol: element.attrs.protocol,
    day: element.attrs.day,
    size,
    code: optionalHex(element.attrs.code, "Piece-Code-ID"),
    library: element.attrs.library,
  };
}

function buildFileRef(name: "piece" | "file", ref: BackupFileRef): Element {
  assertHex(ref.id, "Backup-Datei-ID");
  if (ref.protocol !== undefined) assertProtocol(ref.protocol);
  if (ref.size !== undefined) assertNumber(ref.size, "Backup-Dateigröße");
  if (ref.code !== undefined) assertHex(ref.code, "Piece-Code-ID");
  return xml(name, {
    xmlns: BACKUP_NAMESPACE,
    id: ref.id,
    ...(ref.protocol ? { protocol: ref.protocol } : {}),
    ...(ref.day ? { day: ref.day } : {}),
    ...(ref.size !== undefined ? { size: String(ref.size) } : {}),
    ...(ref.code ? { code: ref.code } : {}),
    ...(ref.library ? { library: ref.library } : {}),
  });
}

function child(stanza: Element, name: string): Element | null {
  return stanza.getChild(name, BACKUP_NAMESPACE) ??
    (stanza.getName() === name && stanza.getNS() === BACKUP_NAMESPACE ? stanza : null);
}

function assertProtocol(value: string): void {
  if (!value || value.length > 4096) throw new Error("Ungültiges Backup-Protokoll.");
}

function assertHex(value: string, label: string): void {
  if (!/^[0-9a-f]{32}$/.test(value)) throw new Error(`Ungültige ${label}.`);
}

function optionalHex(value: string | undefined, label: string): string | undefined {
  if (value === undefined) return undefined;
  assertHex(value, label);
  return value;
}

function assertNumber(value: number, label: string): void {
  if (!Number.isSafeInteger(value) || value < 0) throw new Error(`Ungültige ${label}.`);
}

function optionalNumber(value: string | undefined, label: string): number | undefined {
  if (value === undefined) return undefined;
  const parsed = Number(value);
  assertNumber(parsed, label);
  return parsed;
}

function requiredNumber(value: string | undefined, label: string): number {
  const parsed = Number(value);
  assertNumber(parsed, label);
  return parsed;
}

function assertHttps(value: string): void {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error("Ungültige Backup-URL.");
  }
  if (url.protocol !== "https:" || !url.hostname) throw new Error("Backup-URLs müssen HTTPS verwenden.");
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}
