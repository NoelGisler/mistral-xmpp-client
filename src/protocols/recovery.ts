import xml, { Element } from "@xmpp/xml";

export const RECOVERY_NAMESPACE = "urn:xmpp:recovery-code:0";
const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export interface RecoveryList {
  id?: string;
  backups: { protocol: string; code?: string }[];
}

export function normalizeRecoveryCode(value: string): string {
  const normalized = value.toUpperCase().replace(/[\s-]/g, "").replace(/0/g, "O").replace(/8/g, "B");
  if (!/^[A-Z2-7]{32}$/.test(normalized)) {
    throw new Error("Der Recovery-Code muss aus 32 Base32-Zeichen bestehen.");
  }
  return normalized;
}

export function formatRecoveryCode(value: string): string {
  const normalized = normalizeRecoveryCode(value);
  return normalized.match(/.{4}/g)!.join(" ");
}

export function generateRecoveryCode(): string {
  if (!globalThis.crypto?.getRandomValues) throw new Error("Sichere Zufallsquelle fehlt.");
  const bytes = globalThis.crypto.getRandomValues(new Uint8Array(20));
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

export function decodeRecoveryCode(value: string): Uint8Array {
  const normalized = normalizeRecoveryCode(value);
  let bits = 0;
  let bitCount = 0;
  const output = new Uint8Array(20);
  let offset = 0;
  for (const character of normalized) {
    bits = (bits << 5) | ALPHABET.indexOf(character);
    bitCount += 5;
    if (bitCount >= 8) {
      output[offset] = (bits >>> (bitCount - 8)) & 0xff;
      offset += 1;
      bitCount -= 8;
    }
  }
  return output;
}

export async function recoveryCodeId(value: string): Promise<string> {
  const derived = await deriveRecoveryBits(value, "XMPP Recovery Code ID v1", 128);
  return Array.from(derived, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export async function deriveMlsRecoveryKey(value: string): Promise<Uint8Array> {
  return deriveRecoveryBits(value, "XMPP-MLS Recovery v1", 256);
}

export async function deriveMailRecoveryKey(value: string): Promise<Uint8Array> {
  return deriveRecoveryBits(value, "XMPP Mail Recovery v1", 256);
}

export async function deriveRecoveryBits(value: string, info: string, length: number): Promise<Uint8Array> {
  if (!globalThis.crypto?.subtle) throw new Error("Web Crypto ist nicht verfügbar.");
  const key = await globalThis.crypto.subtle.importKey(
    "raw",
    Uint8Array.from(decodeRecoveryCode(value)).buffer as ArrayBuffer,
    "HKDF",
    false,
    ["deriveBits"],
  );
  const bits = await globalThis.crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array(),
      info: new TextEncoder().encode(info),
    },
    key,
    length,
  );
  return new Uint8Array(bits);
}

export function buildRecoveryListRequest(): Element {
  return xml("code", { xmlns: RECOVERY_NAMESPACE });
}

export function buildRecoveryCodeRegistration(id: string, previous?: string): Element {
  assertCodeId(id);
  if (previous !== undefined) assertCodeId(previous);
  return xml("code", {
    xmlns: RECOVERY_NAMESPACE,
    id,
    ...(previous ? { previous } : {}),
  });
}

export function buildRecoveryBackupMark(id: string, protocols: string[]): Element {
  assertCodeId(id);
  return xml("code", { xmlns: RECOVERY_NAMESPACE, id },
    ...protocols.map((protocol) => xml("backup", { protocol })),
  );
}

export function parseRecoveryList(stanza: Element): RecoveryList {
  const code = stanza.getChild("code", RECOVERY_NAMESPACE) ??
    (stanza.getName() === "code" && stanza.getNS() === RECOVERY_NAMESPACE ? stanza : null);
  if (!code) return { backups: [] };
  if (code.attrs.id !== undefined) assertCodeId(code.attrs.id);
  return {
    id: code.attrs.id,
    backups: code.getChildren("backup", RECOVERY_NAMESPACE).map((backup) => {
      if (!backup.attrs.protocol) throw new Error("Recovery-Backup ohne Protokoll.");
      if (backup.attrs.code !== undefined) assertCodeId(backup.attrs.code);
      return { protocol: backup.attrs.protocol, code: backup.attrs.code };
    }),
  };
}

function assertCodeId(value: string): void {
  if (!/^[0-9a-f]{32}$/.test(value)) throw new Error("Ungültige Recovery-Code-ID.");
}
