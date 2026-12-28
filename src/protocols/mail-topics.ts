import xml, { Element } from "@xmpp/xml";
import { bareJid, normalizeSubject } from "../messages.js";
import { decodeBase64, encodeBase64, sha256 } from "./binary.js";
import { parseXmlElement } from "./envelope.js";
import { verifyDetachedMailSignature } from "./openpgp.js";
import type { PublicKey } from "openpgp";

export const MAIL_NAMESPACE = "urn:xmpp:mail-topics:0";
export const REACTIONS_NAMESPACE = "urn:xmpp:reactions:0";
const CHANGE_ELEMENTS = ["start", "add", "remove", "owner", "end", "reopen", "left"] as const;

export interface MailMember {
  jid: string;
  owner: boolean;
  since?: string;
}

export interface MailRecordData {
  size: number;
  sha256: string;
  keyHash: string;
}

export interface MailRecord {
  id: string;
  bytes: Uint8Array;
  element: Element;
  signature: string;
  topic: string;
  side?: string;
  part: string;
  number: number;
  received: string;
  author?: string;
  previous?: string;
  ended: boolean;
  data?: MailRecordData;
  members: MailMember[];
  change?: Element;
}

export interface MailEntry {
  topic: string;
  record: MailRecord;
  keyPackets: { from?: string; packet: string }[];
  data?: string;
  element: Element;
}

export interface MailLetter {
  element: Element;
  topic: string;
  side?: string;
  sent: string;
  subject?: string;
  recipients: string[];
  content?: string;
  change?: Element;
  changes: Element[];
  seen?: string;
  replyTo?: string;
  corrects?: string;
  importance: "quiet" | "normal" | "important";
  reactions?: { target: string; emoji: string };
}

export interface MailContent {
  element: Element;
  from: string;
  sent: string;
  text: string;
  reply: boolean;
  edited: boolean;
  outcome?: string;
  unknownElements: string[];
}

export interface MailTopicState {
  jid: string;
  subject: string;
  members: MailMember[];
  part: string;
  number: number;
  latestEntryId?: string;
  latestReceived?: string;
  ended: boolean;
  side?: string;
}

export function randomTopicJid(service: string): string {
  const domain = service.trim().toLowerCase();
  if (!domain || domain.includes("@") || domain.includes("/")) throw new Error("Ungültiger Mail-Service.");
  return `${randomCharacters(20, "abcdefghijklmnopqrstuvwxyz0123456789")}@${domain}`;
}

export function randomSideId(): string {
  return randomCharacters(16, "0123456789abcdef");
}

export function buildContent(input: {
  from: string;
  sent: string;
  text: string;
  reply?: boolean;
  edited?: boolean;
  outcome?: string;
}): Element {
  const from = bareJid(input.from);
  if (!from || !input.sent || Number.isNaN(Date.parse(input.sent)) || !input.text.trim()) {
    throw new Error("Unvollständiger Mail-Content.");
  }
  return xml("content", {
    xmlns: MAIL_NAMESPACE,
    from,
    sent: input.sent,
    ...(input.reply ? { reply: "true" } : {}),
    ...(input.edited ? { edited: "true" } : {}),
  },
    xml("text", {}, input.text),
    ...(input.outcome?.trim() ? [xml("outcome", {}, input.outcome.trim())] : []),
  );
}

export function parseContent(xmlText: string): MailContent {
  const element = parseXmlElement(xmlText);
  if (element.getName() !== "content" || element.getNS() !== MAIL_NAMESPACE) {
    throw new Error("Ungültiger Mail-Content.");
  }
  const from = bareJid(element.attrs.from ?? "");
  const sent = element.attrs.sent ?? "";
  const text = element.getChildText("text", MAIL_NAMESPACE) ?? "";
  if (!from || !sent || Number.isNaN(Date.parse(sent)) || !text.trim()) {
    throw new Error("Mail-Content ohne Absender, Zeit oder Text.");
  }
  const known = new Set(["text", "outcome"]);
  const unknownElements = element.getChildElements()
    .filter((child) => child.getNS() !== MAIL_NAMESPACE || !known.has(child.getName()))
    .map((child) => `${child.getNS()}:${child.getName()}`);
  return {
    element,
    from,
    sent,
    text,
    reply: element.attrs.reply === "true",
    edited: element.attrs.edited === "true",
    outcome: element.getChildText("outcome", MAIL_NAMESPACE) ?? undefined,
    unknownElements,
  };
}

export function buildLetter(input: {
  topic: string;
  sent: string;
  subject?: string;
  recipients: string[];
  content?: string;
  change?: Element | Element[];
  seen?: string;
  side?: string;
  replyTo?: string;
  corrects?: string;
  importance?: "quiet" | "normal" | "important";
  reactions?: { target: string; emoji: string };
}): Element {
  const topic = bareJid(input.topic);
  const recipients = input.recipients.map(bareJid);
  const subject = normalizeSubject(input.subject ?? "");
  if (!topic.includes("@") || !input.sent || Number.isNaN(Date.parse(input.sent)) || recipients.length === 0 ||
      new Set(recipients).size !== recipients.length || recipients.some((jid) => !jid)) {
    throw new Error("Ungültiger Mail Letter.");
  }
  if (input.side !== undefined && !/^[0-9a-f]{16}$/.test(input.side)) throw new Error("Ungültige Side-Thread-ID.");
  if (!input.side && !subject) throw new Error("Ein Main-Thread-Letter benötigt ein Subject.");
  if (input.side && subject) throw new Error("Ein Side Letter darf kein Subject haben.");
  if (!input.content && !input.change && !input.reactions) throw new Error("Letter ohne Inhalt oder Änderung.");
  const changes = input.change ? validateChanges(input.change) : [];
  return xml("letter", {
    xmlns: MAIL_NAMESPACE,
    topic,
    ...(input.side ? { side: input.side } : {}),
    sent: input.sent,
    ...(input.seen ? { seen: input.seen } : {}),
    ...(input.replyTo ? { "reply-to": input.replyTo } : {}),
    ...(input.corrects ? { corrects: input.corrects } : {}),
    ...(input.importance && input.importance !== "normal" ? { importance: input.importance } : {}),
  },
    ...(!input.side ? [xml("subject", {}, subject)] : []),
    ...changes,
    ...(input.reactions ? [xml("reactions", { xmlns: REACTIONS_NAMESPACE, id: input.reactions.target },
      xml("reaction", {}, input.reactions.emoji))] : []),
    ...recipients.map((jid) => xml("to", { jid })),
    ...(input.content ? [xml("content", {}, input.content)] : []),
  );
}

export function parseLetter(xmlText: string): MailLetter {
  const element = parseXmlElement(xmlText);
  if (element.getName() !== "letter" || element.getNS() !== MAIL_NAMESPACE) {
    throw new Error("Ungültiger Mail Letter.");
  }
  const topic = bareJid(element.attrs.topic ?? "");
  const sent = element.attrs.sent ?? "";
  const side = element.attrs.side;
  const recipients = element.getChildren("to", MAIL_NAMESPACE).map((recipient) => bareJid(recipient.attrs.jid ?? ""));
  const subjectText = element.getChildText("subject", MAIL_NAMESPACE);
  const subject = subjectText?.trim() ? subjectText : undefined;
  if (!topic.includes("@") || !sent || Number.isNaN(Date.parse(sent)) || recipients.length === 0 ||
      recipients.some((jid) => !jid) || new Set(recipients).size !== recipients.length) {
    throw new Error("Mail Letter ohne gültige Topic, Zeit oder Empfänger.");
  }
  if (side !== undefined && !/^[0-9a-f]{16}$/.test(side)) throw new Error("Ungültige Side-Thread-ID.");
  if (!side && !normalizeSubject(subject ?? "")) throw new Error("Main-Thread-Letter ohne Subject.");
  if (side && subject !== undefined) throw new Error("Side Letter mit verbotenem Subject.");
  const reactions = element.getChild("reactions", REACTIONS_NAMESPACE);
  const reaction = reactions?.getChildText("reaction", REACTIONS_NAMESPACE);
  if (reactions && (!reactions.attrs.id || !reaction)) throw new Error("Ungültige Mail-Reaction.");
  const importance = element.attrs.importance ?? "normal";
  if (!["quiet", "normal", "important"].includes(importance)) throw new Error("Ungültige Mail-Wichtigkeit.");
  const changes = element.getChildElements().filter((child) => isChange(child));
  return {
    element,
    topic,
    side,
    sent,
    subject: subject == null ? undefined : normalizeSubject(subject),
    recipients,
    content: element.getChildText("content", MAIL_NAMESPACE) || undefined,
    change: changes[0],
    changes,
    seen: element.attrs.seen,
    replyTo: element.attrs["reply-to"],
    corrects: element.attrs.corrects,
    importance: importance as MailLetter["importance"],
    reactions: reactions && reaction ? { target: reactions.attrs.id ?? "", emoji: reaction } : undefined,
  };
}

export function buildPost(input: {
  change?: Element | Element[];
  keyPackets: Map<string, string>;
  recipients: string[];
  data: string;
  keyHash: string;
  size: number;
  sha256: string;
  side?: string;
}): Element {
  if (input.data.length > 65_536) {
    throw new Error("Letters über 64 KiB benötigen HTTP File Upload; dieser ist noch nicht implementiert.");
  }
  if (input.side !== undefined && !/^[0-9a-f]{16}$/.test(input.side)) throw new Error("Ungültige Side-Thread-ID.");
  const packets = input.recipients.map((jid) => {
    const packet = input.keyPackets.get(jid);
    if (!packet) throw new Error(`Key Packet für ${jid} fehlt.`);
    return xml("to", { jid }, packet);
  });
  return xml("post", {
    xmlns: MAIL_NAMESPACE,
    ...(input.side ? { side: input.side } : {}),
  },
    ...(input.change ? validateChanges(input.change) : []),
    ...packets,
    xml("data", {
      "key-hash": input.keyHash,
      size: String(input.size),
      sha256: input.sha256,
    }, input.data),
  );
}

export function buildResealRequest(input: {
  jid: string;
  keys: { entry: string; packet: string }[];
  side?: string;
}): Element {
  const jid = bareJid(input.jid);
  if (!jid) throw new Error("Reseal ohne gültige JID.");
  if (input.keys.length === 0 || input.keys.length > 100) {
    throw new Error("Reseal benötigt zwischen 1 und 100 Key Packets.");
  }
  if (input.side !== undefined && !/^[0-9a-f]{16}$/.test(input.side)) throw new Error("Ungültige Side-Thread-ID.");
  return xml("reseal", {
    xmlns: MAIL_NAMESPACE,
    jid,
    ...(input.side ? { side: input.side } : {}),
  }, ...input.keys.map((key) => {
    if (decodeBase64(key.entry).length !== 32) throw new Error("Reseal-Key mit ungültiger Entry-ID.");
    decodeBase64(key.packet);
    return xml("key", { entry: key.entry }, key.packet);
  }));
}

export function buildSupplyRequest(entries: Element[]): Element {
  if (entries.length === 0) throw new Error("Supply ohne Entries.");
  return xml("supply", { xmlns: MAIL_NAMESPACE }, ...entries);
}

export function parseHistoryMissing(stanza: Element): string[] {
  const error = stanza.getChild("error");
  const missing = stanza.getChild("history-missing", MAIL_NAMESPACE)
    ?? error?.getChild("history-missing", MAIL_NAMESPACE);
  if (!missing) return [];
  return missing.getChildren("missing", MAIL_NAMESPACE)
    .map((element) => element.attrs.entry ?? "")
    .filter((entry) => entry.length > 0);
}

export async function parseMailEntry(
  element: Element,
  topicFallback?: string,
): Promise<MailEntry> {
  const recordElement = element.getChild("record", MAIL_NAMESPACE);
  const encodedRecord = recordElement?.getText().trim();
  const signature = recordElement?.attrs.signature;
  if (!recordElement || !encodedRecord || !signature) throw new Error("Mail Entry ohne signierten Record.");
  const bytes = decodeBase64(encodedRecord);
  const recordXml = parseXmlElement(new TextDecoder().decode(bytes));
  if (recordXml.getName() !== "record" || recordXml.getNS() !== MAIL_NAMESPACE || recordXml.attrs.version !== "1") {
    throw new Error("Ungültiger Mail Record.");
  }
  const topic = bareJid(recordXml.attrs.topic ?? topicFallback ?? "");
  const part = recordXml.attrs.part ?? "";
  const number = Number(recordXml.attrs.number);
  const received = recordXml.attrs.received ?? "";
  const side = recordXml.attrs.side;
  if (!topic.includes("@") || !/^[0-9a-f]{16}$/.test(part) || !Number.isSafeInteger(number) || number < 1 ||
      !received || Number.isNaN(Date.parse(received)) || (side !== undefined && !/^[0-9a-f]{16}$/.test(side))) {
    throw new Error("Mail Record mit ungültigen Pflichtangaben.");
  }
  if (topicFallback && bareJid(topicFallback) !== topic) throw new Error("Mail Entry und Record nennen verschiedene Topics.");
  const previous = recordXml.attrs.previous;
  if (previous !== undefined && decodeBase64(previous).length !== 32) throw new Error("Ungültige Previous-Record-ID.");
  const dataElement = recordXml.getChild("data", MAIL_NAMESPACE);
  let data: MailRecordData | undefined;
  if (dataElement) {
    if (dataElement.attrs.url) throw new Error("Externe Mail-Daten benötigen HTTP File Upload.");
    const size = Number(dataElement.attrs.size);
    const digest = decodeBase64(dataElement.attrs.sha256 ?? "");
    const keyHash = decodeBase64(dataElement.attrs["key-hash"] ?? "");
    if (!Number.isSafeInteger(size) || size < 1 || digest.length !== 32 || keyHash.length !== 32) {
      throw new Error("Ungültige Data-Angaben im Mail Record.");
    }
    data = { size, sha256: dataElement.attrs.sha256, keyHash: dataElement.attrs["key-hash"] };
  }
  const members = recordXml.getChildren("member", MAIL_NAMESPACE).map((member) => ({
    jid: bareJid(member.attrs.jid ?? ""),
    owner: member.attrs.owner === "true",
    since: member.attrs.since,
  }));
  if (members.length === 0 || members.some((member) => !member.jid) || members.filter((member) => member.owner).length > 1) {
    throw new Error("Ungültige Member-Liste im Mail Record.");
  }
  const dataText = element.getChild("data", MAIL_NAMESPACE)?.getText().trim();
  if (element.getChild("data", MAIL_NAMESPACE)?.attrs.url) {
    throw new Error("Externe Mail-Daten werden noch nicht unterstützt.");
  }
  return {
    topic,
    record: {
      id: encodeBase64(await sha256(bytes)),
      bytes,
      element: recordXml,
      signature,
      topic,
      side,
      part,
      number,
      received,
      author: recordXml.attrs.author ? bareJid(recordXml.attrs.author) : undefined,
      previous,
      ended: recordXml.attrs.ended === "true",
      data,
      members,
      change: recordXml.getChildElements().find((child) => isChange(child)),
    },
    keyPackets: element.getChildren("key", MAIL_NAMESPACE).map((key) => ({
      from: key.attrs.from ? bareJid(key.attrs.from) : undefined,
      packet: key.getText().trim(),
    })).filter((key) => key.packet.length > 0),
    data: dataText || undefined,
    element,
  };
}

export async function verifyRecord(
  entry: MailEntry,
  serviceCertificate: PublicKey,
): Promise<void> {
  await verifyDetachedMailSignature({
    recordBytes: entry.record.bytes,
    signature: entry.record.signature,
    certificate: serviceCertificate,
  });
}

export function validateRecordLetter(entry: MailEntry, letter: MailLetter): void {
  const record = entry.record;
  if (record.topic !== letter.topic || record.side !== letter.side ||
      record.members.map((member) => member.jid).join("\n") !== letter.recipients.join("\n")) {
    throw new Error("Letter passt nicht zu Topic, Side Thread oder Member-Liste im Record.");
  }
  const recordChanges = record.element.getChildElements().filter((child) => isChange(child));
  const letterChanges = letter.element.getChildElements().filter((child) => isChange(child));
  if (recordChanges.length !== letterChanges.length || recordChanges.some((change, index) => {
    const other = letterChanges[index];
    return change.getName() !== other.getName() || change.attrs.jid !== other.attrs.jid ||
      change.attrs.history !== other.attrs.history;
  })) {
    throw new Error("Letter-Änderung passt nicht zum signierten Record.");
  }
  if (letter.content && !record.data) throw new Error("Record ohne Data-Angaben für einen Letter.");
}

export function validateContentAuthor(letter: MailLetter, content: MailContent, author?: string): void {
  if (!letter.content || content.from !== bareJid(author ?? "") || content.sent !== letter.sent) {
    throw new Error("Content-Absender oder Sendezeit passt nicht zum Letter/Record.");
  }
  if (letter.corrects && !content.edited) throw new Error("Korrektur ohne edited='true'.");
  if (letter.replyTo && !content.reply) throw new Error("Antwort ohne reply='true'.");
}

export function parsePostedEntry(stanza: Element): Promise<MailEntry> {
  const posted = stanza.getChild("posted", MAIL_NAMESPACE);
  const entry = posted?.getChild("entry", MAIL_NAMESPACE);
  if (!entry) throw new Error("Post-Antwort ohne <posted/><entry/>.");
  return parseMailEntry(entry);
}

export function buildMailboxRequest(after?: string, max = 50): Element {
  if (!Number.isSafeInteger(max) || max < 1 || max > 100) throw new Error("Ungültige Mailbox-Größe.");
  return xml("mailbox", {
    xmlns: MAIL_NAMESPACE,
    ...(after ? { after } : {}),
    max: String(max),
  });
}

export function parseMailbox(stanza: Element): {
  cursor?: string;
  complete: boolean;
  gap: boolean;
  entries: Element[];
} {
  const mailbox = stanza.getChild("mailbox", MAIL_NAMESPACE);
  if (!mailbox) throw new Error("Antwort ohne Mailbox.");
  return {
    cursor: mailbox.attrs.cursor,
    complete: mailbox.attrs.complete === "true",
    gap: mailbox.attrs.gap === "true",
    entries: mailbox.getChildren("entry", MAIL_NAMESPACE),
  };
}

export function buildHistoryRequest(before: string, max = 20, side?: string): Element {
  if (!before || !Number.isSafeInteger(max) || max < 1 || max > 100) throw new Error("Ungültige History-Anfrage.");
  return xml("history", {
    xmlns: MAIL_NAMESPACE,
    before,
    max: String(max),
    ...(side ? { side } : {}),
  });
}

export function buildMailPosition(delivered: string, read?: string, side?: string): Element {
  if (decodeBase64(delivered).length !== 32 || (read !== undefined && decodeBase64(read).length !== 32)) {
    throw new Error("Mail-Positionen verwenden Entry-IDs.");
  }
  return xml("position", {
    xmlns: MAIL_NAMESPACE,
    delivered,
    ...(read ? { read } : {}),
    ...(side ? { side } : {}),
  });
}

export function buildCertificateRequest(topic?: string, fingerprint?: string): Element {
  return xml("certificate", {
    xmlns: MAIL_NAMESPACE,
    ...(topic ? { topic: bareJid(topic) } : {}),
    ...(fingerprint ? { fingerprint: fingerprint.toLowerCase() } : {}),
  });
}

export function buildKeysRequest(): Element {
  return xml("keys", { xmlns: MAIL_NAMESPACE });
}

export function buildKeysPublish(certificate: string, keyBackup: string): Element {
  decodeBase64(certificate);
  decodeBase64(keyBackup);
  return xml("keys", { xmlns: MAIL_NAMESPACE },
    xml("certificate", {}, certificate),
    xml("key-backup", {}, keyBackup),
  );
}

export function parseKeys(stanza: Element): { certificate?: string; keyBackup?: string } {
  const keys = stanza.getChild("keys", MAIL_NAMESPACE);
  return {
    certificate: keys?.getChildText("certificate", MAIL_NAMESPACE) || undefined,
    keyBackup: keys?.getChildText("key-backup", MAIL_NAMESPACE) || undefined,
  };
}

export function validateRecordChain(record: MailRecord, previous?: MailTopicState): void {
  if (!previous) {
    if (record.number !== 1 || record.previous !== undefined) throw new Error("Ungültiger erster Mail Record.");
    return;
  }
  if (record.part === previous.part) {
    if (record.number !== previous.number + 1 || record.previous !== previous.latestEntryId) {
      throw new Error("Mail Record passt nicht zur bisherigen Hash Chain.");
    }
  } else if (record.number !== 1 || !record.previous) {
    throw new Error("Ungültiger neuer Mail-Record-Part.");
  }
  if (previous.latestReceived && Date.parse(record.received) < Date.parse(previous.latestReceived)) {
    throw new Error("Record-Zeit liegt vor dem vorherigen Record.");
  }
}

export function validateRecordTransition(
  entry: MailEntry,
  letter: MailLetter | undefined,
  previous?: MailTopicState,
): void {
  const record = entry.record;
  const changes = record.element.getChildElements().filter((child) => isChange(child));
  const kinds = new Set(changes.map((change) => change.getName()));
  if (kinds.size > 1) throw new Error("Nur eine Art von Mail-Änderung pro Record.");
  if (changes.length > 1 && !changes.every((change) => change.getName() === "add")) {
    throw new Error("Nur mehrere Adds sind als kombinierte Mail-Änderung zulässig.");
  }
  const change = changes[0]?.getName();
  if (!previous) {
    if (record.number !== 1 || change !== "start" || !letter || record.ended) {
      throw new Error("Erster Mail Record ist kein Start-Letter.");
    }
    if (record.author !== record.members[0]?.jid || (!record.side && !record.members[0]?.owner)) {
      throw new Error("Start-Autor steht nicht als Owner an erster Stelle.");
    }
    validateOwners(record.members, record.side);
    return;
  }
  if (change === "start") throw new Error("Ein vorhandener Thread kann nicht erneut gestartet werden.");
  if (!letter && change !== "left" && change !== "remove") {
    throw new Error("Mail-Änderung ohne signierten Letter.");
  }
  if (change === "add" && changes.some((element) => element.attrs.history === "none")) {
    if (record.part === previous.part) throw new Error("history='none' benötigt einen neuen Record-Part.");
  } else if (record.part !== previous.part) {
    throw new Error("Nur history='none' darf einen neuen Record-Part beginnen.");
  }
  const author = record.author ? previous.members.find((member) => member.jid === record.author) : undefined;
  if (change !== "left" && !author) throw new Error("Mail-Autor ist kein bisheriges Mitglied.");
  if ((change === "remove" || change === "owner") && !author?.owner) {
    throw new Error("Nur der Owner darf diese Mail-Änderung vornehmen.");
  }
  const expected = previous.members.map((member) => ({ ...member }));
  const expectedEnded = change === "end" ? true : change === "reopen" ? false : previous.ended;
  switch (change) {
    case undefined:
      break;
    case "add": {
      for (const element of changes) {
        const jid = bareJid(element.attrs.jid ?? "");
        const history = element.attrs.history;
        if (!jid || !["all", "none"].includes(history) || expected.some((member) => member.jid === jid)) {
          throw new Error("Ungültiges Add in Mail Record.");
        }
        expected.push({
          jid,
          owner: false,
          since: history === "none" ? record.part : author?.since,
        });
      }
      break;
    }
    case "remove": {
      const jid = bareJid(changes[0].attrs.jid ?? "");
      const target = expected.find((member) => member.jid === jid);
      if (!target || target.owner || jid === record.author) throw new Error("Ungültiges Remove in Mail Record.");
      expected.splice(expected.indexOf(target), 1);
      break;
    }
    case "owner": {
      const jid = bareJid(changes[0].attrs.jid ?? "");
      if (!expected.some((member) => member.jid === jid) || jid === record.author) {
        throw new Error("Ungültiger Owner-Wechsel in Mail Record.");
      }
      for (const member of expected) member.owner = member.jid === jid;
      break;
    }
    case "left": {
      const jid = bareJid(changes[0].attrs.jid ?? "");
      const target = expected.find((member) => member.jid === jid);
      if (!target) throw new Error("Left betrifft kein bisheriges Mitglied.");
      expected.splice(expected.indexOf(target), 1);
      if (target.owner && expected.length > 0 && !record.side) expected[0].owner = true;
      break;
    }
    case "end":
    case "reopen":
      break;
    default:
      throw new Error(`Unbekannte Mail-Änderung ${change}.`);
  }
  if (record.ended !== expectedEnded) throw new Error("Ended-Status passt nicht zur Mail-Änderung.");
  if (expected.length !== record.members.length || expected.some((member, index) => {
    const actual = record.members[index];
    return member.jid !== actual.jid || member.owner !== actual.owner || member.since !== actual.since;
  })) {
    throw new Error("Member- oder Owner-Liste folgt nicht aus der Mail-Änderung.");
  }
  validateOwners(record.members, record.side);
}

function validateOwners(members: MailMember[], side?: string): void {
  const owners = members.filter((member) => member.owner).length;
  if (side ? owners !== 0 : owners !== 1) throw new Error("Ungültige Owner-Anzahl im Mail Record.");
}

function validateChange(change: Element): Element {
  if (!isChange(change) || change.getNS() !== MAIL_NAMESPACE) throw new Error("Unbekannte Mail-Änderung.");
  if (["add", "remove", "owner", "left"].includes(change.getName()) && !bareJid(change.attrs.jid ?? "")) {
    throw new Error("Mail-Änderung ohne JID.");
  }
  if (change.getName() === "add" && !["all", "none"].includes(change.attrs.history)) {
    throw new Error("Add benötigt history='all' oder 'none'.");
  }
  return change;
}

function validateChanges(changes: Element | Element[]): Element[] {
  const list = Array.isArray(changes) ? changes : [changes];
  if (list.length === 0) throw new Error("Leere Mail-Änderung.");
  const validated = list.map((change) => validateChange(change));
  const kinds = new Set(validated.map((change) => change.getName()));
  if (kinds.size > 1) throw new Error("Nur eine Art von Mail-Änderung pro Letter.");
  if (kinds.size === 1 && !validated.every((change) => change.getName() === "add") && validated.length > 1) {
    throw new Error("Nur mehrere Adds sind als kombinierte Mail-Änderung zulässig.");
  }
  return validated;
}

function isChange(element: Element): boolean {
  return (CHANGE_ELEMENTS as readonly string[]).includes(element.getName());
}

function randomCharacters(length: number, alphabet: string): string {
  if (!globalThis.crypto?.getRandomValues) throw new Error("Sichere Zufallsquelle fehlt.");
  const result: string[] = [];
  const limit = Math.floor(256 / alphabet.length) * alphabet.length;
  while (result.length < length) {
    const bytes = globalThis.crypto.getRandomValues(new Uint8Array(length * 2));
    for (const byte of bytes) {
      if (byte >= limit) continue;
      result.push(alphabet[byte % alphabet.length]);
      if (result.length === length) break;
    }
  }
  return result.join("");
}
