import xml, { Element } from "@xmpp/xml";
import { bareJid } from "../messages.js";
import { decodeBase64, encodeBase64, sha256 } from "./binary.js";
import { parseXmlElement } from "./envelope.js";
import { MAIL_NAMESPACE } from "./mail-crypto.js";

export { MAIL_NAMESPACE };
export const REACTIONS_NAMESPACE = "urn:xmpp:reactions:0";
export const MLS_NAMESPACE = "urn:xmpp:mls:0";

const CHANGE_ELEMENTS = ["start", "add", "remove", "owner", "end", "reopen", "left"] as const;

export interface MailMember {
  jid: string;
  owner: boolean;
  since?: string;
}

export interface MailRecordData {
  size: number;
  sha256: string;
  key: string;
  keyHash: string;
  url?: string;
}

export interface MailRecord {
  id: string;
  jws: string;
  payload: Uint8Array;
  element: Element;
  topic: string;
  side?: string;
  part: string;
  number: number;
  received: string;
  author?: string;
  identityKey?: string;
  groupId?: string;
  epoch?: number;
  previous?: string;
  ended: boolean;
  data?: MailRecordData;
  members: MailMember[];
  change?: Element;
  changes: Element[];
}

export interface MailEntry {
  topic: string;
  record: MailRecord;
  data?: string;
  commits: Element[];
  welcome?: Element;
  topicKey?: { groupId: string; epoch: number; mailKey: string; wrapped: string };
  element: Element;
}

export interface MailLetter {
  element: Element;
  jws: string;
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
  ask?: string[];
  origin?: string;
  topicKeys?: { groupId: string; epoch: number; key: string; side?: string }[];
}

export interface MailContent {
  element: Element;
  jws: string;
  from: string;
  sent: string;
  text: string;
  reply: boolean;
  edited: boolean;
  outcome?: string;
  unknownElements: string[];
  attachments: MailAttachment[];
  forwarded: string[];
}

export interface MailAttachment {
  name: string;
  type: string;
  size: number;
  sha256: string;
  key: string;
  display?: string;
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
  groupId?: string;
  epoch?: number;
}

export interface MailKeyInfo {
  id: string;
  backup?: string;
}

export interface TopicKeyEntry {
  topic: string;
  side?: string;
  groupId: string;
  epoch: number;
  wrapped: string;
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
  attachments?: MailAttachment[];
  forwarded?: string[];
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
    ...(input.attachments ?? []).map((att) =>
      xml("attachment", {
        xmlns: MAIL_NAMESPACE,
        name: att.name,
        type: att.type,
        size: String(att.size),
        sha256: att.sha256,
        key: att.key,
        ...(att.display ? { display: att.display } : {}),
      }),
    ),
    ...(input.forwarded ?? []).map((fwd) =>
      xml("forwarded", { xmlns: MAIL_NAMESPACE }, xml("content", {}, fwd)),
    ),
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
  const known = new Set(["text", "outcome", "attachment", "forwarded"]);
  const unknownElements = element.getChildElements()
    .filter((child) => child.getNS() !== MAIL_NAMESPACE || !known.has(child.getName()))
    .map((child) => `${child.getNS()}:${child.getName()}`);
  const attachments = element.getChildren("attachment", MAIL_NAMESPACE).map((att) => ({
    name: att.attrs.name ?? "",
    type: att.attrs.type ?? "application/octet-stream",
    size: Number(att.attrs.size ?? 0),
    sha256: att.attrs.sha256 ?? "",
    key: att.attrs.key ?? "",
    display: att.attrs.display,
  }));
  const forwarded = element.getChildren("forwarded", MAIL_NAMESPACE)
    .map((fwd) => fwd.getChildText("content", MAIL_NAMESPACE) ?? "")
    .filter((text) => text.length > 0);
  return {
    element,
    jws: "",
    from,
    sent,
    text,
    reply: element.attrs.reply === "true",
    edited: element.attrs.edited === "true",
    outcome: element.getChildText("outcome", MAIL_NAMESPACE) ?? undefined,
    unknownElements,
    attachments,
    forwarded,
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
  ask?: string[];
  origin?: string;
}): Element {
  const topic = bareJid(input.topic);
  const recipients = input.recipients.map(bareJid);
  if (!topic.includes("@") || !input.sent || Number.isNaN(Date.parse(input.sent)) || recipients.length === 0 ||
      new Set(recipients).size !== recipients.length || recipients.some((jid) => !jid)) {
    throw new Error("Ungültiger Mail Letter.");
  }
  if (input.side !== undefined && !/^[0-9a-f]{16}$/.test(input.side)) throw new Error("Ungültige Side-Thread-ID.");
  if (!input.side && !input.subject?.trim()) throw new Error("Ein Main-Thread-Letter benötigt ein Subject.");
  if (input.side && input.subject?.trim()) throw new Error("Ein Side Letter darf kein Subject haben.");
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
    ...(!input.side && input.subject ? [xml("subject", {}, input.subject.trim())] : []),
    ...changes,
    ...(input.ask ?? []).map((jid) => xml("ask", { xmlns: MAIL_NAMESPACE, jid: bareJid(jid) })),
    ...(input.reactions ? [xml("reactions", { xmlns: REACTIONS_NAMESPACE, id: input.reactions.target },
      xml("reaction", {}, input.reactions.emoji))] : []),
    ...(input.origin ? [xml("origin", { xmlns: MAIL_NAMESPACE, entry: input.origin })] : []),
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
  const subject = subjectText?.trim() ? subjectText.trim() : undefined;
  if (!topic.includes("@") || !sent || Number.isNaN(Date.parse(sent)) || recipients.length === 0 ||
      recipients.some((jid) => !jid) || new Set(recipients).size !== recipients.length) {
    throw new Error("Mail Letter ohne gültige Topic, Zeit oder Empfänger.");
  }
  if (side !== undefined && !/^[0-9a-f]{16}$/.test(side)) throw new Error("Ungültige Side-Thread-ID.");
  if (!side && !subject) throw new Error("Main-Thread-Letter ohne Subject.");
  if (side && subject !== undefined) throw new Error("Side Letter mit verbotenem Subject.");
  const reactions = element.getChild("reactions", REACTIONS_NAMESPACE);
  const reaction = reactions?.getChildText("reaction", REACTIONS_NAMESPACE);
  if (reactions && (!reactions.attrs.id || !reaction)) throw new Error("Ungültige Mail-Reaction.");
  const importance = element.attrs.importance ?? "normal";
  if (!["quiet", "normal", "important"].includes(importance)) throw new Error("Ungültige Mail-Wichtigkeit.");
  const changes = element.getChildElements().filter((child) => isChange(child));
  const ask = element.getChildren("ask", MAIL_NAMESPACE).map((a) => bareJid(a.attrs.jid ?? "")).filter(Boolean);
  const origin = element.getChild("origin", MAIL_NAMESPACE)?.attrs.entry;
  const topicKeysEl = element.getChild("topic-keys", MAIL_NAMESPACE);
  const topicKeys = topicKeysEl?.getChildren("topic-key", MAIL_NAMESPACE).map((tk) => ({
    groupId: tk.attrs["group-id"] ?? "",
    epoch: Number(tk.attrs.epoch ?? 0),
    key: tk.getText().trim(),
    side: topicKeysEl.attrs.side,
  })).filter((tk) => tk.groupId && tk.key);
  return {
    element,
    jws: "",
    topic,
    side,
    sent,
    subject,
    recipients,
    content: element.getChildText("content", MAIL_NAMESPACE) || undefined,
    change: changes[0],
    changes,
    seen: element.attrs.seen,
    replyTo: element.attrs["reply-to"],
    corrects: element.attrs.corrects,
    importance: importance as MailLetter["importance"],
    reactions: reactions && reaction ? { target: reactions.attrs.id ?? "", emoji: reaction } : undefined,
    ask: ask.length > 0 ? ask : undefined,
    origin,
    topicKeys: topicKeys && topicKeys.length > 0 ? topicKeys : undefined,
  };
}

export function buildMailKeyGet(): Element {
  return xml("mail-key", { xmlns: MAIL_NAMESPACE });
}

export function buildMailKeyStore(input: {
  id: string;
  backup: string;
  replace?: "stolen" | "lost";
  previous?: string;
}): Element {
  if (!/^[0-9a-f]{32}$/.test(input.id)) throw new Error("Ungültige Mail-Key-ID.");
  decodeBase64(input.backup);
  return xml("mail-key", {
    xmlns: MAIL_NAMESPACE,
    id: input.id,
    ...(input.replace ? { replace: input.replace } : {}),
    ...(input.previous ? { previous: input.previous } : {}),
  }, input.backup);
}

export function parseMailKey(stanza: Element): MailKeyInfo | null {
  const el = stanza.getChild("mail-key", MAIL_NAMESPACE) ??
    (stanza.getName() === "mail-key" && stanza.getNS() === MAIL_NAMESPACE ? stanza : null);
  if (!el) return null;
  const id = el.attrs.id;
  const backup = el.getText().trim();
  return {
    id: id ?? "",
    backup: backup || undefined,
  };
}

export function buildTopicKeysStore(input: {
  mailKeyId: string;
  keys: TopicKeyEntry[];
}): Element {
  if (!/^[0-9a-f]{32}$/.test(input.mailKeyId)) throw new Error("Ungültige Mail-Key-ID.");
  return xml("topic-keys", { xmlns: MAIL_NAMESPACE, "mail-key": input.mailKeyId },
    ...input.keys.map((k) =>
      xml("topic-key", {
        topic: k.topic,
        ...(k.side ? { side: k.side } : {}),
        "group-id": k.groupId,
        epoch: String(k.epoch),
      }, k.wrapped),
    ),
  );
}

export function buildTopicKeysGet(after?: string, max?: number): Element {
  return xml("topic-keys", {
    xmlns: MAIL_NAMESPACE,
    ...(after ? { after } : {}),
    ...(max ? { max: String(max) } : {}),
  });
}

export function parseTopicKeys(stanza: Element): { mailKeyId?: string; keys: TopicKeyEntry[]; cursor?: string; complete: boolean } {
  const el = stanza.getChild("topic-keys", MAIL_NAMESPACE) ??
    (stanza.getName() === "topic-keys" && stanza.getNS() === MAIL_NAMESPACE ? stanza : null);
  if (!el) return { keys: [], complete: true };
  const keys = el.getChildren("topic-key", MAIL_NAMESPACE).map((tk) => ({
    topic: bareJid(tk.attrs.topic ?? ""),
    side: tk.attrs.side,
    groupId: tk.attrs["group-id"] ?? "",
    epoch: Number(tk.attrs.epoch ?? 0),
    wrapped: tk.getText().trim(),
  }));
  return {
    mailKeyId: el.attrs["mail-key"],
    keys,
    cursor: el.attrs.cursor,
    complete: el.attrs.complete === "true",
  };
}

export function buildPrivateStore(version: number, sealed: string): Element {
  return xml("private", { xmlns: MAIL_NAMESPACE, version: String(version) }, sealed);
}

export function buildPrivateGet(): Element {
  return xml("private", { xmlns: MAIL_NAMESPACE });
}

export function buildPrepare(input: {
  deviceId: string;
  change?: Element | Element[];
  recipients: string[];
  groupId?: string;
  epoch?: number;
  side?: string;
}): Element {
  const changes = input.change ? validateChanges(input.change) : [];
  return xml("prepare", {
    xmlns: MAIL_NAMESPACE,
    device: input.deviceId,
    ...(input.groupId ? { "group-id": input.groupId } : {}),
    ...(input.epoch !== undefined ? { epoch: String(input.epoch) } : {}),
    ...(input.side ? { side: input.side } : {}),
  },
    ...changes,
    ...input.recipients.map((jid) => xml("to", { jid: bareJid(jid) })),
  );
}

export function parsePrepared(stanza: Element): {
  entry?: Element;
  parameters?: Element;
  commits: Element[];
  proposals?: Element;
  proposalsFile?: { url: string; size: number; sha256: string };
  refused: string[];
  noDevice: string[];
  join: boolean;
} {
  const prepared = stanza.getChild("prepared", MAIL_NAMESPACE);
  if (!prepared) throw new Error("Antwort ohne <prepared/>.");
  const refused = prepared.getChildren("refused", MAIL_NAMESPACE).map((r) => bareJid(r.attrs.jid ?? "")).filter(Boolean);
  const noDevice = prepared.getChildren("no-device", MAIL_NAMESPACE).map((n) => bareJid(n.attrs.jid ?? "")).filter(Boolean);
  const pf = prepared.getChild("proposals-file", MAIL_NAMESPACE);
  return {
    entry: prepared.getChild("entry", MAIL_NAMESPACE) ?? undefined,
    parameters: prepared.getChild("parameters", MLS_NAMESPACE) ?? undefined,
    commits: prepared.getChildren("commit", MLS_NAMESPACE),
    proposals: prepared.getChild("proposals", MLS_NAMESPACE) ?? undefined,
    proposalsFile: pf ? { url: pf.attrs.url ?? "", size: Number(pf.attrs.size ?? 0), sha256: pf.attrs.sha256 ?? "" } : undefined,
    refused,
    noDevice,
    join: prepared.attrs.join === "true",
  };
}

export function buildPost(input: {
  groupId: string;
  epoch: number;
  change?: Element | Element[];
  recipients: string[];
  data: string;
  dataKey: string;
  dataKeyHash: string;
  side?: string;
  create?: Element;
  commit?: Element;
  files?: { size: number; sha256: string; url: string }[];
}): Element {
  const changes = input.change ? validateChanges(input.change) : [];
  return xml("post", {
    xmlns: MAIL_NAMESPACE,
    "group-id": input.groupId,
    epoch: String(input.epoch),
    ...(input.side ? { side: input.side } : {}),
  },
    ...changes,
    ...input.recipients.map((jid) => xml("to", { jid: bareJid(jid) })),
    xml("data", {
      key: input.dataKey,
      "key-hash": input.dataKeyHash,
    }, input.data),
    ...(input.create ? [input.create] : []),
    ...(input.commit ? [input.commit] : []),
    ...(input.files ?? []).map((f) =>
      xml("file", { xmlns: MAIL_NAMESPACE, size: String(f.size), sha256: f.sha256, url: f.url }),
    ),
  );
}

export function parsePosted(stanza: Element): {
  entry?: Element;
  historyMissing: string[];
} {
  const posted = stanza.getChild("posted", MAIL_NAMESPACE);
  if (!posted) throw new Error("Post-Antwort ohne <posted/>.");
  const historyMissing = posted.getChild("history-missing", MAIL_NAMESPACE)
    ?.getChildren("missing", MAIL_NAMESPACE)
    .map((m) => m.attrs.entry ?? "")
    .filter(Boolean) ?? [];
  return {
    entry: posted.getChild("entry", MAIL_NAMESPACE) ?? undefined,
    historyMissing,
  };
}

export function buildDeliver(entry: Element): Element {
  return xml("deliver", { xmlns: MAIL_NAMESPACE }, entry);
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

export function buildHistoryRequest(input: {
  before?: string;
  from?: string;
  max?: number;
  side?: string;
}): Element {
  const max = input.max ?? 20;
  if (!Number.isSafeInteger(max) || max < 1 || max > 100) throw new Error("Ungültige History-Anfrage.");
  return xml("history", {
    xmlns: MAIL_NAMESPACE,
    ...(input.before ? { before: input.before } : {}),
    ...(input.from ? { from: input.from } : {}),
    max: String(max),
    ...(input.side ? { side: input.side } : {}),
  });
}

export function buildPosition(delivered: string, read?: string, side?: string): Element {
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

export function buildPositionsGet(side?: string): Element {
  return xml("positions", { xmlns: MAIL_NAMESPACE, ...(side ? { side } : {}) });
}

export function buildLeave(topic: string, block?: boolean): Element {
  return xml("leave", {
    xmlns: MAIL_NAMESPACE,
    topic: bareJid(topic),
    ...(block !== undefined ? { block: block ? "true" : "false" } : {}),
  });
}

export function buildSigningKeysGet(): Element {
  return xml("signing-keys", { xmlns: MAIL_NAMESPACE });
}

export function parseSigningKeys(stanza: Element): { id: string; from?: string; until?: string; key: string }[] {
  const el = stanza.getChild("signing-keys", MAIL_NAMESPACE);
  if (!el) return [];
  return el.getChildren("signing-key", MAIL_NAMESPACE).map((sk) => ({
    id: sk.attrs.id ?? "",
    from: sk.attrs.from,
    until: sk.attrs.until,
    key: sk.getText().trim(),
  }));
}

export function buildLimitsGet(): Element {
  return xml("limits", { xmlns: MAIL_NAMESPACE });
}

export function parseLimits(stanza: Element): {
  retention?: number;
  delivery?: number;
  maxLetter?: number;
  maxFile?: number;
  maxMembers?: number;
} {
  const el = stanza.getChild("limits", MAIL_NAMESPACE);
  if (!el) return {};
  return {
    retention: el.attrs.retention ? Number(el.attrs.retention) : undefined,
    delivery: el.attrs.delivery ? Number(el.attrs.delivery) : undefined,
    maxLetter: el.attrs["max-letter"] ? Number(el.attrs["max-letter"]) : undefined,
    maxFile: el.attrs["max-file"] ? Number(el.attrs["max-file"]) : undefined,
    maxMembers: el.attrs["max-members"] ? Number(el.attrs["max-members"]) : undefined,
  };
}

export function buildStorageGet(): Element {
  return xml("storage", { xmlns: MAIL_NAMESPACE });
}

export function buildWanted(input: {
  entries: string[];
  side?: string;
}): Element {
  if (input.entries.length === 0 || input.entries.length > 100) {
    throw new Error("Wanted benötigt zwischen 1 und 100 Entries.");
  }
  return xml("wanted", { xmlns: MAIL_NAMESPACE, ...(input.side ? { side: input.side } : {}) },
    ...input.entries.map((entry) => xml("missing", { entry })),
  );
}

export function buildSupply(entries: Element[]): Element {
  if (entries.length === 0) throw new Error("Supply ohne Entries.");
  return xml("supply", { xmlns: MAIL_NAMESPACE }, ...entries);
}

export function buildTopicSettings(input: {
  jid: string;
  muted?: boolean;
  keep?: "yes" | "no";
  accepted?: boolean;
  read?: { entry: string; side?: string };
}): Element {
  return xml("topic", {
    xmlns: MAIL_NAMESPACE,
    jid: bareJid(input.jid),
    ...(input.muted !== undefined ? { muted: input.muted ? "true" : "false" } : {}),
    ...(input.keep ? { keep: input.keep } : {}),
    ...(input.accepted !== undefined ? { accepted: input.accepted ? "true" : "false" } : {}),
  },
    ...(input.read ? [xml("read", { entry: input.read.entry, ...(input.read.side ? { side: input.read.side } : {}) })] : []),
  );
}

export function buildStore(topic: string, entries: Element[]): Element {
  return xml("store", { xmlns: MAIL_NAMESPACE, topic: bareJid(topic) }, ...entries);
}

export function buildInvitation(author: string, claim: Element, side?: string): Element {
  return xml("invitation", {
    xmlns: MAIL_NAMESPACE,
    author: bareJid(author),
    ...(side ? { side } : {}),
  }, claim);
}

export async function parseMailEntry(
  element: Element,
  topicFallback?: string,
): Promise<MailEntry> {
  const recordElement = element.getChild("record", MAIL_NAMESPACE);
  const jws = recordElement?.getText().trim();
  if (!recordElement || !jws) throw new Error("Mail Entry ohne signierten Record.");
  const parts = jws.split(".");
  if (parts.length !== 3) throw new Error("Record-JWS hat ungültiges Format.");
  const payload = decodeBase64(parts[1].replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - parts[1].length % 4) % 4));
  const recordXml = parseXmlElement(new TextDecoder().decode(payload));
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
    const size = Number(dataElement.attrs.size);
    const digest = decodeBase64(dataElement.attrs.sha256 ?? "");
    const key = dataElement.attrs.key ?? "";
    const keyHash = decodeBase64(dataElement.attrs["key-hash"] ?? "");
    if (!Number.isSafeInteger(size) || size < 1 || digest.length !== 32 || keyHash.length !== 32) {
      throw new Error("Ungültige Data-Angaben im Mail Record.");
    }
    if (key) decodeBase64(key);
    data = {
      size,
      sha256: dataElement.attrs.sha256,
      key,
      keyHash: dataElement.attrs["key-hash"],
      url: dataElement.attrs.url,
    };
  }
  const members = recordXml.getChildren("member", MAIL_NAMESPACE).map((member) => ({
    jid: bareJid(member.attrs.jid ?? ""),
    owner: member.attrs.owner === "true",
    since: member.attrs.since,
  }));
  if (members.length === 0 || members.some((member) => !member.jid) || members.filter((member) => member.owner).length > 1) {
    throw new Error("Ungültige Member-Liste im Mail Record.");
  }
  const changes = recordXml.getChildElements().filter((child) => isChange(child));
  const dataText = element.getChild("data", MAIL_NAMESPACE)?.getText().trim();
  const commits = element.getChildren("commit", MLS_NAMESPACE);
  const welcome = element.getChild("welcome", MLS_NAMESPACE) ?? undefined;
  const topicKeyEl = element.getChild("topic-key", MAIL_NAMESPACE);
  const fullJws = jws;
  const id = encodeBase64(await sha256(new TextEncoder().encode(fullJws)));
  return {
    topic,
    record: {
      id,
      jws: fullJws,
      payload,
      element: recordXml,
      topic,
      side,
      part,
      number,
      received,
      author: recordXml.attrs.author ? bareJid(recordXml.attrs.author) : undefined,
      identityKey: recordXml.attrs["identity-key"],
      groupId: recordXml.attrs["group-id"],
      epoch: recordXml.attrs.epoch ? Number(recordXml.attrs.epoch) : undefined,
      previous,
      ended: recordXml.attrs.ended === "true",
      data,
      members,
      change: changes[0],
      changes,
    },
    data: dataText || undefined,
    commits,
    welcome,
    topicKey: topicKeyEl ? {
      groupId: topicKeyEl.attrs["group-id"] ?? "",
      epoch: Number(topicKeyEl.attrs.epoch ?? 0),
      mailKey: topicKeyEl.attrs["mail-key"] ?? "",
      wrapped: topicKeyEl.getText().trim(),
    } : undefined,
    element,
  };
}

export function validateRecordLetter(entry: MailEntry, letter: MailLetter): void {
  const record = entry.record;
  if (record.topic !== letter.topic || record.side !== letter.side ||
      record.members.map((member) => member.jid).join("\n") !== letter.recipients.join("\n")) {
    throw new Error("Letter passt nicht zu Topic, Side Thread oder Member-Liste im Record.");
  }
  const recordChanges = record.changes;
  const letterChanges = letter.changes;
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
