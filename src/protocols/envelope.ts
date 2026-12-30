import xml, { Element, Parser } from "@xmpp/xml";
import { bareJid, fullJid, normalizeSubject, type ConversationKind } from "../messages.js";

export const SCE_NAMESPACE = "urn:xmpp:sce:1";
export const EME_NAMESPACE = "urn:xmpp:eme:0";
export const MLS_NAMESPACE = "urn:xmpp:mls:0";

export interface EnvelopeContent {
  from: string;
  to: string;
  body: string;
  subject?: string;
  thread?: string;
  timestamp: string;
  kind: Exclude<ConversationKind, "mail">;
  additionalChildren?: Element[];
}

export function buildEnvelope(input: EnvelopeContent): string {
  if ((input.kind as ConversationKind) === "mail") throw new Error("Mail Topics verwendet eigene Letter und keinen MLS-Envelope.");
  const from = bareJid(input.from);
  const to = input.kind === "group" ? fullJid(input.to) : bareJid(input.to);
  if (!from || !to) throw new Error("Envelope benötigt Absender und Empfänger.");
  if (input.kind === "group" && !to.includes("/")) {
    throw new Error("Ein Space-Envelope benötigt die volle Channel-JID.");
  }
  if (!input.body.trim() && (input.additionalChildren ?? []).length === 0) {
    throw new Error("Eine Nachricht darf nicht leer sein.");
  }
  const subject = normalizeSubject(input.subject ?? "");
  const content = [
    ...(input.body.trim() ? [xml("body", { xmlns: "jabber:client" }, input.body)] : []),
    ...(subject ? [xml("subject", { xmlns: "jabber:client" }, subject)] : []),
    ...(input.thread ? [xml("thread", { xmlns: "jabber:client" }, input.thread)] : []),
    ...(input.additionalChildren ?? []),
  ];
  return xml(
    "envelope",
    { xmlns: SCE_NAMESPACE },
    xml("content", {}, ...content),
    xml("from", { jid: from }),
    xml("to", { jid: to }),
    xml("time", { stamp: input.timestamp }),
  ).toString();
}

export function parseEnvelope(
  xmlText: string,
  conversationKind: Exclude<ConversationKind, "mail"> = "direct",
): EnvelopeContent {
  if ((conversationKind as ConversationKind) === "mail") throw new Error("Mail Topics verwendet eigene Letter und keinen MLS-Envelope.");
  const envelope = parseXmlElement(xmlText);
  if (!envelope || envelope.getName() !== "envelope" || envelope.getNS() !== SCE_NAMESPACE) {
    throw new Error("Ungültiger XEP-0420-Envelope.");
  }
  const from = bareJid(envelope.getChild("from", SCE_NAMESPACE)?.attrs.jid ?? "");
  const rawTo = envelope.getChild("to", SCE_NAMESPACE)?.attrs.jid ?? "";
  const to = conversationKind === "group" ? fullJid(rawTo) : bareJid(rawTo);
  const timestamp = envelope.getChild("time", SCE_NAMESPACE)?.attrs.stamp ?? "";
  const content = envelope.getChild("content", SCE_NAMESPACE);
  const body = content?.getChildText("body", "jabber:client") ?? "";
  const subject = content?.getChildText("subject", "jabber:client") ?? undefined;
  const thread = content?.getChildText("thread", "jabber:client") ?? undefined;
  const additionalChildren = content?.getChildElements().filter((child) =>
    !["body", "subject", "thread"].includes(child.getName()) || child.getNS() !== "jabber:client",
  ) ?? [];
  if (!from || !to || !timestamp || (!body.trim() && additionalChildren.length === 0)) {
    throw new Error("Envelope enthält nicht alle Pflichtangaben.");
  }
  if (conversationKind === "group" && !to.includes("/")) {
    throw new Error("Ein Space-Envelope benötigt die volle Channel-JID.");
  }
  if (Number.isNaN(Date.parse(timestamp))) throw new Error("Envelope-Zeit ist ungültig.");
  const normalizedSubject = normalizeSubject(subject ?? "");
  return {
    from,
    to,
    body,
    subject: normalizedSubject || undefined,
    thread: thread || undefined,
    timestamp,
    kind: conversationKind,
    additionalChildren,
  };
}

export function parseXmlElement(xmlText: string): Element {
  if (/<!DOCTYPE|<!ENTITY/i.test(xmlText)) throw new Error("DTD und Entities sind nicht erlaubt.");
  const parser = new Parser();
  let root: Element | null = null;
  let failure: Error | null = null;
  parser.on("element", (element: Element) => {
    if (root) failure = new Error("XML enthält mehrere Dokumentelemente.");
    else root = element;
  });
  parser.on("error", (error: unknown) => {
    failure = error instanceof Error ? error : new Error(String(error));
  });
  try {
    parser.write(`<xmpp-parse-root>${xmlText}</xmpp-parse-root>`);
    parser.end("");
  } catch (error) {
    failure = error instanceof Error ? error : new Error(String(error));
  }
  if (failure) throw failure;
  if (!root) throw new Error("XML-Dokument ist leer.");
  return root;
}

export function buildEncryptedMessage(input: {
  id: string;
  to: string;
  type: "chat" | "normal" | "groupchat";
  ciphertext: string;
  singleDevice?: string;
  notUrgent?: boolean;
  noStore?: boolean;
  additionalChildren?: Element[];
}): Element {
  if (input.id.trim().length === 0 || !input.ciphertext) {
    throw new Error("Verschlüsselte Nachricht benötigt ID und Ciphertext.");
  }
  const to = input.type === "groupchat" ? fullJid(input.to) : bareJid(input.to);
  if (input.type === "groupchat" && !to.includes("/")) {
    throw new Error("Eine Space-Nachricht benötigt eine volle Channel-JID.");
  }
  if (input.singleDevice !== undefined && !/^[0-9a-f]{32}$/.test(input.singleDevice)) {
    throw new Error("Ungültige Geräte-ID für Single-Device-Nachricht.");
  }
  const stanza = xml(
    "message",
    { id: input.id, to, type: input.type },
    xml("encrypted", { xmlns: MLS_NAMESPACE }, input.ciphertext),
    ...(input.singleDevice ? [xml("single-device", { xmlns: MLS_NAMESPACE, id: input.singleDevice })] : []),
    xml("encryption", { xmlns: EME_NAMESPACE, namespace: MLS_NAMESPACE, name: "MLS" }),
    ...(input.additionalChildren ?? []),
    ...(input.notUrgent ? [xml("not-urgent", { xmlns: MLS_NAMESPACE })] : []),
    xml(input.noStore ? "no-store" : "store", { xmlns: "urn:xmpp:hints" }),
  );
  assertNoOuterContent(stanza);
  return stanza;
}

export function assertNoOuterContent(stanza: Element): void {
  for (const name of ["body", "subject", "thread"]) {
    if (stanza.getChild(name)) {
      throw new Error(`Unerlaubtes äußeres <${name}/> bei MLS-Nachrichten.`);
    }
  }
}
