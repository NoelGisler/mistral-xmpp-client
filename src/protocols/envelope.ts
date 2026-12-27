import xml, { Element, Parser } from "@xmpp/xml";
import { bareJid, normalizeSubject, type ConversationKind } from "../messages.js";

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
  kind: ConversationKind;
}

export function buildEnvelope(input: EnvelopeContent): string {
  const from = bareJid(input.from);
  const to = bareJid(input.to);
  if (!from || !to) throw new Error("Envelope benötigt Absender und Empfänger als Bare JID.");
  if (!input.body.trim()) throw new Error("Eine Nachricht darf nicht leer sein.");
  const subject = normalizeSubject(input.subject ?? "");
  if (input.kind === "mail" && !subject) throw new Error("Mail benötigt ein Subject.");
  const content = [
    xml("body", { xmlns: "jabber:client" }, input.body),
    ...(subject ? [xml("subject", { xmlns: "jabber:client" }, subject)] : []),
    ...(input.thread ? [xml("thread", { xmlns: "jabber:client" }, input.thread)] : []),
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
  conversationKind: ConversationKind = "direct",
  messageType?: string,
): EnvelopeContent {
  const envelope = parseXmlElement(xmlText);
  if (!envelope || envelope.getName() !== "envelope" || envelope.getNS() !== SCE_NAMESPACE) {
    throw new Error("Ungültiger XEP-0420-Envelope.");
  }
  const from = bareJid(envelope.getChild("from", SCE_NAMESPACE)?.attrs.jid ?? "");
  const to = bareJid(envelope.getChild("to", SCE_NAMESPACE)?.attrs.jid ?? "");
  const timestamp = envelope.getChild("time", SCE_NAMESPACE)?.attrs.stamp ?? "";
  const content = envelope.getChild("content", SCE_NAMESPACE);
  const body = content?.getChildText("body", "jabber:client") ?? "";
  const subject = content?.getChildText("subject", "jabber:client") ?? undefined;
  const thread = content?.getChildText("thread", "jabber:client") ?? undefined;
  if (!from || !to || !timestamp || !body.trim()) {
    throw new Error("Envelope enthält nicht alle Pflichtangaben.");
  }
  if (Number.isNaN(Date.parse(timestamp))) throw new Error("Envelope-Zeit ist ungültig.");
  const normalizedSubject = normalizeSubject(subject ?? "");
  if (conversationKind === "mail" && !normalizedSubject) {
    throw new Error("Mail-Envelope benötigt ein Subject.");
  }
  const mailType = messageType === undefined
    ? conversationKind !== "group"
    : ["normal", "mail"].includes(messageType.toLowerCase());
  return {
    from,
    to,
    body,
    subject: normalizedSubject || undefined,
    thread: thread || undefined,
    timestamp,
    kind: conversationKind === "group"
      ? "group"
      : normalizedSubject && mailType
        ? "mail"
        : conversationKind === "mail"
          ? "mail"
          : "direct",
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
}): Element {
  if (input.id.trim().length === 0 || !input.ciphertext) {
    throw new Error("Verschlüsselte Nachricht benötigt ID und Ciphertext.");
  }
  const stanza = xml(
    "message",
    { id: input.id, to: bareJid(input.to), type: input.type },
    xml("encrypted", { xmlns: MLS_NAMESPACE }, input.ciphertext),
    xml("encryption", { xmlns: EME_NAMESPACE, namespace: MLS_NAMESPACE, name: "MLS" }),
    xml("store", { xmlns: "urn:xmpp:hints" }),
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
