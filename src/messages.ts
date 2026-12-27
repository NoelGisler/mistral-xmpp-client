export type ConversationKind = "direct" | "group" | "mail";

export interface IncomingMessage {
  id: string;
  from: string;
  to: string;
  type: string;
  body: string;
  subject?: string;
  timestamp: string;
  kind?: ConversationKind;
  seq?: number;
  decryptionError?: boolean;
}

export interface ChatMessage extends IncomingMessage {
  isOwn: boolean;
}

export interface SendMessageInput {
  to: string;
  body: string;
  kind: ConversationKind;
  subject?: string;
}

export interface ConversationIdentity {
  id: string;
  kind: ConversationKind;
  title: string;
  peerJid: string;
}

export function bareJid(jid: string): string {
  return (jid.trim().split("/")[0] ?? "").toLowerCase();
}

export function normalizeSubject(subject: string): string {
  return subject.trim().replace(/\s+/g, " ");
}

export function isMailMessage(
  message: Pick<IncomingMessage, "type" | "subject"> & Partial<Pick<IncomingMessage, "kind">>
): boolean {
  if (message.kind === "group") return false;
  const type = message.type.toLowerCase();
  return (
    (type === "normal" || type === "mail") &&
    normalizeSubject(message.subject ?? "").length > 0
  );
}

export function classifyMessage(
  message: Pick<IncomingMessage, "type" | "subject"> & Partial<Pick<IncomingMessage, "kind">>
): ConversationKind {
  if (message.kind) return message.kind;
  if (message.type.toLowerCase() === "groupchat") return "group";
  if (isMailMessage(message)) return "mail";
  return "direct";
}

export function createConversationIdentity(
  kind: ConversationKind,
  peerJid: string,
  subject?: string
): ConversationIdentity {
  const peer = bareJid(peerJid.trim());

  if (kind === "mail") {
    const normalizedSubject = normalizeSubject(subject ?? "");
    if (!normalizedSubject) {
      throw new Error("Für eine Mail-Nachricht ist ein Subject erforderlich.");
    }
    return {
      id: `mail:${normalizedSubject.toLowerCase()}`,
      kind,
      title: normalizedSubject,
      peerJid: peer,
    };
  }

  const key = peer.toLowerCase() || "unknown";
  return {
    id: `${kind}:${key}`,
    kind,
    title: peer || "Unbekannt",
    peerJid: peer,
  };
}

export function isOwnMessage(message: IncomingMessage, ownJid: string): boolean {
  return ownJid.length > 0 && bareJid(message.from) === bareJid(ownJid);
}

export function toChatMessage(
  message: IncomingMessage,
  ownJid: string
): ChatMessage {
  return { ...message, isOwn: isOwnMessage(message, ownJid) };
}

export function getConversationIdentity(
  message: IncomingMessage,
  ownJid: string
): ConversationIdentity {
  const kind = message.kind ?? classifyMessage(message);
  const peerJid = isOwnMessage(message, ownJid) ? message.to : message.from;
  return createConversationIdentity(kind, peerJid, message.subject);
}

export function normalizeSendMessageInput(
  input: SendMessageInput
): SendMessageInput {
  if (!["direct", "group", "mail"].includes(input.kind)) {
    throw new Error("Unbekannter Nachrichtentyp.");
  }

  const to = input.to.trim();
  const body = input.body.trim();
  if (!to) throw new Error("Eine Empfänger-JID ist erforderlich.");
  if (!body) throw new Error("Eine Nachricht darf nicht leer sein.");

  const subject = normalizeSubject(input.subject ?? "");
  if (input.kind === "mail" && !subject) {
    throw new Error("Für eine Mail-Nachricht ist ein Subject erforderlich.");
  }

  return {
    kind: input.kind,
    to,
    body,
    subject: input.kind === "mail" ? subject : undefined,
  };
}

export function createOutgoingMessage(
  input: SendMessageInput,
  ownJid: string,
  id: string,
  timestamp = new Date().toISOString()
): ChatMessage {
  const normalized = normalizeSendMessageInput(input);
  return {
    id,
    from: ownJid,
    to: normalized.to,
    type: normalized.kind === "group" ? "groupchat" : normalized.kind === "direct" ? "chat" : "normal",
    body: normalized.body,
    subject: normalized.subject,
    timestamp,
    kind: normalized.kind,
    isOwn: true,
  };
}
