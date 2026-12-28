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
  topicJid?: string;
  side?: string;
  channelJid?: string;
  actor?: string;
  entryId?: string;
  members?: string[];
  reactionTarget?: string;
  reaction?: string;
  corrects?: string;
  edited?: boolean;
  gap?: boolean;
  stranger?: boolean;
}

export interface ChatMessage extends IncomingMessage {
  isOwn: boolean;
  reactions?: Record<string, string>;
  previousBodies?: string[];
}

export interface SendMessageInput {
  to: string;
  body: string;
  kind: ConversationKind;
  subject?: string;
  recipients?: string[];
  mailService?: string;
}

export interface ConversationIdentity {
  id: string;
  kind: ConversationKind;
  title: string;
  peerJid: string;
  spaceJid?: string;
  channelId?: string;
  category?: string;
  position?: number;
  recipients?: string[];
  mailService?: string;
  side?: string;
  stranger?: boolean;
}

export function bareJid(jid: string): string {
  return (jid.trim().split("/")[0] ?? "").toLowerCase();
}

export function fullJid(jid: string): string {
  const trimmed = jid.trim();
  const slash = trimmed.indexOf("/");
  return slash < 0 ? bareJid(trimmed) : `${bareJid(trimmed.slice(0, slash))}/${trimmed.slice(slash + 1)}`;
}

export function normalizeSubject(subject: string): string {
  return subject.trim().replace(/\s+/g, " ");
}

export function classifyMessage(
  message: Pick<IncomingMessage, "type"> & Partial<Pick<IncomingMessage, "kind">>
): ConversationKind {
  if (message.kind) return message.kind;
  return message.type.toLowerCase() === "groupchat" ? "group" : "direct";
}

export function createConversationIdentity(
  kind: ConversationKind,
  peerJid: string,
  title?: string,
  options: Partial<ConversationIdentity> = {},
): ConversationIdentity {
  if (kind === "mail") {
    const topic = bareJid(peerJid);
    if (!topic || !topic.includes("@")) throw new Error("Eine Mail-Topic-JID ist erforderlich.");
    const side = options.side;
    return {
      id: `mail:${topic}${side ? `|side:${side}` : ""}`,
      kind,
      title: normalizeSubject(title ?? "") || (side ? `Side Letter · ${topic}` : topic),
      peerJid: topic,
      ...options,
    };
  }
  if (kind === "group") {
    const channel = fullJid(peerJid);
    const slash = channel.indexOf("/");
    if (slash < 0) throw new Error("Eine Gruppe benötigt eine vollständige Channel-JID.");
    const spaceJid = channel.slice(0, slash);
    const channelId = channel.slice(slash + 1);
    return {
      id: `group:${channel}`,
      kind,
      title: normalizeSubject(title ?? "") || channelId,
      peerJid: channel,
      spaceJid,
      channelId,
      ...options,
    };
  }
  const peer = bareJid(peerJid);
  if (!peer) throw new Error("Eine Gegenstellen-JID ist erforderlich.");
  return {
    id: `direct:${peer}`,
    kind,
    title: normalizeSubject(title ?? "") || peer,
    peerJid: peer,
    ...options,
  };
}

export function createMailDraftIdentity(subject: string, recipients: string[], mailService?: string): ConversationIdentity {
  const title = normalizeSubject(subject);
  const normalizedRecipients = recipients.map(bareJid).filter(Boolean);
  if (!title) throw new Error("Für ein neues Mail Topic ist ein Subject erforderlich.");
  if (normalizedRecipients.length === 0) throw new Error("Mindestens ein Mail-Empfänger ist erforderlich.");
  return {
    id: "mail:draft",
    kind: "mail",
    title,
    peerJid: "",
    recipients: normalizedRecipients,
    mailService: mailService?.trim().toLowerCase() || undefined,
  };
}

export function isOwnMessage(message: IncomingMessage, ownJid: string): boolean {
  return ownJid.length > 0 && bareJid(message.actor ?? message.from) === bareJid(ownJid);
}

export function toChatMessage(message: IncomingMessage, ownJid: string): ChatMessage {
  return { ...message, isOwn: isOwnMessage(message, ownJid) };
}

export function getConversationIdentity(message: IncomingMessage, ownJid: string): ConversationIdentity {
  const kind = message.kind ?? classifyMessage(message);
  if (kind === "mail") {
    const topic = message.topicJid ?? bareJid(message.to);
    return createConversationIdentity(kind, topic, message.subject, { recipients: message.members, side: message.side, stranger: message.stranger });
  }
  if (kind === "group") {
    const channel = message.channelJid ?? (isOwnMessage(message, ownJid) ? message.to : message.from);
    return createConversationIdentity(kind, channel, message.subject);
  }
  const peerJid = isOwnMessage(message, ownJid) ? message.to : message.from;
  return createConversationIdentity(kind, peerJid);
}

export function normalizeSendMessageInput(input: SendMessageInput): SendMessageInput {
  if (!["direct", "group", "mail"].includes(input.kind)) {
    throw new Error("Unbekannter Nachrichtentyp.");
  }
  const to = input.to.trim();
  const body = input.body.trim();
  if (!body) throw new Error("Eine Nachricht darf nicht leer sein.");
  if (input.kind !== "mail" && !to) throw new Error("Eine Empfänger-JID ist erforderlich.");
  if (input.kind === "group") {
    const channel = fullJid(to);
    if (!channel.includes("/")) throw new Error("Gruppennachrichten benötigen eine volle Channel-JID.");
    return { kind: input.kind, to: channel, body };
  }
  if (input.kind === "direct") return { kind: input.kind, to: bareJid(to), body };
  const subject = normalizeSubject(input.subject ?? "");
  const recipients = Array.from(new Set(input.recipients?.map(bareJid).filter(Boolean) ?? []));
  if (!to && !subject) throw new Error("Für ein neues Mail Topic ist ein Subject erforderlich.");
  if (!to && recipients.length === 0) throw new Error("Für ein neues Mail Topic sind Empfänger erforderlich.");
  return {
    kind: input.kind,
    to: to ? bareJid(to) : "",
    body,
    subject: subject || undefined,
    recipients,
    mailService: input.mailService?.trim().toLowerCase() || undefined,
  };
}

export function createOutgoingMessage(
  input: SendMessageInput,
  ownJid: string,
  id: string,
  timestamp = new Date().toISOString(),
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
    topicJid: normalized.kind === "mail" ? normalized.to || undefined : undefined,
    channelJid: normalized.kind === "group" ? normalized.to : undefined,
    members: normalized.recipients,
    isOwn: true,
  };
}
