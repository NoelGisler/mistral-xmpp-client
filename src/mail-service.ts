import xml, { Element } from "@xmpp/xml";
import type { PublicKey } from "openpgp";
import {
  bareJid,
  createOutgoingMessage,
  normalizeSendMessageInput,
  type ChatMessage,
  type IncomingMessage,
  type SendMessageInput,
} from "./messages.js";
import {
  buildCertificateRequest,
  buildContent,
  buildHistoryRequest,
  buildKeysPublish,
  buildKeysRequest,
  buildLetter,
  buildMailPosition,
  buildMailboxRequest,
  buildPost,
  buildResealRequest,
  buildSupplyRequest,
  MAIL_NAMESPACE,
  parseContent,
  parseHistoryMissing,
  parseKeys,
  parseLetter,
  parseMailbox,
  parseMailEntry,
  parsePostedEntry,
  randomTopicJid,
  validateContentAuthor,
  validateRecordChain,
  validateRecordLetter,
  validateRecordTransition,
  verifyRecord,
  type MailEntry,
  type MailLetter,
  type MailTopicState,
} from "./protocols/mail-topics.js";
import {
  decryptMailBackup,
  encryptMailBackup,
  generateMailIdentity,
  importMailCertificate,
  importMailIdentity,
  openMailLetter,
  resealSessionKey,
  sealMailLetter,
  signMailXml,
  verifyMailSignature,
  type MailIdentity,
} from "./protocols/openpgp.js";
import {
  buildRecoveryBackupMark,
  buildRecoveryCodeRegistration,
  buildRecoveryListRequest,
  generateRecoveryCode,
  normalizeRecoveryCode,
  parseRecoveryList,
  recoveryCodeId,
  type RecoveryList,
} from "./protocols/recovery.js";
import { encodeBase64 } from "./protocols/binary.js";
import { native } from "./tauri.js";

const DISCO_ITEMS = "http://jabber.org/protocol/disco#items";
const DISCO_INFO = "http://jabber.org/protocol/disco#info";

export interface MailServiceHooks {
  account(): string;
  ownJid(): string;
  iq(type: "get" | "set", child: Element, to?: string): Promise<Element>;
  emitMessage(message: IncomingMessage): void;
  emitError(message: string): void;
}

export interface MailSetupChallenge {
  generated: boolean;
  code?: string;
  currentId?: string;
  previous?: string;
  requiresCode: boolean;
  list: RecoveryList;
}

interface CachedCertificate {
  key: PublicKey;
  fingerprint: string;
  updated: number;
}

interface ProcessedEntry {
  entry: MailEntry;
  letter?: MailLetter;
  gap: boolean;
  sessionKey?: string;
}

export class MailService {
  private identity: MailIdentity | null = null;
  private readonly certificates = new Map<string, CachedCertificate>();
  private readonly topics = new Map<string, MailTopicState>();
  private readonly processed = new Map<string, ProcessedEntry>();
  private readonly emitted = new Set<string>();
  private mailboxCursor: string | undefined;
  private mailService: string | undefined;
  private mailboxChain: Promise<void> = Promise.resolve();
  private readonly historyRequests = new Set<string>();
  private readonly acceptedTopics = new Set<string>();
  private readonly strangerTopics = new Set<string>();

  constructor(private readonly hooks: MailServiceHooks) {}

  get ready(): boolean {
    return this.identity !== null;
  }

  get service(): string | undefined {
    return this.mailService;
  }

  get identityFingerprint(): string | undefined {
    return this.identity?.fingerprint;
  }

  async initialize(recoveryCode?: string, configuredService?: string): Promise<boolean> {
    const account = this.hooks.account();
    this.mailService = configuredService?.trim().toLowerCase() || undefined;
    this.mailboxCursor = await native.mailCursorLoad(account).catch(() => null) ?? undefined;
    const storedKey = await native.mailKeyLoad(account).catch(() => null);
    const storedCode = await native.recoveryCodeLoad(account).catch(() => null);
    let localIdentity: MailIdentity | null = null;
    if (storedKey) localIdentity = await importMailIdentity(storedKey, account);
    let keys: { certificate?: string; keyBackup?: string } = {};
    try {
      const response = await this.hooks.iq("get", buildKeysRequest());
      keys = parseKeys(response);
    } catch (error) {
      if (!isItemNotFound(error)) throw error;
    }
    if (keys.certificate) {
      const published = await importMailCertificate(keys.certificate, account);
      const fingerprint = published.getFingerprint();
      if (localIdentity && localIdentity.fingerprint !== fingerprint) {
        throw new Error("Der veröffentlichte Mail-Key unterscheidet sich vom lokalen Key.");
      }
      if (!localIdentity) {
        const code = recoveryCode ? normalizeRecoveryCode(recoveryCode) : storedCode;
        if (!code) return false;
        if (!keys.keyBackup) throw new Error("Der Server hat kein Mail-Key-Backup geliefert.");
        localIdentity = await decryptMailBackup(keys.keyBackup, normalizeRecoveryCode(code), account);
        if (localIdentity.fingerprint !== fingerprint) throw new Error("Mail-Backup passt nicht zum Zertifikat.");
        await native.mailKeySave(account, localIdentity.privateKeyArmored);
        await native.recoveryCodeSave(account, normalizeRecoveryCode(code));
      }
      this.identity = localIdentity;
      this.certificates.set(account, {
        key: localIdentity.publicKey,
        fingerprint,
        updated: Date.now(),
      });
    }
    if (!this.identity) return false;
    if (!this.mailService) this.mailService = await this.discoverMailService().catch(() => undefined);
    await this.fetchMailbox();
    return true;
  }

  async prepareSetup(recoveryCode?: string): Promise<MailSetupChallenge> {
    const account = this.hooks.account();
    const response = await this.hooks.iq("get", buildRecoveryListRequest());
    const list = parseRecoveryList(response);
    const stored = await native.recoveryCodeLoad(account).catch(() => null);
    const candidate = recoveryCode?.trim() || stored || "";
    if (candidate) {
      const code = normalizeRecoveryCode(candidate);
      const id = await recoveryCodeId(code);
      const known = list.id === id || list.backups.some((backup) => backup.code === id);
      if (!known) throw new Error("Der Recovery-Code passt zu keinem bekannten Backup.");
      return {
        generated: false,
        code,
        currentId: list.id,
        previous: list.id,
        requiresCode: false,
        list,
      };
    }
    if (list.id || list.backups.length > 0) {
      return {
        generated: false,
        currentId: list.id,
        previous: list.id,
        requiresCode: true,
        list,
      };
    }
    const code = generateRecoveryCode();
    return {
      generated: true,
      code,
      currentId: await recoveryCodeId(code),
      previous: list.id,
      requiresCode: false,
      list,
    };
  }

  async completeSetup(challenge: MailSetupChallenge, enteredCode?: string): Promise<void> {
    const account = this.hooks.account();
    const code = normalizeRecoveryCode(enteredCode || challenge.code || "");
    const id = await recoveryCodeId(code);
    const currentResponse = await this.hooks.iq("get", buildRecoveryListRequest());
    const current = parseRecoveryList(currentResponse);
    if (challenge.generated) {
      if (id !== challenge.currentId) throw new Error("Bestätigter Recovery-Code passt nicht zur Setup-Anfrage.");
      if (current.id !== challenge.list.id) throw new Error("Recovery-Code wurde gleichzeitig geändert.");
      await this.hooks.iq("set", buildRecoveryCodeRegistration(id, current.id));
    } else if (!current.id && current.backups.some((backup) => backup.code === id)) {
      await this.hooks.iq("set", buildRecoveryCodeRegistration(id));
    } else {
      if (!current.id || current.id !== id) {
        throw new Error("Für ein neues Backup wird der aktuelle Recovery-Code benötigt.");
      }
    }
    const storedKey = await native.mailKeyLoad(account).catch(() => null);
    const identity = storedKey
      ? await importMailIdentity(storedKey, account)
      : await generateMailIdentity(account);
    await native.mailKeySave(account, identity.privateKeyArmored);
    await native.recoveryCodeSave(account, code);
    const backup = await encryptMailBackup(identity, code);
    await this.hooks.iq("set", buildKeysPublish(identity.certificate, backup));
    await this.hooks.iq("set", buildRecoveryBackupMark(id, [MAIL_NAMESPACE]));
    this.identity = identity;
    this.certificates.set(account, {
      key: identity.publicKey,
      fingerprint: identity.fingerprint,
      updated: Date.now(),
    });
    if (!this.mailService) this.mailService = await this.discoverMailService();
    await this.fetchMailbox();
  }

  async send(input: SendMessageInput): Promise<ChatMessage> {
    const identity = this.requireIdentity();
    const normalized = normalizeSendMessageInput(input);
    const account = this.hooks.account();
    const sent = new Date().toISOString();
    const existing = normalized.to ? this.topics.get(topicKey(normalized.to)) : undefined;
    const topic = normalized.to || randomTopicJid(normalized.mailService || await this.discoverMailService());
    const start = !normalized.to;
    const recipients = start
      ? [account, ...(normalized.recipients ?? []).filter((jid) => jid !== account)]
      : existing?.members.map((member) => member.jid) ?? [];
    if (recipients.length === 0) {
      throw new Error("Der Member-Stand des Mail Topics ist unbekannt; Mailbox oder History zuerst laden.");
    }
    if (existing?.ended) throw new Error("Das Mail Topic ist beendet; Reopen benötigt noch einen Bestätigungsdialog.");
    const subject = start ? normalized.subject! : existing?.subject ?? normalized.subject;
    if (!subject) throw new Error("Der Betreff des Mail Topics ist unbekannt.");
    const certificates = await this.recipientCertificates(recipients, topic, identity);
    const content = buildContent({
      from: account,
      sent,
      text: normalized.body,
    }).toString();
    const signedContent = await signMailXml(content, identity, new Date(sent));
    const change = start ? xml("start", { xmlns: MAIL_NAMESPACE }) : undefined;
    const letter = buildLetter({
      topic,
      sent,
      subject,
      recipients,
      content: signedContent,
      change,
      seen: existing?.latestEntryId,
    });
    const sealed = await sealMailLetter({
      letterXml: letter.toString(),
      identity,
      recipients: certificates,
      date: new Date(sent),
    });
    const post = buildPost({
      change,
      keyPackets: sealed.keyPackets,
      recipients,
      data: sealed.data,
      keyHash: sealed.keyHash,
      size: sealed.size,
      sha256: sealed.sha256,
    });
    const response = await this.hooks.iq("set", post, topic);
    const entry = await parsePostedEntry(response);
    await this.verifyEntryRecord(entry);
    const parsedLetter = parseLetter(letter.toString());
    validateRecordLetter(entry, parsedLetter);
    if (entry.record.author !== account || !entry.record.data ||
        entry.record.data.size !== sealed.size || entry.record.data.sha256 !== sealed.sha256 ||
        entry.record.data.keyHash !== sealed.keyHash) {
      throw new Error("Posted Record passt nicht zum gesendeten Letter.");
    }
    const previous = existing ?? (start ? undefined : this.topics.get(topicKey(topic)));
    validateRecordChain(entry.record, previous);
    validateRecordTransition(entry, parsedLetter, previous);
    this.processed.set(entry.record.id, { entry, letter: parsedLetter, gap: false, sessionKey: sealed.sessionKey });
    this.advanceTopic(entry.record.id);
    this.acceptedTopics.add(topicKey(topic));
    this.strangerTopics.delete(topicKey(topic));
    const outgoing = createOutgoingMessage({
      ...normalized,
      to: topic,
      subject,
      recipients,
    }, this.hooks.ownJid(), entry.record.id, sent);
    outgoing.entryId = entry.record.id;
    outgoing.topicJid = topic;
    outgoing.members = recipients;
    this.emitted.add(entry.record.id);
    return outgoing;
  }

  async handleStanza(stanza: Element): Promise<boolean> {
    const fresh = stanza.getChild("new", MAIL_NAMESPACE);
    if (fresh) {
      await this.fetchMailbox();
      return true;
    }
    if (stanza.getChild("positions", MAIL_NAMESPACE)) return true;
    return false;
  }

  async markRead(topic: string, entryId: string, side?: string): Promise<void> {
    this.requireIdentity();
    if (this.strangerTopics.has(topicKey(topic, side)) || this.processed.get(entryId)?.gap) return;
    await this.hooks.iq("set", buildMailPosition(entryId, entryId, side), bareJid(topic));
  }

  async resealKeys(topic: string, jid: string, entryIds: string[], side?: string): Promise<void> {
    this.requireIdentity();
    const certificate = await this.certificate(jid, topic);
    const keys: { entry: string; packet: string }[] = [];
    for (const entryId of entryIds.slice(0, 100)) {
      const processed = this.processed.get(entryId);
      if (!processed?.sessionKey) continue;
      const packet = await resealSessionKey({
        sessionKey: processed.sessionKey,
        certificate,
      });
      keys.push({ entry: entryId, packet });
    }
    if (keys.length === 0) throw new Error("Keine lokalen Session Keys für das Reseal vorhanden.");
    await this.hooks.iq("set", buildResealRequest({ jid, keys, side }), bareJid(topic));
  }

  async supplyEntries(topic: string, entryIds: string[]): Promise<void> {
    this.requireIdentity();
    const entries: Element[] = [];
    for (const entryId of entryIds) {
      const processed = this.processed.get(entryId);
      if (!processed) continue;
      const entry = xml("entry", { xmlns: MAIL_NAMESPACE },
        xml("record", {}, encodeBase64(processed.entry.record.bytes)),
        ...(processed.entry.data ? [xml("data", {}, processed.entry.data)] : []),
      );
      entries.push(entry);
    }
    if (entries.length === 0) throw new Error("Keine lokalen Entries für das Supply vorhanden.");
    await this.hooks.iq("set", buildSupplyRequest(entries), bareJid(topic));
  }

  async fetchMailbox(after?: string): Promise<void> {
    const task = this.mailboxChain.catch(() => undefined).then(() => this.fetchMailboxInner(after));
    this.mailboxChain = task;
    return task;
  }

  private async fetchMailboxInner(after?: string): Promise<void> {
    this.requireIdentity();
    let cursor = after ?? this.mailboxCursor;
    for (let page = 0; page < 20; page += 1) {
      const response = await this.hooks.iq("get", buildMailboxRequest(cursor));
      const mailbox = parseMailbox(response);
      if (mailbox.gap) {
        cursor = undefined;
        this.mailboxCursor = undefined;
        continue;
      }
      for (const element of mailbox.entries) {
        await this.processEntry(element, element.attrs.topic);
      }
      if (mailbox.cursor) {
        this.mailboxCursor = mailbox.cursor;
        await native.mailCursorSave(this.hooks.account(), mailbox.cursor);
      }
      if (mailbox.complete) return;
      if (!mailbox.cursor || mailbox.cursor === cursor) throw new Error("Mailbox-Cursor blieb stehen.");
      cursor = mailbox.cursor;
    }
    throw new Error("Mailbox hat zu viele Seiten.");
  }

  private async processEntry(element: Element, topicFallback?: string): Promise<void> {
    const entry = await parseMailEntry(element, topicFallback);
    if (this.emitted.has(entry.record.id)) return;
    await this.verifyEntryRecord(entry);
    const key = topicKey(entry.record.topic, entry.record.side);
    const previous = this.topics.get(key);
    if (!previous && entry.record.author !== this.hooks.account() && !this.acceptedTopics.has(key)) {
      this.strangerTopics.add(key);
    }
    const stranger = this.strangerTopics.has(key);
    let gap = false;
    let chainValid = true;
    try {
      validateRecordChain(entry.record, previous);
    } catch {
      chainValid = false;
      gap = true;
      if (entry.record.previous) await this.fetchHistory(entry.record.topic, entry.record.previous, entry.record.side);
    }
    let letter: MailLetter | undefined;
    let sessionKey: string | undefined;
    if (entry.data && entry.record.data) {
      const identity = this.requireIdentity();
      if (!entry.record.author) throw new Error("Letter-Record ohne Autor.");
      const author = await this.certificate(entry.record.author, entry.record.topic);
      const opened = await openMailLetter({
        keyPackets: entry.keyPackets.map((key) => key.packet),
        data: entry.data,
        keyHash: entry.record.data.keyHash,
        size: entry.record.data.size,
        sha256: entry.record.data.sha256,
        identity,
        authorCertificate: author,
      });
      sessionKey = encodeBase64(opened.sessionKey);
      letter = parseLetter(opened.xml);
      validateRecordLetter(entry, letter);
      if (chainValid) validateRecordTransition(entry, letter, previous);
      if (letter.content) {
        const contentXml = await verifyMailSignature(letter.content, author, "content");
        const content = parseContent(contentXml);
        validateContentAuthor(letter, content, entry.record.author);
        if (content.unknownElements.length > 0) {
          this.hooks.emitError(`Dieser Letter enthält unbekannte Elemente: ${content.unknownElements.join(", ")}`);
        }
        let corrects = letter.corrects;
        let edited = content.edited;
        if (corrects) {
          const target = this.processed.get(corrects);
          if (!target || target.entry.record.author !== entry.record.author ||
              target.entry.record.topic !== entry.record.topic || target.entry.record.side !== entry.record.side) {
            corrects = undefined;
            edited = false;
          }
        }
        this.emitted.add(entry.record.id);
        this.processed.set(entry.record.id, { entry, letter, gap, sessionKey });
        this.hooks.emitMessage({
          id: entry.record.id,
          entryId: entry.record.id,
          from: entry.record.author,
          to: entry.record.topic,
          type: "normal",
          body: content.text,
          subject: letter.subject ?? previous?.subject,
          timestamp: entry.record.received,
          kind: "mail",
          topicJid: entry.record.topic,
          side: entry.record.side,
          members: entry.record.members.map((member) => member.jid),
          seq: entry.record.number,
          reactionTarget: undefined,
          corrects,
          edited,
          gap,
          stranger,
        });
        await this.sendDelivered(entry, letter, gap, stranger);
        this.advanceTopic(entry.record.id);
        return;
      }
      if (letter.reactions) {
        this.emitted.add(entry.record.id);
        this.processed.set(entry.record.id, { entry, letter, gap, sessionKey });
        this.hooks.emitMessage({
          id: entry.record.id,
          entryId: entry.record.id,
          from: entry.record.author,
          to: entry.record.topic,
          type: "normal",
          body: "",
          timestamp: entry.record.received,
          kind: "mail",
          topicJid: entry.record.topic,
          side: entry.record.side,
          reactionTarget: letter.reactions.target,
          reaction: letter.reactions.emoji,
          gap,
          stranger,
        });
        await this.sendDelivered(entry, letter, gap, stranger);
        this.advanceTopic(entry.record.id);
        return;
      }
    }
    if (chainValid) validateRecordTransition(entry, letter, previous);
    this.emitted.add(entry.record.id);
    this.processed.set(entry.record.id, { entry, letter, gap, sessionKey });
    this.hooks.emitMessage({
      id: entry.record.id,
      entryId: entry.record.id,
      from: entry.record.author ?? entry.record.topic,
      to: entry.record.topic,
      type: "normal",
      body: entry.record.change ? `Topic geändert: ${entry.record.change.getName()}` : "Topic-Eintrag ohne Letter.",
      timestamp: entry.record.received,
      kind: "mail",
      topicJid: entry.record.topic,
      side: entry.record.side,
      members: entry.record.members.map((member) => member.jid),
      seq: entry.record.number,
      gap,
      stranger,
    });
    await this.sendDelivered(entry, letter, gap, stranger);
    this.advanceTopic(entry.record.id);
  }

  private async sendDelivered(entry: MailEntry, letter: MailLetter | undefined, gap: boolean, stranger: boolean): Promise<void> {
    if (!letter || gap || stranger) return;
    await this.hooks.iq("set", buildMailPosition(entry.record.id, undefined, entry.record.side), entry.record.topic)
      .catch((error: unknown) => this.hooks.emitError(errorMessage(error)));
  }

  private advanceTopic(entryId: string): void {
    let changed = true;
    while (changed) {
      changed = false;
      for (const [candidateId, candidate] of this.processed) {
        const key = topicKey(candidate.entry.record.topic, candidate.entry.record.side);
        const current = this.topics.get(key);
        const record = candidate.entry.record;
        const follows = current
          ? record.part === current.part
            ? record.number === current.number + 1 && record.previous === current.latestEntryId
            : record.number === 1 && record.previous === current.latestEntryId
          : record.number === 1 && record.previous === undefined;
        if (!follows) continue;
        try {
          validateRecordTransition(candidate.entry, candidate.letter, current);
        } catch (error) {
          this.hooks.emitError(errorMessage(error));
          continue;
        }
        this.topics.set(key, {
          jid: record.topic,
          side: record.side,
          subject: candidate.letter?.subject ?? current?.subject ?? record.topic,
          members: record.members,
          part: record.part,
          number: record.number,
          latestEntryId: record.id,
          latestReceived: record.received,
          ended: record.ended,
        });
        if (candidate.gap && this.emitted.has(candidateId)) {
          candidate.gap = false;
        }
        changed = true;
      }
    }
  }

  private async fetchHistory(topic: string, before: string, side?: string): Promise<void> {
    const key = `${topic}|${side ?? ""}|${before}`;
    if (this.historyRequests.has(key)) return;
    this.historyRequests.add(key);
    const response = await this.hooks.iq("get", buildHistoryRequest(before, 20, side), topic);
    const history = response.getChild("history", MAIL_NAMESPACE);
    if (!history) return;
    const entries = history.getChildren("entry", MAIL_NAMESPACE).reverse();
    for (const entry of entries) await this.processEntry(entry, topic);
  }

  private async verifyEntryRecord(entry: MailEntry): Promise<void> {
    const service = entry.record.topic.slice(entry.record.topic.indexOf("@") + 1);
    const certificate = await this.certificate(service, entry.record.topic);
    await verifyRecord(entry, certificate);
  }

  private async recipientCertificates(
    recipients: string[],
    topic: string,
    identity: MailIdentity,
  ): Promise<Map<string, PublicKey>> {
    const result = new Map<string, PublicKey>();
    for (const jid of recipients) {
      result.set(jid, jid === this.hooks.account()
        ? identity.publicKey
        : await this.certificate(jid, topic));
    }
    return result;
  }

  private async certificate(jid: string, topic?: string): Promise<PublicKey> {
    const normalized = bareJid(jid);
    const cached = this.certificates.get(normalized);
    if (cached && Date.now() - cached.updated < 86_400_000) return cached.key;
    const response = await this.hooks.iq("get", buildCertificateRequest(topic), normalized);
    const element = response.getChild("certificate", MAIL_NAMESPACE);
    const encoded = element?.getText().trim();
    if (!encoded) throw new Error(`Kein Mail-Zertifikat für ${normalized}.`);
    const key = await importMailCertificate(encoded, normalized);
    const fingerprint = key.getFingerprint();
    if (cached && cached.fingerprint !== fingerprint) {
      throw new Error(`Mail-Key von ${normalized} hat sich geändert; bitte zuerst verifizieren.`);
    }
    this.certificates.set(normalized, { key, fingerprint, updated: Date.now() });
    return key;
  }

  private async discoverMailService(): Promise<string> {
    if (this.mailService) return this.mailService;
    const account = this.hooks.account();
    const domain = account.slice(account.indexOf("@") + 1);
    const items = await this.hooks.iq("get", xml("query", { xmlns: DISCO_ITEMS }), domain);
    const query = items.getChild("query", DISCO_ITEMS);
    for (const item of query?.getChildren("item", DISCO_ITEMS) ?? []) {
      const jid = item.attrs.jid;
      if (!jid) continue;
      try {
        const info = await this.hooks.iq("get", xml("query", { xmlns: DISCO_INFO }), jid);
        const infoQuery = info.getChild("query", DISCO_INFO);
        const identities = infoQuery?.getChildren("identity", DISCO_INFO) ?? [];
        const features = infoQuery?.getChildren("feature", DISCO_INFO) ?? [];
        if (identities.some((identity) => identity.attrs.category === "collaboration" && identity.attrs.type === "mail-topics") &&
            features.some((feature) => feature.attrs.var === MAIL_NAMESPACE)) {
          const service = jid.toLowerCase();
          this.mailService = service;
          return service;
        }
      } catch {
      }
    }
    throw new Error("Kein Mail-Topics-Service wurde per Service Discovery gefunden.");
  }

  private requireIdentity(): MailIdentity {
    if (!this.identity) throw new Error("Mail Topics ist noch nicht eingerichtet oder der Recovery-Code fehlt.");
    return this.identity;
  }
}

function topicKey(topic: string, side?: string): string {
  return `${bareJid(topic)}|${side ?? ""}`;
}

function isItemNotFound(error: unknown): boolean {
  const candidate = error as { condition?: string; message?: string };
  return candidate?.condition === "item-not-found" || errorMessage(error).includes("item-not-found");
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
