import xml, { Element } from "@xmpp/xml";
import {
  bareJid,
  createOutgoingMessage,
  normalizeSendMessageInput,
  type ChatMessage,
  type IncomingMessage,
  type SendMessageInput,
} from "./messages.js";
import {
  buildContent,
  buildEncryptedPosition,
  buildHistoryRequest,
  buildLetter,
  buildMailAccountGet,
  buildMailAccountSet,
  buildMailboxRequest,
  buildObtained,
  buildPost,
  buildPositionsGet,
  buildPrepare,
  buildReceipt,
  buildSigningKeysGet,
  buildSupply,
  buildWanted,
  MAIL_NAMESPACE,
  MLS_NAMESPACE,
  parseContent,
  parseMailAccount,
  parseMailbox,
  parseMailEntry,
  parseMailPositions,
  parsePosted,
  parsePrepared,
  parseReceipt,
  parseSigningKeys,
  parseLetter,
  randomSideId,
  randomTopicJid,
  validateContentAuthor,
  validateRecordChain,
  validateRecordLetter,
  type MailEntry,
  type MailLetter,
  type MailTopicState,
} from "./protocols/mail-topics.js";
import {
  decodeAndVerifyMailCertificate,
  encodeMailCertificate,
  generateMailSignatureKey,
  generateRandomBytes,
  importMailSignatureKey,
  importMailSignaturePublicKey,
  openAesGcm,
  openMailReceipt,
  sealAesGcm,
  sealMailReceipt,
  signJws,
  unwrapKeyAesKw,
  verifyJws,
  wrapKeyAesKw,
  base64url,
  fromBase64url,
  encodeBase64,
  decodeBase64,
  sha256,
  equalBytes,
  type MailCertificate,
  type MailSignatureKeyPair,
} from "./protocols/mail-crypto.js";
import { parseXmlElement } from "./protocols/envelope.js";
import { MAIL_PADDING_LENGTHS, padSpaces, trimSpaces } from "./protocols/padding.js";
import { native } from "./tauri.js";

const DISCO_ITEMS = "http://jabber.org/protocol/disco#items";
const DISCO_INFO = "http://jabber.org/protocol/disco#info";

export interface MailServiceHooks {
  account(): string;
  ownJid(): string;
  iq(type: "get" | "set", child: Element, to?: string): Promise<Element>;
  emitMessage(message: IncomingMessage): void;
  emitError(message: string): void;
  mlsGroupState(conversationJid: string): Promise<{ groupId: string; epoch: number; groupInfo: string } | null>;
  mlsCreateFromParameters(conversationJid: string, groupIdB64: string, extensionsB64: string): Promise<{ groupId: string; epoch: number }>;
  mlsStoreProposal(conversationJid: string, proposalB64: string): Promise<void>;
  mlsCommitPending(conversationJid: string): Promise<{ commit: string; welcome: string | null; groupInfo: string | null; epoch: number }>;
  mlsExportTopicKey(conversationJid: string): Promise<string>;
  mlsExportPendingTopicKey(conversationJid: string): Promise<string>;
  mlsConfirmCommit(conversationJid: string, epoch: number): Promise<void>;
  mlsAbortPendingCommit(conversationJid: string): Promise<void>;
  mlsHasPendingProposals(conversationJid: string): Promise<boolean>;
  mlsMailCreateGroupInfo(conversationJid: string): Promise<string>;
  createMailCertificate(mailSignatureKey: Uint8Array, notBefore: number): Promise<Uint8Array>;
  deviceId(): Promise<string>;
}

export interface MailSetupChallenge {
  enabled: boolean;
  lost: boolean;
}

interface ProcessedEntry {
  entry: MailEntry;
  letter?: MailLetter;
  gap: boolean;
  letterKey?: Uint8Array;
}

interface StoredMailState {
  mailSignatureKey: MailSignatureKeyPair;
  mailCertificate: MailCertificate;
}

export class MailService {
  private state: StoredMailState | null = null;
  private enabled = false;
  private restoring = false;
  private readonly topics = new Map<string, MailTopicState>();
  private readonly processed = new Map<string, ProcessedEntry>();
  private readonly emitted = new Set<string>();
  private readonly topicKeys = new Map<string, Uint8Array>();
  private readonly serviceSigningKeys = new Map<string, { key: CryptoKey; from?: string; until?: string }>();
  private readonly receiptVersions = new Map<string, number>();
  private readonly readPositions = new Map<string, string>();
  private readonly unreadable = new Map<string, Set<string>>();
  private readonly readReceipts = new Map<string, { member: string; version: number; read?: string; unreadable: string[] }>();
  private readonly pendingHold = new Set<string>();
  private readonly pendingRelease = new Set<string>();
  private mailboxCursor: string | undefined;
  private mailService: string | undefined;
  private mailboxChain: Promise<void> = Promise.resolve();
  private readonly historyRequests = new Set<string>();
  private readonly acceptedTopics = new Set<string>();
  private readonly strangerTopics = new Set<string>();

  constructor(private readonly hooks: MailServiceHooks) {}

  get ready(): boolean {
    return this.enabled && this.state !== null;
  }

  get service(): string | undefined {
    return this.mailService;
  }

  async initialize(configuredService?: string): Promise<boolean> {
    const account = this.hooks.account();
    this.mailService = configuredService?.trim().toLowerCase() || undefined;
    this.mailboxCursor = await native.mailCursorLoad(account).catch(() => null) ?? undefined;

    const stored = await this.loadStoredState(account);
    const response = await this.hooks.iq("get", buildMailAccountGet()).catch(() => null);
    const info = response ? parseMailAccount(response) : null;
    if (!info?.enabled) return false;
    this.enabled = true;
    if (stored) {
      this.state = stored;
    } else {
      this.state = await this.createMailState(account);
      await this.saveStoredState(account, this.state);
    }

    if (!this.mailService) this.mailService = await this.discoverMailService().catch(() => undefined);
    await this.loadServiceSigningKeys();
    await this.loadLocalData(account);
    await this.fetchMailbox();
    return true;
  }

  async prepareSetup(): Promise<MailSetupChallenge> {
    const response = await this.hooks.iq("get", buildMailAccountGet());
    const info = parseMailAccount(response);
    if (!info) throw new Error("Der Server unterstützt Mail Topics nicht.");
    return { enabled: info.enabled, lost: info.lost };
  }

  async completeSetup(challenge: MailSetupChallenge, lost = false): Promise<void> {
    const account = this.hooks.account();
    const currentResponse = await this.hooks.iq("get", buildMailAccountGet());
    const current = parseMailAccount(currentResponse);
    if (!current || current.enabled !== challenge.enabled || current.lost !== challenge.lost) {
      throw new Error("Die Mail-Account-Einstellungen wurden gleichzeitig geändert.");
    }
    const existing = await this.loadStoredState(account);
    const state = existing ?? await this.createMailState(account);
    await this.hooks.iq("set", buildMailAccountSet({ enabled: true, lost }));
    await this.saveStoredState(account, state);
    this.state = state;
    this.enabled = true;
    if (!this.mailService) this.mailService = await this.discoverMailService();
    await this.loadServiceSigningKeys();
    await this.loadLocalData(account);
    await this.fetchMailbox();
  }

  async send(input: SendMessageInput): Promise<ChatMessage> {
    return this.sendWithRetry(input, 0);
  }

  private async sendWithRetry(input: SendMessageInput, attempt: number): Promise<ChatMessage> {
    const state = this.requireState();
    const normalized = normalizeSendMessageInput(input);
    const account = this.hooks.account();
    const sent = new Date().toISOString();
    const existing = normalized.to ? this.topics.get(makeTopicKey(normalized.to)) : undefined;
    const topic = normalized.to || randomTopicJid(normalized.mailService || await this.discoverMailService());
    const start = !normalized.to;
    const side = (normalized as { side?: string }).side;
    const conversationJid = side ? `${topic}/${side}` : topic;
    let recipients = start
      ? [account, ...(normalized.recipients ?? []).filter((jid) => jid !== account)]
      : existing?.members.map((member) => member.jid) ?? [];
    if (recipients.length === 0) {
      throw new Error("Der Member-Stand des Mail Topics ist unbekannt; Mailbox oder History zuerst laden.");
    }
    if (existing?.ended) throw new Error("Das Mail Topic ist beendet.");
    const subject = start ? normalized.subject! : existing?.subject ?? normalized.subject;
    if (!subject) throw new Error("Der Betreff des Mail Topics ist unbekannt.");

    const deviceIdHex = await this.hooks.deviceId();
    const change = start ? xml("start", { xmlns: MAIL_NAMESPACE }) : undefined;

    const localState = await this.hooks.mlsGroupState(conversationJid);
    const prepare = buildPrepare({
      deviceId: deviceIdHex,
      change,
      recipients,
      groupId: localState?.groupId,
      epoch: localState?.epoch,
      side,
    });
    const prepareResponse = await this.hooks.iq("set", prepare, topic);
    const prepared = parsePrepared(prepareResponse);

    if (prepared.refused.length > 0) {
      recipients = recipients.filter((jid) => !prepared.refused.includes(jid));
      if (recipients.length === 0) throw new Error("Alle Empfänger haben die Einladung abgelehnt.");
      this.hooks.emitError(`Nicht hinzufügbar: ${prepared.refused.join(", ")}`);
      if (attempt < 2) return this.sendWithRetry({ ...input, recipients }, attempt + 1);
    }
    if (prepared.noDevice.length > 0) {
      this.hooks.emitError(`Noch kein Gerät erreichbar: ${prepared.noDevice.join(", ")}`);
    }

    let createElement: Element | undefined;
    let groupId = localState?.groupId ?? "";
    let baseEpoch = localState?.epoch ?? 0;

    if (prepared.parameters) {
      const params = prepared.parameters;
      const serverGroupId = params.attrs["group-id"];
      const extensions = params.getChildText("extensions", MLS_NAMESPACE);
      if (!serverGroupId || !extensions) throw new Error("MLS-Parameter unvollständig.");
      if (params.attrs.suite !== "0x0001") throw new Error("Nicht unterstützte Ciphersuite.");
      await this.hooks.mlsCreateFromParameters(conversationJid, serverGroupId, extensions);
      const groupInfo = await this.hooks.mlsMailCreateGroupInfo(conversationJid);
      createElement = xml("create", { xmlns: MLS_NAMESPACE },
        xml("group-info", {}, groupInfo),
      );
      groupId = serverGroupId;
      baseEpoch = 0;
    }

    if (prepared.join) {
      throw new Error("MLS-Beitritt über External Commit ist noch nicht implementiert.");
    }

    for (const commitEl of prepared.commits) {
      const handshake = commitEl.getChildText("handshake", MLS_NAMESPACE);
      if (handshake) {
        await this.hooks.mlsStoreProposal(conversationJid, handshake).catch(() => undefined);
      }
    }

    let commitElement: Element | undefined;
    let letterEpoch = baseEpoch;
    let topicKeyB64: string;
    let hasPendingCommit = false;

    if (prepared.proposals) {
      const proposalEls = prepared.proposals.getChildren("proposal", MLS_NAMESPACE);
      for (const proposalEl of proposalEls) {
        const proposalB64 = proposalEl.getText().trim();
        if (proposalB64) await this.hooks.mlsStoreProposal(conversationJid, proposalB64);
      }
    }

    if (await this.hooks.mlsHasPendingProposals(conversationJid)) {
      const commitData = await this.hooks.mlsCommitPending(conversationJid);
      hasPendingCommit = true;
      letterEpoch = commitData.epoch;
      topicKeyB64 = await this.hooks.mlsExportPendingTopicKey(conversationJid);
      commitElement = xml("commit", {
        xmlns: MLS_NAMESPACE,
        epoch: String(commitData.epoch - 1),
      },
        xml("handshake", {}, commitData.commit),
        ...(commitData.welcome ? [xml("welcome-message", {}, commitData.welcome)] : []),
        ...(commitData.groupInfo ? [xml("group-info", {}, commitData.groupInfo)] : []),
      );
    } else {
      topicKeyB64 = await this.hooks.mlsExportTopicKey(conversationJid);
      letterEpoch = baseEpoch;
    }

    const topicKey = decodeBase64(topicKeyB64);
    this.topicKeys.set(makeTopicKey(topic, side, groupId, letterEpoch), topicKey);

    const contentEl = buildContent({ from: account, sent, text: normalized.body });
    const contentPayload = new TextEncoder().encode(contentEl.toString());
    const contentJws = await signJws({
      payload: contentPayload,
      header: {
        alg: "Ed25519",
        typ: "xmpp-mail-content",
        cert: base64url(encodeMailCertificate(state.mailCertificate)),
      },
      privateKey: state.mailSignatureKey.privateKey,
    });

    const letterEl = buildLetter({
      topic,
      sent,
      subject,
      recipients,
      content: contentJws,
      change,
      seen: existing?.latestEntryId,
      side,
    });
    const letterPayload = new TextEncoder().encode(letterEl.toString());
    const letterJws = await signJws({
      payload: letterPayload,
      header: {
        alg: "Ed25519",
        typ: "xmpp-mail-letter",
        cert: base64url(encodeMailCertificate(state.mailCertificate)),
      },
      privateKey: state.mailSignatureKey.privateKey,
    });

    const paddedLetter = padSpaces(new TextEncoder().encode(letterJws), undefined, MAIL_PADDING_LENGTHS);
    const letterKey = generateRandomBytes(32);
    const sealed = await sealAesGcm({ plaintext: paddedLetter, key: letterKey });
    const wrappedLetterKey = await wrapKeyAesKw({ keyToWrap: letterKey, wrappingKey: topicKey });
    const keyHash = encodeBase64(await sha256(letterKey));

    const post = buildPost({
      groupId,
      epoch: letterEpoch,
      change,
      recipients,
      data: encodeBase64(sealed),
      dataKey: encodeBase64(wrappedLetterKey),
      dataKeyHash: keyHash,
      side,
      create: createElement,
      commit: commitElement,
    });

    let response: Element;
    try {
      response = await this.hooks.iq("set", post, topic);
    } catch (error) {
      if (hasPendingCommit) await this.hooks.mlsAbortPendingCommit(conversationJid).catch(() => undefined);
      this.topicKeys.delete(makeTopicKey(topic, side, groupId, letterEpoch));
      const msg = errorMessage(error);
      if ((msg.includes("stale-epoch") || msg.includes("proposals-pending")) && attempt < 2) {
        return this.sendWithRetry(input, attempt + 1);
      }
      throw error;
    }

    if (hasPendingCommit) {
      await this.hooks.mlsConfirmCommit(conversationJid, letterEpoch);
    }

    const posted = parsePosted(response);
    if (posted.historyMissing.length > 0) {
      await this.supplyEntries(topic, posted.historyMissing).catch((error: unknown) =>
        this.hooks.emitError(errorMessage(error)),
      );
    }
    if (!posted.entry) throw new Error("Post-Antwort ohne Entry.");
    const entry = await parseMailEntry(posted.entry, topic);
    await this.verifyRecordSignature(entry);
    const parsedLetter = parseLetter(letterEl.toString());
    validateRecordLetter(entry, parsedLetter);

    await this.storeTopicKeyLocal(topic, side, groupId, letterEpoch, topicKey);
    await this.storeLocalEntry(posted.entry, entry);

    this.processed.set(entry.record.id, { entry, letter: parsedLetter, gap: false, letterKey });
    this.advanceTopic(entry.record.id);
    this.acceptedTopics.add(makeTopicKey(topic, side));
    if (this.strangerTopics.delete(makeTopicKey(topic, side))) this.pendingRelease.add(bareJid(topic));

    const outgoing = createOutgoingMessage(
      { ...normalized, to: topic, subject, recipients },
      this.hooks.ownJid(),
      entry.record.id,
      sent,
    );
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
    if (stanza.getChild("positions", MAIL_NAMESPACE)) {
      await this.handlePositions(stanza);
      return true;
    }
    const wanted = stanza.getChild("wanted", MAIL_NAMESPACE);
    if (wanted) {
      await this.handleWanted(wanted, stanza.attrs.from ?? "");
      return true;
    }
    return false;
  }

  async fetchPositions(topic: string, side?: string): Promise<void> {
    this.requireState();
    const bareTopic = bareJid(topic);
    const response = await this.hooks.iq("get", buildPositionsGet(side), bareTopic);
    await this.handlePositions(response, bareTopic);
  }

  async markRead(topic: string, entryId: string, side?: string): Promise<void> {
    this.requireState();
    const bareTopic = bareJid(topic);
    const thread = makeTopicKey(bareTopic, side);
    if (this.strangerTopics.has(thread)) return;
    const processed = this.processed.get(entryId);
    if (processed?.gap) {
      const unreadable = this.unreadable.get(thread) ?? new Set<string>();
      unreadable.add(entryId);
      this.unreadable.set(thread, unreadable);
    } else {
      const previous = this.readPositions.get(thread);
      if (!previous || this.isLaterEntry(entryId, previous, thread)) {
        this.readPositions.set(thread, entryId);
      }
      const unreadable = this.unreadable.get(thread);
      unreadable?.delete(entryId);
    }
    await this.sendReceipt(bareTopic, side);
  }

  private async handlePositions(stanza: Element, topicFallback?: string): Promise<void> {
    const topic = bareJid(topicFallback ?? stanza.attrs.from ?? "");
    if (!topic.includes("@")) return;
    const account = this.hooks.account();
    for (const position of parseMailPositions(stanza)) {
      const thread = makeTopicKey(topic, position.side);
      if (position.jid === account && position.version !== undefined) {
        this.receiptVersions.set(thread, Math.max(this.receiptVersions.get(thread) ?? 0, position.version));
        for (const entryId of position.undelivered) {
          if (!this.processed.get(entryId)?.letter) continue;
          await this.hooks.iq("set", buildObtained(entryId), topic)
            .catch((error: unknown) => this.hooks.emitError(errorMessage(error)));
        }
      }
      if (!position.jid || !position.sealed || position.version === undefined ||
          !position.groupId || position.epoch === undefined) continue;
      const receiptKey = `${thread}|${position.jid}`;
      if (position.version <= (this.receiptVersions.get(receiptKey) ?? 0)) continue;
      const keyId = makeTopicKey(topic, position.side, position.groupId, position.epoch);
      const topicKey = this.topicKeys.get(keyId) ?? await this.loadTopicKeyLocal(keyId);
      if (!topicKey) continue;
      try {
        const sealedReceipt = await openMailReceipt({
          sealed: position.sealed,
          topicKey,
          topic,
          side: position.side,
          member: position.jid,
          version: position.version,
        });
        const receipt = parseReceipt(sealedReceipt);
        if (position.jid === account) {
          const threadRead = this.readPositions.get(thread);
          if (receipt.read && (!threadRead || this.isLaterEntry(receipt.read, threadRead, thread))) {
            this.readPositions.set(thread, receipt.read);
          }
          const localUnreadable = this.unreadable.get(thread) ?? new Set<string>();
          this.unreadable.set(thread, new Set(
            Array.from(localUnreadable).filter((entryId) => receipt.unreadable.includes(entryId)),
          ));
        }
        const previous = this.readReceipts.get(receiptKey);
        const read = previous?.read && (!receipt.read || !this.isLaterEntry(receipt.read, previous.read, thread))
          ? previous.read
          : receipt.read;
        this.readReceipts.set(receiptKey, {
          member: position.jid,
          version: position.version,
          read,
          unreadable: receipt.unreadable,
        });
        this.receiptVersions.set(receiptKey, position.version);
      } catch {
      }
    }
  }

  private isLaterEntry(candidate: string, current: string, thread: string): boolean {
    if (candidate === current) return false;
    const candidateRecord = this.processed.get(candidate)?.entry.record;
    const currentRecord = this.processed.get(current)?.entry.record;
    if (!candidateRecord || !currentRecord ||
        makeTopicKey(candidateRecord.topic, candidateRecord.side) !== thread ||
        makeTopicKey(currentRecord.topic, currentRecord.side) !== thread) return true;
    const timeDifference = Date.parse(candidateRecord.received) - Date.parse(currentRecord.received);
    return timeDifference > 0 || timeDifference === 0 && candidateRecord.number > currentRecord.number;
  }

  async fetchMailbox(after?: string): Promise<void> {
    const task = this.mailboxChain.catch(() => undefined).then(() => this.fetchMailboxInner(after));
    this.mailboxChain = task;
    return task;
  }

  async supplyEntries(topic: string, entryIds: string[]): Promise<void> {
    this.requireState();
    const entries: Element[] = [];
    for (const entryId of entryIds) {
      const processed = this.processed.get(entryId);
      if (!processed) continue;
      const entry = xml("entry", { xmlns: MAIL_NAMESPACE },
        xml("record", {}, processed.entry.record.jws),
        ...(processed.entry.data ? [xml("data", {}, processed.entry.data)] : []),
      );
      entries.push(entry);
    }
    if (entries.length === 0) throw new Error("Keine lokalen Entries für das Supply vorhanden.");
    await this.hooks.iq("set", buildSupply(entries), bareJid(topic));
  }

  private async fetchMailboxInner(after?: string): Promise<void> {
    this.requireState();
    const account = this.hooks.account();
    const deviceId = await this.hooks.deviceId();
    let cursor = after ?? this.mailboxCursor;
    let retriedGap = false;
    for (let page = 0; page < 20; page += 1) {
      const response = await this.hooks.iq("get", buildMailboxRequest(cursor, 50, { deviceId }));
      const mailbox = parseMailbox(response);
      if (mailbox.gap) {
        if (retriedGap && !cursor) throw new Error("Die Mailbox meldet weiterhin eine Lücke.");
        retriedGap = true;
        cursor = undefined;
        this.mailboxCursor = undefined;
        continue;
      }
      for (const element of mailbox.entries) {
        await this.processEntry(element, element.attrs.topic);
      }
      for (const accessLost of mailbox.accessLost) {
        this.hooks.emitError(`Zugang verloren: ${accessLost.attrs.account ?? account}`);
      }
      if (mailbox.cursor) {
        const hold = Array.from(this.pendingHold);
        const release = Array.from(this.pendingRelease);
        await this.hooks.iq("get", buildMailboxRequest(mailbox.cursor, 0, { deviceId, hold, release }));
        this.pendingHold.clear();
        this.pendingRelease.clear();
        this.mailboxCursor = mailbox.cursor;
        await native.mailCursorSave(account, mailbox.cursor);
      }
      if (mailbox.complete) return;
      if (!mailbox.cursor || mailbox.cursor === cursor) throw new Error("Mailbox-Cursor blieb stehen.");
      cursor = mailbox.cursor;
    }
    throw new Error("Mailbox hat zu viele Seiten.");
  }

  private async processEntry(element: Element, topicFallback?: string): Promise<void> {
    this.requireState();
    const entry = await parseMailEntry(element, topicFallback);
    if (this.emitted.has(entry.record.id)) return;
    await this.verifyRecordSignature(entry);
    await this.storeLocalEntry(element, entry);

    const key = makeTopicKey(entry.record.topic, entry.record.side);
    const previous = this.topics.get(key);
    if (!previous && entry.record.author !== this.hooks.account() && !this.acceptedTopics.has(key)) {
      this.strangerTopics.add(key);
      this.pendingHold.add(bareJid(entry.record.topic));
    }
    const stranger = this.strangerTopics.has(key);

    let gap = false;
    let chainValid = true;
    try {
      validateRecordChain(entry.record, previous);
    } catch {
      chainValid = false;
      gap = true;
      if (!this.restoring && entry.record.previous) await this.fetchHistory(entry.record.topic, entry.record.previous, entry.record.side);
    }

    if (entry.topicKey) {
      await this.storeTopicKeyFromEntry(entry);
    }

    let letter: MailLetter | undefined;
    let letterKey: Uint8Array | undefined;
    let missingTopicKey = false;
    if (entry.data && entry.record.data) {
      const opened = await this.openLetter(entry);
      if (opened) {
        letter = opened.letter;
        letterKey = opened.letterKey;
      } else if (entry.record.groupId && entry.record.epoch !== undefined) {
        const tkKey = makeTopicKey(entry.record.topic, entry.record.side, entry.record.groupId, entry.record.epoch);
        if (!this.topicKeys.has(tkKey)) missingTopicKey = true;
      }
    }

    if (!this.restoring && missingTopicKey && !gap && !stranger) {
      this.requestMissingKeys(entry.record.topic, [entry.record.id], entry.record.side)
        .catch(() => undefined);
    }

    if (letter?.topicKeys && letter.topicKeys.length > 0) {
      await this.storeReceivedTopicKeys(entry, letter);
      this.emitted.add(entry.record.id);
      this.processed.set(entry.record.id, { entry, letter, gap, letterKey });
      this.advanceTopic(entry.record.id);
      return;
    }

    if (letter?.content) {
      const contentResult = await this.verifyContentJws(letter.content);
      if (contentResult) {
        const content = parseContent(new TextDecoder().decode(contentResult.payload));
        validateContentAuthor(letter, content, entry.record.author);
        if (content.unknownElements.length > 0) {
          this.hooks.emitError(`Dieser Letter enthält unbekannte Elemente: ${content.unknownElements.join(", ")}`);
        }
        this.emitted.add(entry.record.id);
        this.processed.set(entry.record.id, { entry, letter, gap, letterKey });
        this.emitMessage({
          id: entry.record.id,
          entryId: entry.record.id,
          from: entry.record.author ?? "",
          to: entry.record.topic,
          type: "normal",
          body: content.text,
          subject: letter.subject ?? previous?.subject,
          timestamp: entry.record.received,
          kind: "mail",
          topicJid: entry.record.topic,
          side: entry.record.side,
          members: entry.record.members.map((m) => m.jid),
          seq: entry.record.number,
          reactionTarget: undefined,
          corrects: letter.corrects,
          edited: content.edited,
          gap,
          stranger,
        });
        this.advanceTopic(entry.record.id);
        return;
      }
    }

    if (letter?.reactions) {
      this.emitted.add(entry.record.id);
      this.processed.set(entry.record.id, { entry, letter, gap, letterKey });
      this.emitMessage({
        id: entry.record.id,
        entryId: entry.record.id,
        from: entry.record.author ?? "",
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
      this.advanceTopic(entry.record.id);
      return;
    }

    this.emitted.add(entry.record.id);
    this.processed.set(entry.record.id, { entry, letter, gap, letterKey });
    this.emitMessage({
      id: entry.record.id,
      entryId: entry.record.id,
      from: entry.record.author ?? entry.record.topic,
      to: entry.record.topic,
      type: "normal",
      body: missingTopicKey
        ? "Dieser Letter kann noch nicht geöffnet werden; der Topic Key wird angefragt."
        : entry.record.change
          ? `Topic geändert: ${entry.record.change.getName()}`
          : "Topic-Eintrag ohne Letter.",
      timestamp: entry.record.received,
      kind: "mail",
      topicJid: entry.record.topic,
      side: entry.record.side,
      members: entry.record.members.map((m) => m.jid),
      seq: entry.record.number,
      gap,
      stranger,
    });
    this.advanceTopic(entry.record.id);
  }

  private async openLetter(
    entry: MailEntry,
  ): Promise<{ letter: MailLetter; letterKey: Uint8Array } | null> {
    if (!entry.data || !entry.record.data) return null;
    const data = entry.record.data;
    const dataBytes = decodeBase64(entry.data);
    if (dataBytes.length !== data.size || !equalBytes(await sha256(dataBytes), decodeBase64(data.sha256))) {
      throw new Error("Letter-Daten passen nicht zu Größe oder SHA-256 im Record.");
    }
    const wrappedKey = decodeBase64(data.key);
    const expectedKeyHash = decodeBase64(data.keyHash);
    const groupId = entry.record.groupId;
    const epoch = entry.record.epoch;
    if (!groupId || epoch === undefined) return null;

    const tkKey = makeTopicKey(entry.record.topic, entry.record.side, groupId, epoch);
    let topicKeyBytes = this.topicKeys.get(tkKey) ?? await this.loadTopicKeyLocal(tkKey);
    if (!topicKeyBytes && entry.topicKey?.key && !entry.topicKey.mailKey) {
      const candidate = decodeBase64(entry.topicKey.key);
      if (candidate.length === 32) {
        topicKeyBytes = candidate;
        this.topicKeys.set(tkKey, candidate);
      }
    }
    if (!topicKeyBytes) return null;

    let letterKey: Uint8Array;
    try {
      letterKey = await unwrapKeyAesKw({ wrappedKey, wrappingKey: topicKeyBytes });
    } catch {
      return null;
    }
    if (!equalBytes(await sha256(letterKey), expectedKeyHash)) {
      throw new Error("Letter-Key passt nicht zum key-hash.");
    }

    const paddedLetter = await openAesGcm({ sealed: dataBytes, key: letterKey });
    const letterJws = new TextDecoder().decode(trimSpaces(paddedLetter));
    const letterResult = await this.verifyLetterJws(letterJws);
    if (!letterResult) return null;
    const letter = parseLetter(new TextDecoder().decode(letterResult.payload));
    letter.jws = letterJws;
    validateRecordLetter(entry, letter);
    return { letter, letterKey };
  }

  private async verifyRecordSignature(entry: MailEntry): Promise<void> {
    const service = entry.record.topic.slice(entry.record.topic.indexOf("@") + 1);
    const signingKey = await this.getServiceSigningKey(service, entry.record.jws);
    if (!signingKey) throw new Error(`Kein Signing-Key für ${service} gefunden.`);
    await verifyJws({ jws: entry.record.jws, publicKey: signingKey, expectedTyp: "xmpp-mail-record" });
  }

  private async verifyLetterJws(jws: string): Promise<{ payload: Uint8Array; cert: MailCertificate } | null> {
    const parts = jws.split(".");
    if (parts.length !== 3) return null;
    const header = JSON.parse(new TextDecoder().decode(fromBase64url(parts[0]))) as { cert?: string };
    if (!header.cert) return null;
    const cert = await decodeAndVerifyMailCertificate(
      fromBase64url(header.cert),
      "",
      new Date(),
    ).catch(() => null);
    if (!cert) return null;
    const publicKey = await importMailSignaturePublicKey(cert.mailSignatureKey);
    const result = await verifyJws({ jws, publicKey, expectedTyp: "xmpp-mail-letter" }).catch(() => null);
    if (!result) return null;
    return { payload: result.payload, cert };
  }

  private async verifyContentJws(jws: string): Promise<{ payload: Uint8Array; cert: MailCertificate } | null> {
    const parts = jws.split(".");
    if (parts.length !== 3) return null;
    const header = JSON.parse(new TextDecoder().decode(fromBase64url(parts[0]))) as { cert?: string };
    if (!header.cert) return null;
    const cert = await decodeAndVerifyMailCertificate(
      fromBase64url(header.cert),
      "",
      new Date(),
    ).catch(() => null);
    if (!cert) return null;
    const publicKey = await importMailSignaturePublicKey(cert.mailSignatureKey);
    const result = await verifyJws({ jws, publicKey, expectedTyp: "xmpp-mail-content" }).catch(() => null);
    if (!result) return null;
    return { payload: result.payload, cert };
  }

  private async storeTopicKeyLocal(
    topic: string,
    side: string | undefined,
    groupId: string,
    epoch: number,
    topicKey: Uint8Array,
  ): Promise<void> {
    if (topicKey.length !== 32) throw new Error("Ein Topic Key muss 32 Bytes haben.");
    const keyId = makeTopicKey(topic, side, groupId, epoch);
    this.topicKeys.set(keyId, topicKey);
    await native.appDataSave(
      this.hooks.account(),
      `mail-topic-key:${keyId}`,
      encodeBase64(topicKey),
    );
  }

  private async loadTopicKeyLocal(keyId: string): Promise<Uint8Array | null> {
    const cached = this.topicKeys.get(keyId);
    if (cached) return cached;
    const raw = await native.appDataLoad(this.hooks.account(), `mail-topic-key:${keyId}`).catch(() => null);
    if (!raw) return null;
    try {
      const key = decodeBase64(raw);
      if (key.length !== 32) return null;
      this.topicKeys.set(keyId, key);
      return key;
    } catch {
      return null;
    }
  }

  private async storeTopicKeyFromEntry(entry: MailEntry): Promise<void> {
    const topicKey = entry.topicKey;
    if (!topicKey?.key || topicKey.mailKey) return;
    const keyId = makeTopicKey(entry.record.topic, entry.record.side, topicKey.groupId, topicKey.epoch);
    if (this.topicKeys.has(keyId)) return;
    await this.storeTopicKeyLocal(
      entry.record.topic,
      entry.record.side,
      topicKey.groupId,
      topicKey.epoch,
      decodeBase64(topicKey.key),
    );
  }

  private async storeLocalEntry(element: Element, entry: MailEntry): Promise<void> {
    const value = JSON.stringify({ topic: entry.record.topic, xml: element.toString() });
    await native.appDataSave(this.hooks.account(), `mail-entry:${entry.record.id}`, value);
  }

  private async loadLocalData(account: string): Promise<void> {
    const storedKeys = await native.appDataList(account, "mail-topic-key:").catch(() => []);
    for (const [keyId, value] of storedKeys) {
      try {
        const key = decodeBase64(value);
        if (key.length === 32) this.topicKeys.set(keyId.slice("mail-topic-key:".length), key);
      } catch {
      }
    }
    const storedEntries = await native.appDataList(account, "mail-entry:").catch(() => []);
    const entries: { element: Element; topic: string; entry: MailEntry }[] = [];
    for (const [, value] of storedEntries) {
      try {
        const data = JSON.parse(value) as { topic: string; xml: string };
        const element = parseXmlElement(data.xml);
        const entry = await parseMailEntry(element, data.topic);
        entries.push({ element, topic: data.topic, entry });
      } catch {
      }
    }
    entries.sort((a, b) => {
      const topicOrder = a.entry.record.topic.localeCompare(b.entry.record.topic) ||
        (a.entry.record.side ?? "").localeCompare(b.entry.record.side ?? "");
      return topicOrder || Date.parse(a.entry.record.received) - Date.parse(b.entry.record.received) ||
        a.entry.record.number - b.entry.record.number;
    });
    this.restoring = true;
    try {
      for (const stored of entries) {
        await this.processEntry(stored.element, stored.topic).catch((error: unknown) => {
          this.hooks.emitError(`Lokaler Mail-Eintrag konnte nicht geladen werden: ${errorMessage(error)}`);
        });
      }
    } finally {
      this.restoring = false;
    }
  }

  private async latestTopicKey(topic: string, side?: string): Promise<{
    key: Uint8Array;
    groupId: string;
    epoch: number;
  } | null> {
    const prefix = `${makeTopicKey(topic, side)}|`;
    let latest: { key: Uint8Array; groupId: string; epoch: number } | null = null;
    for (const [keyId, key] of this.topicKeys) {
      if (!keyId.startsWith(prefix)) continue;
      const suffix = keyId.slice(prefix.length);
      const separator = suffix.lastIndexOf("|");
      if (separator < 1) continue;
      const groupId = suffix.slice(0, separator);
      const epoch = Number(suffix.slice(separator + 1));
      if (!Number.isSafeInteger(epoch) || epoch < 0 || latest && epoch <= latest.epoch) continue;
      latest = { key, groupId, epoch };
    }
    return latest;
  }

  private async storeReceivedTopicKeys(
    entry: MailEntry,
    letter: MailLetter,
  ): Promise<void> {
    if (!letter.topicKeys) return;
    const account = this.hooks.account();
    if (!letter.recipients.includes(account)) return;
    for (const tk of letter.topicKeys) {
      const targetSide = tk.side;
      const keyBytes = decodeBase64(tk.key);
      if (keyBytes.length !== 32) continue;
      const storeKey = makeTopicKey(entry.record.topic, targetSide, tk.groupId, tk.epoch);
      if (this.topicKeys.has(storeKey)) continue;
      let opensSomething = false;
      const candidates = [...this.processed.values(), { entry, letter, gap: false, letterKey: undefined }];
      for (const processed of candidates) {
        const record = processed.entry.record;
        if (record.topic !== entry.record.topic || record.side !== targetSide) continue;
        if (record.groupId !== tk.groupId || record.epoch !== tk.epoch) continue;
        if (!record.data || !processed.entry.data) continue;
        try {
          const wrappedKey = decodeBase64(record.data.key);
          const letterKey = await unwrapKeyAesKw({ wrappedKey, wrappingKey: keyBytes });
          if (equalBytes(await sha256(letterKey), decodeBase64(record.data.keyHash))) {
            opensSomething = true;
            break;
          }
        } catch {
        }
      }
      if (!opensSomething) continue;
      await this.storeTopicKeyLocal(
        entry.record.topic,
        targetSide,
        tk.groupId,
        tk.epoch,
        keyBytes,
      );
    }
  }

  async requestMissingKeys(topic: string, entryIds: string[], side?: string): Promise<void> {
    this.requireState();
    if (entryIds.length === 0 || entryIds.length > 100) {
      throw new Error("Wanted benötigt zwischen 1 und 100 Entries.");
    }
    await this.hooks.iq("set", buildWanted({ entries: entryIds, side }), bareJid(topic));
  }

  private async sendReceipt(topic: string, side?: string, attempt = 0): Promise<void> {
    if (this.strangerTopics.has(makeTopicKey(topic, side))) return;
    const latest = await this.latestTopicKey(topic, side);
    if (!latest) return;
    const thread = makeTopicKey(topic, side);
    const version = (this.receiptVersions.get(thread) ?? 0) + 1;
    const unreadable = Array.from(this.unreadable.get(thread) ?? []);
    let receipt = buildReceipt({ read: this.readPositions.get(thread), unreadable });
    while (new TextEncoder().encode(receipt.toString()).length > 16_384 && unreadable.length > 0) {
      unreadable.shift();
      receipt = buildReceipt({ read: this.readPositions.get(thread), unreadable });
    }
    const sealed = await sealMailReceipt({
      receipt: receipt.toString(),
      topicKey: latest.key,
      topic,
      side,
      member: this.hooks.account(),
      version,
    });
    try {
      await this.hooks.iq("set", buildEncryptedPosition({
        version,
        groupId: latest.groupId,
        epoch: latest.epoch,
        sealed,
        side,
      }), topic);
      this.receiptVersions.set(thread, version);
    } catch (error) {
      if (attempt < 1) {
        await this.fetchPositions(topic, side).catch(() => undefined);
        if ((this.receiptVersions.get(thread) ?? 0) >= version) {
          return this.sendReceipt(topic, side, attempt + 1);
        }
      }
      this.hooks.emitError(errorMessage(error));
    }
  }

  private advanceTopic(entryId: string): void {
    let changed = true;
    while (changed) {
      changed = false;
      for (const [candidateId, candidate] of this.processed) {
        const key = makeTopicKey(candidate.entry.record.topic, candidate.entry.record.side);
        const current = this.topics.get(key);
        const record = candidate.entry.record;
        const follows = current
          ? record.part === current.part
            ? record.number === current.number + 1 && record.previous === current.latestEntryId
            : record.number === 1 && record.previous === current.latestEntryId
          : record.number === 1 && record.previous === undefined;
        if (!follows) continue;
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
          groupId: record.groupId,
          epoch: record.epoch,
        });
        if (candidate.gap && this.emitted.has(candidateId)) candidate.gap = false;
        changed = true;
      }
    }
  }

  private async fetchHistory(topic: string, before: string, side?: string): Promise<void> {
    const key = `${topic}|${side ?? ""}|${before}`;
    if (this.historyRequests.has(key)) return;
    this.historyRequests.add(key);
    const response = await this.hooks.iq("get", buildHistoryRequest({ before, max: 20, side }), topic);
    const history = response.getChild("history", MAIL_NAMESPACE);
    if (!history) return;
    const entries = history.getChildren("entry", MAIL_NAMESPACE).reverse();
    for (const entry of entries) await this.processEntry(entry, topic);
  }

  private async handleWanted(wanted: Element, from: string): Promise<void> {
    const jid = wanted.attrs.jid;
    if (!jid) return;
    const account = this.hooks.account();
    if (bareJid(jid) === account) return;
    const missing = wanted.getChildren("missing", MAIL_NAMESPACE)
      .map((m) => m.attrs.entry ?? "")
      .filter(Boolean);
    if (missing.length === 0) return;
    const side = wanted.attrs.side;

    const firstProcessed = this.processed.get(missing[0]);
    if (!firstProcessed) return;
    const topic = firstProcessed.entry.record.topic;
    if (bareJid(from) !== bareJid(topic)) return;

    const keysToShare: { groupId: string; epoch: number; key: Uint8Array }[] = [];
    const lettersToSupply: string[] = [];

    for (const entryId of missing.slice(0, 100)) {
      const processed = this.processed.get(entryId);
      if (!processed) continue;
      const record = processed.entry.record;
      if (record.topic !== topic || record.side !== side) continue;
      if (!processed.entry.data) {
        lettersToSupply.push(entryId);
        continue;
      }
      if (record.groupId && record.epoch !== undefined) {
        const tkKey = makeTopicKey(topic, side, record.groupId, record.epoch);
        const topicKey = this.topicKeys.get(tkKey);
        if (topicKey && !keysToShare.some((k) => k.groupId === record.groupId && k.epoch === record.epoch)) {
          keysToShare.push({ groupId: record.groupId, epoch: record.epoch, key: topicKey });
        }
      }
    }

    if (lettersToSupply.length > 0) {
      await this.supplyEntries(topic, lettersToSupply).catch((error: unknown) =>
        this.hooks.emitError(errorMessage(error)),
      );
    }

    if (keysToShare.length > 0) {
      const delay = Math.floor(Math.random() * 60_000);
      setTimeout(() => {
        this.resealTopicKeys(topic, bareJid(jid), keysToShare, side).catch((error: unknown) =>
          this.hooks.emitError(errorMessage(error)),
        );
      }, delay);
    }
  }

  async resealTopicKeys(
    topic: string,
    recipientJid: string,
    keys: { groupId: string; epoch: number; key: Uint8Array }[],
    side?: string,
  ): Promise<void> {
    const state = this.requireState();
    const account = this.hooks.account();
    const sent = new Date().toISOString();
    const resealSide = randomSideId();
    const conversationJid = `${topic}/${resealSide}`;
    const recipients = [account, bareJid(recipientJid)];

    const deviceIdHex = await this.hooks.deviceId();
    const prepare = buildPrepare({
      deviceId: deviceIdHex,
      change: xml("start", { xmlns: MAIL_NAMESPACE }),
      recipients,
      side: resealSide,
    });
    const prepareResponse = await this.hooks.iq("set", prepare, topic);
    const prepared = parsePrepared(prepareResponse);

    let createElement: Element | undefined;
    let groupId = "";
    let letterEpoch = 0;

    if (prepared.parameters) {
      const params = prepared.parameters;
      const serverGroupId = params.attrs["group-id"];
      const extensions = params.getChildText("extensions", MLS_NAMESPACE);
      if (!serverGroupId || !extensions) throw new Error("MLS-Parameter unvollständig.");
      const created = await this.hooks.mlsCreateFromParameters(conversationJid, serverGroupId, extensions);
      groupId = created.groupId;
      letterEpoch = created.epoch;
      const groupInfo = await this.hooks.mlsMailCreateGroupInfo(conversationJid);
      createElement = xml("create", { xmlns: MLS_NAMESPACE },
        xml("group-info", {}, groupInfo),
      );
    } else {
      const localState = await this.hooks.mlsGroupState(conversationJid);
      if (!localState) throw new Error("Keine MLS-Gruppe für Reseal-Side-Thread.");
      groupId = localState.groupId;
      letterEpoch = localState.epoch;
    }

    let commitElement: Element | undefined;
    let topicKeyB64: string;
    let hasPendingCommit = false;

    if (prepared.proposals) {
      for (const proposalEl of prepared.proposals.getChildren("proposal", MLS_NAMESPACE)) {
        const proposalB64 = proposalEl.getText().trim();
        if (proposalB64) await this.hooks.mlsStoreProposal(conversationJid, proposalB64);
      }
    }

    if (await this.hooks.mlsHasPendingProposals(conversationJid)) {
      const commitData = await this.hooks.mlsCommitPending(conversationJid);
      hasPendingCommit = true;
      letterEpoch = commitData.epoch;
      topicKeyB64 = await this.hooks.mlsExportPendingTopicKey(conversationJid);
      commitElement = xml("commit", {
        xmlns: MLS_NAMESPACE,
        epoch: String(commitData.epoch - 1),
      },
        xml("handshake", {}, commitData.commit),
        ...(commitData.welcome ? [xml("welcome-message", {}, commitData.welcome)] : []),
        ...(commitData.groupInfo ? [xml("group-info", {}, commitData.groupInfo)] : []),
      );
    } else {
      topicKeyB64 = await this.hooks.mlsExportTopicKey(conversationJid);
    }

    const threadTopicKey = decodeBase64(topicKeyB64);

    const topicKeysEl = xml("topic-keys", {
      xmlns: MAIL_NAMESPACE,
      ...(side ? { side } : {}),
    },
      ...keys.slice().sort((a, b) => b.epoch - a.epoch).slice(0, 500).map((k) =>
        xml("topic-key", {
          "group-id": k.groupId,
          epoch: String(k.epoch),
        }, encodeBase64(k.key)),
      ),
    );

    const letterEl = xml("letter", {
      xmlns: MAIL_NAMESPACE,
      topic: bareJid(topic),
      side: resealSide,
      sent,
    },
      xml("start", { xmlns: MAIL_NAMESPACE }),
      topicKeysEl,
      ...recipients.map((jid) => xml("to", { jid })),
    );
    const letterPayload = new TextEncoder().encode(letterEl.toString());
    const letterJws = await signJws({
      payload: letterPayload,
      header: {
        alg: "Ed25519",
        typ: "xmpp-mail-letter",
        cert: base64url(encodeMailCertificate(state.mailCertificate)),
      },
      privateKey: state.mailSignatureKey.privateKey,
    });

    const paddedLetter = padSpaces(new TextEncoder().encode(letterJws), undefined, MAIL_PADDING_LENGTHS);
    const letterKey = generateRandomBytes(32);
    const sealed = await sealAesGcm({ plaintext: paddedLetter, key: letterKey });
    const wrappedLetterKey = await wrapKeyAesKw({ keyToWrap: letterKey, wrappingKey: threadTopicKey });
    const keyHash = encodeBase64(await sha256(letterKey));

    const post = buildPost({
      groupId,
      epoch: letterEpoch,
      change: xml("start", { xmlns: MAIL_NAMESPACE }),
      recipients,
      data: encodeBase64(sealed),
      dataKey: encodeBase64(wrappedLetterKey),
      dataKeyHash: keyHash,
      side: resealSide,
      create: createElement,
      commit: commitElement,
    });

    let response: Element;
    try {
      response = await this.hooks.iq("set", post, topic);
    } catch (error) {
      if (hasPendingCommit) await this.hooks.mlsAbortPendingCommit(conversationJid).catch(() => undefined);
      throw error;
    }
    if (hasPendingCommit) {
      await this.hooks.mlsConfirmCommit(conversationJid, letterEpoch);
    }
    const posted = parsePosted(response);
    if (posted.entry) {
      await this.storeTopicKeyLocal(topic, resealSide, groupId, letterEpoch, threadTopicKey);
      await this.processEntry(posted.entry, topic);
    }
  }

  private async getServiceSigningKey(service: string, jws: string): Promise<CryptoKey | null> {
    const parts = jws.split(".");
    if (parts.length !== 3) return null;
    const header = JSON.parse(new TextDecoder().decode(fromBase64url(parts[0]))) as { kid?: string };
    const kid = header.kid;
    if (!kid) return null;
    const cached = this.serviceSigningKeys.get(`${service}|${kid}`);
    if (cached) return cached.key;
    await this.loadServiceSigningKeys(service);
    return this.serviceSigningKeys.get(`${service}|${kid}`)?.key ?? null;
  }

  private async loadServiceSigningKeys(service?: string): Promise<void> {
    const target = service ?? this.mailService;
    if (!target) return;
    try {
      const response = await this.hooks.iq("get", buildSigningKeysGet(), target);
      const keys = parseSigningKeys(response);
      for (const sk of keys) {
        const key = await importMailSignaturePublicKey(decodeBase64(sk.key));
        this.serviceSigningKeys.set(`${target}|${sk.id}`, { key, from: sk.from, until: sk.until });
      }
    } catch {
    }
  }

  private async createMailState(account: string): Promise<StoredMailState> {
    const mailSignatureKey = await generateMailSignatureKey();
    const notBefore = Math.floor(Date.now() / 1000);
    const certBytes = await this.hooks.createMailCertificate(mailSignatureKey.publicRaw, notBefore);
    const mailCertificate = await decodeAndVerifyMailCertificate(certBytes, account, new Date(0));
    return { mailSignatureKey, mailCertificate };
  }

  private async saveStoredState(account: string, state: StoredMailState): Promise<void> {
    const data = JSON.stringify({
      mailSignatureKeyPrivate: encodeBase64(state.mailSignatureKey.privateRaw),
      mailSignatureKeyPublic: encodeBase64(state.mailSignatureKey.publicRaw),
      mailCertificate: encodeBase64(encodeMailCertificate(state.mailCertificate)),
    });
    await native.appDataSave(account, "mail-state", data);
  }

  private async loadStoredState(account: string): Promise<StoredMailState | null> {
    try {
      const current = await native.appDataLoad(account, "mail-state").catch(() => null);
      const legacy = current ? null : await native.mailKeyLoad(account).catch(() => null);
      const raw = current ?? legacy;
      if (!raw) return null;
      const data = JSON.parse(raw) as {
        mailSignatureKeyPrivate: string;
        mailSignatureKeyPublic: string;
        mailCertificate: string;
      };
      const mailSignatureKey = await importMailSignatureKey(
        decodeBase64(data.mailSignatureKeyPrivate),
        decodeBase64(data.mailSignatureKeyPublic),
      );
      const certBytes = decodeBase64(data.mailCertificate);
      const mailCertificate = await decodeAndVerifyMailCertificate(certBytes, account, new Date(0));
      const state = { mailSignatureKey, mailCertificate };
      if (legacy) await this.saveStoredState(account, state);
      return state;
    } catch {
      return null;
    }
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

  private emitMessage(message: IncomingMessage): void {
    this.hooks.emitMessage(message);
  }

  private requireState(): StoredMailState {
    if (!this.enabled || !this.state) throw new Error("Mail Topics ist noch nicht eingerichtet.");
    return this.state;
  }
}

function makeTopicKey(topic: string, side?: string, groupId?: string, epoch?: number): string {
  const base = `${bareJid(topic)}|${side ?? ""}`;
  return groupId !== undefined ? `${base}|${groupId}|${epoch ?? 0}` : base;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
