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
  buildHistoryRequest,
  buildLetter,
  buildMailboxRequest,
  buildMailKeyGet,
  buildMailKeyStore,
  buildPosition,
  buildPost,
  buildPrepare,
  buildSigningKeysGet,
  buildSupply,
  buildTopicKeysStore,
  buildWanted,
  MAIL_NAMESPACE,
  MLS_NAMESPACE,
  parseContent,
  parseMailbox,
  parseMailEntry,
  parseMailKey,
  parsePosted,
  parsePrepared,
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
  type TopicKeyEntry,
} from "./protocols/mail-topics.js";
import {
  decodeAndVerifyMailCertificate,
  deriveMailKeyWrappingKey,
  encodeMailCertificate,
  generateMailKey,
  generateMailSignatureKey,
  generateRandomBytes,
  importMailSignatureKey,
  importMailSignaturePublicKey,
  openAesGcm,
  sealAesGcm,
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
  concatBytes,
  type MailCertificate,
  type MailSignatureKeyPair,
} from "./protocols/mail-crypto.js";
import {
  buildRecoveryBackupMark,
  buildRecoveryCodeRegistration,
  buildRecoveryListRequest,
  deriveMailRecoveryKey,
  generateRecoveryCode,
  normalizeRecoveryCode,
  parseRecoveryList,
  recoveryCodeId,
  decodeRecoveryCode,
  type RecoveryList,
} from "./protocols/recovery.js";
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
  generated: boolean;
  code?: string;
  currentId?: string;
  previous?: string;
  requiresCode: boolean;
  list: RecoveryList;
}

interface ProcessedEntry {
  entry: MailEntry;
  letter?: MailLetter;
  gap: boolean;
  letterKey?: Uint8Array;
}

interface StoredMailState {
  mailKeyId: string;
  mailKey: Uint8Array;
  mailSignatureKey: MailSignatureKeyPair;
  mailCertificate: MailCertificate;
}

export class MailService {
  private state: StoredMailState | null = null;
  private readonly topics = new Map<string, MailTopicState>();
  private readonly processed = new Map<string, ProcessedEntry>();
  private readonly emitted = new Set<string>();
  private readonly topicKeys = new Map<string, Uint8Array>();
  private readonly serviceSigningKeys = new Map<string, { key: CryptoKey; from?: string; until?: string }>();
  private mailboxCursor: string | undefined;
  private mailService: string | undefined;
  private mailboxChain: Promise<void> = Promise.resolve();
  private readonly historyRequests = new Set<string>();
  private readonly acceptedTopics = new Set<string>();
  private readonly strangerTopics = new Set<string>();
  private privateDataVersion = 0;

  constructor(private readonly hooks: MailServiceHooks) {}

  get ready(): boolean {
    return this.state !== null;
  }

  get service(): string | undefined {
    return this.mailService;
  }

  get mailKeyId(): string | undefined {
    return this.state?.mailKeyId;
  }

  async initialize(recoveryCode?: string, configuredService?: string): Promise<boolean> {
    const account = this.hooks.account();
    this.mailService = configuredService?.trim().toLowerCase() || undefined;
    this.mailboxCursor = await native.mailCursorLoad(account).catch(() => null) ?? undefined;

    const stored = await this.loadStoredState(account);
    if (stored) {
      this.state = stored;
    } else {
      const response = await this.hooks.iq("get", buildMailKeyGet()).catch(() => null);
      const info = response ? parseMailKey(response) : null;
      if (!info?.id || !info.backup) return false;
      const code = recoveryCode ? normalizeRecoveryCode(recoveryCode) : await native.recoveryCodeLoad(account).catch(() => null);
      if (!code) return false;
      const restored = await this.restoreFromBackup(info.id, info.backup, normalizeRecoveryCode(code), account);
      if (!restored) return false;
      this.state = restored;
      await this.saveStoredState(account, restored);
    }

    if (!this.mailService) this.mailService = await this.discoverMailService().catch(() => undefined);
    await this.loadServiceSigningKeys();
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
      return { generated: false, code, currentId: list.id, previous: list.id, requiresCode: false, list };
    }
    if (list.id || list.backups.length > 0) {
      return { generated: false, currentId: list.id, previous: list.id, requiresCode: true, list };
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

    const existing = await this.loadStoredState(account);
    const state = existing ?? await this.createMailState(account);
    const backup = await this.encodeMailKeyBackup(state, code, account);
    await this.hooks.iq("set", buildMailKeyStore({ id: state.mailKeyId, backup }));
    await this.hooks.iq("set", buildRecoveryBackupMark(id, [MAIL_NAMESPACE]));
    await this.saveStoredState(account, state);
    await native.recoveryCodeSave(account, code);
    this.state = state;
    if (!this.mailService) this.mailService = await this.discoverMailService();
    await this.loadServiceSigningKeys();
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

    const paddedLetter = padTo2048(new TextEncoder().encode(letterJws));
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

    await this.storeTopicKeyRemote(topic, side, groupId, letterEpoch, topicKey, state);

    this.processed.set(entry.record.id, { entry, letter: parsedLetter, gap: false, letterKey });
    this.advanceTopic(entry.record.id);
    this.acceptedTopics.add(makeTopicKey(topic, side));
    this.strangerTopics.delete(makeTopicKey(topic, side));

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
    if (stanza.getChild("positions", MAIL_NAMESPACE)) return true;
    const wanted = stanza.getChild("wanted", MAIL_NAMESPACE);
    if (wanted) {
      await this.handleWanted(wanted, stanza.attrs.from ?? "");
      return true;
    }
    return false;
  }

  async markRead(topic: string, entryId: string, side?: string): Promise<void> {
    this.requireState();
    if (this.strangerTopics.has(makeTopicKey(topic, side)) || this.processed.get(entryId)?.gap) return;
    await this.hooks.iq("set", buildPosition(entryId, entryId, side), bareJid(topic));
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
    const state = this.requireState();
    const entry = await parseMailEntry(element, topicFallback);
    if (this.emitted.has(entry.record.id)) return;
    await this.verifyRecordSignature(entry);

    const key = makeTopicKey(entry.record.topic, entry.record.side);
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

    if (entry.topicKey) {
      await this.storeTopicKeyFromEntry(entry, state);
    }

    let letter: MailLetter | undefined;
    let letterKey: Uint8Array | undefined;
    let missingTopicKey = false;
    if (entry.data && entry.record.data) {
      const opened = await this.openLetter(entry, state);
      if (opened) {
        letter = opened.letter;
        letterKey = opened.letterKey;
      } else if (entry.record.groupId && entry.record.epoch !== undefined) {
        const tkKey = makeTopicKey(entry.record.topic, entry.record.side, entry.record.groupId, entry.record.epoch);
        if (!this.topicKeys.has(tkKey)) missingTopicKey = true;
      }
    }

    if (missingTopicKey && !gap && !stranger) {
      this.requestMissingKeys(entry.record.topic, [entry.record.id], entry.record.side)
        .catch(() => undefined);
    }

    if (letter?.topicKeys && letter.topicKeys.length > 0) {
      await this.storeReceivedTopicKeys(entry, letter, state);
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
        this.hooks.emitMessage({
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
        await this.sendDelivered(entry, letter, gap, stranger);
        this.advanceTopic(entry.record.id);
        return;
      }
    }

    if (letter?.reactions) {
      this.emitted.add(entry.record.id);
      this.processed.set(entry.record.id, { entry, letter, gap, letterKey });
      this.hooks.emitMessage({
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
      await this.sendDelivered(entry, letter, gap, stranger);
      this.advanceTopic(entry.record.id);
      return;
    }

    this.emitted.add(entry.record.id);
    this.processed.set(entry.record.id, { entry, letter, gap, letterKey });
    this.hooks.emitMessage({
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
    await this.sendDelivered(entry, letter, gap, stranger);
    this.advanceTopic(entry.record.id);
  }

  private async openLetter(
    entry: MailEntry,
    state: StoredMailState,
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
    let topicKeyBytes = this.topicKeys.get(tkKey);
    if (!topicKeyBytes) {
      if (entry.topicKey) {
        const unwrapped = await this.unwrapStoredTopicKey(entry.topicKey, state);
        if (unwrapped) {
          topicKeyBytes = unwrapped;
          this.topicKeys.set(tkKey, unwrapped);
        }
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
    const letterJws = new TextDecoder().decode(trimPadding(paddedLetter));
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

  private async storeTopicKeyRemote(
    topic: string,
    side: string | undefined,
    groupId: string,
    epoch: number,
    topicKey: Uint8Array,
    state: StoredMailState,
  ): Promise<void> {
    const wrappingKey = await deriveMailKeyWrappingKey(state.mailKey);
    const wrapped = await wrapKeyAesKw({ keyToWrap: topicKey, wrappingKey });
    await this.hooks.iq("set", buildTopicKeysStore({
      mailKeyId: state.mailKeyId,
      keys: [{ topic, side, groupId, epoch, wrapped: encodeBase64(wrapped) }],
    })).catch((error: unknown) => this.hooks.emitError(errorMessage(error)));
  }

  private async storeTopicKeyFromEntry(entry: MailEntry, state: StoredMailState): Promise<void> {
    if (!entry.topicKey) return;
    const key = makeTopicKey(entry.record.topic, entry.record.side, entry.topicKey.groupId, entry.topicKey.epoch);
    if (this.topicKeys.has(key)) return;
    const unwrapped = await this.unwrapStoredTopicKey(entry.topicKey, state);
    if (unwrapped) this.topicKeys.set(key, unwrapped);
  }

  private async unwrapStoredTopicKey(
    tk: { groupId: string; epoch: number; mailKey: string; wrapped: string },
    state: StoredMailState,
  ): Promise<Uint8Array | null> {
    if (tk.mailKey !== state.mailKeyId) return null;
    try {
      const wrappingKey = await deriveMailKeyWrappingKey(state.mailKey);
      return await unwrapKeyAesKw({ wrappedKey: decodeBase64(tk.wrapped), wrappingKey });
    } catch {
      return null;
    }
  }

  private async storeReceivedTopicKeys(
    entry: MailEntry,
    letter: MailLetter,
    state: StoredMailState,
  ): Promise<void> {
    if (!letter.topicKeys) return;
    const account = this.hooks.account();
    if (!letter.recipients.includes(account)) return;
    const targetSide = letter.topicKeys[0]?.side;
    for (const tk of letter.topicKeys) {
      const keyBytes = decodeBase64(tk.key);
      if (keyBytes.length !== 32) continue;
      const storeKey = makeTopicKey(entry.record.topic, targetSide, tk.groupId, tk.epoch);
      if (this.topicKeys.has(storeKey)) continue;
      let opensSomething = false;
      for (const [, processed] of this.processed) {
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
      this.topicKeys.set(storeKey, keyBytes);
      await this.storeTopicKeyRemote(
        entry.record.topic,
        targetSide,
        tk.groupId,
        tk.epoch,
        keyBytes,
        state,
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

  private async sendDelivered(
    entry: MailEntry,
    letter: MailLetter | undefined,
    gap: boolean,
    stranger: boolean,
  ): Promise<void> {
    if (!letter || gap || stranger) return;
    await this.hooks.iq("set", buildPosition(entry.record.id, undefined, entry.record.side), entry.record.topic)
      .catch((error: unknown) => this.hooks.emitError(errorMessage(error)));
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
      await this.hooks.mlsCreateFromParameters(conversationJid, serverGroupId, extensions);
      const groupInfo = await this.hooks.mlsMailCreateGroupInfo(conversationJid);
      createElement = xml("create", { xmlns: MLS_NAMESPACE },
        xml("group-info", {}, groupInfo),
      );
      groupId = serverGroupId;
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

    const topicKeysEl = xml("topic-keys", { xmlns: MAIL_NAMESPACE },
      ...keys.slice(0, 500).map((k) =>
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

    const paddedLetter = padTo2048(new TextEncoder().encode(letterJws));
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

    try {
      await this.hooks.iq("set", post, topic);
    } catch (error) {
      if (hasPendingCommit) await this.hooks.mlsAbortPendingCommit(conversationJid).catch(() => undefined);
      throw error;
    }
    if (hasPendingCommit) {
      await this.hooks.mlsConfirmCommit(conversationJid, letterEpoch);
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
    const { id, key } = generateMailKey();
    const mailSignatureKey = await generateMailSignatureKey();
    const notBefore = Math.floor(Date.now() / 1000);
    const certBytes = await this.hooks.createMailCertificate(mailSignatureKey.publicRaw, notBefore);
    const mailCertificate = await decodeAndVerifyMailCertificate(certBytes, account, new Date(0));
    return { mailKeyId: id, mailKey: key, mailSignatureKey, mailCertificate };
  }

  private async encodeMailKeyBackup(state: StoredMailState, code: string, account: string): Promise<string> {
    const codeBytes = decodeRecoveryCode(code);
    const recoveryKey = await deriveMailRecoveryKey(code);
    const plaintext = concatBytes(fromHex(state.mailKeyId), state.mailKey);
    const associatedData = new TextEncoder().encode(bareJid(account));
    const sealed = await sealAesGcm({ plaintext, key: recoveryKey, associatedData });
    return encodeBase64(sealed);
  }

  private async restoreFromBackup(
    mailKeyId: string,
    backup: string,
    code: string,
    account: string,
  ): Promise<StoredMailState | null> {
    try {
      const recoveryKey = await deriveMailRecoveryKey(code);
      const associatedData = new TextEncoder().encode(bareJid(account));
      const plaintext = await openAesGcm({ sealed: decodeBase64(backup), key: recoveryKey, associatedData });
      if (plaintext.length < 48) return null;
      const id = plaintext.slice(0, 16);
      const key = plaintext.slice(16, 48);
      if (encodeBase64(id) !== encodeBase64(fromHex(mailKeyId))) return null;
      const mailSignatureKey = await generateMailSignatureKey();
      const notBefore = Math.floor(Date.now() / 1000);
      const certBytes = await this.hooks.createMailCertificate(mailSignatureKey.publicRaw, notBefore);
      const mailCertificate = await decodeAndVerifyMailCertificate(certBytes, account, new Date(0));
      return {
        mailKeyId: mailKeyId,
        mailKey: key,
        mailSignatureKey,
        mailCertificate,
      };
    } catch {
      return null;
    }
  }

  private async saveStoredState(account: string, state: StoredMailState): Promise<void> {
    const data = JSON.stringify({
      mailKeyId: state.mailKeyId,
      mailKey: encodeBase64(state.mailKey),
      mailSignatureKeyPrivate: encodeBase64(state.mailSignatureKey.privateRaw),
      mailSignatureKeyPublic: encodeBase64(state.mailSignatureKey.publicRaw),
      mailCertificate: encodeBase64(encodeMailCertificate(state.mailCertificate)),
    });
    await native.mailKeySave(account, data).catch(() => undefined);
  }

  private async loadStoredState(account: string): Promise<StoredMailState | null> {
    try {
      const raw = await native.mailKeyLoad(account);
      if (!raw) return null;
      const data = JSON.parse(raw) as {
        mailKeyId: string;
        mailKey: string;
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
      return {
        mailKeyId: data.mailKeyId,
        mailKey: decodeBase64(data.mailKey),
        mailSignatureKey,
        mailCertificate,
      };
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

  private requireState(): StoredMailState {
    if (!this.state) throw new Error("Mail Topics ist noch nicht eingerichtet oder der Recovery-Code fehlt.");
    return this.state;
  }
}

function makeTopicKey(topic: string, side?: string, groupId?: string, epoch?: number): string {
  const base = `${bareJid(topic)}|${side ?? ""}`;
  return groupId !== undefined ? `${base}|${groupId}|${epoch ?? 0}` : base;
}

function padTo2048(data: Uint8Array): Uint8Array {
  const remainder = data.length % 2048;
  if (remainder === 0) return data;
  const padded = new Uint8Array(data.length + (2048 - remainder));
  padded.set(data);
  padded.fill(0x20, data.length);
  return padded;
}

function trimPadding(data: Uint8Array): Uint8Array {
  let end = data.length;
  while (end > 0 && data[end - 1] === 0x20) end -= 1;
  return data.slice(0, end);
}

function fromHex(hex: string): Uint8Array {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i += 1) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

function isItemNotFound(error: unknown): boolean {
  const candidate = error as { condition?: string; message?: string };
  return candidate?.condition === "item-not-found" || errorMessage(error).includes("item-not-found");
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
