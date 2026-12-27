import { client } from "@xmpp/client";
import xml, { Element } from "@xmpp/xml";
import { DirectTlsConnection } from "./direct-tls-connection.js";
import {
  bareJid,
  createOutgoingMessage,
  normalizeSendMessageInput,
  type ChatMessage,
  type ConversationKind,
  type IncomingMessage,
  type SendMessageInput,
} from "./messages.js";
import {
  assertNoOuterContent,
  buildEncryptedMessage,
  buildEnvelope,
  parseEnvelope,
  MLS_NAMESPACE,
} from "./protocols/envelope.js";
import {
  blobText,
  buildCommit,
  buildParametersRequest,
  buildPublish,
  buildStateRequest,
  epochAttribute,
  encryptedPayload,
  mlsChild,
  mlsControlChildren,
} from "./protocols/mls.js";
import {
  buildGapQuery,
  buildGroupsRequest,
  buildPositionRequest,
  buildReadPosition,
  GROUPS_NAMESPACE,
  GroupSequenceTracker,
  parseGroupList,
  parseGroupLogEntry,
  parsePositions,
  type GroupListEntry,
} from "./protocols/groups.js";
import { isTauri, native } from "./tauri.js";

export type ConnectionStatus = "disconnected" | "connecting" | "connected";

export interface ConnectOptions {
  jid: string;
  password: string;
  service: string;
  resource?: string;
  caCertificatePem?: string;
}

export interface ConnectionStatusPayload {
  status: ConnectionStatus;
  jid?: string;
}

type XmppClient = ReturnType<typeof client> & any;
type StatusListener = (payload: ConnectionStatusPayload) => void;
type MessageListener = (message: IncomingMessage) => void;
type ErrorListener = (message: string) => void;

type Route = {
  key: string;
  conversationJid: string;
  directPeer: string | null;
  kind: "direct" | "group";
  dsJid: string;
};

const SASL2_NAMESPACE = "urn:xmpp:sasl:2";
const BIND2_NAMESPACE = "urn:xmpp:bind:0";
const LEGACY_SASL_NAMESPACE = "urn:ietf:params:xml:ns:xmpp-sasl";
const LEGACY_BIND_NAMESPACE = "urn:ietf:params:xml:ns:xmpp-bind";
const STARTTLS_NAMESPACE = "urn:ietf:params:xml:ns:xmpp-tls";
const HINTS_NAMESPACE = "urn:xmpp:hints";

export class XmppService {
  private xmpp: XmppClient | null = null;
  private ownJid = "";
  private account = "";
  private statusListeners = new Set<StatusListener>();
  private messageListeners = new Set<MessageListener>();
  private errorListeners = new Set<ErrorListener>();
  private ownPlaintext = new Map<string, ChatMessage>();
  private sequences = new GroupSequenceTracker();
  private knownGroups = new Map<string, GroupListEntry>();
  private groupListLoaded = false;
  private groupListVersion: number | undefined;
  private pendingRemoteCommits = new Set<string>();
  private commitChains = new Map<string, Promise<void>>();
  private gapRequests = new Map<string, number>();
  private publishedKeyPackages = new Set<string>();
  private positions = new Map<string, number>();
  private lastPositionSent = 0;
  private activeGroup: string | null = null;
  private stanzaQueue: Promise<void> = Promise.resolve();

  onStatus(listener: StatusListener): () => void {
    this.statusListeners.add(listener);
    return () => this.statusListeners.delete(listener);
  }

  onMessage(listener: MessageListener): () => void {
    this.messageListeners.add(listener);
    return () => this.messageListeners.delete(listener);
  }

  onError(listener: ErrorListener): () => void {
    this.errorListeners.add(listener);
    return () => this.errorListeners.delete(listener);
  }

  async connect(options: ConnectOptions): Promise<string> {
    if (this.xmpp) await this.disconnect();
    const account = bareJid(options.jid);
    const atIndex = account.indexOf("@");
    if (atIndex <= 0 || atIndex === account.length - 1) {
      throw new Error("Die JID muss die Form name@domain haben.");
    }
    if (!options.password) throw new Error("Ein Passwort ist erforderlich.");
    const serviceUrl = parseDirectTlsService(options.service);
    if (!isTauri()) {
      throw new Error("Direct TLS und OpenMLS benötigen die native Tauri-Laufzeit.");
    }

    const domain = account.slice(atIndex + 1);
    const username = account.slice(0, atIndex);
    this.emitStatus({ status: "connecting" });
    const xmpp: XmppClient = client({
      service: serviceUrl.toString(),
      domain,
      username,
      password: options.password,
      resource: options.resource?.trim() || "tauri",
      caCertificatePem: options.caCertificatePem,
    } as any);
    this.xmpp = xmpp;
    this.account = account;
    xmpp.transports.splice(0, xmpp.transports.length, DirectTlsConnection);
    installModernSendGuard(xmpp);

    xmpp.on("online", (address: any) => {
      if (this.xmpp !== xmpp) return;
      this.ownJid = address?.toString?.() ?? xmpp.jid?.toString?.() ?? account;
    });
    xmpp.on("offline", () => {
      if (this.xmpp !== xmpp) return;
      this.xmpp = null;
      this.ownJid = "";
      this.account = "";
      this.emitStatus({ status: "disconnected" });
    });
    xmpp.on("error", (error: unknown) => this.emitError(errorMessage(error)));
    xmpp.on("stanza", (stanza: Element) => {
      if (stanza.name !== "message" || this.xmpp !== xmpp) return;
      this.stanzaQueue = this.stanzaQueue
        .then(() => this.handleMessage(xmpp, stanza))
        .catch((error: unknown) => this.emitError(errorMessage(error)));
    });

    try {
      await native.mlsInitialize(this.account);
      await xmpp.start();
      this.ownJid = xmpp.jid?.toString?.() || this.ownJid || account;
      this.account = bareJid(this.ownJid || account);
      await this.publishKeyPackages(xmpp);
      await this.requestGroupList(xmpp);
      this.emitStatus({ status: "connected", jid: this.ownJid });
      return this.ownJid;
    } catch (error) {
      if (this.xmpp === xmpp) this.xmpp = null;
      this.ownJid = "";
      this.account = "";
      this.emitStatus({ status: "disconnected" });
      try {
        await xmpp.stop();
      } catch {
      }
      throw error;
    }
  }

  async disconnect(): Promise<void> {
    const xmpp = this.xmpp;
    this.xmpp = null;
    this.ownJid = "";
    this.account = "";
    this.activeGroup = null;
    this.ownPlaintext.clear();
    this.knownGroups.clear();
    this.groupListLoaded = false;
    this.pendingRemoteCommits.clear();
    this.commitChains.clear();
    this.stanzaQueue = Promise.resolve();
    try {
      if (xmpp) await xmpp.stop();
    } finally {
      this.emitStatus({ status: "disconnected" });
    }
  }

  setActiveGroup(jid: string | null): void {
    this.activeGroup = jid ? bareJid(jid) : null;
  }

  async markDisplayed(jid: string, seq: number): Promise<void> {
    const xmpp = this.requireConnection();
    const group = bareJid(jid);
    const delivered = this.sequences.position(group);
    if (delivered < seq || seq < 1) return;
    await this.sendPosition(xmpp, group, delivered, seq);
  }

  async sendMessage(input: SendMessageInput): Promise<ChatMessage> {
    const xmpp = this.requireConnection();
    const normalized = normalizeSendMessageInput(input);
    const to = bareJid(normalized.to);
    const directPeer = normalized.kind === "group" ? null : to;
    const route = await this.makeRoute(to, directPeer);
    await this.ensureConversation(xmpp, route);
    if (this.pendingRemoteCommits.has(route.key)) {
      throw new Error("Ein fremder Commit wartet auf <committed/>.");
    }
    await this.commitAndConfirm(xmpp, route);

    const id = randomId();
    const timestamp = new Date().toISOString();
    const envelope = buildEnvelope({
      from: this.account,
      to,
      body: normalized.body,
      subject: normalized.subject,
      thread: normalized.kind === "mail" ? normalized.subject : undefined,
      timestamp,
      kind: normalized.kind,
    });
    const ciphertext = await native.mlsEncrypt(this.account, route.conversationJid, envelope, id);
    const stanza = buildEncryptedMessage({
      id,
      to,
      type: normalized.kind === "group" ? "groupchat" : normalized.kind === "mail" ? "normal" : "chat",
      ciphertext,
    });
    const outgoing = createOutgoingMessage(normalized, this.ownJid, id, timestamp);
    this.rememberOwnPlaintext(outgoing);
    try {
      await xmpp.send(stanza);
    } catch (error) {
      this.ownPlaintext.delete(id);
      throw error;
    }
    return outgoing;
  }

  private requireConnection(): XmppClient {
    if (!this.xmpp || !this.account) throw new Error("Es besteht keine XMPP-Verbindung.");
    return this.xmpp;
  }

  private async makeRoute(conversationJid: string, directPeer: string | null): Promise<Route> {
    const jid = bareJid(conversationJid);
    const peer = directPeer ? bareJid(directPeer) : null;
    if (!jid) throw new Error("Eine Gesprächs-JID ist erforderlich.");
    const dsJid = peer ? await directDsJid(this.account, peer) : jid;
    return {
      key: `${this.account}|${jid}`,
      conversationJid: jid,
      directPeer: peer,
      kind: peer ? "direct" : "group",
      dsJid,
    };
  }

  private async routeFor(stanza: Element): Promise<Route> {
    const from = bareJid(stanza.attrs.from ?? "");
    const to = bareJid(stanza.attrs.to ?? "");
    const type = stanza.attrs.type ?? "normal";
    const entry = parseGroupLogEntry(stanza);
    if (type === "groupchat" || entry || this.knownGroups.has(from)) {
      return this.makeRoute(from, null);
    }
    const withElement = mlsControlChildren(stanza).find((child: Element) => child.attrs.with);
    const withJid = bareJid(withElement?.attrs.with ?? "");
    if (withJid) return this.makeRoute(withJid, withJid);
    const peer = from === this.account ? to : from;
    return this.makeRoute(peer, peer);
  }

  private async ensureConversation(xmpp: XmppClient, route: Route): Promise<void> {
    try {
      await native.mlsGroupState(this.account, route.conversationJid);
      return;
    } catch (error) {
      const message = errorMessage(error);
      if (!message.includes("no MLS group") && !message.includes("state is missing")) throw error;
    }
    try {
      const response = await this.iqRequest(xmpp, "get", buildParametersRequest(route.directPeer ?? undefined), route.dsJid);
      const parameters = response.getChild("parameters", MLS_NAMESPACE);
      if (!parameters) throw new Error("DS antwortet ohne MLS-Parameter.");
      if (parameters.attrs.suite !== "0x0001") throw new Error("DS bietet nicht die Pflicht-Ciphersuite 0x0001 an.");
      const groupId = parameters.attrs["group-id"];
      const extensions = parameters.getChild("extensions", MLS_NAMESPACE);
      if (!groupId || !extensions) throw new Error("MLS-Parameter sind unvollständig.");
      const created = await native.mlsCreateGroup(
        this.account,
        route.conversationJid,
        groupId,
        blobText(extensions),
        route.directPeer,
      );
      const create = xml("create", {
        xmlns: MLS_NAMESPACE,
        ...(route.directPeer ? { with: route.directPeer } : {}),
      }, xml("group-info", {}, created.group_info));
      const createdResponse = await this.iqRequest(xmpp, "set", create, route.dsJid);
      const proposals = createdResponse.getChild("proposals", MLS_NAMESPACE);
      if (proposals) {
        await this.processProposals(proposals, route, createdResponse.attrs.id ?? randomId());
        await this.commitAndConfirm(xmpp, route);
      }
    } catch (error) {
      if ((error as { condition?: string })?.condition !== "conflict") throw error;
      await this.joinExisting(xmpp, route);
    }
  }

  private async joinExisting(xmpp: XmppClient, route: Route): Promise<void> {
    const response = await this.iqRequest(xmpp, "get", buildStateRequest(route.directPeer ?? undefined), route.dsJid);
    const state = response.getChild("state", MLS_NAMESPACE);
    const groupInfo = state?.getChild("group-info", MLS_NAMESPACE);
    if (!state || !groupInfo) throw new Error("DS antwortet ohne MLS-State.");
    const tree = state.getChild("tree", MLS_NAMESPACE);
    const [, commit] = await native.mlsExternalCommit(
      this.account,
      route.conversationJid,
      blobText(groupInfo),
      tree ? blobText(tree) : null,
      route.directPeer,
    );
    await this.sendCommitAndConfirm(xmpp, route, commit);
    const proposals = state.getChild("proposals", MLS_NAMESPACE);
    if (proposals) {
      await this.processProposals(proposals, route, response.attrs.id ?? randomId());
      await this.commitAndConfirm(xmpp, route);
    }
  }

  private async commitAndConfirm(xmpp: XmppClient, route: Route): Promise<void> {
    const previous = this.commitChains.get(route.key) ?? Promise.resolve();
    const task = previous.catch(() => undefined).then(async () => {
      if (this.pendingRemoteCommits.has(route.key)) return;
      if (!await native.mlsHasPendingProposals(this.account, route.conversationJid)) return;
      const commit = await native.mlsCommitPending(this.account, route.conversationJid);
      await this.sendCommitAndConfirm(xmpp, route, commit);
    });
    this.commitChains.set(route.key, task);
    try {
      await task;
    } finally {
      if (this.commitChains.get(route.key) === task) this.commitChains.delete(route.key);
    }
  }

  private async sendCommitAndConfirm(xmpp: XmppClient, route: Route, commit: {
    commit: string;
    welcome: string | null;
    group_info: string | null;
    epoch: number;
  }): Promise<void> {
    const request = buildCommit({
      epoch: Math.max(0, commit.epoch - 1),
      handshake: commit.commit,
      welcome: commit.welcome,
      groupInfo: commit.group_info,
    }, route.directPeer ?? undefined);
    try {
      const response = await this.iqRequest(xmpp, "set", request, route.dsJid);
      const committed = response.getChild("committed", MLS_NAMESPACE);
      if (!committed) throw new Error("DS bestätigt den Commit nicht mit <committed/>.");
      const epoch = epochAttribute(committed);
      if (epoch !== commit.epoch) throw new Error("Committed-Epoche passt nicht zum Pending Commit.");
      await native.mlsConfirmCommit(this.account, route.conversationJid, epoch);
      this.pendingRemoteCommits.delete(route.key);
    } catch (error) {
      if ((error as { name?: string })?.name === "StanzaError") {
        await native.mlsAbortPendingCommit(this.account, route.conversationJid).catch(() => undefined);
      }
      throw error;
    }
  }

  private async processProposals(parent: Element, route: Route, stanzaId: string): Promise<void> {
    const proposals = parent.getName() === "proposal"
      ? [parent]
      : parent.getChildren("proposal", MLS_NAMESPACE);
    for (const [index, proposal] of proposals.entries()) {
      const result = await native.mlsProcess(
        this.account,
        route.conversationJid,
        blobText(proposal),
        `${stanzaId}:proposal:${index}`,
        `ds:${route.dsJid}`,
      );
      if (result.kind === "commit-pending") this.pendingRemoteCommits.add(route.key);
    }
  }

  private async handleMessage(xmpp: XmppClient, stanza: Element): Promise<void> {
    if (stanza.attrs.type === "error") return;
    const groupList = stanza.getChild("groups", GROUPS_NAMESPACE);
    if (groupList) {
      this.updateGroupList(stanza);
      return;
    }
    const supply = mlsChild(stanza, "supply");
    if (supply) {
      if (Number(supply.attrs.available) < 20) await this.publishKeyPackages(xmpp, true);
      return;
    }
    const entry = parseGroupLogEntry(stanza);
    if (entry) {
      const route = await this.routeFor(stanza);
      if (!this.isGroupMember(route.conversationJid)) return;
      const acceptance = this.sequences.accept(route.conversationJid, entry);
      if (acceptance.gap) await this.requestGap(xmpp, acceptance.gap);
      if (acceptance.duplicate) return;
      for (const ready of acceptance.ready) {
        const readyRoute = await this.routeFor(ready.stanza);
        await this.processContent(xmpp, ready.stanza, readyRoute, ready.seq);
      }
      return;
    }
    const route = await this.routeFor(stanza);
    if (stanza.attrs.type === "groupchat" && !this.isGroupMember(route.conversationJid)) return;
    await this.processContent(xmpp, stanza, route);
  }

  private async processContent(xmpp: XmppClient, stanza: Element, route: Route, seq?: number): Promise<void> {
    const positions = stanza.getChild("positions", GROUPS_NAMESPACE);
    if (positions) {
      for (const position of parsePositions(stanza)) {
        this.positions.set(position.jid, Math.max(this.positions.get(position.jid) ?? 0, position.delivered));
      }
    }
    const controls = mlsControlChildren(stanza);
    const ciphertext = encryptedPayload(stanza);
    if ((controls.length > 0 || ciphertext) &&
        ["body", "subject", "thread"].some((name) => stanza.getChild(name))) {
      this.emitError("Unerlaubter äußerer Inhalt bei einer MLS-Stanza verworfen.");
      return;
    }
    if (controls.length > 0) {
      if (bareJid(stanza.attrs.from ?? "") !== route.dsJid) return;
      for (const control of controls) {
        await this.handleControl(xmpp, stanza, control, route);
      }
    }
    if (ciphertext) {
      assertNoOuterContent(stanza);
      await this.processEncrypted(stanza, route, ciphertext, seq);
      return;
    }
    if (controls.length > 0 || positions || parseGroupLogEntry(stanza)) return;
    if (["body", "subject", "thread"].some((name) => stanza.getChild(name))) {
      this.emitError("Unverschlüsselte Nachricht verworfen; MLS ist Pflicht.");
    }
  }

  private async handleControl(xmpp: XmppClient, stanza: Element, control: Element, route: Route): Promise<void> {
    switch (control.getName()) {
      case "welcome": {
        const identity = await native.mlsIdentity(this.account);
        const device = control.getChild("device", MLS_NAMESPACE);
        if (device?.attrs.id && device.attrs.id !== identity?.device_id) return;
        const welcome = control.getChild("welcome-message", MLS_NAMESPACE);
        if (!welcome) throw new Error("Welcome ohne Welcome-Message.");
        const tree = control.getChild("tree", MLS_NAMESPACE);
        await native.mlsJoinWelcome(
          this.account,
          route.conversationJid,
          blobText(welcome),
          tree ? blobText(tree) : null,
          route.directPeer,
        );
        break;
      }
      case "commit": {
        const handshake = control.getChild("handshake", MLS_NAMESPACE);
        if (!handshake) throw new Error("Commit ohne Handshake.");
        const result = await native.mlsProcess(
          this.account,
          route.conversationJid,
          blobText(handshake),
          stanza.attrs.id ?? randomId(),
          `ds:${route.dsJid}`,
        );
        if (result.kind === "commit-pending") this.pendingRemoteCommits.add(route.key);
        break;
      }
      case "committed": {
        const epoch = epochAttribute(control);
        try {
          await native.mlsConfirmCommit(this.account, route.conversationJid, epoch);
          this.pendingRemoteCommits.delete(route.key);
        } catch (error) {
          const state = await native.mlsGroupState(this.account, route.conversationJid).catch(() => null);
          if (!state || state.epoch !== epoch) throw error;
        }
        break;
      }
      case "proposals":
      case "proposal": {
        await this.processProposals(control, route, stanza.attrs.id ?? randomId());
        await this.commitAndConfirm(xmpp, route);
        break;
      }
      default:
        break;
    }
  }

  private async processEncrypted(stanza: Element, route: Route, ciphertext: string, seq?: number): Promise<void> {
    const id = stanza.attrs.id?.trim();
    if (!id) throw new Error("Verschlüsselte Nachricht ohne Stanza-ID.");
    const from = stanza.attrs.from ?? "";
    const to = stanza.attrs.to ?? "";
    const own = this.ownPlaintext.get(id);
    const ownCopy = own && (route.kind === "group"
      ? bareJid(from) === route.conversationJid
      : bareJid(from) === this.account);
    if (own && ownCopy) {
      if (route.kind === "group" && bareJid(to) !== this.account) {
        throw new Error("Own Group Copy hat ungültige äußere Adressen.");
      }
      this.emitMessage({ ...own, seq });
      if (route.kind === "group" && seq) {
        await this.sendPosition(this.requireConnection(), route.conversationJid, seq).catch((error: unknown) => {
          this.emitError(errorMessage(error));
        });
      }
      return;
    }
    let decrypted = false;
    try {
      const result = await native.mlsProcessApplication(
        this.account,
        route.conversationJid,
        ciphertext,
        id,
      );
      if (result.kind !== "application" || !result.plaintext) {
        throw new Error("MLS lieferte keine Anwendungsnachricht.");
      }
      const envelope = parseEnvelope(
        decodeBase64(result.plaintext),
        route.kind,
        stanza.attrs.type,
      );
      if (route.kind === "group") {
        if (envelope.from !== result.sender_account ||
            envelope.to !== route.conversationJid ||
            bareJid(from) !== route.conversationJid ||
            bareJid(to) !== this.account) {
          throw new Error("Gruppen-Envelope passt nicht zum authentifizierten Absender oder zur Stanza.");
        }
      } else if (envelope.from !== result.sender_account ||
          envelope.from !== bareJid(from) || envelope.to !== bareJid(to)) {
        throw new Error("Envelope-Adressen passen nicht zum authentifizierten Absender oder zur Stanza.");
      }
      this.emitMessage({
        id,
        from,
        to,
        type: stanza.attrs.type ?? "normal",
        body: envelope.body,
        subject: envelope.subject,
        timestamp: envelope.timestamp,
        kind: envelope.kind,
        seq,
      });
      decrypted = true;
    } catch (error) {
      if (isDuplicateError(error)) return;
      this.emitMessage({
        id,
        from,
        to,
        type: stanza.attrs.type ?? "normal",
        body: "Verschlüsselte Nachricht konnte nicht entschlüsselt werden.",
        timestamp: new Date().toISOString(),
        kind: route.kind,
        seq,
        decryptionError: true,
      });
      this.emitError(errorMessage(error));
    }
    if (decrypted && route.kind === "group" && seq) {
      await this.sendPosition(this.requireConnection(), route.conversationJid, seq).catch((error: unknown) => {
        this.emitError(errorMessage(error));
      });
    }
  }

  private async publishKeyPackages(xmpp: XmppClient, replace = false): Promise<void> {
    if (this.publishedKeyPackages.has(this.account) && !replace) return;
    const identity = await native.mlsIdentity(this.account);
    if (!identity) throw new Error("MLS-Identität fehlt.");
    const packages = [];
    for (let index = 0; index < 100; index += 1) {
      packages.push(await native.mlsKeyPackage(this.account));
    }
    packages.push(await native.mlsKeyPackage(this.account, true));
    await this.iqRequest(xmpp, "set", buildPublish(identity.device_id, packages.map((item) => ({
      message: item.message,
      lastResort: item.last_resort,
    }))));
    this.publishedKeyPackages.add(this.account);
  }

  private async requestGroupList(xmpp: XmppClient): Promise<void> {
    const response = await this.iqRequest(xmpp, "get", buildGroupsRequest(this.groupListVersion));
    this.updateGroupList(response);
    this.groupListLoaded = true;
    for (const jid of this.knownGroups.keys()) {
      await this.iqRequest(xmpp, "get", buildPositionRequest(), jid).catch(() => undefined);
    }
  }

  private updateGroupList(stanza: Element): void {
    const container = stanza.getChild("groups", GROUPS_NAMESPACE);
    if (container?.attrs.ver) this.groupListVersion = Number(container.attrs.ver);
    for (const entry of parseGroupList(stanza)) {
      const jid = bareJid(entry.jid);
      if (entry.status === "none") this.knownGroups.delete(jid);
      else this.knownGroups.set(jid, { ...entry, jid });
    }
  }

  private isGroupMember(jid: string): boolean {
    return this.groupListLoaded && this.knownGroups.get(bareJid(jid))?.status === "member";
  }

  private async requestGap(xmpp: XmppClient, gap: { jid: string; after: number; received: number }): Promise<void> {
    const first = gap.after + 1;
    const last = gap.received - 1;
    if (last < first) return;
    const key = `${gap.jid}|${first}|${last}`;
    const lastRequest = this.gapRequests.get(key) ?? 0;
    if (Date.now() - lastRequest < 30_000) return;
    this.gapRequests.set(key, Date.now());
    const iq = xml("iq", { type: "set", id: randomId(), to: bareJid(gap.jid) },
      buildGapQuery(first, last, randomId()));
    await xmpp.send(iq).catch((error: unknown) => {
      this.gapRequests.delete(key);
      throw error;
    });
  }

  private async sendPosition(xmpp: XmppClient, jid: string, delivered: number, displayed?: number): Promise<void> {
    const now = Date.now();
    if (now - this.lastPositionSent < 3000 && displayed === undefined) return;
    this.lastPositionSent = now;
    const showDisplayed = displayed ?? (this.activeGroup === bareJid(jid) ? delivered : undefined);
    await xmpp.send(xml("message", {
      type: "groupchat",
      id: randomId(),
      to: bareJid(jid),
    }, buildReadPosition(delivered, showDisplayed), xml("no-store", { xmlns: HINTS_NAMESPACE })));
  }

  private iqRequest(xmpp: XmppClient, type: "get" | "set", child: Element, to?: string): Promise<Element> {
    return xmpp.iqCaller.request(xml("iq", { type, ...(to ? { to } : {}) }, child));
  }

  private rememberOwnPlaintext(message: ChatMessage): void {
    this.ownPlaintext.set(message.id, message);
    if (this.ownPlaintext.size > 1000) {
      const oldest = this.ownPlaintext.keys().next().value;
      if (oldest) this.ownPlaintext.delete(oldest);
    }
  }

  private emitMessage(message: IncomingMessage): void {
    for (const listener of this.messageListeners) listener(message);
  }

  private emitStatus(payload: ConnectionStatusPayload): void {
    for (const listener of this.statusListeners) listener(payload);
  }

  private emitError(message: string): void {
    for (const listener of this.errorListeners) listener(message);
  }
}

export function parseDirectTlsService(value: string): URL {
  const url = new URL(value.trim());
  if (url.protocol !== "xmpps:" || !url.hostname || url.username || url.password ||
      (url.pathname !== "/" && url.pathname !== "")) {
    throw new Error("Der Service muss die Form xmpps://host[:5223] haben.");
  }
  if (url.port && (!Number.isInteger(Number(url.port)) || Number(url.port) < 1 || Number(url.port) > 65535)) {
    throw new Error("Ungültiger Direct-TLS-Port.");
  }
  return url;
}

export function assertModernOutgoing(stanza: Element): void {
  const namespace = stanza.getNS();
  if (stanza.name === "starttls" || namespace === STARTTLS_NAMESPACE) {
    throw new Error("STARTTLS ist bei diesem Profil verboten.");
  }
  if ((stanza.name === "auth" && namespace !== SASL2_NAMESPACE) || namespace === LEGACY_SASL_NAMESPACE) {
    throw new Error("Legacy SASL ist deaktiviert; SASL2 ist erforderlich.");
  }
  if ((stanza.name === "bind" && namespace !== BIND2_NAMESPACE) || namespace === LEGACY_BIND_NAMESPACE) {
    throw new Error("Legacy Resource-Binding ist deaktiviert; Bind2 ist erforderlich.");
  }
  if (stanza.name === "message") {
    const encrypted = encryptedPayload(stanza);
    if (encrypted) assertNoOuterContent(stanza);
    if (["body", "subject", "thread"].some((name) => stanza.getChild(name))) {
      throw new Error("Plaintext-Nachrichteninhalt ist nicht erlaubt.");
    }
  }
}

export function installModernSendGuard(xmpp: XmppClient): void {
  const send = xmpp.send.bind(xmpp);
  const sendMany = xmpp.sendMany.bind(xmpp);
  xmpp.send = async (stanza: Element, ...args: unknown[]) => {
    assertModernOutgoing(stanza);
    return send(stanza, ...args);
  };
  xmpp.sendMany = async (elements: Iterable<Element>, ...args: unknown[]) => {
    const items = Array.from(elements);
    for (const stanza of items) assertModernOutgoing(stanza);
    return sendMany(items, ...args);
  };
}

async function directDsJid(account: string, peer: string): Promise<string> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new Error("Web Crypto wird zur DS-Auswahl benötigt.");
  const digest = async (value: string) => new Uint8Array(await subtle.digest("SHA-256", new TextEncoder().encode(bareJid(value))));
  const [left, right] = await Promise.all([digest(account), digest(peer)]);
  let accountFirst = true;
  for (let index = 0; index < left.length; index += 1) {
    if (left[index] !== right[index]) {
      accountFirst = left[index] < right[index];
      break;
    }
  }
  return accountFirst ? bareJid(account) : bareJid(peer);
}

function decodeBase64(value: string): string {
  const bytes = Uint8Array.from(atob(value), (character) => character.charCodeAt(0));
  return new TextDecoder().decode(bytes);
}

function isDuplicateError(error: unknown): boolean {
  return errorMessage(error).toLowerCase().includes("duplicate stanza");
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function randomId(): string {
  if (typeof globalThis.crypto?.randomUUID === "function") return globalThis.crypto.randomUUID();
  return "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, (character) => {
    const random = (Math.random() * 16) | 0;
    const value = character === "x" ? random : (random & 0x3) | 0x8;
    return value.toString(16);
  });
}
