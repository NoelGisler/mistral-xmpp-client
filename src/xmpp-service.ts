import { client } from "@xmpp/client";
import xml, { Element } from "@xmpp/xml";
import { installDirectTlsTransport } from "./direct-tls-connection.js";
import {
  bareJid,
  fullJid,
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
  buildApprove,
  buildCommit,
  buildConfirm,
  buildDevicesRequest,
  buildLinkRegister,
  buildParametersRequest,
  buildPublish,
  buildRegister,
  buildRemoveDevice,
  buildResetIdentity,
  buildReveal,
  buildStateRequest,
  epochAttribute,
  encryptedPayload,
  mlsChild,
  mlsControlChildren,
  parseDeviceList,
  requireMlsChild,
  type MlsDeviceListEntry,
} from "./protocols/mls.js";
import {
  buildCreateSpace,
  buildGapQuery,
  buildPositionRequest,
  buildReadPosition,
  buildSpacesRequest,
  buildSpaceStateRequest,
  channelAddress,
  GROUPS_NAMESPACE,
  GroupSequenceTracker,
  normalizeChannelJid,
  parseCreatedSpace,
  parseGroupLogEntry,
  parsePositions,
  parseSpaceList,
  parseSpaceState,
  type GroupLogEntry,
  type SpaceListEntry,
} from "./protocols/groups.js";
import { isTauri, native, type DeviceIdentity, type GroupData } from "./tauri.js";
import { MailService, type MailSetupChallenge } from "./mail-service.js";
import { logError, logLine } from "./logger.js";
import { encodeBase64, decodeBase64 as decodeBase64Bytes } from "./protocols/binary.js";

export type ConnectionStatus = "disconnected" | "connecting" | "linking" | "degraded" | "connected" | "identity-choice";

export interface ConnectOptions {
  jid: string;
  password: string;
  service?: string;
  resource?: string;
  caCertificatePem?: string;
  recoveryCode?: string;
  mailService?: string;
}

export interface ConnectResult {
  jid: string;
  status: "linking" | "degraded" | "connected" | "identity-choice";
}

export interface IdentityChoiceState {
  kind: "local-conflict" | "no-local";
  serverIdentityKey: string | null;
  message: string;
}

export interface DeviceLinkState {
  deviceId: string;
  code: string | null;
  certificateReady: boolean;
  message: string;
}

export interface DeviceLinkRequest {
  deviceId: string;
  name?: string;
  stage: "pending" | "confirm-sent" | "code-required";
  signatureKey?: string;
  signatureScheme?: string;
  commitment?: string;
  newNonce?: string;
}

export interface ConnectionStatusPayload {
  status: ConnectionStatus;
  jid?: string;
}

type MlsInitialization =
  | { status: "ready"; replace: boolean }
  | { status: "linking" }
  | { status: "identity-choice" };

type MlsDeviceList = {
  identityKey: string | null;
  devices: MlsDeviceListEntry[];
};

type XmppClient = ReturnType<typeof client> & any;
type StatusListener = (payload: ConnectionStatusPayload) => void;
type MessageListener = (message: IncomingMessage) => void;
type ErrorListener = (message: string) => void;
type SpaceListener = (spaces: SpaceListEntry[]) => void;

type Route = {
  key: string;
  conversationJid: string;
  channelJid: string | null;
  logJid: string | null;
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
  private spaceListeners = new Set<SpaceListener>();
  private deviceLinkListeners = new Set<() => void>();
  private linkRequestListeners = new Set<() => void>();
  private deviceLink: DeviceLinkState | null = null;
  private identityChoice: IdentityChoiceState | null = null;
  private linkIdentityKey: string | null = null;
  private linkCertificate: string | null = null;
  private linkRequests = new Map<string, DeviceLinkRequest>();
  private pendingMailOptions: { recoveryCode?: string; mailService?: string } = {};
  private connectionStage = "Setup";
  private mlsDegraded = false;
  private ownPlaintext = new Map<string, ChatMessage>();
  private sequences = new GroupSequenceTracker();
  private knownSpaces = new Map<string, SpaceListEntry>();
  private spaceListLoaded = false;
  private pendingRemoteCommits = new Set<string>();
  private commitChains = new Map<string, Promise<void>>();
  private gapRequests = new Map<string, number>();
  private publishedKeyPackages = new Set<string>();
  private positions = new Map<string, number>();
  private lastPositionSent = 0;
  private activeGroup: string | null = null;
  private stanzaQueue: Promise<void> = Promise.resolve();
  private mail: MailService;

  constructor() {
    this.mail = this.makeMailService();
  }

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

  onSpaces(listener: SpaceListener): () => void {
    this.spaceListeners.add(listener);
    return () => this.spaceListeners.delete(listener);
  }

  onDeviceLink(listener: () => void): () => void {
    this.deviceLinkListeners.add(listener);
    return () => this.deviceLinkListeners.delete(listener);
  }

  onLinkRequests(listener: () => void): () => void {
    this.linkRequestListeners.add(listener);
    return () => this.linkRequestListeners.delete(listener);
  }

  get deviceLinkState(): DeviceLinkState | null {
    return this.deviceLink ? { ...this.deviceLink } : null;
  }

  get identityChoiceState(): IdentityChoiceState | null {
    return this.identityChoice ? { ...this.identityChoice } : null;
  }

  get deviceLinkRequests(): DeviceLinkRequest[] {
    return Array.from(this.linkRequests.values(), (request) => ({ ...request }));
  }

  get mailReady(): boolean {
    return this.mail.ready;
  }

  get mailService(): string | undefined {
    return this.mail.service;
  }

  async prepareMailSetup(recoveryCode?: string): Promise<MailSetupChallenge> {
    this.requireConnection();
    return this.mail.prepareSetup(recoveryCode);
  }

  async completeMailSetup(challenge: MailSetupChallenge, recoveryCode?: string): Promise<void> {
    this.requireConnection();
    await this.mail.completeSetup(challenge, recoveryCode);
  }

  async markMailRead(topic: string, entryId: string, side?: string): Promise<void> {
    this.requireConnection();
    await this.mail.markRead(topic, entryId, side);
  }

  async connect(options: ConnectOptions): Promise<ConnectResult> {
    if (this.xmpp) await this.disconnect();
    const account = bareJid(options.jid);
    const atIndex = account.indexOf("@");
    if (atIndex <= 0 || atIndex === account.length - 1) {
      throw new Error("Die JID muss die Form name@domain haben.");
    }
    if (!options.password) throw new Error("Ein Passwort ist erforderlich.");
    const domain = account.slice(atIndex + 1);
    logLine(options.service?.trim()
      ? "Connect: manueller Direct-TLS-Service"
      : `Connect: Autodetect für Domain ${domain}`);
    let serviceUrl: URL;
    try {
      serviceUrl = await resolveDirectTlsService(options.service, domain);
      logLine(`Connect: Ziel ${serviceUrl.hostname}:${serviceUrl.port || 5223}, TLS-Domain ${domain}`);
    } catch (error) {
      logError("Connect: Service-Auflösung fehlgeschlagen", error);
      throw error;
    }
    if (!isTauri()) {
      throw new Error("Direct TLS und OpenMLS benötigen die native Tauri-Laufzeit.");
    }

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
    this.mail = this.makeMailService();
    installDirectTlsTransport(xmpp, {
      domain,
      caCertificatePem: options.caCertificatePem,
    });
    installModernSendGuard(xmpp);
    this.connectionStage = "Setup";
    this.mlsDegraded = false;

    xmpp.on("online", (address: any) => {
      if (this.xmpp !== xmpp) return;
      logLine("Connect: XMPP-Online-Ereignis empfangen");
      this.ownJid = address?.toString?.() ?? xmpp.jid?.toString?.() ?? account;
    });
    xmpp.on("offline", () => {
      if (this.xmpp !== xmpp) return;
      logLine("Connect: XMPP offline", "WARN");
      this.xmpp = null;
      this.ownJid = "";
      this.account = "";
      this.clearLinkState();
      this.mlsDegraded = false;
      this.pendingMailOptions = {};
      this.emitStatus({ status: "disconnected" });
    });
    xmpp.on("error", (error: unknown) => this.emitError(`[${this.connectionStage}] ${errorMessage(error)}`));
    xmpp.on("stanza", (stanza: Element) => {
      if (stanza.name !== "message" || this.xmpp !== xmpp) return;
      this.stanzaQueue = this.stanzaQueue
        .then(() => this.handleMessage(xmpp, stanza))
        .catch((error: unknown) => this.emitError(errorMessage(error)));
    });

    try {
      this.connectionStage = "XMPP-Login (SASL2/Bind2)";
      logLine(`Connect: ${this.connectionStage}`);
      await xmpp.start();
      this.ownJid = xmpp.jid?.toString?.() || this.ownJid || account;
      this.account = bareJid(this.ownJid || account);
      this.pendingMailOptions = {
        recoveryCode: options.recoveryCode,
        mailService: options.mailService,
      };
      this.connectionStage = "MLS-Gerät initialisieren";
      logLine(`Connect: ${this.connectionStage}`);
      return this.completeMlsLogin(xmpp);
    } catch (error) {
      logError(`Connect: ${this.connectionStage} fehlgeschlagen`, error);
      if (this.xmpp === xmpp) this.xmpp = null;
      this.ownJid = "";
      this.account = "";
      this.clearLinkState();
      this.mlsDegraded = false;
      this.pendingMailOptions = {};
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
    this.clearLinkState();
    this.mlsDegraded = false;
    this.pendingMailOptions = {};
    this.activeGroup = null;
    this.ownPlaintext.clear();
    this.knownSpaces.clear();
    this.spaceListLoaded = false;
    this.mail = this.makeMailService();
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
    this.activeGroup = jid ? normalizeChannelJid(jid) : null;
  }

  async markDisplayed(jid: string, seq: number): Promise<void> {
    if (this.mlsDegraded) return;
    const xmpp = this.requireConnection();
    const route = await this.makeGroupRoute(jid);
    const delivered = this.sequences.position(route.logJid!);
    if (delivered < seq || seq < 1) return;
    await this.sendPosition(xmpp, route, delivered, seq);
  }

  async sendMessage(input: SendMessageInput): Promise<ChatMessage> {
    const xmpp = this.requireConnection();
    const normalized = normalizeSendMessageInput(input);
    const kind = normalized.kind;
    if (kind !== "mail" && this.mlsDegraded) {
      throw new Error("MLS ist im eingeschränkten Login nicht verfügbar.");
    }
    if (kind === "mail") return this.mail.send(normalized);
    const to = kind === "group" ? normalizeChannelJid(normalized.to) : bareJid(normalized.to);
    const route = kind === "group" ? await this.makeGroupRoute(to) : await this.makeDirectRoute(to);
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
      timestamp,
      kind,
    });
    const ciphertext = await native.mlsEncrypt(this.account, route.conversationJid, envelope, id);
    const stanza = buildEncryptedMessage({
      id,
      to,
      type: kind === "group" ? "groupchat" : "chat",
      ciphertext,
    });
    const outgoing = createOutgoingMessage(normalized, this.ownJid, id, timestamp);
    outgoing.channelJid = kind === "group" ? to : undefined;
    this.rememberOwnPlaintext(outgoing);
    try {
      await xmpp.send(stanza);
    } catch (error) {
      this.ownPlaintext.delete(id);
      throw error;
    }
    return outgoing;
  }

  async createSpace(input: {
    service: string;
    name: string;
    members: string[];
    channelName?: string;
  }): Promise<SpaceListEntry> {
    const xmpp = this.requireConnection();
    const response = await this.iqRequest(xmpp, "set", buildCreateSpace(input));
    const created = parseCreatedSpace(response);
    const entry: SpaceListEntry = {
      jid: created.jid,
      status: "member",
      name: input.name.trim(),
      version: created.version,
      channels: created.channels,
    };
    this.knownSpaces.set(entry.jid, entry);
    this.emitSpaces();
    return entry;
  }

  private requireConnection(): XmppClient {
    if (!this.xmpp || !this.account) throw new Error("Es besteht keine XMPP-Verbindung.");
    return this.xmpp;
  }

  private async makeDirectRoute(peerJid: string): Promise<Route> {
    const peer = bareJid(peerJid);
    if (!peer) throw new Error("Eine Gesprächs-JID ist erforderlich.");
    const dsJid = await directDsJid(this.account, peer);
    return {
      key: `${this.account}|${peer}`,
      conversationJid: peer,
      channelJid: null,
      logJid: null,
      directPeer: peer,
      kind: "direct",
      dsJid,
    };
  }

  private async makeGroupRoute(channelJid: string): Promise<Route> {
    const channel = normalizeChannelJid(channelJid);
    const spaceJid = bareJid(channel);
    const channelId = channel.slice(channel.indexOf("/") + 1);
    const space = this.knownSpaces.get(spaceJid);
    const description = space?.channels.find((candidate) => candidate.id === channelId);
    if (!space || space.status !== "member" || !description) {
      throw new Error("Unbekannter Space oder Channel.");
    }
    const conversationJid = description.private ? channel : spaceJid;
    return {
      key: `${this.account}|${conversationJid}`,
      conversationJid,
      channelJid: channel,
      logJid: conversationJid,
      directPeer: null,
      kind: "group",
      dsJid: conversationJid,
    };
  }

  private async routeFor(stanza: Element): Promise<Route> {
    const from = fullJid(stanza.attrs.from ?? "");
    const bareFrom = bareJid(from);
    const to = bareJid(stanza.attrs.to ?? "");
    const type = stanza.attrs.type ?? "normal";
    const entry = parseGroupLogEntry(stanza);
    if (type === "groupchat" || entry || this.knownSpaces.has(bareFrom)) {
      if (from.includes("/")) {
        const route = await this.makeGroupRoute(from);
        const privateChannel = route.conversationJid === route.channelJid;
        if (entry && (entry.log === "channel") !== privateChannel) {
          throw new Error("Entry-Log passt nicht zum privaten oder offenen Channel.");
        }
        return route;
      }
      const space = this.knownSpaces.get(bareFrom);
      if (!space || space.status !== "member" || entry?.log === "channel") {
        throw new Error("Ungültige Space-Control-Stanza.");
      }
      return {
        key: `${this.account}|${bareFrom}`,
        conversationJid: bareFrom,
        channelJid: null,
        logJid: bareFrom,
        directPeer: null,
        kind: "group",
        dsJid: bareFrom,
      };
    }
    const withElement = mlsControlChildren(stanza).find((child: Element) => child.attrs.with);
    const withJid = bareJid(withElement?.attrs.with ?? "");
    if (withJid) return this.makeDirectRoute(withJid);
    const peer = bareFrom === this.account ? to : bareFrom;
    return this.makeDirectRoute(peer);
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

  private async handleDeviceLinkStanza(xmpp: XmppClient, stanza: Element): Promise<boolean> {
    if (!this.isOwnDeviceNotification(stanza)) return false;
    if (mlsChild(stanza, "devices")) {
      await this.handleDeviceListNotification(stanza);
      return true;
    }
    const confirm = mlsChild(stanza, "confirm");
    if (confirm) {
      await this.handleLinkConfirm(xmpp, confirm);
      return true;
    }
    const reveal = mlsChild(stanza, "reveal");
    if (reveal) {
      this.handleLinkReveal(reveal);
      return true;
    }
    return false;
  }

  private isOwnDeviceNotification(stanza: Element): boolean {
    const to = stanza.attrs.to?.trim();
    return bareJid(stanza.attrs.from ?? "") === this.account &&
      (!to || bareJid(to) === this.account) &&
      !stanza.getChild("forwarded", "urn:xmpp:forward:0");
  }

  private syncLinkRequests(deviceList: MlsDeviceList, localIdentity: DeviceIdentity | null): boolean {
    if (!localIdentity || deviceList.identityKey !== localIdentity.identity_public_key) return false;
    const pendingIds = new Set<string>();
    for (const device of deviceList.devices) {
      if (device.status !== "pending" || device.id === localIdentity.device_id) continue;
      if (!device.signatureKey || !device.signatureScheme || !device.commitment) continue;
      pendingIds.add(device.id);
      const previous = this.linkRequests.get(device.id);
      this.linkRequests.set(device.id, {
        deviceId: device.id,
        name: device.name,
        stage: previous?.stage ?? "pending",
        signatureKey: device.signatureKey,
        signatureScheme: device.signatureScheme,
        commitment: device.commitment,
        newNonce: previous?.newNonce,
      });
    }
    for (const deviceId of this.linkRequests.keys()) {
      if (!pendingIds.has(deviceId)) this.linkRequests.delete(deviceId);
    }
    return true;
  }

  private async handleDeviceListNotification(stanza: Element): Promise<void> {
    const deviceList = parseDeviceList(stanza);
    const localIdentity = await native.mlsIdentity(this.account).catch(() => null);
    this.syncLinkRequests(deviceList, localIdentity);
    if (this.deviceLink) {
      if (deviceList.identityKey && deviceList.identityKey !== this.linkIdentityKey) {
        throw new Error("Die Identity-Keys der Geräteverknüpfung stimmen nicht überein.");
      }
      const ownDevice = deviceList.devices.find((device) => device.id === this.deviceLink?.deviceId);
      if (ownDevice?.status === "active" && ownDevice.certificate && !this.deviceLink.certificateReady) {
        this.linkCertificate = ownDevice.certificate;
        this.deviceLink.certificateReady = true;
        this.deviceLink.message = "Zertifikat erhalten. Gerät wird aktiviert…";
        this.emitDeviceLink();
        this.completeDeviceLink().catch((error: unknown) => {
          this.emitError(`Geräteaktivierung fehlgeschlagen: ${errorMessage(error)}`);
        });
      }
    }
    this.emitLinkRequests();
  }

  private async handleLinkConfirm(xmpp: XmppClient, confirm: Element): Promise<void> {
    if (!this.deviceLink || confirm.attrs.device !== this.deviceLink.deviceId) return;
    const identityKey = confirm.attrs["identity-key"];
    const existingNonce = confirm.attrs.nonce;
    if (!identityKey || identityKey !== this.linkIdentityKey || !existingNonce) {
      throw new Error("Ungültige Link-Bestätigung.");
    }
    const newNonce = await native.mlsRevealLink(this.account);
    await this.iqRequest(xmpp, "set", buildReveal(this.deviceLink.deviceId, newNonce));
    const code = await native.mlsLinkNumber(this.account, identityKey, existingNonce);
    this.deviceLink.code = `${code.slice(0, 3)} ${code.slice(3)}`;
    this.deviceLink.message = "Gib diesen Code auf dem Bestandsgerät ein.";
    this.emitDeviceLink();
  }

  private handleLinkReveal(reveal: Element): void {
    const request = this.linkRequests.get(reveal.attrs.device);
    if (!request || request.stage !== "confirm-sent" || !reveal.attrs.nonce) return;
    request.newNonce = reveal.attrs.nonce;
    request.stage = "code-required";
    this.emitLinkRequests();
  }

  private async handleMessage(xmpp: XmppClient, stanza: Element): Promise<void> {
    if (stanza.attrs.type === "error") return;
    if (await this.handleDeviceLinkStanza(xmpp, stanza)) return;
    if (await this.mail.handleStanza(stanza)) return;
    const spaceList = stanza.getChild("spaces", GROUPS_NAMESPACE);
    if (spaceList) {
      this.updateSpaceList(stanza);
      return;
    }
    const supply = mlsChild(stanza, "supply");
    if (supply) {
      if (Number(supply.attrs.available) < 20) await this.publishKeyPackages(xmpp, true);
      return;
    }
    if (stanza.getChild("entry", GROUPS_NAMESPACE) && stanza.attrs.type !== "groupchat") return;
    const entry = parseGroupLogEntry(stanza);
    if (entry) {
      const route = await this.routeFor(stanza);
      if (!this.isGroupMember(route.conversationJid)) return;
      const acceptance = this.sequences.accept(route.logJid!, entry);
      if (acceptance.gap) await this.requestGap(xmpp, acceptance.gap);
      if (acceptance.duplicate) return;
      for (const ready of acceptance.ready) {
        const readyRoute = await this.routeFor(ready.stanza);
        await this.processContent(xmpp, ready.stanza, readyRoute, ready.seq, ready);
      }
      return;
    }
    const route = await this.routeFor(stanza);
    if (stanza.attrs.type === "groupchat" && !this.isGroupMember(route.conversationJid)) return;
    await this.processContent(xmpp, stanza, route);
  }

  private async processContent(
    xmpp: XmppClient,
    stanza: Element,
    route: Route,
    seq?: number,
    entry?: GroupLogEntry,
  ): Promise<void> {
    const positions = stanza.getChild("positions", GROUPS_NAMESPACE);
    if (positions) {
      if (!route.channelJid) throw new Error("Read Position ohne Channel-Adresse.");
      for (const position of parsePositions(stanza, route.channelJid)) {
        const key = `${position.channelJid}|${position.jid}`;
        this.positions.set(key, Math.max(this.positions.get(key) ?? 0, position.delivered));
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
      const actual = route.kind === "group"
        ? fullJid(stanza.attrs.from ?? "")
        : bareJid(stanza.attrs.from ?? "");
      const expected = route.kind === "group" ? fullJid(route.dsJid) : bareJid(route.dsJid);
      if (actual !== expected) return;
      for (const control of controls) {
        await this.handleControl(xmpp, stanza, control, route);
      }
    }
    if (ciphertext) {
      assertNoOuterContent(stanza);
      await this.ensureConversation(xmpp, route);
      await this.processEncrypted(stanza, route, ciphertext, seq, entry);
      return;
    }
    if (controls.length > 0 || positions || stanza.getChild("entry", GROUPS_NAMESPACE)) return;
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

  private async processEncrypted(
    stanza: Element,
    route: Route,
    ciphertext: string,
    seq?: number,
    entry?: GroupLogEntry,
  ): Promise<void> {
    const id = stanza.attrs.id?.trim();
    if (!id) throw new Error("Verschlüsselte Nachricht ohne Stanza-ID.");
    const from = stanza.attrs.from ?? "";
    const to = stanza.attrs.to ?? "";
    const own = this.ownPlaintext.get(id);
    const ownCopy = own && (route.kind === "group"
      ? route.channelJid !== null && fullJid(from) === route.channelJid
      : bareJid(from) === this.account);
    if (own && ownCopy) {
      if (route.kind === "group" &&
          (!route.channelJid || fullJid(from) !== route.channelJid ||
            fullJid(own.to) !== route.channelJid || entry?.actor !== this.account ||
            bareJid(to) !== this.account)) {
        throw new Error("Own Group Copy hat ungültige äußere Adressen oder einen falschen Actor.");
      }
      this.emitMessage({
        ...own,
        seq,
        actor: entry?.actor,
        channelJid: route.channelJid ?? undefined,
      });
      if (route.kind === "group" && seq) {
        await this.sendPosition(
          this.requireConnection(),
          route,
          this.sequences.position(route.logJid!),
        ).catch((error: unknown) => this.emitError(errorMessage(error)));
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
      const envelope = parseEnvelope(decodeBase64(result.plaintext), route.kind);
      if (route.kind === "group") {
        if (!route.channelJid || !entry?.actor ||
            envelope.from !== result.sender_account || envelope.from !== entry.actor ||
            envelope.to !== route.channelJid || fullJid(from) !== route.channelJid ||
            bareJid(to) !== this.account) {
          throw new Error("Space-Envelope passt nicht zu Actor, Channel und authentifiziertem Absender.");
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
        actor: entry?.actor,
        channelJid: route.channelJid ?? undefined,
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
        actor: entry?.actor,
        channelJid: route.channelJid ?? undefined,
        decryptionError: true,
      });
      this.emitError(errorMessage(error));
    }
    if (decrypted && route.kind === "group" && seq) {
      await this.sendPosition(
        this.requireConnection(),
        route,
        this.sequences.position(route.logJid!),
      ).catch((error: unknown) => this.emitError(errorMessage(error)));
    }
  }

  private async resetMlsIdentity(xmpp: XmppClient): Promise<void> {
    const identity = await native.mlsPrepareReset(this.account);
    try {
      const response = await this.iqRequest(xmpp, "set", buildResetIdentity(identity));
      const registered = requireMlsChild(response, "registered");
      if (registered.attrs.status !== "active") {
        throw new Error(`Identitäts-Reset wurde nicht aktiviert (Status: ${registered.attrs.status ?? "unbekannt"}).`);
      }
      await native.mlsCommitReset(this.account, identity.identity_public_key);
    } catch (error) {
      await native.mlsAbortReset(this.account).catch(() => false);
      throw error;
    }
  }

  private async completeMlsLogin(xmpp: XmppClient): Promise<ConnectResult> {
    try {
      const initialization = await this.initializeMlsDevice(xmpp);
      if (initialization.status === "linking") {
        this.connectionStage = "MLS-Gerät verknüpfen";
        logLine("Connect: Pairing-Angebot für ein neues Gerät");
        this.emitStatus({ status: "linking", jid: this.ownJid });
        return { jid: this.ownJid, status: "linking" };
      }
      if (initialization.status === "identity-choice") {
        this.connectionStage = "MLS-Identitätskonflikt";
        logLine("Connect: Identitätskonflikt erfordert Benutzerentscheidung");
        this.emitStatus({ status: "identity-choice", jid: this.ownJid });
        return { jid: this.ownJid, status: "identity-choice" };
      }
      return await this.completeConnectedSession(xmpp, initialization.replace);
    } catch (error) {
      logError("Connect: MLS fehlgeschlagen; eingeschränkter Login", error);
      this.emitError(`MLS nicht verfügbar: ${errorMessage(error)}`);
      return this.completeDegradedSession(xmpp);
    }
  }

  private async completeDegradedSession(xmpp: XmppClient): Promise<ConnectResult> {
    this.mlsDegraded = true;
    this.clearLinkState();
    this.connectionStage = "Spaces laden";
    logLine("Connect: Eingeschränkter Login ohne MLS", "WARN");
    logLine(`Connect: ${this.connectionStage}`);
    await this.requestSpaceList(xmpp).catch((error: unknown) => {
      this.emitError(`[${this.connectionStage}] ${errorMessage(error)}`);
    });
    this.connectionStage = "Mail initialisieren";
    logLine(`Connect: ${this.connectionStage}`);
    await this.mail.initialize(
      this.pendingMailOptions.recoveryCode,
      this.pendingMailOptions.mailService,
    ).catch((error: unknown) => {
      this.emitError(`[${this.connectionStage}] ${errorMessage(error)}`);
    });
    this.connectionStage = "eingeschränkt verbunden";
    logLine(`Connect: ${this.connectionStage}`, "WARN");
    this.emitStatus({ status: "degraded", jid: this.ownJid });
    return { jid: this.ownJid, status: "degraded" };
  }

  private async completeConnectedSession(xmpp: XmppClient, replace: boolean): Promise<ConnectResult> {
    this.mlsDegraded = false;
    this.connectionStage = "MLS-KeyPackages publizieren";
    logLine(`Connect: ${this.connectionStage}`);
    await this.publishKeyPackages(xmpp, replace);
    this.connectionStage = "Spaces laden";
    logLine(`Connect: ${this.connectionStage}`);
    await this.requestSpaceList(xmpp);
    this.connectionStage = "Mail initialisieren";
    logLine(`Connect: ${this.connectionStage}`);
    await this.mail.initialize(
      this.pendingMailOptions.recoveryCode,
      this.pendingMailOptions.mailService,
    ).catch((error: unknown) => {
      this.emitError(`[${this.connectionStage}] ${errorMessage(error)}`);
      return false;
    });
    this.connectionStage = "verbunden";
    logLine(`Connect: ${this.connectionStage}`);
    this.emitStatus({ status: "connected", jid: this.ownJid });
    return { jid: this.ownJid, status: "connected" };
  }

  private async initializeMlsDevice(xmpp: XmppClient): Promise<MlsInitialization> {
    const localIdentity = await native.mlsIdentity(this.account);
    const response = await this.iqRequest(
      xmpp,
      "get",
      buildDevicesRequest(localIdentity?.device_id),
    );
    const deviceList = parseDeviceList(response);
    if (this.syncLinkRequests(deviceList, localIdentity)) this.emitLinkRequests();
    if (deviceList.identityKey) {
      if (!localIdentity || deviceList.identityKey !== localIdentity.identity_public_key) {
        const pendingReset = await native.mlsPendingReset(this.account);
        if (pendingReset?.identity_public_key === deviceList.identityKey) {
          await native.mlsCommitReset(this.account, deviceList.identityKey);
          return this.initializeMlsDevice(xmpp);
        }
      }
    }

    if (localIdentity) {
      if (deviceList.identityKey === localIdentity.identity_public_key) {
        const ownDevice = deviceList.devices.find((device) => device.id === localIdentity.device_id);
        if (ownDevice?.status === "active") return { status: "ready", replace: false };
        if (ownDevice?.status === "dormant") return { status: "ready", replace: true };
      }
      this.identityChoice = {
        kind: "local-conflict",
        serverIdentityKey: deviceList.identityKey,
        message: deviceList.identityKey
          ? "Auf dem Server ist eine andere MLS-Identität registriert. Die lokale Identität dieses Geräts wird vom Server nicht anerkannt."
          : "Auf dem Server ist keine MLS-Identität registriert. Die lokale Identität dieses Geräts ist dort nicht bekannt.",
      };
      return { status: "identity-choice" };
    }

    if (deviceList.identityKey) {
      this.identityChoice = {
        kind: "no-local",
        serverIdentityKey: deviceList.identityKey,
        message: "Auf dem Server ist bereits eine MLS-Identität registriert. Dieses Gerät hat keine lokale Identität.",
      };
      return { status: "identity-choice" };
    }

    if (deviceList.devices.length > 0) {
      throw new Error("MLS-Geräteliste ist ohne Identity-Key unvollständig.");
    }

    const identity = await native.mlsInitialize(this.account);
    const registration = await this.iqRequest(xmpp, "set", buildRegister(identity));
    const registered = requireMlsChild(registration, "registered");
    if (registered.attrs.status !== "active") {
      throw new Error(
        `MLS-Gerät wurde nicht aktiviert (Status: ${registered.attrs.status ?? "unbekannt"}).`,
      );
    }
    return { status: "ready", replace: false };
  }

  private async beginDeviceLink(
    xmpp: XmppClient,
    deviceList: { identityKey: string | null; devices: MlsDeviceListEntry[] },
  ): Promise<void> {
    const identityKey = deviceList.identityKey;
    if (!identityKey) throw new Error("MLS-Identity-Key fehlt.");
    let pending = await native.mlsPendingLink(this.account);
    const ownDevice = pending
      ? deviceList.devices.find((device) => device.id === pending?.device_id)
      : undefined;
    if (pending && ownDevice?.status === "active") {
      if (!ownDevice.certificate) throw new Error("Aktives Link-Gerät ohne Zertifikat.");
      this.linkIdentityKey = identityKey;
      this.linkCertificate = ownDevice.certificate;
      this.deviceLink = {
        deviceId: pending.device_id,
        code: null,
        certificateReady: true,
        message: "Zertifikat erhalten. Gerät wird aktiviert…",
      };
      this.emitDeviceLink();
      this.completeDeviceLink().catch((error: unknown) => {
        this.emitError(`Geräteaktivierung fehlgeschlagen: ${errorMessage(error)}`);
      });
      return;
    }
    if (!pending || !ownDevice || ownDevice.status !== "pending") {
      pending = await native.mlsBeginLink(this.account);
      const response = await this.iqRequest(xmpp, "set", buildLinkRegister(pending));
      const registered = requireMlsChild(response, "registered");
      if (registered.attrs.status !== "pending") {
        throw new Error(`Geräteverknüpfung wurde nicht als pending registriert (Status: ${registered.attrs.status ?? "unbekannt"}).`);
      }
    }
    const existingCode = this.deviceLink?.deviceId === pending.device_id
      ? this.deviceLink.code
      : null;
    this.linkIdentityKey = identityKey;
    this.linkCertificate = null;
    this.deviceLink = {
      deviceId: pending.device_id,
      code: existingCode,
      certificateReady: false,
      message: existingCode
        ? "Gib diesen Code auf dem Bestandsgerät ein."
        : "Anfrage gesendet. Starte die Bestätigung auf einem bestehenden Gerät.",
    };
    this.emitDeviceLink();
  }

  async refreshDeviceLinkRequests(): Promise<void> {
    const xmpp = this.requireConnection();
    const identity = await native.mlsIdentity(this.account);
    const response = await this.iqRequest(
      xmpp,
      "get",
      buildDevicesRequest(identity?.device_id),
    );
    await this.handleDeviceListNotification(response);
  }

  async requestNewDevicePairing(resetConfirmation = ""): Promise<void> {
    const identity = await native.mlsIdentity(this.account);
    if (identity) {
      if (resetConfirmation !== "RESET") {
        throw new Error(
          "Auf diesem Gerät existiert eine MLS-Identität. Gib RESET ein, um ausschließlich die lokale Identität zu löschen. Server-Geräte werden dabei nicht gelöscht.",
        );
      }
      this.requireConnection();
      const deleted = await native.mlsDeleteIdentity(this.account);
      if (!deleted) throw new Error("Die lokale MLS-Identität konnte nicht gelöscht werden.");
      this.clearLinkState();
      await this.retryDeviceLink().catch((error: unknown) => {
        logError("Pairing nach dem lokalen Löschen der Identität fortsetzen fehlgeschlagen", error);
        throw new Error(
          "Die lokale Identität wurde gelöscht; es wurde kein Server-Gerät gelöscht. Melde dich erneut an, um fortzufahren. Für das Pairing wird ein anderes bestehendes Gerät benötigt.",
        );
      });
      return;
    }
    await this.retryDeviceLink();
  }

  async retryDeviceLink(): Promise<void> {
    const xmpp = this.requireConnection();
    const response = await this.iqRequest(xmpp, "get", buildDevicesRequest());
    await this.beginDeviceLink(xmpp, parseDeviceList(response));
  }

  async completeDeviceLink(): Promise<ConnectResult> {
    const xmpp = this.requireConnection();
    if (!this.deviceLink || !this.linkIdentityKey || !this.linkCertificate) {
      throw new Error("Es liegt kein bestätigtes Link-Zertifikat vor.");
    }
    this.connectionStage = "MLS-Gerät verknüpfen";
    logLine(`Connect: ${this.connectionStage}`);
    await native.mlsCompleteLink(
      this.account,
      this.linkCertificate,
      this.linkIdentityKey,
    );
    this.clearLinkState();
    try {
      return await this.completeConnectedSession(xmpp, false);
    } catch (error) {
      await this.disconnect();
      throw error;
    }
  }

  async choosePairWithServer(): Promise<void> {
    const xmpp = this.requireConnection();
    if (!this.identityChoice) throw new Error("Es liegt keine Identitätsentscheidung vor.");
    const localIdentity = await native.mlsIdentity(this.account);
    if (localIdentity) {
      const deleted = await native.mlsDeleteIdentity(this.account);
      if (!deleted) throw new Error("Die lokale MLS-Identität konnte nicht gelöscht werden.");
      this.clearLinkState();
    }
    this.identityChoice = null;
    this.connectionStage = "MLS-Gerät verknüpfen";
    logLine(`Connect: ${this.connectionStage}`);
    const response = await this.iqRequest(xmpp, "get", buildDevicesRequest());
    await this.beginDeviceLink(xmpp, parseDeviceList(response));
    this.emitStatus({ status: "linking", jid: this.ownJid });
  }

  async chooseReplaceServer(): Promise<ConnectResult> {
    const xmpp = this.requireConnection();
    if (!this.identityChoice) throw new Error("Es liegt keine Identitätsentscheidung vor.");
    const localIdentity = await native.mlsIdentity(this.account);
    this.identityChoice = null;
    this.connectionStage = "MLS-Identität zurücksetzen";
    logLine(`Connect: ${this.connectionStage}`);
    if (localIdentity) {
      const response = await this.iqRequest(xmpp, "set", buildResetIdentity(localIdentity));
      const registered = requireMlsChild(response, "registered");
      if (registered.attrs.status !== "active") {
        throw new Error(
          `Identitäts-Reset wurde nicht aktiviert (Status: ${registered.attrs.status ?? "unbekannt"}).`,
        );
      }
    } else {
      await this.resetMlsIdentity(xmpp);
    }
    try {
      return await this.completeConnectedSession(xmpp, false);
    } catch (error) {
      await this.disconnect();
      throw error;
    }
  }

  async beginDeviceApproval(deviceId: string): Promise<void> {
    const xmpp = this.requireConnection();
    const request = this.linkRequests.get(deviceId);
    if (!request?.signatureKey || !request.signatureScheme || !request.commitment) {
      throw new Error("Unvollständige Geräteanfrage.");
    }
    const identity = await native.mlsIdentity(this.account);
    if (!identity) throw new Error("Lokale MLS-Identität fehlt.");
    const nonce = await native.mlsBeginApproval(
      this.account,
      deviceId,
      request.signatureKey,
      request.signatureScheme,
      request.commitment,
    );
    await this.iqRequest(xmpp, "set", buildConfirm(deviceId, identity.identity_public_key, nonce));
    request.stage = "confirm-sent";
    this.emitLinkRequests();
  }

  async approveDevice(deviceId: string, enteredCode: string): Promise<void> {
    const xmpp = this.requireConnection();
    const request = this.linkRequests.get(deviceId);
    if (!request?.newNonce) throw new Error("Die Nonce des neuen Geräts fehlt noch.");
    try {
      const certificate = await native.mlsApproveLink(
        this.account,
        deviceId,
        request.newNonce,
        enteredCode,
      );
      await this.iqRequest(xmpp, "set", buildApprove(deviceId, certificate));
      this.linkRequests.delete(deviceId);
      this.emitLinkRequests();
    } catch (error) {
      const message = errorMessage(error);
      if (message.includes("link code mismatch") || message.includes("link commitment mismatch")) {
        await this.iqRequest(xmpp, "set", buildRemoveDevice(deviceId)).catch(() => undefined);
        this.linkRequests.delete(deviceId);
        this.emitLinkRequests();
      }
      throw error;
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
    const publish = buildPublish(identity.device_id, packages.map((item) => ({
      message: item.message,
      lastResort: item.last_resort,
    })), replace);
    await this.iqRequest(xmpp, "set", publish);
    this.publishedKeyPackages.add(this.account);
  }

  private async requestSpaceList(xmpp: XmppClient): Promise<void> {
    const response = await this.iqRequest(xmpp, "get", buildSpacesRequest());
    this.updateSpaceList(response);
    this.spaceListLoaded = true;
    for (const space of this.knownSpaces.values()) {
      if (space.status !== "member") continue;
      const stateResponse = await this.iqRequest(xmpp, "get", buildSpaceStateRequest(), space.jid)
        .catch(() => undefined);
      if (stateResponse) {
        const state = parseSpaceState(stateResponse);
        if (state.channels.length > 0 || state.seq !== undefined) {
          this.knownSpaces.set(space.jid, {
            ...space,
            version: state.version ?? space.version,
            channels: state.channels.length > 0 ? state.channels : space.channels,
          });
        }
      }
      const current = this.knownSpaces.get(space.jid) ?? space;
      for (const channel of current.channels) {
        const jid = channelAddress(current.jid, channel.id);
        await this.iqRequest(xmpp, "get", buildPositionRequest(), jid).catch(() => undefined);
      }
    }
    this.emitSpaces();
  }

  private updateSpaceList(stanza: Element): void {
    for (const entry of parseSpaceList(stanza)) {
      const jid = bareJid(entry.jid);
      if (entry.status === "none") this.knownSpaces.delete(jid);
      else this.knownSpaces.set(jid, { ...entry, jid });
    }
    this.emitSpaces();
  }

  private isGroupMember(jid: string): boolean {
    return this.spaceListLoaded && this.knownSpaces.get(bareJid(jid))?.status === "member";
  }

  private async requestGap(xmpp: XmppClient, gap: { jid: string; after: number; received: number }): Promise<void> {
    const first = gap.after + 1;
    const last = gap.received - 1;
    if (last < first) return;
    const key = `${gap.jid}|${first}|${last}`;
    const lastRequest = this.gapRequests.get(key) ?? 0;
    if (Date.now() - lastRequest < 30_000) return;
    this.gapRequests.set(key, Date.now());
    const iq = xml("iq", { type: "set", id: randomId(), to: fullJid(gap.jid) },
      buildGapQuery(first, last, randomId()));
    await xmpp.send(iq).catch((error: unknown) => {
      this.gapRequests.delete(key);
      throw error;
    });
  }

  private async sendPosition(xmpp: XmppClient, route: Route, delivered: number, displayed?: number): Promise<void> {
    if (!route.channelJid) throw new Error("Read Position benötigt einen Channel.");
    const now = Date.now();
    if (now - this.lastPositionSent < 3000 && displayed === undefined) return;
    this.lastPositionSent = now;
    const showDisplayed = displayed ?? (this.activeGroup === route.channelJid ? delivered : undefined);
    await xmpp.send(xml("message", {
      type: "groupchat",
      id: randomId(),
      to: route.channelJid,
    }, buildReadPosition(delivered, showDisplayed), xml("no-store", { xmlns: HINTS_NAMESPACE })));
  }

  private makeMailService(): MailService {
    return new MailService({
      account: () => this.account,
      ownJid: () => this.ownJid,
      iq: (type, child, to) => {
        const xmpp = this.requireConnection();
        return this.iqRequest(xmpp, type, child, to);
      },
      emitMessage: (message) => this.emitMessage(message),
      emitError: (message) => this.emitError(message),
      mlsGroupState: async (conversationJid) => {
        const state = await native.mlsGroupState(this.account, conversationJid).catch(() => null);
        if (!state) return null;
        return { groupId: state.group_id, epoch: state.epoch, groupInfo: state.group_info };
      },
      mlsCreateFromParameters: async (conversationJid, groupIdB64, extensionsB64) => {
        const created = await native.mlsCreateGroup(
          this.account,
          conversationJid,
          groupIdB64,
          extensionsB64,
          null,
        );
        return { groupId: created.group_id, epoch: created.epoch };
      },
      mlsStoreProposal: (conversationJid, proposalB64) =>
        native.mlsStoreProposal(this.account, conversationJid, proposalB64),
      mlsCommitPending: async (conversationJid) => {
        const data = await native.mlsCommitPending(this.account, conversationJid);
        return {
          commit: data.commit,
          welcome: data.welcome,
          groupInfo: data.group_info,
          epoch: data.epoch,
        };
      },
      mlsExportTopicKey: (conversationJid) =>
        native.mlsExportTopicKey(this.account, conversationJid),
      mlsExportPendingTopicKey: (conversationJid) =>
        native.mlsExportPendingTopicKey(this.account, conversationJid),
      mlsConfirmCommit: async (conversationJid, epoch) => {
        await native.mlsConfirmCommit(this.account, conversationJid, epoch);
      },
      mlsAbortPendingCommit: (conversationJid) =>
        native.mlsAbortPendingCommit(this.account, conversationJid),
      mlsHasPendingProposals: (conversationJid) =>
        native.mlsHasPendingProposals(this.account, conversationJid),
      mlsMailCreateGroupInfo: (conversationJid) =>
        native.mlsMailCreateGroupInfo(this.account, conversationJid),
      createMailCertificate: async (mailSignatureKey, notBefore) => {
        const encoded = await native.mlsCreateMailCertificate(
          this.account,
          encodeBase64(mailSignatureKey),
          notBefore,
        );
        return decodeBase64Bytes(encoded);
      },
      deviceId: async () => {
        const identity = await native.mlsIdentity(this.account);
        if (!identity) throw new Error("MLS-Identität fehlt.");
        return identity.device_id;
      },
    });
  }

  private emitSpaces(): void {
    const spaces = Array.from(this.knownSpaces.values());
    for (const listener of this.spaceListeners) listener(spaces);
  }

  private iqRequest(xmpp: XmppClient, type: "get" | "set", child: Element, to?: string): Promise<Element> {
    const operation = `IQ ${type} ${child.getName()} -> ${to ?? "account"}`;
    logLine(operation, "DEBUG");
    return xmpp.iqCaller.request(xml("iq", { type, ...(to ? { to } : {}) }, child))
      .catch((error: unknown) => {
        logError(`${operation} fehlgeschlagen`, error);
        throw error;
      });
  }

  private rememberOwnPlaintext(message: ChatMessage): void {
    this.ownPlaintext.set(message.id, message);
    if (this.ownPlaintext.size > 1000) {
      const oldest = this.ownPlaintext.keys().next().value;
      if (oldest) this.ownPlaintext.delete(oldest);
    }
  }

  private clearLinkState(): void {
    this.deviceLink = null;
    this.identityChoice = null;
    this.linkIdentityKey = null;
    this.linkCertificate = null;
    this.linkRequests.clear();
  }

  private emitDeviceLink(): void {
    for (const listener of this.deviceLinkListeners) listener();
  }

  private emitLinkRequests(): void {
    for (const listener of this.linkRequestListeners) listener();
  }

  private emitMessage(message: IncomingMessage): void {
    for (const listener of this.messageListeners) listener(message);
  }

  private emitStatus(payload: ConnectionStatusPayload): void {
    for (const listener of this.statusListeners) listener(payload);
  }

  private emitError(message: string): void {
    logLine(message, "ERROR");
    for (const listener of this.errorListeners) listener(message);
  }
}

export async function resolveDirectTlsService(value: string | undefined, domain: string): Promise<URL> {
  if (value?.trim()) return parseDirectTlsService(value);
  const detected = await native.directTlsAutodetect(domain);
  try {
    const host = detected.host.trim();
    if (!host || !Number.isInteger(detected.port) || detected.port < 1 || detected.port > 65535) {
      throw new Error("Host und Port sind ungültig.");
    }
    const urlHost = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
    return parseDirectTlsService(new URL(`xmpps://${urlHost}:${detected.port}`).toString());
  } catch (error) {
    throw new Error(`Server-Autodetect lieferte ein ungültiges Ziel: ${errorMessage(error)}`);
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
  if (stanza.getChild("groups", "urn:xmpp:groups:0")) {
    throw new Error("Das Legacy-Groups-Profil urn:xmpp:groups:0 ist deaktiviert.");
  }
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
  if (!globalThis.crypto?.getRandomValues) throw new Error("Sichere Zufallsquelle für Stanza-IDs fehlt.");
  const bytes = globalThis.crypto.getRandomValues(new Uint8Array(16));
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}
