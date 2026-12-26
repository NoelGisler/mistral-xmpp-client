/**
 * MLS Protocol Module - urn:xmpp:mls:0 (ProtoXEP 0.0.7)
 *
 * Self-contained module for MLS End-to-End Encryption.
 * Handles: identity keys, device certificates, device linking,
 * KeyPackages, MLS group state, message encryption/decryption.
 *
 * Design: the server proposes, clients commit.
 * This module is the client side. It talks to a Delivery Service (DS)
 * which is either the group JID or one of the two account servers.
 *
 * NOTE: MLS cryptographic operations (tree math, epoch secrets, etc.)
 * require an MLS library (e.g. OpenMLS via WASM, or a TS implementation).
 * This module provides the XMPP protocol layer and key/cert management.
 * The actual MLS group operations are abstracted behind MlsProvider
 * so different MLS libraries can be plugged in.
 */

import xml from "@xmpp/xml";
import {
  MLS_NS,
  CIPHERSUITE_0x0001,
  SIGNATURE_SCHEME_ED25519,
  type IdentityKey,
  type DeviceKey,
  type DeviceCertificate,
  type DeviceInfo,
  type MlsGroupState,
  type MlsProposal,
  type MlsMember,
  type LinkSession,
  type DecryptedMessage,
  type Envelope,
} from "./types";
import * as mlsCrypto from "./crypto";
import * as stanzas from "./stanzas";
import { tokenStore } from "../../storage/tokens";

// ─── MLS Provider Interface ───────────────────────────────────────
// Abstracts the actual MLS library (OpenMLS via Rust backend, etc.)
// so the protocol module doesn't depend on a specific implementation.
//
// All group state lives inside the provider, keyed by conversation JID.
// The protocol layer exchanges TLS-serialized MLS messages as Uint8Array.

export interface MlsProvider {
  /** Initialize the MLS identity for this account */
  initialize(bareJid: string): Promise<void>;

  /** Create a new MLS group. Returns the GroupInfo for the DS. */
  createGroup(conversationJid: string): Promise<{ groupInfo: Uint8Array }>;

  /** Process a Welcome message to join a group */
  processWelcome(
    conversationJid: string,
    welcome: Uint8Array,
    ratchetTree?: Uint8Array
  ): Promise<void>;

  /** Commit all pending proposals. Returns Commit + optional Welcome. */
  commitPending(
    conversationJid: string
  ): Promise<{ commit: Uint8Array; welcome?: Uint8Array }>;

  /** Process an incoming commit from the DS */
  processCommit(
    conversationJid: string,
    commit: Uint8Array
  ): Promise<{ accepted: boolean; newEpoch?: number }>;

  /** Join a group via external commit */
  joinByExternalCommit(
    conversationJid: string,
    groupInfo: Uint8Array,
    tree?: Uint8Array
  ): Promise<{ commit: Uint8Array }>;

  /** Encrypt application data as an MLS PrivateMessage */
  encryptMessage(
    conversationJid: string,
    plaintext: Uint8Array,
    aad: Uint8Array
  ): Promise<Uint8Array>;

  /** Decrypt an MLS PrivateMessage */
  decryptMessage(
    conversationJid: string,
    ciphertext: Uint8Array,
    aad: Uint8Array
  ): Promise<Uint8Array>;

  /** Generate a KeyPackage */
  generateKeyPackage(lastResort?: boolean): Promise<Uint8Array>;

  /** Get member list for a conversation */
  getMembers(
    conversationJid: string
  ): Promise<{ account: string; deviceId: string; leafIndex: number }[]>;

  /** Get current epoch for a conversation */
  getEpoch(conversationJid: string): Promise<number>;

  /** Check if we have a group for this conversation */
  hasGroup(conversationJid: string): Promise<boolean>;

  /** Remove a group (e.g., after reset) */
  removeGroup(conversationJid: string): Promise<void>;

  /** Get pending proposal count */
  getPendingProposalCount(conversationJid: string): Promise<number>;
}

// ─── MLS Protocol Class ───────────────────────────────────────────

export interface MlsProtocolEvents {
  onDeviceListUpdated: (devices: DeviceInfo[]) => void;
  onPendingDevice: (device: DeviceInfo) => void;
  onLinkNumberReady: (deviceId: string, number: string) => void;
  onLinkConfirmed: (deviceId: string) => void;
  onLinkFailed: (deviceId: string, reason: string) => void;
  onGroupStateChanged: (conversationJid: string, state: MlsGroupState) => void;
  onMessageDecrypted: (msg: DecryptedMessage) => void;
  onMessageFailed: (stanzaId: string, reason: string) => void;
  onNewMember: (conversationJid: string, account: string) => void;
  onIdentityChanged: (account: string) => void;
  onProposalsPending: (conversationJid: string, proposals: MlsProposal[]) => void;
  onError: (error: Error) => void;
}

export class MlsProtocol {
  private identityKey: IdentityKey | null = null;
  private deviceKey: DeviceKey | null = null;
  private certificate: DeviceCertificate | null = null;
  private groups: Map<string, MlsGroupState> = new Map();
  private linkSessions: Map<string, LinkSession> = new Map();
  private sentMessagePlaintexts: Map<string, string> = new Map(); // stanzaId -> plaintext
  private events: Partial<MlsProtocolEvents> = {};
  private tokenKey: string = "";

  constructor(
    private sendIq: (stanza: any) => Promise<any>,
    private sendStanza: (stanza: any) => void,
    private mlsProvider: MlsProvider,
    private bareJid: string
  ) {}

  on<K extends keyof MlsProtocolEvents>(event: K, handler: MlsProtocolEvents[K]): void {
    this.events[event] = handler;
  }

  // ─── Initialization ───────────────────────────────────────────

  /**
   * Initialize MLS: load or create identity key + device key.
   * Call this after XMPP connect, before any MLS operations.
   */
  async initialize(deviceName: string): Promise<void> {
    this.tokenKey = this.bareJid;
    const token = await tokenStore.get(this.tokenKey);

    // Restore or create identity key
    if (token.mls_identity_seed) {
      this.identityKey = await mlsCrypto.restoreIdentityKey(token.mls_identity_seed);
    } else {
      this.identityKey = await mlsCrypto.generateIdentityKey();
    }

    // Restore or create device key
    if (token.mls_device_id && token.mls_signature_seed) {
      this.deviceKey = await mlsCrypto.restoreDeviceKey(
        token.mls_device_id,
        token.mls_signature_seed,
        deviceName
      );
    } else {
      this.deviceKey = await mlsCrypto.generateDeviceKey(deviceName);
    }

    // Persist keys
    await tokenStore.saveMlsKeys(
      this.tokenKey,
      this.identityKey.seed,
      this.deviceKey.deviceId,
      this.deviceKey.signatureSeed
    );

    // Initialize the MLS provider (OpenMLS backend)
    await this.mlsProvider.initialize(this.bareJid);

    // Check device list on server to see if we need to register
    await this.syncDeviceList();
  }

  // ─── Device Registration (Section 7.2, 7.3) ───────────────────

  private async syncDeviceList(): Promise<void> {
    try {
      const result = await this.sendIq(stanzas.buildGetDevices());
      const devicesEl = result.getChild("devices", MLS_NS);
      if (!devicesEl) return;

      const devices: DeviceInfo[] = devicesEl
        .getChildren("device")
        .map((d: any) => ({
          id: d.attrs.id,
          status: d.attrs.status as DeviceInfo["status"],
          name: d.attrs.name,
          certificate: d.getChildText("certificate"),
          signatureKey: d.getChildText("signature-key"),
          commitment: d.getChildText("commitment"),
        }));

      this.events.onDeviceListUpdated?.(devices);

      const ownDevice = devices.find((d) => d.id === this.deviceKey?.deviceId);

      if (!ownDevice) {
        // Our device is not registered yet
        const hasIdentity = devices.some((d) => d.status === "active");
        if (!hasIdentity && this.identityKey && this.deviceKey) {
          // First device: create certificate and register
          await this.registerFirstDevice();
        } else {
          // Additional device: register as pending
          await this.registerPendingDevice();
        }
      } else if (ownDevice.status === "pending") {
        // We're pending - wait for approval
        this.events.onPendingDevice?.(ownDevice);
      }

      // Announce this session's device (MLS 7.4)
      if (this.deviceKey) {
        this.sendStanza(stanzas.buildAnnounceDevice(this.deviceKey.deviceId));
      }
    } catch (err) {
      this.events.onError?.(err as Error);
    }
  }

  private async registerFirstDevice(): Promise<void> {
    if (!this.identityKey || !this.deviceKey) return;

    this.certificate = await mlsCrypto.createDeviceCertificate(
      this.identityKey,
      this.deviceKey,
      this.bareJid
    );

    const certB64 = mlsCrypto.bytesToBase64(mlsCrypto.encodeDeviceCertificate(this.certificate));
    const identityKeyB64 = mlsCrypto.bytesToBase64(
      mlsCrypto.base64ToBytes(this.identityKey.publicKey)
    );

    // Fix: identityKey.publicKey is hex, convert properly
    const identityPubKeyBytes = Uint8Array.from(
      this.identityKey.publicKey.match(/.{2}/g)!.map((b) => parseInt(b, 16))
    );

    await this.sendIq(
      stanzas.buildRegisterFirstDevice(
        this.deviceKey.deviceId,
        this.deviceKey.name,
        mlsCrypto.bytesToBase64(identityPubKeyBytes),
        certB64
      )
    );
  }

  private async registerPendingDevice(): Promise<void> {
    if (!this.deviceKey) return;

    const newNonce = mlsCrypto.generateNonce();
    const sigKeyBytes = Uint8Array.from(
      this.deviceKey.signaturePublicKey.match(/.{2}/g)!.map((b) => parseInt(b, 16))
    );
    const deviceIdBytes = Uint8Array.from(
      this.deviceKey.deviceId.match(/.{2}/g)!.map((b) => parseInt(b, 16))
    );

    const commitment = mlsCrypto.computeLinkCommitment(
      {
        account: this.bareJid,
        deviceId: deviceIdBytes,
        signatureScheme: SIGNATURE_SCHEME_ED25519,
        signatureKey: sigKeyBytes,
      },
      newNonce
    );

    // Store link session for later
    this.linkSessions.set(this.deviceKey.deviceId, {
      deviceId: this.deviceKey.deviceId,
      newNonce,
      commitment,
      identityKey: new Uint8Array(32), // filled in later
      signatureKey: sigKeyBytes,
      signatureScheme: SIGNATURE_SCHEME_ED25519,
      account: this.bareJid,
      createdAt: Date.now(),
      expiresAt: Date.now() + 10 * 60 * 1000, // 10 minutes
    });

    await this.sendIq(
      stanzas.buildRegisterPendingDevice(
        this.deviceKey.deviceId,
        this.deviceKey.name,
        mlsCrypto.bytesToBase64(sigKeyBytes),
        "0x0807",
        mlsCrypto.bytesToBase64(commitment)
      )
    );
  }

  // ─── Device Linking - Existing Device Side (Section 7.3.1) ────

  /**
   * Existing device: respond to a pending device registration.
   * Sends our nonce, then waits for the new device to reveal its nonce.
   */
  async confirmPendingDevice(
    pendingDeviceId: string,
    pendingSignatureKeyB64: string,
    pendingCommitmentB64: string
  ): Promise<void> {
    if (!this.identityKey) throw new Error("No identity key");

    const existingNonce = mlsCrypto.generateNonce();
    const identityPubKeyBytes = Uint8Array.from(
      this.identityKey.publicKey.match(/.{2}/g)!.map((b) => parseInt(b, 16))
    );

    // Store session
    const sigKeyBytes = mlsCrypto.base64ToBytes(pendingSignatureKeyB64);
    const deviceIdBytes = Uint8Array.from(
      pendingDeviceId.match(/.{2}/g)!.map((b) => parseInt(b, 16))
    );

    this.linkSessions.set(pendingDeviceId, {
      deviceId: pendingDeviceId,
      newNonce: new Uint8Array(32), // will be filled on reveal
      existingNonce,
      commitment: mlsCrypto.base64ToBytes(pendingCommitmentB64),
      identityKey: identityPubKeyBytes,
      signatureKey: sigKeyBytes,
      signatureScheme: SIGNATURE_SCHEME_ED25519,
      account: this.bareJid,
      createdAt: Date.now(),
      expiresAt: Date.now() + 10 * 60 * 1000,
    });

    await this.sendIq(
      stanzas.buildConfirm(
        pendingDeviceId,
        mlsCrypto.bytesToBase64(identityPubKeyBytes),
        mlsCrypto.bytesToBase64(existingNonce)
      )
    );
  }

  /**
   * Existing device: process the revealed nonce, compute the number,
   * and ask the user to type it. Returns the computed number.
   * IMPORTANT: per spec, the existing device must NOT display this number.
   * It asks the user to type the number shown on the NEW device.
   */
  async processReveal(
    deviceId: string,
    revealedNonceB64: string
  ): Promise<{ expectedNumber: string; session: LinkSession }> {
    const session = this.linkSessions.get(deviceId);
    if (!session) throw new Error("No link session for device");
    if (Date.now() > session.expiresAt) throw new Error("Link session expired");

    const revealedNonce = mlsCrypto.base64ToBytes(revealedNonceB64);

    // Verify commitment
    const deviceIdBytes = Uint8Array.from(
      deviceId.match(/.{2}/g)!.map((b) => parseInt(b, 16))
    );
    const computedCommitment = mlsCrypto.computeLinkCommitment(
      {
        account: session.account,
        deviceId: deviceIdBytes,
        signatureScheme: session.signatureScheme,
        signatureKey: session.signatureKey,
      },
      revealedNonce
    );

    const expectedCommitment = mlsCrypto.bytesToBase64(session.commitment);
    const computedB64 = mlsCrypto.bytesToBase64(computedCommitment);

    if (expectedCommitment !== computedB64) {
      this.linkSessions.delete(deviceId);
      throw new Error("Commitment mismatch - aborting link");
    }

    // Update session with revealed nonce
    session.newNonce = revealedNonce;

    // Compute the 6-digit number
    const number = mlsCrypto.computeLinkNumber(
      {
        account: session.account,
        deviceId: deviceIdBytes,
        signatureScheme: session.signatureScheme,
        signatureKey: session.signatureKey,
      },
      session.identityKey,
      session.newNonce,
      session.existingNonce!
    );

    return {
      expectedNumber: mlsCrypto.formatLinkNumber(number),
      session,
    };
  }

  /**
   * Existing device: verify the user-typed number and issue certificate.
   * Returns true if the number matches (device approved).
   */
  async approveDevice(deviceId: string, typedNumber: string): Promise<boolean> {
    const session = this.linkSessions.get(deviceId);
    if (!session || !session.existingNonce || !this.identityKey || !this.deviceKey) {
      return false;
    }

    const deviceIdBytes = Uint8Array.from(
      deviceId.match(/.{2}/g)!.map((b) => parseInt(b, 16))
    );

    const expectedNumber = mlsCrypto.computeLinkNumber(
      {
        account: session.account,
        deviceId: deviceIdBytes,
        signatureScheme: session.signatureScheme,
        signatureKey: session.signatureKey,
      },
      session.identityKey,
      session.newNonce,
      session.existingNonce
    );

    const expected = mlsCrypto.formatLinkNumber(expectedNumber);

    if (typedNumber !== expected) {
      // Wrong number: abort, remove pending device
      this.linkSessions.delete(deviceId);
      await this.sendIq(stanzas.buildRemoveDevice(deviceId));
      this.events.onLinkFailed?.(deviceId, "Number mismatch");
      return false;
    }

    // Number matches: issue certificate for the new device
    const newDeviceKey: DeviceKey = {
      deviceId,
      signatureSeed: "", // we don't have the new device's seed
      signaturePublicKey: mlsCrypto.bytesToHex(session.signatureKey),
      name: "Linked Device",
    };

    const cert = await mlsCrypto.createDeviceCertificate(
      this.identityKey,
      newDeviceKey,
      this.bareJid
    );

    const certB64 = mlsCrypto.bytesToBase64(mlsCrypto.encodeDeviceCertificate(cert));
    await this.sendIq(stanzas.buildApprove(deviceId, certB64));

    this.linkSessions.delete(deviceId);
    this.events.onLinkConfirmed?.(deviceId);
    return true;
  }

  // ─── Device Linking - New Device Side (Section 7.3.1) ─────────

  /**
   * New device: process the confirm from the existing device.
   * Reveals our nonce and computes the number to display.
   */
  async processConfirm(
    identityKeyB64: string,
    existingNonceB64: string
  ): Promise<{ displayNumber: string }> {
    if (!this.deviceKey) throw new Error("No device key");

    const session = this.linkSessions.get(this.deviceKey.deviceId);
    if (!session) throw new Error("No link session");

    const existingNonce = mlsCrypto.base64ToBytes(existingNonceB64);
    const identityKey = mlsCrypto.base64ToBytes(identityKeyB64);

    session.existingNonce = existingNonce;
    session.identityKey = identityKey;

    // Reveal our nonce
    await this.sendIq(
      stanzas.buildReveal(
        this.deviceKey.deviceId,
        mlsCrypto.bytesToBase64(session.newNonce)
      )
    );

    // Compute the number to display
    const deviceIdBytes = Uint8Array.from(
      this.deviceKey.deviceId.match(/.{2}/g)!.map((b) => parseInt(b, 16))
    );

    const number = mlsCrypto.computeLinkNumber(
      {
        account: this.bareJid,
        deviceId: deviceIdBytes,
        signatureScheme: session.signatureScheme,
        signatureKey: session.signatureKey,
      },
      identityKey,
      session.newNonce,
      existingNonce
    );

    const displayNumber = mlsCrypto.formatLinkNumber(number);
    this.events.onLinkNumberReady?.(this.deviceKey.deviceId, displayNumber);

    return { displayNumber };
  }

  // ─── KeyPackages (Section 8) ──────────────────────────────────

  /**
   * Generate and publish KeyPackages.
   * SHOULD maintain ~100 available, plus one last-resort per ciphersuite.
   */
  async publishKeyPackages(count: number = 100): Promise<void> {
    if (!this.deviceKey || !this.identityKey) {
      throw new Error("MLS not initialized");
    }

    const keyPackages: { kp: string; lastResort?: boolean }[] = [];

    for (let i = 0; i < count; i++) {
      const keyPackage = await this.mlsProvider.generateKeyPackage(false);
      keyPackages.push({ kp: mlsCrypto.bytesToBase64(keyPackage) });
    }

    // Last-resort KeyPackage
    const lastResort = await this.mlsProvider.generateKeyPackage(true);
    keyPackages.push({ kp: mlsCrypto.bytesToBase64(lastResort), lastResort: true });

    await this.sendIq(stanzas.buildPublishKeyPackages(keyPackages));
  }

  // ─── MLS Group Management (Section 9) ─────────────────────────

  /**
   * Create a new MLS group for a conversation.
   * Called when starting a new encrypted chat or creating a group.
   */
  async createGroup(conversationJid: string): Promise<void> {
    if (!this.deviceKey || !this.identityKey) {
      throw new Error("MLS not initialized");
    }

    const { groupInfo } = await this.mlsProvider.createGroup(conversationJid);

    const groupState: MlsGroupState = {
      groupId: "", // filled from GroupInfo by the provider
      conversationJid,
      epoch: 0,
      cipherSuite: CIPHERSUITE_0x0001,
      members: [
        {
          account: this.bareJid,
          deviceId: this.deviceKey.deviceId,
          leafIndex: 0,
          identityKey: this.identityKey.publicKey,
          isVerified: true,
        },
      ],
      pendingProposals: [],
    };

    this.groups.set(conversationJid, groupState);

    await this.sendIq(
      stanzas.buildCreateGroup(
        conversationJid,
        mlsCrypto.bytesToBase64(groupInfo)
      )
    );

    this.events.onGroupStateChanged?.(conversationJid, groupState);
  }

  /**
   * Commit pending proposals before sending a message.
   * Per spec: MUST commit pending proposals and wait for <committed/>
   * before sending an application message.
   */
  async commitPendingProposals(conversationJid: string): Promise<boolean> {
    const group = this.groups.get(conversationJid);
    if (!group) return true;

    const pendingCount = await this.mlsProvider.getPendingProposalCount(conversationJid);
    if (pendingCount === 0) return true;

    const { commit, welcome } = await this.mlsProvider.commitPending(conversationJid);

    await this.sendIq(
      stanzas.buildCommit(
        conversationJid,
        group.epoch,
        group.pendingProposals.map((p) => p.proposal),
        mlsCrypto.bytesToBase64(commit)
      )
    );

    // If there's a Welcome, send it to the new members
    if (welcome) {
      // Welcome delivery is handled by the DS per spec
    }

    // Update local state
    group.epoch = await this.mlsProvider.getEpoch(conversationJid);
    group.pendingProposals = [];

    // Refresh member list
    const members = await this.mlsProvider.getMembers(conversationJid);
    group.members = members.map((m) => ({
      account: m.account,
      deviceId: m.deviceId,
      leafIndex: m.leafIndex,
      identityKey: "",
      isVerified: false,
    }));

    this.events.onGroupStateChanged?.(conversationJid, group);
    return true;
  }

  /**
   * Join a group via external commit (Section 9.8).
   * Used when returning from dormancy or recovering lost state.
   */
  async joinByExternalCommit(conversationJid: string): Promise<void> {
    // Request current group state from DS
    const result = await this.sendIq(stanzas.buildGetState(conversationJid));
    const stateEl = result.getChild("state", MLS_NS);
    if (!stateEl) throw new Error("No MLS group exists for this conversation");

    const groupInfoB64 = stateEl.getChildText("group-info");
    const treeB64 = stateEl.getChildText("tree");

    if (!groupInfoB64) {
      throw new Error("Incomplete group state");
    }

    const { commit } = await this.mlsProvider.joinByExternalCommit(
      conversationJid,
      mlsCrypto.base64ToBytes(groupInfoB64),
      treeB64 ? mlsCrypto.base64ToBytes(treeB64) : undefined
    );

    const epoch = await this.mlsProvider.getEpoch(conversationJid);

    await this.sendIq(
      stanzas.buildExternalCommit(
        conversationJid,
        epoch,
        mlsCrypto.bytesToBase64(commit)
      )
    );

    const members = await this.mlsProvider.getMembers(conversationJid);
    const groupState: MlsGroupState = {
      groupId: "",
      conversationJid,
      epoch,
      cipherSuite: CIPHERSUITE_0x0001,
      members: members.map((m) => ({
        account: m.account,
        deviceId: m.deviceId,
        leafIndex: m.leafIndex,
        identityKey: "",
        isVerified: false,
      })),
      pendingProposals: [],
    };

    this.groups.set(conversationJid, groupState);
    this.events.onGroupStateChanged?.(conversationJid, groupState);
  }

  /**
   * Catch up on missed commits (Section 9.9).
   */
  async catchUp(conversationJid: string): Promise<void> {
    const group = this.groups.get(conversationJid);
    if (!group) throw new Error("Not a member of this conversation");

    const currentEpoch = await this.mlsProvider.getEpoch(conversationJid);

    const result = await this.sendIq(
      stanzas.buildGetCommits(conversationJid, currentEpoch, group.groupId)
    );

    const commitsEl = result.getChild("commits", MLS_NS);
    if (!commitsEl) return;

    const targetEpoch = parseInt(commitsEl.attrs.epoch ?? "0", 10);
    const commitEls = commitsEl.getChildren("commit");

    for (const commitEl of commitEls) {
      const handshakeB64 = commitEl.getChildText("handshake");
      if (!handshakeB64) continue;

      const { accepted } = await this.mlsProvider.processCommit(
        conversationJid,
        mlsCrypto.base64ToBytes(handshakeB64)
      );

      if (accepted) {
        group.epoch = await this.mlsProvider.getEpoch(conversationJid);
      }
    }

    const newEpoch = await this.mlsProvider.getEpoch(conversationJid);
    if (newEpoch < targetEpoch) {
      // Still behind - request more
      await this.catchUp(conversationJid);
      return;
    }

    // Refresh member list
    const members = await this.mlsProvider.getMembers(conversationJid);
    group.members = members.map((m) => ({
      account: m.account,
      deviceId: m.deviceId,
      leafIndex: m.leafIndex,
      identityKey: "",
      isVerified: false,
    }));
    group.epoch = newEpoch;

    this.events.onGroupStateChanged?.(conversationJid, group);
  }

  // ─── Message Encryption/Decryption (Section 10) ───────────────

  /**
   * Encrypt and send a message.
   * Per spec: commit pending proposals first, wait for <committed/>.
   */
  async sendMessage(
    conversationJid: string,
    body: string,
    type: "chat" | "groupchat" = "chat"
  ): Promise<string> {
    const group = this.groups.get(conversationJid);
    if (!group) {
      throw new Error("No MLS group for this conversation");
    }

    // Commit pending proposals first (MUST per spec)
    const pendingCount = await this.mlsProvider.getPendingProposalCount(conversationJid);
    if (pendingCount > 0) {
      await this.commitPendingProposals(conversationJid);
    }

    const stanzaId = generateUUID();

    // Build XEP-0420 envelope
    const contentXml = stanzas.buildEnvelopeBody(body);
    const envelopeXml = stanzas.buildEnvelope(contentXml, this.bareJid, conversationJid);
    const plaintext = new TextEncoder().encode(envelopeXml);

    // Stanza binding as authenticated data
    const authenticatedData = mlsCrypto.encodeStanzaBinding(stanzaId);

    const ciphertext = await this.mlsProvider.encryptMessage(
      conversationJid,
      plaintext,
      authenticatedData
    );

    // Keep plaintext for own-message recognition (MLS can't decrypt own messages)
    this.sentMessagePlaintexts.set(stanzaId, body);

    this.sendStanza(
      stanzas.buildEncryptedMessage(
        conversationJid,
        stanzaId,
        mlsCrypto.bytesToBase64(ciphertext),
        type
      )
    );

    return stanzaId;
  }

  /**
   * Process an incoming message stanza.
   * Handles both encrypted messages and handshake messages.
   */
  async processMessage(stanza: any): Promise<void> {
    const from = stanza.attrs.from;
    const to = stanza.attrs.to;
    const stanzaId = stanza.attrs.id;
    const type = stanza.attrs.type;

    // Check if this is our own message returned via carbon/copy
    if (this.sentMessagePlaintexts.has(stanzaId)) {
      const plaintext = this.sentMessagePlaintexts.get(stanzaId)!;
      this.sentMessagePlaintexts.delete(stanzaId);
      this.events.onMessageDecrypted?.({
        stanzaId,
        body: plaintext,
        from: this.bareJid,
        to: from,
        timestamp: new Date(),
        envelopeContent: "",
      });
      return;
    }

    // Encrypted application message
    const encryptedEl = stanza.getChild("encrypted", MLS_NS);
    if (encryptedEl) {
      await this.processEncryptedMessage(stanza, encryptedEl.text());
      return;
    }

    // Welcome message
    const welcomeEl = stanza.getChild("welcome", MLS_NS);
    if (welcomeEl) {
      await this.processWelcome(stanza, welcomeEl.text());
      return;
    }

    // Proposals notification
    const proposalsEl = stanza.getChild("proposals", MLS_NS);
    if (proposalsEl) {
      await this.processProposals(stanza, proposalsEl);
      return;
    }

    // Commit notification
    const commitEl = stanza.getChild("commit", MLS_NS);
    if (commitEl) {
      await this.processCommitNotification(stanza, commitEl);
      return;
    }

    // Reset notification
    const resetEl = stanza.getChild("reset", MLS_NS);
    if (resetEl) {
      await this.processReset(stanza, resetEl);
      return;
    }
  }

  private async processEncryptedMessage(
    stanza: any,
    encryptedB64: string
  ): Promise<void> {
    const from = stanza.attrs.from;
    const bareFrom = from.split("/")[0];
    const stanzaId = stanza.attrs.id;

    const hasGroup = await this.mlsProvider.hasGroup(bareFrom);
    if (!hasGroup) {
      this.events.onMessageFailed?.(stanzaId, "No MLS group for sender");
      return;
    }

    const authenticatedData = mlsCrypto.encodeStanzaBinding(stanzaId);
    const ciphertext = mlsCrypto.base64ToBytes(encryptedB64);

    try {
      const plaintext = await this.mlsProvider.decryptMessage(
        bareFrom,
        ciphertext,
        authenticatedData
      );

      // Parse the envelope
      const envelopeXml = new TextDecoder().decode(plaintext);
      const { body, content } = this.parseEnvelope(envelopeXml);

      // Update local epoch
      const group = this.groups.get(bareFrom);
      if (group) {
        group.epoch = await this.mlsProvider.getEpoch(bareFrom);
      }

      this.events.onMessageDecrypted?.({
        stanzaId,
        body,
        from: bareFrom,
        to: stanza.attrs.to,
        timestamp: new Date(),
        envelopeContent: content,
      });
    } catch (err) {
      // Message from a later epoch - catch up and retry
      if ((err as Error).message.includes("epoch")) {
        await this.catchUp(bareFrom);
      }
      this.events.onMessageFailed?.(stanzaId, (err as Error).message);
    }
  }

  private async processWelcome(stanza: any, welcomeB64: string): Promise<void> {
    const from = stanza.attrs.from.split("/")[0];

    try {
      await this.mlsProvider.processWelcome(
        from,
        mlsCrypto.base64ToBytes(welcomeB64)
      );

      const epoch = await this.mlsProvider.getEpoch(from);
      const members = await this.mlsProvider.getMembers(from);

      const groupState: MlsGroupState = {
        groupId: "",
        conversationJid: from,
        epoch,
        cipherSuite: CIPHERSUITE_0x0001,
        members: members.map((m) => ({
          account: m.account,
          deviceId: m.deviceId,
          leafIndex: m.leafIndex,
          identityKey: "",
          isVerified: false,
        })),
        pendingProposals: [],
      };

      this.groups.set(from, groupState);
      this.events.onGroupStateChanged?.(from, groupState);
      this.events.onNewMember?.(from, this.bareJid);
    } catch (err) {
      this.events.onError?.(err as Error);
    }
  }

  private async processProposals(stanza: any, proposalsEl: any): Promise<void> {
    const conversationJid = proposalsEl.attrs.with;
    const epoch = parseInt(proposalsEl.attrs.epoch ?? "0", 10);
    const group = this.groups.get(conversationJid);
    if (!group) return;

    const proposalEls = proposalsEl.getChildren("proposal");
    const newProposals: MlsProposal[] = proposalEls.map((p: any) => ({
      type: "add" as const, // would need to parse the actual proposal
      proposal: p.text(),
      epoch,
    }));

    group.pendingProposals.push(...newProposals);
    this.events.onProposalsPending?.(conversationJid, newProposals);

    // Per business rules: wait random time up to 30s, then commit
    // The client whose request caused the proposals commits immediately
    // A client about to send commits immediately
    // Others wait up to 30s (120s for >100 devices)
  }

  private async processCommitNotification(stanza: any, commitEl: any): Promise<void> {
    const conversationJid = commitEl.attrs.with;
    const group = this.groups.get(conversationJid);
    if (!group) return;

    const handshakeB64 = commitEl.getChildText("handshake");
    if (!handshakeB64) return;

    const { accepted, newEpoch } = await this.mlsProvider.processCommit(
      conversationJid,
      mlsCrypto.base64ToBytes(handshakeB64)
    );

    if (accepted) {
      // IMPORTANT: switch to new epoch BEFORE handling next stanza (MLS 9.6)
      group.epoch = newEpoch ?? await this.mlsProvider.getEpoch(conversationJid);
      group.pendingProposals = [];

      // Check for new members / identity changes
      const members = await this.mlsProvider.getMembers(conversationJid);
      for (const m of members) {
        const existing = group.members.find(
          (em) => em.account === m.account && em.deviceId === m.deviceId
        );
        if (!existing) {
          this.events.onNewMember?.(conversationJid, m.account);
        }
      }
      group.members = members.map((m) => ({
        account: m.account,
        deviceId: m.deviceId,
        leafIndex: m.leafIndex,
        identityKey: "",
        isVerified: false,
      }));

      this.events.onGroupStateChanged?.(conversationJid, group);
    }
  }

  private async processReset(stanza: any, resetEl: any): Promise<void> {
    const conversationJid = resetEl.attrs.with;
    const groupId = resetEl.attrs["group-id"];
    const group = this.groups.get(conversationJid);

    if (!group) return;

    // Only accept reset for the group we're currently using
    if (group.groupId !== groupId) return;

    // Group was discarded - remove local state
    await this.mlsProvider.removeGroup(conversationJid);
    this.groups.delete(conversationJid);
    this.events.onGroupStateChanged?.(conversationJid, {
      groupId: "",
      conversationJid,
      epoch: 0,
      cipherSuite: CIPHERSUITE_0x0001,
      members: [],
      pendingProposals: [],
    });
  }

  // ─── Envelope Parsing ─────────────────────────────────────────

  private parseEnvelope(envelopeXml: string): { body: string; content: string } {
    // Simple XML parsing for the envelope
    const bodyMatch = envelopeXml.match(/<body[^>]*>([^<]*)<\/body>/);
    const contentMatch = envelopeXml.match(/<content>([\s\S]*?)<\/content>/);
    return {
      body: bodyMatch ? bodyMatch[1] : "",
      content: contentMatch ? contentMatch[1] : "",
    };
  }

  // ─── Cleanup ──────────────────────────────────────────────────

  getGroup(conversationJid: string): MlsGroupState | undefined {
    return this.groups.get(conversationJid);
  }

  getIdentityKey(): IdentityKey | null {
    return this.identityKey;
  }

  getDeviceKey(): DeviceKey | null {
    return this.deviceKey;
  }
}

// UUID helper (crypto.randomUUID may not be available in all webviews)
function generateUUID(): string {
  if (typeof globalThis.crypto?.randomUUID === "function") {
    return globalThis.crypto.randomUUID();
  }
  return "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, (c) => {
    const r = (Math.random() * 16) | 0;
    const v = c === "x" ? r : (r & 0x3) | 0x8;
    return v.toString(16);
  });
}
