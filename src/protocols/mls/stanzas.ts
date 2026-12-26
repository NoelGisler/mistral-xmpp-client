/**
 * MLS Stanza Builders - XML construction for urn:xmpp:mls:0
 * All stanza formats per MLS ProtoXEP 0.0.7.
 */

import xml from "@xmpp/xml";
import { MLS_NS, SCE_NS, EME_NS, HINTS_NS } from "./types";

// ─── Device Registration (Section 7.2, 7.3) ───────────────────────

export function buildRegisterFirstDevice(
  deviceId: string,
  name: string,
  identityKeyB64: string,
  certificateB64: string
) {
  return xml("iq", { type: "set", id: `reg-${Date.now()}` },
    xml("register", { xmlns: MLS_NS, device: deviceId, name, "identity-key": identityKeyB64 },
      xml("certificate", {}, certificateB64)
    )
  );
}

export function buildRegisterPendingDevice(
  deviceId: string,
  name: string,
  signatureKeyB64: string,
  scheme: string,
  commitmentB64: string
) {
  return xml("iq", { type: "set", id: `reg-${Date.now()}` },
    xml("register", { xmlns: MLS_NS, device: deviceId, name },
      xml("signature-key", { scheme }, signatureKeyB64),
      xml("commitment", {}, commitmentB64)
    )
  );
}

export function buildRegisterWithLinkProof(
  deviceId: string,
  name: string,
  signatureKeyB64: string,
  scheme: string,
  linkProofB64: string
) {
  return xml("iq", { type: "set", id: `reg-${Date.now()}` },
    xml("register", { xmlns: MLS_NS, device: deviceId, name },
      xml("signature-key", { scheme }, signatureKeyB64),
      xml("link-proof", {}, linkProofB64)
    )
  );
}

export function buildGetDevices() {
  return xml("iq", { type: "get", id: `dev-${Date.now()}` },
    xml("devices", { xmlns: MLS_NS })
  );
}

/** MLS 7.4: announce which device this session is */
export function buildAnnounceDevice(deviceId: string) {
  return xml("iq", { type: "set", id: `dev-announce-${Date.now()}` },
    xml("devices", { xmlns: MLS_NS, device: deviceId })
  );
}

// ─── Device Linking (Section 7.3.1) ───────────────────────────────

export function buildConfirm(
  deviceId: string,
  identityKeyB64: string,
  nonceB64: string
) {
  return xml("iq", { type: "set", id: `confirm-${Date.now()}` },
    xml("confirm", {
      xmlns: MLS_NS,
      device: deviceId,
      "identity-key": identityKeyB64,
      nonce: nonceB64,
    })
  );
}

export function buildReveal(deviceId: string, nonceB64: string) {
  return xml("iq", { type: "set", id: `reveal-${Date.now()}` },
    xml("reveal", { xmlns: MLS_NS, device: deviceId, nonce: nonceB64 })
  );
}

export function buildApprove(deviceId: string, certificateB64: string) {
  return xml("iq", { type: "set", id: `approve-${Date.now()}` },
    xml("approve", { xmlns: MLS_NS, device: deviceId },
      xml("certificate", {}, certificateB64)
    )
  );
}

export function buildRemoveDevice(deviceId: string) {
  return xml("iq", { type: "set", id: `remove-${Date.now()}` },
    xml("remove", { xmlns: MLS_NS, device: deviceId })
  );
}

// ─── KeyPackages (Section 8) ──────────────────────────────────────

export function buildPublishKeyPackages(keyPackages: { kp: string; lastResort?: boolean }[]) {
  const children = keyPackages.map(({ kp, lastResort }) =>
    xml("key-package", { "last-resort": lastResort ? "true" : "false" }, kp)
  );
  return xml("iq", { type: "set", id: `kp-${Date.now()}` },
    xml("key-packages", { xmlns: MLS_NS }, ...children)
  );
}

export function buildGetKeyPackage(account: string, deviceId?: string) {
  const attrs: Record<string, string> = { xmlns: MLS_NS, with: account };
  if (deviceId) attrs.device = deviceId;
  return xml("iq", { type: "get", id: `kp-get-${Date.now()}`, to: account },
    xml("claim", attrs)
  );
}

// ─── MLS Group Operations (Section 9) ─────────────────────────────

export function buildCreateGroup(conversationJid: string, groupInfoB64: string) {
  return xml("iq", { type: "set", id: `create-${Date.now()}`, to: conversationJid },
    xml("create", { xmlns: MLS_NS, with: conversationJid },
      xml("group-info", {}, groupInfoB64)
    )
  );
}

export function buildCommit(
  conversationJid: string,
  epoch: number,
  proposalsB64: string[],
  handshakeB64: string
) {
  return xml("iq", { type: "set", id: `commit-${Date.now()}`, to: conversationJid },
    xml("commit", { xmlns: MLS_NS, with: conversationJid, epoch: String(epoch) },
      ...proposalsB64.map((p) => xml("proposal", {}, p)),
      xml("handshake", {}, handshakeB64)
    )
  );
}

export function buildGetState(conversationJid: string) {
  return xml("iq", { type: "get", id: `state-${Date.now()}`, to: conversationJid },
    xml("state", { xmlns: MLS_NS, with: conversationJid })
  );
}

export function buildExternalCommit(
  conversationJid: string,
  epoch: number,
  handshakeB64: string
) {
  return xml("iq", { type: "set", id: `ext-commit-${Date.now()}`, to: conversationJid },
    xml("commit", { xmlns: MLS_NS, with: conversationJid, epoch: String(epoch) },
      xml("handshake", {}, handshakeB64)
    )
  );
}

export function buildGetCommits(
  conversationJid: string,
  afterEpoch: number,
  groupIdB64: string
) {
  return xml("iq", { type: "get", id: `commits-${Date.now()}`, to: conversationJid },
    xml("commits", {
      xmlns: MLS_NS,
      with: conversationJid,
      after: String(afterEpoch),
      "group-id": groupIdB64,
    })
  );
}

export function buildResetGroup(conversationJid: string, groupIdB64: string) {
  return xml("iq", { type: "set", id: `reset-${Date.now()}`, to: conversationJid },
    xml("reset", { xmlns: MLS_NS, with: conversationJid, "group-id": groupIdB64 })
  );
}

// ─── Messages (Section 10) ────────────────────────────────────────

export function buildEncryptedMessage(
  to: string,
  stanzaId: string,
  encryptedB64: string,
  type: "chat" | "groupchat" | "normal" = "chat"
) {
  return xml("message", { type, id: stanzaId, to },
    xml("encrypted", { xmlns: MLS_NS }, encryptedB64),
    xml("encryption", { xmlns: EME_NS, namespace: MLS_NS, name: "MLS" }),
    xml("store", { xmlns: HINTS_NS })
  );
}

/**
 * Build XEP-0420 envelope for encryption.
 * The envelope is serialized as UTF-8 and becomes the MLS PrivateMessage application data.
 */
export function buildEnvelope(
  contentXml: string,
  fromBareJid: string,
  toBareJid: string
): string {
  const timestamp = new Date().toISOString();
  return `<envelope xmlns='${SCE_NS}'>` +
    `<content>${contentXml}</content>` +
    `<from jid='${fromBareJid}'/>` +
    `<to jid='${toBareJid}'/>` +
    `<time stamp='${timestamp}'/>` +
    `</envelope>`;
}

export function buildEnvelopeBody(bodyText: string): string {
  const escaped = bodyText
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
  return `<body xmlns='jabber:client'>${escaped}</body>`;
}

// ─── Welcome (Section 9.4) ────────────────────────────────────────

export function buildWelcomeMessage(
  to: string,
  welcomeB64: string,
  stanzaId: string
) {
  return xml("message", { type: "headline", id: stanzaId, to },
    xml("welcome", { xmlns: MLS_NS }, welcomeB64),
    xml("store", { xmlns: HINTS_NS })
  );
}

// ─── Proposals notification ───────────────────────────────────────

export function buildProposalsMessage(
  to: string,
  conversationJid: string,
  epoch: number,
  proposalsB64: string[],
  stanzaId: string
) {
  return xml("message", { type: "headline", id: stanzaId, to },
    xml("proposals", { xmlns: MLS_NS, with: conversationJid, epoch: String(epoch) },
      ...proposalsB64.map((p) => xml("proposal", {}, p))
    ),
    xml("store", { xmlns: HINTS_NS })
  );
}
