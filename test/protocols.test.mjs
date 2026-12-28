import test from "node:test";
import assert from "node:assert/strict";
import xml from "@xmpp/xml";
import {
  assertNoOuterContent,
  buildEncryptedMessage,
  buildEnvelope,
  parseEnvelope,
} from "../.test-dist/protocols/envelope.js";
import {
  buildCommit,
  buildDevicesRequest,
  buildPublish,
  buildRegister,
  encryptedPayload,
  isMlsControlStanza,
  mlsControlChildren,
  parseDeviceList,
} from "../.test-dist/protocols/mls.js";
import {
  buildCreateSpace,
  buildGapQuery,
  buildReadPosition,
  buildSpacesRequest,
  channelAddress,
  GROUPS_NAMESPACE,
  GroupSequenceTracker,
  normalizeChannelJid,
  parseCreatedSpace,
  parseGroupLogEntry,
  parseSpaceList,
} from "../.test-dist/protocols/groups.js";
import {
  formatRecoveryCode,
  generateRecoveryCode,
  normalizeRecoveryCode,
  recoveryCodeId,
  deriveRecoveryBits,
} from "../.test-dist/protocols/recovery.js";
import {
  assertModernOutgoing,
  parseDirectTlsService,
} from "../.test-dist/xmpp-service.js";

const timestamp = "2026-01-01T00:00:00.000Z";

test("MLS-Envelopes bleiben Chat und Space-Nachrichten, niemals Mail", () => {
  const direct = parseEnvelope(buildEnvelope({
    from: "Alice@Example.org/phone",
    to: "Bob@Example.org",
    body: "Hallo <Bob>",
    subject: "Nur ein Chat-Subject",
    timestamp,
    kind: "direct",
  }));
  assert.equal(direct.kind, "direct");
  assert.equal(direct.subject, "Nur ein Chat-Subject");

  const channel = "g7f3k2m9@groups.example.org/k3v9x2ab";
  const group = parseEnvelope(buildEnvelope({
    from: "alice@a.example",
    to: channel,
    body: "Hallo Channel",
    timestamp,
    kind: "group",
  }), "group");
  assert.equal(group.to, channel);
  assert.equal(group.kind, "group");
  assert.throws(() => buildEnvelope({
    from: "alice@a.example",
    to: "g7f3k2m9@groups.example.org",
    body: "Falsch",
    timestamp,
    kind: "group",
  }), /volle Channel-JID/);
  assert.throws(() => buildEnvelope({
    from: "alice@a.example",
    to: "bob@b.example",
    body: "Falsch",
    timestamp,
    kind: "mail",
  }), /OpenPGP/);
});

test("Äußere MLS-Stanzas enthalten keinen Plaintext und Groups benötigen volle Channel-JIDs", () => {
  const channel = "g7f3k2m9@groups.example.org/k3v9x2ab";
  const stanza = buildEncryptedMessage({ id: "message-1", to: channel, type: "groupchat", ciphertext: "AAEAAg==" });
  assert.equal(stanza.attrs.to, channel);
  assert.equal(encryptedPayload(stanza), "AAEAAg==");
  assert.equal(stanza.getChild("body"), undefined);
  assert.equal(stanza.getChild("subject"), undefined);
  assert.equal(stanza.getChild("thread"), undefined);
  assert.doesNotThrow(() => assertNoOuterContent(stanza));
  assert.throws(() => buildEncryptedMessage({
    id: "message-2",
    to: "g7f3k2m9@groups.example.org",
    type: "groupchat",
    ciphertext: "AAEAAg==",
  }), /volle Channel-JID/);
  stanza.append(xml("body", { xmlns: "jabber:client" }, "verboten"));
  assert.throws(() => assertNoOuterContent(stanza), /Unerlaubtes/);
  assert.throws(() => assertModernOutgoing(stanza), /Unerlaubtes|Plaintext/);
});

test("DS-Kontrollstanzas und KeyPackages behalten ihre MLS-Form", () => {
  const control = xml("message", { type: "normal", id: "ds-1" },
    xml("commit", { xmlns: "urn:xmpp:mls:0", epoch: "4" }, xml("handshake", {}, "AAEAAQ==")));
  assert.equal(isMlsControlStanza(control), true);
  assert.equal(mlsControlChildren(control).length, 1);
  const publish = buildPublish("a1b2c3d4e5f60718293a4b5c6d7e8f90", [
    { message: "normal" },
    { message: "fallback", lastResort: true },
  ]);
  assert.equal(publish.getChildren("key-package", "urn:xmpp:mls:0")[1].attrs["last-resort"], "true");
  const commit = buildCommit({ epoch: 4, handshake: "commit", welcome: "welcome", groupInfo: "info" }, "bob@example.org");
  assert.equal(commit.attrs.epoch, "4");
  assert.equal(commit.getChild("welcome-message", "urn:xmpp:mls:0").getText(), "welcome");
});

test("MLS-Geräteliste und Erstregistrierung gehen dem KeyPackage-Publish voran", () => {
  const deviceId = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
  const identity = {
    device_id: deviceId,
    identity_public_key: "aWRlbnRpdHk=",
    certificate: "Y2VydGlmaWNhdGU=",
  };
  assert.equal(buildDevicesRequest().attrs.device, undefined);
  assert.equal(buildDevicesRequest(deviceId).attrs.device, deviceId);
  const register = buildRegister(identity, "Phone");
  assert.equal(register.attrs.device, deviceId);
  assert.equal(register.attrs.name, "Phone");
  assert.equal(register.attrs["identity-key"], identity.identity_public_key);
  assert.equal(register.getChild("certificate", "urn:xmpp:mls:0").getText(), identity.certificate);

  const list = parseDeviceList(xml("iq", { type: "result" },
    xml("devices", { xmlns: "urn:xmpp:mls:0", "identity-key": identity.identity_public_key },
      xml("device", { id: deviceId, status: "active", name: "Phone" }))));
  assert.equal(list.identityKey, identity.identity_public_key);
  assert.deepEqual(list.devices, [{ id: deviceId, status: "active", name: "Phone" }]);
  const publish = buildPublish(deviceId, [{ message: "package" }], true);
  assert.equal(publish.attrs.replace, "true");
});

test("Space-Listen enthalten Channels und private Audiences", () => {
  const stanza = xml("iq", {}, xml("spaces", { xmlns: GROUPS_NAMESPACE, ver: "88" },
    xml("space", { jid: "g7f3k2m9@groups.example.org", status: "member", name: "Balcony" },
      xml("channel", { id: "k3v9x2ab" }),
      xml("channel", { id: "p5j8c4y2", name: "board", private: "true", category: "Play", position: "30" },
        xml("account", { jid: "alice@a.example", since: "1" })))),
  );
  const spaces = parseSpaceList(stanza);
  assert.equal(spaces.length, 1);
  assert.equal(spaces[0].channels.length, 2);
  assert.equal(spaces[0].channels[0].private, false);
  assert.equal(spaces[0].channels[1].private, true);
  assert.deepEqual(spaces[0].channels[1].audience, [{ jid: "alice@a.example", since: 1 }]);
  assert.equal(channelAddress(spaces[0].jid, "k3v9x2ab"), "g7f3k2m9@groups.example.org/k3v9x2ab");
  assert.equal(normalizeChannelJid("G7F3K2M9@GROUPS.EXAMPLE.ORG/k3v9x2ab"), "g7f3k2m9@groups.example.org/k3v9x2ab");
  assert.throws(() => normalizeChannelJid("g7f3k2m9@groups.example.org/short"), /Ungültige/);
  assert.equal(buildSpacesRequest().getName(), "spaces");
});

test("Space-Erstellung und Created-Antwort verwenden groups:1", () => {
  const create = buildCreateSpace({
    service: "groups.example.org",
    name: "Balcony",
    members: ["bob@b.example"],
  });
  assert.equal(create.getNS(), "urn:xmpp:groups:1");
  assert.equal(create.attrs.service, "groups.example.org");
  assert.equal(create.getChildren("channel", GROUPS_NAMESPACE).length, 0);
  const created = parseCreatedSpace(xml("iq", {}, xml("created", {
    xmlns: GROUPS_NAMESPACE,
    jid: "g7f3k2m9@groups.example.org",
    version: "1",
  }, xml("channel", { id: "k3v9x2ab" }))));
  assert.equal(created.jid, "g7f3k2m9@groups.example.org");
  assert.equal(created.channels[0].id, "k3v9x2ab");
});

test("Sequenzen sind pro Log unabhängig und puffern Lücken", () => {
  const tracker = new GroupSequenceTracker();
  const entry = (seq, log = "space") => ({ seq, log, deleted: false, stanza: xml("message", {}) });
  const space = "g7f3k2m9@groups.example.org";
  const privateChannel = `${space}/p5j8c4y2`;
  const second = tracker.accept(space, entry(2));
  assert.deepEqual(second.gap, { jid: space, after: 0, received: 2 });
  assert.equal(tracker.accept(space, entry(2)).duplicate, true);
  assert.deepEqual(tracker.accept(space, entry(1)).ready.map((item) => item.seq), [1, 2]);
  assert.equal(tracker.position(space), 2);
  assert.equal(tracker.position(privateChannel), 0);
  assert.equal(tracker.accept(privateChannel, entry(1, "channel")).accepted, true);
  assert.equal(tracker.position(privateChannel), 1);
  assert.equal(tracker.position(space), 2);
});

test("Gap- und Lesepositions-Elemente verwenden groups:1 und Channel-Adressen", () => {
  const position = buildReadPosition(1454, 1453);
  assert.equal(position.attrs.delivered, "1454");
  assert.equal(position.attrs.displayed, "1453");
  assert.equal(position.attrs.jid, undefined);
  const query = buildGapQuery(1448, 1452, "gap-1");
  assert.match(query.toString(), /\{urn:xmpp:groups:1\}first-seq/);
  const entryStanza = xml("message", {}, xml("entry", {
    xmlns: GROUPS_NAMESPACE,
    seq: "1454",
    log: "channel",
    actor: "alice@a.example",
  }));
  const entry = parseGroupLogEntry(entryStanza);
  assert.equal(entry.seq, 1454);
  assert.equal(entry.log, "channel");
  assert.equal(entry.actor, "alice@a.example");
});

test("Recovery-Codes erfüllen die veröffentlichten Vektoren", async () => {
  const code = "M4XW6ZDJNZTSA3LBNFWCA5DPOBUWG4ZA";
  assert.equal(await recoveryCodeId("m4xw-6zdj-nzts-a3lb-nfwc-a5dp-obuw-g4za"), "56257ee7afa8bb3ff99ece768bc1c542");
  assert.equal(formatRecoveryCode(code), "M4XW 6ZDJ NZTS A3LB NFWC A5DP OBUW G4ZA");
  assert.equal(normalizeRecoveryCode("M4XW6ZDJNZTSA3LBNFWCA5DPOBUWG4ZA"), code);
  assert.equal(normalizeRecoveryCode(generateRecoveryCode()).length, 32);
  const derived = await deriveRecoveryBits(code, "XMPP-MLS Recovery v1", 256);
  assert.equal(Buffer.from(derived).toString("hex"), "cc64cc8644d623e2cad7d1ddc7392289fcd7dbf918ec1d176253e65e8e02d940");
});

test("Nur Direct TLS, moderne Authentifizierung und groups:1 sind zulässig", () => {
  assert.equal(parseDirectTlsService("xmpps://example.org").hostname, "example.org");
  assert.equal(parseDirectTlsService("xmpps://example.org:5223").port, "5223");
  assert.throws(() => parseDirectTlsService("wss://example.org/xmpp"), /xmpps/);
  assert.throws(() => parseDirectTlsService("xmpp://example.org:5222"), /xmpps/);
  assert.throws(() => parseDirectTlsService("xmpps://example.org/xmpp"), /xmpps/);
  assert.throws(() => assertModernOutgoing(xml("starttls", { xmlns: "urn:ietf:params:xml:ns:xmpp-tls" })), /STARTTLS/);
  assert.throws(() => assertModernOutgoing(xml("auth", { xmlns: "urn:ietf:params:xml:ns:xmpp-sasl" })), /Legacy SASL/);
  assert.throws(() => assertModernOutgoing(xml("bind", { xmlns: "urn:ietf:params:xml:ns:xmpp-bind" })), /Legacy Resource/);
  assert.throws(() => assertModernOutgoing(xml("iq", {}, xml("groups", { xmlns: "urn:xmpp:groups:0" }))), /Legacy-Groups/);
  assert.doesNotThrow(() => assertModernOutgoing(xml("authenticate", { xmlns: "urn:xmpp:sasl:2" })));
  assert.doesNotThrow(() => assertModernOutgoing(xml("bind", { xmlns: "urn:xmpp:bind:0" })));
});
