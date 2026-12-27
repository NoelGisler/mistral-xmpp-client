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
  buildPublish,
  encryptedPayload,
  isMlsControlStanza,
  mlsControlChildren,
} from "../.test-dist/protocols/mls.js";
import {
  buildGapQuery,
  buildReadPosition,
  GroupSequenceTracker,
  parseGroupLogEntry,
} from "../.test-dist/protocols/groups.js";
import {
  assertModernOutgoing,
  parseDirectTlsService,
} from "../.test-dist/xmpp-service.js";

const timestamp = "2026-01-01T00:00:00.000Z";

test("Envelope verschlüsselt Body, Subject und Thread und klassifiziert Gruppen korrekt", () => {
  const mail = parseEnvelope(buildEnvelope({
    from: "Alice@Example.org/phone",
    to: "Bob@Example.org",
    body: "Hallo <Bob>",
    subject: "  Projekt   Update ",
    thread: "Projekt Update",
    timestamp,
    kind: "mail",
  }));
  assert.equal(mail.from, "alice@example.org");
  assert.equal(mail.subject, "Projekt Update");
  assert.equal(mail.kind, "mail");
  assert.equal(mail.body, "Hallo <Bob>");

  const group = parseEnvelope(buildEnvelope({
    from: "alice@example.org",
    to: "room@groups.example.org",
    body: "Hallo Gruppe",
    subject: "Betreff",
    timestamp,
    kind: "group",
  }), "group");
  assert.equal(group.kind, "group");
  assert.equal(group.subject, "Betreff");
  const chat = parseEnvelope(buildEnvelope({
    from: "alice@example.org",
    to: "bob@example.org",
    body: "Chat",
    subject: "Kein Mail-Thread",
    timestamp,
    kind: "direct",
  }), "direct", "chat");
  assert.equal(chat.kind, "direct");
});

test("Äußere MLS-Stanzas enthalten keinen Plaintext und keine zusätzlichen Inhalte", () => {
  const stanza = buildEncryptedMessage({
    id: "message-1",
    to: "bob@example.org",
    type: "chat",
    ciphertext: "AAEAAg==",
  });
  assert.equal(encryptedPayload(stanza), "AAEAAg==");
  assert.equal(stanza.getChild("body"), undefined);
  assert.equal(stanza.getChild("subject"), undefined);
  assert.equal(stanza.getChild("thread"), undefined);
  assert.equal(stanza.getChild("encryption", "urn:xmpp:eme:0").attrs.name, "MLS");
  assert.doesNotThrow(() => assertNoOuterContent(stanza));
  stanza.append(xml("body", { xmlns: "jabber:client" }, "verboten"));
  assert.throws(() => assertNoOuterContent(stanza), /Unerlaubtes/);
  assert.throws(() => assertModernOutgoing(stanza), /Unerlaubtes|Plaintext/);
});

test("DS-Kontrollstanzas werden vor der Mail-Klassifikation erkannt", () => {
  const control = xml("message", { type: "normal", id: "ds-1" },
    xml("commit", { xmlns: "urn:xmpp:mls:0", epoch: "4" },
      xml("handshake", {}, "AAEAAQ==")));
  assert.equal(isMlsControlStanza(control), true);
  assert.equal(mlsControlChildren(control).length, 1);
  const encrypted = buildEncryptedMessage({ id: "m", to: "b@example.org", type: "normal", ciphertext: "AA==" });
  assert.equal(isMlsControlStanza(encrypted), false);
});

test("KeyPackage-Publish markiert Last Resort ausschließlich im XML", () => {
  const publish = buildPublish("a1b2c3d4e5f60718293a4b5c6d7e8f90", [
    { message: "normal" },
    { message: "fallback", lastResort: true },
  ]);
  const packages = publish.getChildren("key-package", "urn:xmpp:mls:0");
  assert.equal(packages.length, 2);
  assert.equal(packages[0].attrs["last-resort"], undefined);
  assert.equal(packages[1].attrs["last-resort"], "true");
  const commit = buildCommit({ epoch: 4, handshake: "commit", welcome: "welcome", groupInfo: "info" }, "bob@example.org");
  assert.equal(commit.attrs.epoch, "4");
  assert.equal(commit.getChild("welcome-message", "urn:xmpp:mls:0").getText(), "welcome");
});

test("Gruppensequenzen puffern Lücken und verwerfen Duplikate", () => {
  const tracker = new GroupSequenceTracker();
  const entry = (seq) => ({ seq, deleted: false, stanza: xml("message", {}) });
  const second = tracker.accept("room@example.org", entry(2));
  assert.equal(second.accepted, false);
  assert.deepEqual(second.gap, { jid: "room@example.org", after: 0, received: 2 });
  const duplicate = tracker.accept("room@example.org", entry(2));
  assert.equal(duplicate.duplicate, true);
  const first = tracker.accept("room@example.org", entry(1));
  assert.deepEqual(first.ready.map((item) => item.seq), [1, 2]);
  assert.equal(tracker.position("room@example.org"), 2);
  const third = tracker.accept("room@example.org", entry(4));
  assert.equal(third.gap.after, 2);
  const fourth = tracker.accept("room@example.org", entry(3));
  assert.deepEqual(fourth.ready.map((item) => item.seq), [3, 4]);
});

test("Gruppen-Archiv- und Lesepositions-Elemente haben die Profilform", () => {
  const position = buildReadPosition(1454, 1453);
  assert.equal(position.attrs.delivered, "1454");
  assert.equal(position.attrs.displayed, "1453");
  const query = buildGapQuery(1448, 1452, "gap-1");
  assert.equal(query.attrs.xmlns, "urn:xmpp:mam:2");
  assert.match(query.toString(), /first-seq/);
  const entryStanza = xml("message", {}, xml("entry", { xmlns: "urn:xmpp:groups:0", seq: "1454" }));
  assert.equal(parseGroupLogEntry(entryStanza).seq, 1454);
});

test("Nur Direct TLS und moderne Authentifizierung sind zulässig", () => {
  assert.equal(parseDirectTlsService("xmpps://example.org").hostname, "example.org");
  assert.equal(parseDirectTlsService("xmpps://example.org:5223").port, "5223");
  assert.throws(() => parseDirectTlsService("wss://example.org/xmpp"), /xmpps/);
  assert.throws(() => parseDirectTlsService("xmpp://example.org:5222"), /xmpps/);
  assert.throws(() => parseDirectTlsService("xmpps://example.org/xmpp"), /xmpps/);
  assert.throws(() => assertModernOutgoing(xml("starttls", { xmlns: "urn:ietf:params:xml:ns:xmpp-tls" })), /STARTTLS/);
  assert.throws(() => assertModernOutgoing(xml("auth", { xmlns: "urn:ietf:params:xml:ns:xmpp-sasl" })), /Legacy SASL/);
  assert.throws(() => assertModernOutgoing(xml("bind", { xmlns: "urn:ietf:params:xml:ns:xmpp-bind" })), /Legacy Resource/);
  assert.doesNotThrow(() => assertModernOutgoing(xml("authenticate", { xmlns: "urn:xmpp:sasl:2" })));
  assert.doesNotThrow(() => assertModernOutgoing(xml("bind", { xmlns: "urn:xmpp:bind:0" })));
});
