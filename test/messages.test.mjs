import test from "node:test";
import assert from "node:assert/strict";
import {
  classifyMessage,
  createConversationIdentity,
  createOutgoingMessage,
  getConversationIdentity,
  normalizeSendMessageInput,
} from "../.test-dist/messages.js";

test("normale und Chat-Nachrichten ohne Subject sind Direktnachrichten", () => {
  assert.equal(classifyMessage({ type: "normal" }), "direct");
  assert.equal(classifyMessage({ type: "chat" }), "direct");
  assert.equal(classifyMessage({ type: "chat", subject: "Betreff" }), "direct");
});

test("Groupchat bleibt auch mit Subject eine Gruppennachricht", () => {
  assert.equal(classifyMessage({ type: "groupchat" }), "group");
  assert.equal(
    classifyMessage({ type: "groupchat", subject: "Betreff" }),
    "group"
  );
});

test("normal und mail mit Subject sind Mail-Nachrichten", () => {
  assert.equal(
    classifyMessage({ type: "normal", subject: "Projektupdate" }),
    "mail"
  );
  assert.equal(
    classifyMessage({ type: "mail", subject: "Projektupdate" }),
    "mail"
  );
  assert.equal(classifyMessage({ type: "normal", subject: "   " }), "direct");
});

test("Mail-Threads gruppieren normalisierte Subjects über Absender hinweg", () => {
  const ownJid = "me@example.org/tauri";
  const first = {
    id: "1",
    from: "alice@example.org/desktop",
    to: ownJid,
    type: "normal",
    body: "Erste Nachricht",
    subject: "  Projekt   Update ",
    timestamp: new Date().toISOString(),
  };
  const second = {
    ...first,
    id: "2",
    from: "bob@example.org/mobile",
    subject: "Projekt Update",
  };

  const firstIdentity = getConversationIdentity(first, ownJid);
  const secondIdentity = getConversationIdentity(second, ownJid);
  assert.equal(firstIdentity.id, "mail:projekt update");
  assert.equal(secondIdentity.id, firstIdentity.id);
  assert.equal(firstIdentity.title, "Projekt Update");
  assert.notEqual(
    createConversationIdentity("mail", "alice@example.org", "Anderes Subject").id,
    firstIdentity.id
  );
});

test("Direkt- und Gruppen-IDs verwenden die richtige Gegenstelle", () => {
  const ownJid = "me@example.org/tauri";
  const incomingGroup = getConversationIdentity(
    {
      id: "group-1",
      from: "raum@groups.example.org/alice",
      to: ownJid,
      type: "groupchat",
      body: "Hallo Gruppe",
      timestamp: new Date().toISOString(),
    },
    ownJid
  );
  assert.equal(incomingGroup.id, "group:raum@groups.example.org");
  assert.equal(incomingGroup.peerJid, "raum@groups.example.org");

  const ownDirect = getConversationIdentity(
    {
      id: "direct-1",
      from: ownJid,
      to: "alice@example.org/desktop",
      type: "normal",
      body: "Hallo Alice",
      timestamp: new Date().toISOString(),
    },
    ownJid
  );
  assert.equal(ownDirect.id, "direct:alice@example.org");
  assert.equal(ownDirect.peerJid, "alice@example.org");
});

test("Ausgehende Nachrichten verwenden chat, groupchat und Mail-Subject", () => {
  const direct = createOutgoingMessage(
    { to: "alice@example.org", body: "Hallo", kind: "direct" },
    "me@example.org/tauri",
    "id-1",
    "2026-01-01T00:00:00.000Z"
  );
  assert.equal(direct.type, "chat");
  assert.equal(direct.isOwn, true);
  assert.equal(direct.timestamp, "2026-01-01T00:00:00.000Z");

  const group = createOutgoingMessage(
    { to: "raum@groups.example.org", body: "Hallo", kind: "group" },
    "me@example.org/tauri",
    "id-2"
  );
  assert.equal(group.type, "groupchat");

  const mail = createOutgoingMessage(
    {
      to: "alice@example.org",
      body: "Inhalt",
      kind: "mail",
      subject: "  Projekt   Update ",
    },
    "me@example.org/tauri",
    "id-3"
  );
  assert.equal(mail.type, "normal");
  assert.equal(mail.subject, "Projekt Update");
});

test("Versand validiert Empfänger, Body und Mail-Subject", () => {
  assert.throws(
    () => normalizeSendMessageInput({ to: "", body: "Hallo", kind: "direct" }),
    /Empfänger-JID/
  );
  assert.throws(
    () =>
      normalizeSendMessageInput({
        to: "alice@example.org",
        body: " ",
        kind: "direct",
      }),
    /nicht leer/
  );
  assert.throws(
    () =>
      normalizeSendMessageInput({
        to: "alice@example.org",
        body: "Inhalt",
        kind: "mail",
      }),
    /Subject/
  );
});
