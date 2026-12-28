import test from "node:test";
import assert from "node:assert/strict";
import {
  classifyMessage,
  createConversationIdentity,
  createMailDraftIdentity,
  createOutgoingMessage,
  getConversationIdentity,
  normalizeSendMessageInput,
  toChatMessage,
} from "../.test-dist/messages.js";

const timestamp = "2026-01-01T00:00:00.000Z";

test("Subjects keine Mail-Klassifikation mehr aus", () => {
  assert.equal(classifyMessage({ type: "normal", subject: "Projekt" }), "direct");
  assert.equal(classifyMessage({ type: "chat", subject: "Projekt" }), "direct");
  assert.equal(classifyMessage({ type: "groupchat", subject: "Projekt" }), "group");
  assert.equal(classifyMessage({ type: "normal", kind: "mail" }), "mail");
});

test("Mail Topics haben eine stabile Topic-Identität statt Subject-Threads", () => {
  const topic = "q7m2x9k4t8v3w6z1c5b0@mail.a.example";
  const first = createConversationIdentity("mail", topic, "Cabin in July");
  const renamed = createConversationIdentity("mail", topic, "Cabin in August");
  const other = createConversationIdentity("mail", "aaaaaaaaaaaaaaaaaaaa@mail.a.example", "Cabin in July");
  assert.equal(first.id, `mail:${topic}`);
  assert.equal(renamed.id, first.id);
  assert.notEqual(other.id, first.id);
  assert.equal(renamed.title, "Cabin in August");
});

test("Gruppen identifizieren volle Channel-JIDs und eigene Actors", () => {
  const channel = "g7f3k2m9@groups.example.org/k3v9x2ab";
  const identity = createConversationIdentity("group", channel, "Balcony");
  assert.equal(identity.id, `group:${channel}`);
  assert.equal(identity.peerJid, channel);
  assert.equal(identity.spaceJid, "g7f3k2m9@groups.example.org");
  assert.equal(identity.channelId, "k3v9x2ab");
  assert.throws(() => createConversationIdentity("group", "g7f3k2m9@groups.example.org"), /Channel-JID/);

  const own = toChatMessage({
    id: "m1",
    from: channel,
    to: "alice@a.example",
    actor: "alice@a.example",
    channelJid: channel,
    type: "groupchat",
    body: "Hello",
    timestamp,
    kind: "group",
  }, "alice@a.example/phone");
  assert.equal(own.isOwn, true);
  assert.equal(getConversationIdentity(own, "alice@a.example/phone").peerJid, channel);
});

test("Neue Mail Drafts benötigen Subject und Empfänger", () => {
  const draft = createMailDraftIdentity("  Cabin   in July ", ["bob@b.example", "alice@a.example"], "MAIL.A.EXAMPLE");
  assert.equal(draft.id, "mail:draft");
  assert.equal(draft.title, "Cabin in July");
  assert.equal(draft.peerJid, "");
  assert.equal(draft.mailService, "mail.a.example");
  assert.deepEqual(draft.recipients, ["bob@b.example", "alice@a.example"]);
  assert.throws(() => createMailDraftIdentity("", ["bob@b.example"]), /Subject/);
  assert.throws(() => createMailDraftIdentity("Cabin", []), /Empfänger/);
});

test("Ausgehende Nachrichten verwenden Chat, volle Channel-JID und Mail Topic", () => {
  const direct = createOutgoingMessage(
    { to: "bob@b.example", body: "Hello", kind: "direct", subject: "Kein Mail-Thread" },
    "alice@a.example/phone",
    "d1",
    timestamp,
  );
  assert.equal(direct.type, "chat");
  assert.equal(direct.kind, "direct");

  const channel = "g7f3k2m9@groups.example.org/k3v9x2ab";
  const group = createOutgoingMessage(
    { to: channel, body: "Hello", kind: "group" },
    "alice@a.example/phone",
    "g1",
    timestamp,
  );
  assert.equal(group.type, "groupchat");
  assert.equal(group.to, channel);
  assert.equal(group.channelJid, channel);

  const mail = createOutgoingMessage(
    { to: "q7m2x9k4t8v3w6z1c5b0@mail.a.example", body: "Letter", kind: "mail", subject: "Cabin" },
    "alice@a.example/phone",
    "m1",
    timestamp,
  );
  assert.equal(mail.type, "normal");
  assert.equal(mail.topicJid, "q7m2x9k4t8v3w6z1c5b0@mail.a.example");
});

test("Versand validiert direkte, gruppenbezogene und neue Mail-Adressen", () => {
  assert.throws(() => normalizeSendMessageInput({ to: "", body: "Hello", kind: "direct" }), /Empfänger-JID/);
  assert.throws(() => normalizeSendMessageInput({ to: "room@groups.example", body: "Hello", kind: "group" }), /Channel-JID/);
  assert.throws(() => normalizeSendMessageInput({ to: "", body: "Letter", kind: "mail", recipients: ["bob@b.example"] }), /Subject/);
  assert.throws(() => normalizeSendMessageInput({ to: "", body: "Letter", kind: "mail", subject: "Cabin" }), /Empfänger/);
  const valid = normalizeSendMessageInput({
    to: "",
    body: "Letter",
    kind: "mail",
    subject: "Cabin",
    recipients: ["BOB@B.EXAMPLE/phone"],
  });
  assert.deepEqual(valid.recipients, ["bob@b.example"]);
});
