import test from "node:test";
import assert from "node:assert/strict";
import xml from "@xmpp/xml";
import { XmppService } from "../.test-dist/xmpp-service.js";
import { buildEnvelope, parseEnvelope } from "../.test-dist/protocols/envelope.js";

function nativeMock(handler) {
  globalThis.window = {
    __TAURI_INTERNALS__: {
      invoke: async (command, args) => handler(command, args),
    },
  };
}

function serviceWith(xmpp) {
  const service = new XmppService();
  service.xmpp = xmpp;
  service.account = "alice@a.example";
  service.ownJid = "alice@a.example/phone";
  return service;
}

const groupState = {
  group_id: "AAECAwQFBgcICQoLDA0ODw==",
  epoch: 1,
  group_info: "aW5mbw==",
  members: [],
};

const spaceJid = "g7f3k2m9@groups.example.org";
const openChannel = `${spaceJid}/k3v9x2ab`;
const privateChannel = `${spaceJid}/p5j8c4y2`;

function installSpaces(service) {
  service.spaceListLoaded = true;
  service.knownSpaces.set(spaceJid, {
    jid: spaceJid,
    status: "member",
    name: "Balcony",
    channels: [
      { id: "k3v9x2ab", private: false, position: 0, audience: [] },
      { id: "p5j8c4y2", private: true, position: 1, audience: [{ jid: "alice@a.example", since: 1 }] },
    ],
  });
}

test("Direktversand verschlüsselt den Envelope ohne Outer Body oder Mail-Fallback", async () => {
  const sent = [];
  const calls = [];
  let encryptedArgs;
  nativeMock(async (command, args) => {
    calls.push(command);
    if (command === "mls_group_state") return groupState;
    if (command === "mls_has_pending_proposals") return false;
    if (command === "mls_encrypt_application") {
      encryptedArgs = args;
      return "Y2lwaGVydGV4dA==";
    }
    throw new Error(`Unerwarteter Befehl ${command}`);
  });
  const service = serviceWith({ send: async (stanza) => sent.push(stanza) });
  const result = await service.sendMessage({
    to: "bob@b.example",
    body: "Hallo <Bob>",
    kind: "direct",
    subject: "Kein Mail-Thread",
  });
  assert.equal(result.kind, "direct");
  assert.equal(sent.length, 1);
  assert.equal(sent[0].attrs.type, "chat");
  assert.equal(sent[0].getChild("body"), undefined);
  assert.equal(sent[0].getChild("subject"), undefined);
  assert.equal(sent[0].getChild("encrypted", "urn:xmpp:mls:0").getText(), "Y2lwaGVydGV4dA==");
  const envelope = parseEnvelope(encryptedArgs.envelopeXml, "direct");
  assert.equal(envelope.body, "Hallo <Bob>");
  assert.equal(envelope.kind, "direct");
  assert.equal(encryptedArgs.stanzaId, sent[0].attrs.id);
  assert.deepEqual(calls, ["mls_group_state", "mls_has_pending_proposals", "mls_encrypt_application"]);
  delete globalThis.window;
});

test("Offene und private Channels verwenden ihre unterschiedlichen MLS-Groups", async () => {
  const encryptedConversations = [];
  const sent = [];
  nativeMock(async (command, args) => {
    if (command === "mls_group_state") return groupState;
    if (command === "mls_has_pending_proposals") return false;
    if (command === "mls_encrypt_application") {
      encryptedConversations.push(args.conversationJid);
      return "Y2lwaGVy";
    }
    throw new Error(`Unerwarteter Befehl ${command}`);
  });
  const service = serviceWith({ send: async (stanza) => sent.push(stanza) });
  installSpaces(service);
  await service.sendMessage({ to: openChannel, body: "Open", kind: "group" });
  await service.sendMessage({ to: privateChannel, body: "Private", kind: "group" });
  assert.deepEqual(encryptedConversations, [spaceJid, privateChannel]);
  assert.deepEqual(sent.map((stanza) => stanza.attrs.to), [openChannel, privateChannel]);
  for (const stanza of sent) assert.equal(stanza.attrs.type, "groupchat");
  delete globalThis.window;
});

test("Pending Proposals werden vor dem Verschlüsseln committed", async () => {
  const order = [];
  const logWrites = [];
  let confirmEpoch;
  let commitRequest;
  nativeMock(async (command, args) => {
    order.push(command);
    if (command === "logging_write") {
      logWrites.push(args);
      return;
    }
    if (command === "mls_group_state") return groupState;
    if (command === "mls_has_pending_proposals") return true;
    if (command === "mls_commit_pending") {
      return { commit: "Y29tbWl0", welcome: null, group_info: "aW5mbw==", epoch: 2 };
    }
    if (command === "mls_confirm_commit") {
      confirmEpoch = args.expectedEpoch;
      return { ...groupState, epoch: 2 };
    }
    if (command === "mls_encrypt_application") return "Y2lwaGVy";
    throw new Error(`Unerwarteter Befehl ${command}`);
  });
  const xmpp = {
    iqCaller: {
      request: async (iq) => {
        commitRequest = iq;
        order.push("iq-commit");
        return xml("iq", { type: "result", id: iq.attrs.id },
          xml("committed", { xmlns: "urn:xmpp:mls:0", epoch: "2" }));
      },
    },
    send: async () => order.push("send"),
  };
  const service = serviceWith(xmpp);
  await service.sendMessage({ to: "bob@b.example", body: "Hallo", kind: "direct" });
  assert.equal(commitRequest.getChild("commit", "urn:xmpp:mls:0").attrs.epoch, "1");
  assert.equal(confirmEpoch, 2);
  assert.deepEqual(order, [
    "mls_group_state",
    "mls_has_pending_proposals",
    "mls_commit_pending",
    "logging_write",
    "iq-commit",
    "mls_confirm_commit",
    "mls_encrypt_application",
    "send",
  ]);
  assert.deepEqual(logWrites, [{
    level: "DEBUG",
    message: "IQ set commit -> bob@b.example",
  }]);
  assert.doesNotMatch(JSON.stringify(logWrites), /Hallo|Y29tbWl0|<iq/);
  delete globalThis.window;
});

test("Ein MLS-Fehler erzeugt keinen Plaintext-Fallback", async () => {
  let sent = false;
  nativeMock(async (command) => {
    if (command === "mls_group_state") return groupState;
    if (command === "mls_has_pending_proposals") return false;
    if (command === "mls_encrypt_application") throw new Error("MLS state is not operational");
    throw new Error(`Unerwarteter Befehl ${command}`);
  });
  const service = serviceWith({ send: async () => { sent = true; } });
  await assert.rejects(
    service.sendMessage({ to: "bob@b.example", body: "Nicht klar", kind: "direct" }),
    /MLS state/,
  );
  assert.equal(sent, false);
  delete globalThis.window;
});

test("DS-Control wird nicht als Mail oder Unread-Nachricht ausgegeben", async () => {
  const messages = [];
  nativeMock(async (command) => {
    if (command === "mls_process_message") {
      return { kind: "commit-pending", plaintext: null, epoch: 2, commit: null,
        sender_account: "alice@a.example", sender_device: "alice-device" };
    }
    throw new Error(`Unerwarteter Befehl ${command}`);
  });
  const service = serviceWith({ send: async () => undefined });
  service.account = "bob@b.example";
  service.onMessage((message) => messages.push(message));
  const route = {
    key: "bob@b.example|alice@a.example",
    conversationJid: "alice@a.example",
    channelJid: null,
    logJid: null,
    directPeer: "alice@a.example",
    kind: "direct",
    dsJid: "alice@a.example",
  };
  const stanza = xml("message", { type: "normal", id: "ds-1", from: "alice@a.example", to: "bob@b.example" },
    xml("commit", { xmlns: "urn:xmpp:mls:0", epoch: "1" }, xml("handshake", {}, "Y29tbWl0")));
  await service.processContent({}, stanza, route);
  assert.equal(messages.length, 0);
  assert.equal(service.pendingRemoteCommits.has(route.key), true);
  delete globalThis.window;
});

test("Space-Nachrichten binden Envelope an Actor und vollen Channel", async () => {
  const messages = [];
  const sent = [];
  const envelope = buildEnvelope({
    from: "alice@a.example",
    to: openChannel,
    body: "Hallo Channel",
    timestamp: "2026-01-01T00:00:00.000Z",
    kind: "group",
  });
  nativeMock(async (command, args) => {
    if (command === "mls_group_state") return groupState;
    if (command === "mls_process_application") {
      assert.equal(args.conversationJid, spaceJid);
      return { kind: "application", plaintext: Buffer.from(envelope).toString("base64"),
        epoch: 1, commit: null, sender_account: "alice@a.example", sender_device: "alice-device" };
    }
    throw new Error(`Unerwarteter Befehl ${command}`);
  });
  const service = serviceWith({ send: async (stanza) => sent.push(stanza) });
  service.account = "bob@b.example";
  service.ownJid = "bob@b.example/phone";
  service.onMessage((message) => messages.push(message));
  const route = {
    key: "group",
    conversationJid: spaceJid,
    channelJid: openChannel,
    logJid: spaceJid,
    directPeer: null,
    kind: "group",
    dsJid: spaceJid,
  };
  const stanza = xml("message", { id: "group-1", type: "groupchat", from: openChannel, to: "bob@b.example" },
    xml("entry", { xmlns: "urn:xmpp:groups:1", seq: "1", actor: "alice@a.example" }),
    xml("encrypted", { xmlns: "urn:xmpp:mls:0" }, "Y2lwaGVy"));
  const entry = { seq: 1, log: "space", actor: "alice@a.example", deleted: false, stanza };
  service.sequences.accept(spaceJid, entry);
  await service.processContent({}, stanza, route, 1, entry);
  assert.equal(messages.length, 1);
  assert.equal(messages[0].kind, "group");
  assert.equal(messages[0].actor, "alice@a.example");
  assert.equal(messages[0].channelJid, openChannel);
  assert.equal(messages[0].body, "Hallo Channel");
  assert.equal(sent.length, 1);
  assert.equal(sent[0].attrs.to, openChannel);
  assert.equal(sent[0].getChild("position", "urn:xmpp:groups:1").attrs.delivered, "1");
  delete globalThis.window;
});

test("Entry-Typ und Log müssen zum Channel passen", async () => {
  const service = serviceWith({ send: async () => undefined });
  installSpaces(service);
  const privateWithoutChannelLog = xml("message", { type: "groupchat", from: privateChannel, to: "alice@a.example" },
    xml("entry", { xmlns: "urn:xmpp:groups:1", seq: "1", actor: "alice@a.example" }));
  await assert.rejects(service.routeFor(privateWithoutChannelLog), /Entry-Log/);
  const openWithChannelLog = xml("message", { type: "groupchat", from: openChannel, to: "alice@a.example" },
    xml("entry", { xmlns: "urn:xmpp:groups:1", seq: "1", log: "channel", actor: "alice@a.example" }));
  await assert.rejects(service.routeFor(openWithChannelLog), /Entry-Log/);
  const wrongType = xml("message", { type: "normal", from: openChannel, to: "alice@a.example" },
    xml("entry", { xmlns: "urn:xmpp:groups:1", seq: "1", actor: "alice@a.example" }),
    xml("body", {}, "DARF NICHT ANGEZEIGT WERDEN"));
  await service.handleMessage({}, wrongType);
});

test("Ein in einen anderen Channel replayter Envelope wird nicht als Nachricht angezeigt", async () => {
  const messages = [];
  const errors = [];
  const otherChannel = `${spaceJid}/a7d2f5h8`;
  const envelope = buildEnvelope({
    from: "alice@a.example",
    to: otherChannel,
    body: "Replay",
    timestamp: "2026-01-01T00:00:00.000Z",
    kind: "group",
  });
  nativeMock(async (command) => {
    if (command === "mls_group_state") return groupState;
    if (command === "mls_process_application") {
      return { kind: "application", plaintext: Buffer.from(envelope).toString("base64"),
        epoch: 1, commit: null, sender_account: "alice@a.example", sender_device: "alice-device" };
    }
    throw new Error(`Unerwarteter Befehl ${command}`);
  });
  const service = serviceWith({ send: async () => undefined });
  service.account = "bob@b.example";
  service.onMessage((message) => messages.push(message));
  service.onError((error) => errors.push(error));
  const route = {
    key: "group",
    conversationJid: spaceJid,
    channelJid: openChannel,
    logJid: spaceJid,
    directPeer: null,
    kind: "group",
    dsJid: spaceJid,
  };
  const stanza = xml("message", { id: "group-2", type: "groupchat", from: openChannel, to: "bob@b.example" },
    xml("entry", { xmlns: "urn:xmpp:groups:1", seq: "1", actor: "alice@a.example" }),
    xml("encrypted", { xmlns: "urn:xmpp:mls:0" }, "Y2lwaGVy"));
  const entry = { seq: 1, log: "space", actor: "alice@a.example", deleted: false, stanza };
  await service.processContent({}, stanza, route, 1, entry);
  assert.equal(messages.length, 1);
  assert.equal(messages[0].decryptionError, true);
  assert.notEqual(messages[0].body, "Replay");
  assert.match(errors[0], /Actor, Channel/);
  delete globalThis.window;
});

test("Empfang ensures MLS-Gruppe vor der Entschlüsselung", async () => {
  const calls = [];
  const envelope = buildEnvelope({
    from: "alice@a.example",
    to: "bob@b.example",
    body: "Hallo Bob",
    timestamp: "2026-01-01T00:00:00.000Z",
    kind: "direct",
  });
  nativeMock(async (command, args) => {
    calls.push(command);
    if (command === "mls_group_state") return groupState;
    if (command === "mls_process_application") {
      return { kind: "application", plaintext: Buffer.from(envelope).toString("base64"),
        epoch: 1, commit: null, sender_account: "alice@a.example", sender_device: "alice-device" };
    }
    throw new Error(`Unerwarteter Befehl ${command}`);
  });
  const messages = [];
  const service = serviceWith({ send: async () => undefined });
  service.account = "bob@b.example";
  service.ownJid = "bob@b.example/phone";
  service.onMessage((message) => messages.push(message));
  const route = {
    key: "bob@b.example|alice@a.example",
    conversationJid: "alice@a.example",
    channelJid: null,
    logJid: null,
    directPeer: "alice@a.example",
    kind: "direct",
    dsJid: "ds.example.org",
  };
  const stanza = xml("message", { id: "direct-1", type: "chat", from: "alice@a.example/phone", to: "bob@b.example" },
    xml("encrypted", { xmlns: "urn:xmpp:mls:0" }, "Y2lwaGVy"));
  await service.processContent({}, stanza, route);
  assert.ok(calls.includes("mls_group_state"), "mls_group_state muss vor mls_process_application aufgerufen werden");
  assert.ok(calls.indexOf("mls_group_state") < calls.indexOf("mls_process_application"),
    "mls_group_state muss VOR mls_process_application aufgerufen werden");
  assert.equal(messages.length, 1);
  assert.equal(messages[0].body, "Hallo Bob");
  delete globalThis.window;
});
