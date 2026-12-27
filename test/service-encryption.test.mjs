import test from "node:test";
import assert from "node:assert/strict";
import xml from "@xmpp/xml";
import { XmppService } from "../.test-dist/xmpp-service.js";
import { parseEnvelope } from "../.test-dist/protocols/envelope.js";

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

test("Versand verschlüsselt den Envelope und schreibt keinen Outer Body", async () => {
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
  const xmpp = { send: async (stanza) => sent.push(stanza) };
  const service = serviceWith(xmpp);
  const result = await service.sendMessage({
    to: "bob@b.example",
    body: "Hallo <Bob>",
    kind: "mail",
    subject: "  Projekt   Update ",
  });
  assert.equal(result.kind, "mail");
  assert.equal(sent.length, 1);
  assert.equal(sent[0].attrs.type, "normal");
  assert.equal(sent[0].getChild("body"), undefined);
  assert.equal(sent[0].getChild("subject"), undefined);
  assert.equal(sent[0].getChild("thread"), undefined);
  assert.equal(sent[0].getChild("encrypted", "urn:xmpp:mls:0").getText(), "Y2lwaGVydGV4dA==");
  const envelope = parseEnvelope(encryptedArgs.envelopeXml, "direct");
  assert.equal(envelope.body, "Hallo <Bob>");
  assert.equal(envelope.subject, "Projekt Update");
  assert.equal(envelope.kind, "mail");
  assert.equal(encryptedArgs.stanzaId, sent[0].attrs.id);
  assert.deepEqual(calls, ["mls_group_state", "mls_has_pending_proposals", "mls_encrypt_application"]);
  delete globalThis.window;
});

test("Pending Proposals werden vor dem Verschlüsseln committed", async () => {
  const order = [];
  let confirmEpoch;
  let commitRequest;
  nativeMock(async (command, args) => {
    order.push(command);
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
    "iq-commit",
    "mls_confirm_commit",
    "mls_encrypt_application",
    "send",
  ]);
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
  const route = { key: "bob@b.example|alice@a.example", conversationJid: "alice@a.example",
    directPeer: "alice@a.example", kind: "direct", dsJid: "alice@a.example" };
  const stanza = xml("message", { type: "normal", id: "ds-1", from: "alice@a.example", to: "bob@b.example" },
    xml("commit", { xmlns: "urn:xmpp:mls:0", epoch: "1" },
      xml("handshake", {}, "Y29tbWl0")));
  await service.processContent({}, stanza, route);
  assert.equal(messages.length, 0);
  assert.equal(service.pendingRemoteCommits.has(route.key), true);
  delete globalThis.window;
});

test("Entschlüsseltes Direct-Mail und Groupchat mit Subject werden richtig eingeordnet", async () => {
  const messages = [];
  const sent = [];
  const directEnvelope = buildEnvelopeForTest("alice@a.example", "bob@b.example", "Mail Body", "Projekt", "mail");
  const groupEnvelope = buildEnvelopeForTest("alice@a.example", "room@groups.example", "Group Body", "Projekt", "group");
  nativeMock(async (command, args) => {
    if (command === "mls_process_application") {
      const group = args.conversationJid === "room@groups.example";
      return { kind: "application", plaintext: Buffer.from(group ? groupEnvelope : directEnvelope).toString("base64"),
        epoch: 1, commit: null, sender_account: "alice@a.example", sender_device: "alice-device" };
    }
    throw new Error(`Unerwarteter Befehl ${command}`);
  });
  const service = serviceWith({ send: async (stanza) => sent.push(stanza) });
  service.account = "bob@b.example";
  service.ownJid = "bob@b.example/phone";
  service.onMessage((message) => messages.push(message));
  const directRoute = { key: "direct", conversationJid: "alice@a.example", directPeer: "alice@a.example",
    kind: "direct", dsJid: "alice@a.example" };
  await service.processContent({}, xml("message", { id: "mail-1", type: "normal",
    from: "alice@a.example/phone", to: "bob@b.example/phone" },
    xml("encrypted", { xmlns: "urn:xmpp:mls:0" }, "Y2lwaGVy")), directRoute);
  const groupRoute = { key: "group", conversationJid: "room@groups.example", directPeer: null,
    kind: "group", dsJid: "room@groups.example" };
  await service.processContent({}, xml("message", { id: "group-1", type: "groupchat",
    from: "room@groups.example", to: "bob@b.example" },
    xml("encrypted", { xmlns: "urn:xmpp:mls:0" }, "Y2lwaGVy")), groupRoute, 7);
  assert.equal(messages[0].kind, "mail");
  assert.equal(messages[0].subject, "Projekt");
  assert.equal(messages[1].kind, "group");
  assert.equal(messages[1].subject, "Projekt");
  assert.equal(sent.length, 1);
  assert.equal(sent[0].getChild("position", "urn:xmpp:groups:0").attrs.delivered, "7");
  delete globalThis.window;
});

function buildEnvelopeForTest(from, to, body, subject, kind) {
  return `<envelope xmlns="urn:xmpp:sce:1"><content><body xmlns="jabber:client">${body}</body><subject xmlns="jabber:client">${subject}</subject></content><from jid="${from}"/><to jid="${to}"/><time stamp="2026-01-01T00:00:00.000Z"/></envelope>`;
}
