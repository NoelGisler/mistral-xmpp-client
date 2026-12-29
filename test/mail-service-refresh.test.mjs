import assert from "node:assert/strict";
import { test } from "node:test";
import xml from "@xmpp/xml";
import { MailService } from "../.test-dist/mail-service.js";
import { native } from "../.test-dist/tauri.js";
import {
  buildMailAccountSet,
  MAIL_NAMESPACE,
  parseReceipt,
} from "../.test-dist/protocols/mail-topics.js";
import { openMailReceipt } from "../.test-dist/protocols/mail-crypto.js";

const account = "bob@b.example";
const topic = "q7m2x9k4t8v3w6z1c5b0@mail.a.example";
const groupId = "H646CWzJymG+MDpqXpHPpA==";
const entryId = "JCI0F8HwWs8/odtGY0iJ+lTeDYFEFDl8JtJHzwKKfyA=";
const otherEntryId = "B4t2UE9zBXUeXE1QGYydfbIeG3dNIi1SywZPqg064nA=";
const topicKey = Uint8Array.from(Buffer.from("iEYo0GrxaCwFAL6AL1Zm5AykUJRc9IjIpDl08+ytJBk=", "base64"));

function serviceWith(iq) {
  const errors = [];
  const service = new MailService({
    account: () => account,
    ownJid: () => `${account}/phone`,
    iq,
    emitMessage: () => undefined,
    emitError: (message) => errors.push(message),
    mlsGroupState: async () => null,
    mlsCreateFromParameters: async () => { throw new Error("unused"); },
    mlsStoreProposal: async () => undefined,
    mlsCommitPending: async () => { throw new Error("unused"); },
    mlsExportTopicKey: async () => { throw new Error("unused"); },
    mlsExportPendingTopicKey: async () => { throw new Error("unused"); },
    mlsConfirmCommit: async () => undefined,
    mlsAbortPendingCommit: async () => undefined,
    mlsHasPendingProposals: async () => false,
    mlsMailCreateGroupInfo: async () => { throw new Error("unused"); },
    createMailCertificate: async () => { throw new Error("unused"); },
    deviceId: async () => "02".repeat(16),
  });
  service.state = {};
  service.enabled = true;
  return { service, errors };
}

test("Mail setup reads the account-enabled state", async () => {
  const { service } = serviceWith(async (type, child) => {
    assert.equal(type, "get");
    assert.equal(child.getName(), "account");
    return xml("iq", { type: "result" }, buildMailAccountSet({ enabled: false }));
  });
  assert.deepEqual(await service.prepareSetup(), { enabled: false, lost: false });
});

test("Marking mail read sends only an encrypted position with the next version", async () => {
  const requests = [];
  const { service } = serviceWith(async (type, child, to) => {
    requests.push({ type, child, to });
    return xml("iq", { type: "result" });
  });
  service.topicKeys.set(`${topic}||${groupId}|1`, topicKey);
  service.processed.set(entryId, { entry: { record: {} }, gap: false });
  await service.markRead(topic, entryId);
  assert.equal(requests.length, 1);
  const request = requests[0];
  assert.equal(request.type, "set");
  assert.equal(request.to, topic);
  assert.equal(request.child.getName(), "position");
  assert.equal(request.child.attrs.version, "1");
  assert.equal(request.child.attrs["group-id"], groupId);
  assert.equal(request.child.attrs.epoch, "1");
  assert.equal(request.child.attrs.delivered, undefined);
  const opened = await openMailReceipt({
    sealed: request.child.getText().trim(),
    topicKey,
    topic,
    member: account,
    version: 1,
  });
  assert.deepEqual(parseReceipt(opened), { read: entryId, unreadable: [] });
});

test("Mailbox entries are confirmed with max zero after storage", async () => {
  const requests = [];
  let saved = false;
  const originalSave = native.mailCursorSave;
  native.mailCursorSave = async (accountName, cursor) => {
    assert.equal(accountName, account);
    assert.equal(cursor, "882");
    assert.equal(requests.length, 2);
    saved = true;
  };
  try {
    const { service, errors } = serviceWith(async (type, child) => {
      requests.push(child);
      if (child.attrs.max === "0") return xml("iq", { type: "result" });
      return xml("iq", { type: "result" }, xml("mailbox", {
        xmlns: MAIL_NAMESPACE,
        cursor: "882",
        complete: "true",
      }, xml("access-lost", { account: "alice@a.example" })));
    });
    await service.fetchMailbox();
    assert.equal(saved, true);
    assert.equal(requests.length, 2);
    assert.equal(requests[0].attrs.max, "50");
    assert.equal(requests[0].attrs.device, "02".repeat(16));
    assert.equal(requests[1].attrs.after, "882");
    assert.equal(requests[1].attrs.max, "0");
    assert.equal(requests[1].attrs.device, "02".repeat(16));
    assert.equal(errors.length, 1);
    assert.match(errors[0], /alice@a\.example/);
  } finally {
    native.mailCursorSave = originalSave;
  }
});

test("A locally obtained letter is acknowledged for the own account", async () => {
  const requests = [];
  const { service } = serviceWith(async (type, child, to) => {
    requests.push({ type, child, to });
    return xml("iq", { type: "result" });
  });
  service.processed.set(otherEntryId, { entry: { record: {} }, letter: {}, gap: false });
  const stanza = xml("message", { from: topic }, xml("positions", { xmlns: MAIL_NAMESPACE },
    xml("position", {
      jid: account,
      version: "2",
      undelivered: otherEntryId,
    }),
  ));
  assert.equal(await service.handleStanza(stanza), true);
  assert.equal(requests.length, 1);
  assert.equal(requests[0].child.getName(), "obtained");
  assert.equal(requests[0].child.attrs.entry, otherEntryId);
  assert.equal(requests[0].to, topic);
});
