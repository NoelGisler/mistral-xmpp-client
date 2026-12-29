import assert from "node:assert/strict";
import { test } from "node:test";
import xml from "@xmpp/xml";
import {
  buildContent,
  buildDeviceTopicKeys,
  buildDeviceTopicKeysRequest,
  buildEncryptedPosition,
  buildKnownSigningKeyItem,
  buildLetter,
  buildMailAccountGet,
  buildMailAccountSet,
  buildMailboxRequest,
  buildObtained,
  buildReadPositionItem,
  buildReceipt,
  buildTopicSettingsItem,
  MAIL_NAMESPACE,
  parseDeviceTopicKeys,
  parseLetter,
  parseMailAccount,
  parseMailbox,
  parseMailPositions,
  parseReceipt,
} from "../.test-dist/protocols/mail-topics.js";
import {
  deriveMailReceiptKey,
  mailReceiptAssociatedData,
  openMailReceipt,
  sealMailReceipt,
} from "../.test-dist/protocols/mail-crypto.js";
import { parseXmlElement } from "../.test-dist/protocols/envelope.js";

const decode = (value) => Uint8Array.from(Buffer.from(value, "base64"));
const encode = (value) => Buffer.from(value).toString("base64");
const topic = "q7m2x9k4t8v3w6z1c5b0@mail.a.example";
const groupId = "H646CWzJymG+MDpqXpHPpA==";
const entryId = "JCI0F8HwWs8/odtGY0iJ+lTeDYFEFDl8JtJHzwKKfyA=";
const otherEntryId = "B4t2UE9zBXUeXE1QGYydfbIeG3dNIi1SywZPqg064nA=";
const topicKey = decode("iEYo0GrxaCwFAL6AL1Zm5AykUJRc9IjIpDl08+ytJBk=");
const sealedVector = "VWjO/xJcqvfJcC09eP8W9+3jhza6s9I7bf59XxC212oHL2R9sRQXS/9m6YMFcfxZAl7qDWOhORPjB1wBYDOu/PMSPCU1wcTblLgEYUfZUY9r46lTk/iOR4sV2Dwtdvze5lSmgYIl7kq9SJkTEjaaZpTdCrG9WIt+zjFNhQewyzzoM+TUsdvNEYAt5tikxhVKSEdvrFJzozvWWs3RyYiwzcBLbpmJT71cMwQdoUOroBhBHxxqSh0DDuu3ICb6ANGLDhZLub9REyQZmBkil5HJ4UXA5VCu9qaoUVQZ4CwO6kjS3u1uHTJuKIPngR1+l4moRUaxJny3grK0UCH6xca1ehhjv85GSvdchQoEShTJaDYgJXjzBN59hZVZB7KO6cGT/HjHo+VJh/QyDE3+t9M1btXi8mpHxQdlLOBNTEjWvakyu80AYx96BWuLibU0Rxzw0YeUycZV9zV+DgCqHoFQ5SlBfbd7O7pZtdjauTqiOt13B60SPLYaPrkXoXm+K7qRhGoxhg/NgvqGwG35La7Hs8gdoxV/XBtmzJfth28VOlh9ZACT9wMF2P6HJQYEcAMI+nmhSFGqhKDUgdOkkWsi4mE8cVBvo0YU92CnmoiUtqfd0bmg7BB/czystJV4w40y4n20qbV81pmoapAhG7gU2WnkYAhpgJpsF4f3qpzf1tZ45cM9p1lIfuELoY5bw1X2PUREQk/8XZaWQ2rl";

test("Mail account setup uses enabled and lost instead of a recovery code", () => {
  assert.equal(buildMailAccountGet().toString(), `<account xmlns="${MAIL_NAMESPACE}"/>`);
  const disabled = parseMailAccount(xml("iq", {}, buildMailAccountSet({ enabled: false })));
  assert.deepEqual(disabled, { enabled: false, lost: false });
  const lost = parseMailAccount(xml("iq", {}, buildMailAccountSet({ enabled: true, lost: true })));
  assert.deepEqual(lost, { enabled: true, lost: true });
});

test("Device topic-key requests and responses carry raw 32-byte keys", () => {
  const key = { topic, groupId, epoch: 1 };
  const request = parseDeviceTopicKeys(xml("iq", {}, buildDeviceTopicKeysRequest([key])));
  assert.equal(request.request, true);
  assert.equal(request.keys[0].key, undefined);
  const response = parseDeviceTopicKeys(xml("iq", {}, buildDeviceTopicKeys([{ ...key, key: encode(topicKey) }])));
  assert.equal(response.request, false);
  assert.deepEqual(decode(response.keys[0].key), topicKey);
  assert.throws(() => buildDeviceTopicKeys([{ ...key, key: encode(new Uint8Array(31)) }]), /32 Bytes/);
  assert.throws(() => buildDeviceTopicKeysRequest(Array.from({ length: 501 }, () => key)), /500/);
});

test("Mailbox requests identify the device and confirm with hold and release", () => {
  const deviceId = "02".repeat(16);
  const request = buildMailboxRequest("881", 0, {
    deviceId,
    hold: [topic],
    release: ["other@mail.a.example"],
  });
  assert.equal(request.attrs.after, "881");
  assert.equal(request.attrs.max, "0");
  assert.equal(request.attrs.device, deviceId);
  assert.equal(request.getChild("hold").attrs.topic, topic);
  assert.equal(request.getChild("release").attrs.topic, "other@mail.a.example");
  assert.throws(() => buildMailboxRequest(undefined, 0, { deviceId }), /Cursor/);
  const response = parseMailbox(parseXmlElement(`<iq><mailbox xmlns="${MAIL_NAMESPACE}" cursor="882" complete="true"><access-lost account="bob@b.example"/></mailbox></iq>`));
  assert.equal(response.cursor, "882");
  assert.equal(response.complete, true);
  assert.equal(response.accessLost[0].attrs.account, "bob@b.example");
});

test("Attachments and successor origins expose the new optional attributes", () => {
  const content = buildContent({
    from: "alice@a.example",
    sent: "2026-12-27T20:14:07Z",
    text: "Letter",
    attachments: [{
      name: "file.bin",
      type: "application/octet-stream",
      size: 3,
      length: 1024,
      sha256: encode(new Uint8Array(32)),
      key: encode(new Uint8Array(32)),
    }],
  });
  assert.equal(content.getChild("attachment", MAIL_NAMESPACE).attrs.length, "1024");
  const letter = buildLetter({
    topic,
    sent: "2026-12-27T20:14:07Z",
    subject: "Cabin in July",
    recipients: ["alice@a.example", "bob@b.example"],
    content: "signed-content",
    origin: { entry: entryId, successor: true },
  });
  assert.equal(letter.getChild("origin", MAIL_NAMESPACE).attrs.successor, "true");
  assert.equal(parseLetter(letter.toString()).origin.successor, true);
});

test("Mail receipt key and associated data match the published vectors", async () => {
  const receiptKey = await deriveMailReceiptKey(topicKey);
  assert.equal(Buffer.from(receiptKey).toString("hex"), "3586021d8c956811def9f956ea5051a53309a738d9f6e62dcce3700334becdc8");
  assert.equal(mailReceiptAssociatedData({
    topic,
    member: "bob@b.example",
    version: 3,
  }), "q7m2x9k4t8v3w6z1c5b0@mail.a.example||bob@b.example|3");
});

test("The published sealed mail receipt decrypts and new receipts roundtrip", async () => {
  const opened = await openMailReceipt({
    sealed: sealedVector,
    topicKey,
    topic,
    member: "bob@b.example",
    version: 3,
  });
  assert.deepEqual(parseReceipt(opened), { read: entryId, unreadable: [] });
  const receipt = buildReceipt({ read: entryId, unreadable: [otherEntryId] }).toString();
  const sealed = await sealMailReceipt({
    receipt,
    topicKey,
    topic,
    member: "bob@b.example",
    version: 4,
  });
  const roundtrip = await openMailReceipt({
    sealed,
    topicKey,
    topic,
    member: "bob@b.example",
    version: 4,
  });
  assert.deepEqual(parseReceipt(roundtrip), { read: entryId, unreadable: [otherEntryId] });
  await assert.rejects(openMailReceipt({
    sealed,
    topicKey,
    topic,
    member: "alice@a.example",
    version: 4,
  }));
});

test("Encrypted positions, obtained and device-sync items use the 0.0.29 wire format", () => {
  const position = buildEncryptedPosition({ version: 3, groupId, epoch: 1, sealed: sealedVector });
  const stanza = xml("message", { from: topic }, xml("positions", { xmlns: MAIL_NAMESPACE },
    xml("position", {
      xmlns: MAIL_NAMESPACE,
      jid: "bob@b.example",
      version: "3",
      delivered: entryId,
      undelivered: otherEntryId,
      "group-id": groupId,
      epoch: "1",
    }, sealedVector),
  ));
  const positions = parseMailPositions(stanza);
  assert.equal(positions.length, 1);
  assert.equal(positions[0].jid, "bob@b.example");
  assert.equal(positions[0].delivered, entryId);
  assert.deepEqual(positions[0].undelivered, [otherEntryId]);
  assert.equal(positions[0].sealed, sealedVector);
  assert.equal(position.attrs.version, "3");
  assert.equal(position.attrs["group-id"], groupId);
  assert.equal(buildObtained(otherEntryId).attrs.entry, otherEntryId);
  assert.equal(buildTopicSettingsItem({ muted: true, accepted: false }).attrs.muted, "true");
  assert.equal(buildReadPositionItem(entryId).attrs.entry, entryId);
  const known = buildKnownSigningKeyItem({
    service: "mail.a.example",
    since: "2026-12-27T20:12:00Z",
    id: "key-id",
    key: encode(new Uint8Array(32)),
  });
  assert.equal(known.attrs.service, "mail.a.example");
});
