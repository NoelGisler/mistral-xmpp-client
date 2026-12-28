import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import xml from "@xmpp/xml";
import * as openpgp from "openpgp";
import { MailService } from "../.test-dist/mail-service.js";
import { MAIL_NAMESPACE, parseContent, parseLetter } from "../.test-dist/protocols/mail-topics.js";
import {
  decryptMailBackup,
  generateMailIdentity,
  openMailLetter,
  verifyMailSignature,
} from "../.test-dist/protocols/openpgp.js";
import { encodeBase64, sha256 } from "../.test-dist/protocols/binary.js";
import { RECOVERY_NAMESPACE } from "../.test-dist/protocols/recovery.js";

const vector = JSON.parse(fs.readFileSync(new URL("./fixtures/mail-topics-vector.json", import.meta.url), "utf8"));
const topic = "q7m2x9k4t8v3w6z1c5b0@mail.a.example";

function nativeStorage() {
  const values = new Map();
  globalThis.window = {
    __TAURI_INTERNALS__: {
      invoke: async (command, args) => {
        if (command === "mail_key_save") values.set("key", args.privateKey);
        else if (command === "mail_key_load") return values.get("key") ?? null;
        else if (command === "recovery_code_save") values.set("code", args.recoveryCode);
        else if (command === "recovery_code_load") return values.get("code") ?? null;
        else if (command === "mail_cursor_save") values.set("cursor", args.cursor);
        else if (command === "mail_cursor_load") return values.get("cursor") ?? null;
        else throw new Error(`Unerwarteter nativer Befehl ${command}`);
        return null;
      },
    },
  };
  return values;
}

function cacheCertificate(service, jid, key) {
  service.certificates.set(jid, { key, fingerprint: key.getFingerprint(), updated: Date.now() });
}

test("Neue Recovery-Codes werden bestätigt, registriert und vor dem Backup gemerkt", async () => {
  const storage = nativeStorage();
  const events = [];
  const service = new MailService({
    account: () => "alice@a.example",
    ownJid: () => "alice@a.example/phone",
    emitMessage: () => undefined,
    emitError: () => undefined,
    iq: async (type, child) => {
      if (child.getNS() === RECOVERY_NAMESPACE && child.getName() === "code") {
        if (type === "get") return xml("iq", { type: "result" }, xml("code", { xmlns: RECOVERY_NAMESPACE }));
        if (child.getChildren("backup", RECOVERY_NAMESPACE).length > 0) {
          events.push("mark");
        } else {
          events.push("register");
          assert.equal(child.attrs.id, challenge.currentId);
        }
        return xml("iq", { type: "result" });
      }
      if (child.getNS() === MAIL_NAMESPACE && child.getName() === "keys" && type === "set") {
        events.push("backup");
        assert.ok(child.getChildText("certificate", MAIL_NAMESPACE));
        assert.ok(child.getChildText("key-backup", MAIL_NAMESPACE));
        return xml("iq", { type: "result" });
      }
      if (child.getNS() === MAIL_NAMESPACE && child.getName() === "mailbox") {
        return xml("iq", { type: "result" }, xml("mailbox", {
          xmlns: MAIL_NAMESPACE,
          cursor: "0",
          complete: "true",
        }));
      }
      throw new Error(`Unerwartete IQ ${child.getName()}`);
    },
  });
  service.mailService = "mail.a.example";
  const challenge = await service.prepareSetup();
  assert.equal(challenge.generated, true);
  assert.match(challenge.code, /^[A-Z2-7]{32}$/);
  await service.completeSetup(challenge);
  assert.deepEqual(events, ["register", "backup", "mark"]);
  assert.equal(service.ready, true);
  assert.ok(storage.get("key"));
  assert.equal(storage.get("code"), challenge.code);
  delete globalThis.window;
});

test("Mailbox öffnet den veröffentlichten Letter und quittiert mit Entry-Hash", async () => {
  const storage = nativeStorage();
  const bob = await decryptMailBackup(vector.backup, vector.recoveryCode, "bob@b.example");
  const alice = await openpgp.readKey({ binaryKey: Buffer.from(vector.aliceCertificate, "base64") });
  const serviceKey = await openpgp.readKey({ binaryKey: Buffer.from(vector.serviceCertificate, "base64") });
  const messages = [];
  const positions = [];
  const service = new MailService({
    account: () => "bob@b.example",
    ownJid: () => "bob@b.example/phone",
    emitMessage: (message) => messages.push(message),
    emitError: (error) => { throw new Error(error); },
    iq: async (type, child, to) => {
      if (child.getName() === "mailbox") {
        return xml("iq", { type: "result" }, xml("mailbox", {
          xmlns: MAIL_NAMESPACE,
          cursor: "882",
          complete: "true",
        }, xml("entry", { xmlns: MAIL_NAMESPACE, topic },
          xml("record", { signature: vector.recordSignature }, vector.record),
          xml("key", {}, vector.key),
          xml("data", {}, vector.data),
        )));
      }
      if (child.getName() === "position" && type === "set") {
        positions.push({ to, child });
        return xml("iq", { type: "result" });
      }
      throw new Error(`Unerwartete IQ ${child.getName()} an ${to}`);
    },
  });
  service.identity = bob;
  service.acceptedTopics.add(`${topic}|`);
  cacheCertificate(service, "alice@a.example", alice);
  cacheCertificate(service, "mail.a.example", serviceKey);
  await service.fetchMailbox();
  assert.equal(messages.length, 1);
  assert.equal(messages[0].kind, "mail");
  assert.equal(messages[0].topicJid, topic);
  assert.equal(messages[0].entryId, vector.expectedEntryId);
  assert.equal(messages[0].subject, "Cabin in July");
  assert.match(messages[0].body, /^Who is in for a week at the cabin\?/);
  assert.equal(messages[0].gap, false);
  assert.equal(positions.length, 1);
  assert.equal(positions[0].to, topic);
  assert.equal(positions[0].child.attrs.delivered, vector.expectedEntryId);
  assert.equal(positions[0].child.attrs.read, undefined);
  assert.equal(storage.get("cursor"), "882");
  delete globalThis.window;
});

test("Unbekannte Mail-Topics werden als Stranger markiert und nicht quittiert", async () => {
  nativeStorage();
  const bob = await decryptMailBackup(vector.backup, vector.recoveryCode, "bob@b.example");
  const alice = await openpgp.readKey({ binaryKey: Buffer.from(vector.aliceCertificate, "base64") });
  const serviceKey = await openpgp.readKey({ binaryKey: Buffer.from(vector.serviceCertificate, "base64") });
  const messages = [];
  const positions = [];
  const service = new MailService({
    account: () => "bob@b.example",
    ownJid: () => "bob@b.example/phone",
    emitMessage: (message) => messages.push(message),
    emitError: (error) => { throw new Error(error); },
    iq: async (type, child) => {
      if (child.getName() === "mailbox") {
        return xml("iq", { type: "result" }, xml("mailbox", {
          xmlns: MAIL_NAMESPACE,
          cursor: "882",
          complete: "true",
        }, xml("entry", { xmlns: MAIL_NAMESPACE, topic },
          xml("record", { signature: vector.recordSignature }, vector.record),
          xml("key", {}, vector.key),
          xml("data", {}, vector.data),
        )));
      }
      if (child.getName() === "position" && type === "set") positions.push(child);
      return xml("iq", { type: "result" });
    },
  });
  service.identity = bob;
  cacheCertificate(service, "alice@a.example", alice);
  cacheCertificate(service, "mail.a.example", serviceKey);
  await service.fetchMailbox();
  assert.equal(messages.length, 1);
  assert.equal(messages[0].stranger, true);
  assert.equal(positions.length, 0);
  delete globalThis.window;
});

test("Mail-Receipts nur für geöffnete, lückenlose und akzeptierte Letters", async () => {
  const positions = [];
  const service = new MailService({
    account: () => "bob@b.example",
    ownJid: () => "bob@b.example/phone",
    emitMessage: () => undefined,
    emitError: (error) => { throw new Error(error); },
    iq: async (type, child) => {
      positions.push(child);
      return xml("iq", { type: "result" });
    },
  });
  const entry = { record: { id: vector.expectedEntryId, topic } };
  await service.sendDelivered(entry, {}, false, false);
  await service.sendDelivered(entry, {}, true, false);
  await service.sendDelivered(entry, {}, false, true);
  await service.sendDelivered(entry, undefined, false, false);
  assert.equal(positions.length, 1);
  assert.equal(positions[0].attrs.delivered, vector.expectedEntryId);
  assert.equal(positions[0].attrs.read, undefined);

  service.identity = {};
  service.processed.set(vector.expectedEntryId, { gap: true });
  await service.markRead(topic, vector.expectedEntryId);
  assert.equal(positions.length, 1);
  service.processed.get(vector.expectedEntryId).gap = false;
  await service.markRead(topic, vector.expectedEntryId);
  assert.equal(positions.length, 2);
  assert.equal(positions[1].attrs.read, vector.expectedEntryId);
});

test("Zertifikat-Refresh erkennt Key-Changes statt nur den alten Fingerprint abzufragen", async () => {
  const oldIdentity = await generateMailIdentity("bob@b.example");
  const newIdentity = await generateMailIdentity("bob@b.example");
  let request;
  const service = new MailService({
    account: () => "alice@a.example",
    ownJid: () => "alice@a.example/phone",
    emitMessage: () => undefined,
    emitError: () => undefined,
    iq: async (type, child) => {
      request = child;
      return xml("iq", { type: "result" },
        xml("certificate", { xmlns: MAIL_NAMESPACE }, newIdentity.certificate));
    },
  });
  cacheCertificate(service, "bob@b.example", oldIdentity.publicKey);
  service.certificates.get("bob@b.example").updated = 0;
  await assert.rejects(service.certificate("bob@b.example", topic), /geändert/);
  assert.equal(request.attrs.fingerprint, undefined);
  assert.equal(request.attrs.topic, topic);
});

test("Ein neues Topic und seine Antwort bilden eine verifizierte Record-Chain", async () => {
  const alice = await generateMailIdentity("alice@a.example");
  const bob = await generateMailIdentity("bob@b.example");
  const serviceIdentity = await generateMailIdentity("mail.a.example");
  const posted = [];
  const service = new MailService({
    account: () => "alice@a.example",
    ownJid: () => "alice@a.example/phone",
    emitMessage: () => undefined,
    emitError: (error) => { throw new Error(error); },
    iq: async (type, child, to) => {
      if (child.getName() !== "post" || type !== "set") throw new Error(`Unerwartete IQ ${child.getName()}`);
      const number = posted.length + 1;
      const previous = posted.at(-1)?.entryId;
      const recipients = child.getChildren("to", MAIL_NAMESPACE).map((recipient) => recipient.attrs.jid);
      const data = child.getChild("data", MAIL_NAMESPACE);
      const change = child.getChildElements().find((element) => ["start", "reopen", "end"].includes(element.getName()));
      const record = xml("record", {
        xmlns: MAIL_NAMESPACE,
        version: "1",
        topic: to,
        part: "5f0c1d7e92a84b36",
        number: String(number),
        received: new Date().toISOString(),
        author: "alice@a.example",
        ...(previous ? { previous } : {}),
      },
        ...(change ? [change] : []),
        xml("data", {
          size: data.attrs.size,
          sha256: data.attrs.sha256,
          "key-hash": data.attrs["key-hash"],
        }),
        ...recipients.map((jid, index) => xml("member", { jid, ...(index === 0 ? { owner: "true" } : {}) })),
      );
      const recordText = record.toString();
      const recordBytes = new TextEncoder().encode(recordText);
      const entryId = encodeBase64(await sha256(recordBytes));
      const signature = await openpgp.sign({
        message: await openpgp.createMessage({ binary: recordBytes, format: "binary" }),
        signingKeys: serviceIdentity.privateKey,
        detached: true,
        format: "binary",
        config: openpgpConfig(),
      });
      posted.push({ to, post: child, record, recordBytes, entryId, recipients });
      return xml("iq", { type: "result" }, xml("posted", { xmlns: MAIL_NAMESPACE },
        xml("entry", { xmlns: MAIL_NAMESPACE },
          xml("record", { signature: encodeBase64(signature) }, encodeBase64(recordBytes)),
        ),
      ));
    },
  });
  service.identity = alice;
  service.mailService = "mail.a.example";
  cacheCertificate(service, "bob@b.example", bob.publicKey);
  cacheCertificate(service, "mail.a.example", serviceIdentity.publicKey);

  const first = await service.send({
    to: "",
    body: "Who is in?",
    kind: "mail",
    subject: "Cabin in July",
    recipients: ["bob@b.example"],
    mailService: "mail.a.example",
  });
  const second = await service.send({
    to: first.topicJid,
    body: "I am in.",
    kind: "mail",
  });
  assert.match(first.topicJid, /^[a-z0-9]{20}@mail\.a\.example$/);
  assert.equal(second.topicJid, first.topicJid);
  assert.equal(posted.length, 2);
  assert.equal(posted[0].post.getChild("start", MAIL_NAMESPACE).getName(), "start");
  assert.equal(posted[1].post.getChild("start", MAIL_NAMESPACE), undefined);
  assert.equal(posted[1].record.attrs.previous, first.entryId);
  assert.equal(posted[1].record.attrs.number, "2");
  assert.notEqual(second.entryId, first.entryId);

  for (const [index, request] of posted.entries()) {
    const data = request.post.getChild("data", MAIL_NAMESPACE);
    const keyPacket = request.post.getChildren("to", MAIL_NAMESPACE)
      .find((recipient) => recipient.attrs.jid === "bob@b.example").getText();
    const opened = await openMailLetter({
      keyPackets: [keyPacket],
      data: data.getText(),
      keyHash: data.attrs["key-hash"],
      size: Number(data.attrs.size),
      sha256: data.attrs.sha256,
      identity: bob,
      authorCertificate: alice.publicKey,
    });
    const letter = parseLetter(opened.xml);
    assert.equal(letter.topic, first.topicJid);
    assert.equal(letter.subject, "Cabin in July");
    const content = parseContent(await verifyMailSignature(letter.content, alice.publicKey, "content"));
    assert.equal(content.text, index === 0 ? "Who is in?" : "I am in.");
    if (index === 1) assert.equal(letter.seen, first.entryId);
  }
});

test("Reseal und Supply senden die neuen XEP-0.0.9-Anfragen", async () => {
  const alice = await generateMailIdentity("alice@a.example");
  const erin = await generateMailIdentity("erin@e.example");
  const requests = [];
  const service = new MailService({
    account: () => "alice@a.example",
    ownJid: () => "alice@a.example/phone",
    emitMessage: () => undefined,
    emitError: (error) => { throw new Error(error); },
    iq: async (type, child, to) => {
      requests.push({ type, child, to });
      return xml("iq", { type: "result" });
    },
  });
  service.identity = alice;
  cacheCertificate(service, "erin@e.example", erin.publicKey);

  const sessionKey = encodeBase64(new Uint8Array(32).fill(7));
  const recordBytes = new TextEncoder().encode("<record/>");
  service.processed.set(vector.expectedEntryId, {
    entry: {
      record: { id: vector.expectedEntryId, topic, bytes: recordBytes },
      data: vector.data,
    },
    gap: false,
    sessionKey,
  });

  await service.resealKeys(topic, "erin@e.example", [vector.expectedEntryId]);
  assert.equal(requests.length, 1);
  assert.equal(requests[0].child.getName(), "reseal");
  assert.equal(requests[0].child.attrs.jid, "erin@e.example");
  assert.equal(requests[0].to, topic);
  const key = requests[0].child.getChild("key", MAIL_NAMESPACE);
  assert.equal(key.attrs.entry, vector.expectedEntryId);
  assert.ok(key.getText().length > 0);

  await service.supplyEntries(topic, [vector.expectedEntryId]);
  assert.equal(requests.length, 2);
  assert.equal(requests[1].child.getName(), "supply");
  assert.equal(requests[1].to, topic);
  const entry = requests[1].child.getChild("entry", MAIL_NAMESPACE);
  assert.ok(entry.getChild("record", MAIL_NAMESPACE));
  assert.ok(entry.getChild("data", MAIL_NAMESPACE));

  await assert.rejects(service.resealKeys(topic, "erin@e.example", ["unbekannt"]), /Keine lokalen/);
  await assert.rejects(service.supplyEntries(topic, ["unbekannt"]), /Keine lokalen/);
});

function openpgpConfig() {
  return {
    v6Keys: true,
    preferredSymmetricAlgorithm: openpgp.enums.symmetric.aes256,
    preferredAEADAlgorithm: openpgp.enums.aead.ocb,
    preferredHashAlgorithm: openpgp.enums.hash.sha256,
    preferredCompressionAlgorithm: openpgp.enums.compression.uncompressed,
    aeadProtect: true,
  };
}
