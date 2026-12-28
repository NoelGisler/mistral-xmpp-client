import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import * as openpgp from "openpgp";
import {
  decryptMailBackup,
  encryptMailBackup,
  generateMailIdentity,
  importMailCertificate,
  importMailIdentity,
  mailCertificate,
  openMailLetter,
  resealSessionKey,
  sealMailLetter,
  signMailXml,
  verifyDetachedMailSignature,
  verifyMailSignature,
} from "../.test-dist/protocols/openpgp.js";
import { decodeBase64, encodeBase64, sha256 } from "../.test-dist/protocols/binary.js";
import { parseXmlElement } from "../.test-dist/protocols/envelope.js";

const vector = JSON.parse(fs.readFileSync(new URL("./fixtures/mail-topics-vector.json", import.meta.url), "utf8"));
const date = new Date("2026-01-01T00:00:00.000Z");
const alice = await generateMailIdentity("alice@a.example", date);
const bob = await generateMailIdentity("bob@b.example", date);

test("OpenPGP-Letters verwenden v6 Keys, SEIPD v2/OCB, Padding und getrennte Key Packets", async () => {
  const contentXml = `<content xmlns="urn:xmpp:mail-topics:0" from="alice@a.example" sent="${date.toISOString()}"><text>Hello</text></content>`;
  const signedContent = await signMailXml(contentXml, alice, date);
  assert.equal(await verifyMailSignature(signedContent, alice.publicKey, "content"), contentXml);
  const letterXml = `<letter xmlns="urn:xmpp:mail-topics:0" topic="q7m2x9k4t8v3w6z1c5b0@mail.a.example" sent="${date.toISOString()}"><subject>Cabin</subject><start/><to jid="alice@a.example"/><to jid="bob@b.example"/><content>${signedContent}</content></letter>`;
  const sealed = await sealMailLetter({
    letterXml,
    identity: alice,
    recipients: new Map([
      ["alice@a.example", alice.publicKey],
      ["bob@b.example", bob.publicKey],
    ]),
    date,
  });
  assert.equal(sealed.paddedPlaintextSize % 2048, 0);
  assert.equal(sealed.keyPackets.size, 2);
  assert.equal(decodeBase64(sealed.sessionKey).length, 32);
  assert.equal(decodeBase64(sealed.keyHash).length, 32);
  const bobIdentity = await importMailIdentity(bob.privateKeyArmored, "bob@b.example");
  const opened = await openMailLetter({
    keyPackets: [sealed.keyPackets.get("bob@b.example")],
    data: sealed.data,
    keyHash: sealed.keyHash,
    size: sealed.size,
    sha256: sealed.sha256,
    identity: bobIdentity,
    authorCertificate: alice.publicKey,
  });
  assert.equal(opened.xml, letterXml);
  assert.equal(opened.sessionKey.length, 32);
  await assert.rejects(openMailLetter({
    keyPackets: [sealed.keyPackets.get("bob@b.example")],
    data: sealed.data,
    keyHash: sealed.keyHash,
    size: sealed.size + 1,
    sha256: sealed.sha256,
    identity: bobIdentity,
    authorCertificate: alice.publicKey,
  }), /Größe|SHA-256/);
});

test("Binäre Mail-Backups lassen sich mit dem Recovery-Code öffnen", async () => {
  const code = "M4XW6ZDJNZTSA3LBNFWCA5DPOBUWG4ZA";
  const backup = await encryptMailBackup(alice, code);
  const restored = await decryptMailBackup(backup, code, "alice@a.example");
  assert.equal(restored.fingerprint, alice.fingerprint);
  assert.equal(restored.privateKeyArmored, alice.privateKeyArmored);
});

test("Komprimierte innere Packets werden nach dem Entschlüsseln abgelehnt", async () => {
  const config = compressionConfig();
  const code = "M4XW6ZDJNZTSA3LBNFWCA5DPOBUWG4ZA";
  const sessionKey = await openpgp.generateSessionKey({ encryptionKeys: bob.publicKey, config });
  const letterXml = `<letter xmlns="urn:xmpp:mail-topics:0" topic="q7m2x9k4t8v3w6z1c5b0@mail.a.example" sent="${date.toISOString()}"><subject>Cabin</subject><to jid="alice@a.example"/><to jid="bob@b.example"/></letter>`;
  const data = await openpgp.encrypt({
    message: await openpgp.createMessage({ binary: new TextEncoder().encode(letterXml), format: "binary" }),
    signingKeys: alice.privateKey,
    sessionKey,
    format: "binary",
    config,
  });
  const key = await openpgp.encryptSessionKey({
    ...sessionKey,
    encryptionKeys: bob.publicKey,
    format: "binary",
    config,
  });
  const combined = Buffer.concat([key, data]);
  const unpacked = await (await openpgp.readMessage({ binaryMessage: combined, config })).decrypt(
    [bob.privateKey], undefined, undefined, undefined, config,
  );
  assert.equal(unpacked.packets[0].constructor.tag, openpgp.enums.packet.compressedData);
  await assert.rejects(openMailLetter({
    keyPackets: [encodeBase64(key)],
    data: encodeBase64(data),
    keyHash: encodeBase64(await sha256(sessionKey.data)),
    size: data.length,
    sha256: encodeBase64(await sha256(data)),
    identity: bob,
    authorCertificate: alice.publicKey,
  }), /Packet-Folge|Kompression/);

  const backup = await openpgp.encrypt({
    message: await openpgp.createMessage({ binary: Uint8Array.from(alice.privateKey.write()), format: "binary" }),
    passwords: [code],
    format: "binary",
    config,
  });
  const unpackedBackup = await (await openpgp.readMessage({ binaryMessage: backup, config })).decrypt(
    undefined, [code], undefined, undefined, config,
  );
  assert.equal(unpackedBackup.packets[0].constructor.tag, openpgp.enums.packet.compressedData);
  await assert.rejects(
    decryptMailBackup(encodeBase64(backup), code, "alice@a.example"),
    /Literal-Data-Packet|Kompression/,
  );
});

test("Der veröffentlichte Mail-Topics-Vektor verifiziert Backup, Record, Entry-ID, Letter und Content", async () => {
  const bobIdentity = await decryptMailBackup(vector.backup, vector.recoveryCode, "bob@b.example");
  assert.equal(mailCertificate(bobIdentity.publicKey), vector.bobCertificate);
  const aliceCertificate = await importMailCertificate(vector.aliceCertificate, "alice@a.example");
  const serviceCertificate = await importMailCertificate(vector.serviceCertificate, "mail.a.example");
  const recordBytes = decodeBase64(vector.record);
  assert.equal(encodeBase64(await sha256(recordBytes)), vector.expectedEntryId);
  await verifyDetachedMailSignature({
    recordBytes,
    signature: vector.recordSignature,
    certificate: serviceCertificate,
  });
  const record = parseXmlElement(new TextDecoder().decode(recordBytes));
  const data = record.getChild("data", "urn:xmpp:mail-topics:0");
  const opened = await openMailLetter({
    keyPackets: [vector.key],
    data: vector.data,
    keyHash: data.attrs["key-hash"],
    size: Number(data.attrs.size),
    sha256: data.attrs.sha256,
    identity: bobIdentity,
    authorCertificate: aliceCertificate,
  });
  const letter = parseXmlElement(opened.xml);
  assert.equal(letter.getName(), "letter");
  assert.equal(letter.attrs.topic, "q7m2x9k4t8v3w6z1c5b0@mail.a.example");
  assert.equal(letter.getChildText("subject", "urn:xmpp:mail-topics:0"), "Cabin in July");
  const contentXml = await verifyMailSignature(
    letter.getChildText("content", "urn:xmpp:mail-topics:0"),
    aliceCertificate,
    "content",
  );
  const content = parseXmlElement(contentXml);
  assert.match(content.getChildText("text", "urn:xmpp:mail-topics:0"), /^Who is in for a week at the cabin\?/);
});

test("Reseal erstellt ein neues Key Packet für einen bestehenden Session Key", async () => {
  const carol = await generateMailIdentity("carol@c.example", date);
  const contentXml = `<content xmlns="urn:xmpp:mail-topics:0" from="alice@a.example" sent="${date.toISOString()}"><text>Hello</text></content>`;
  const signedContent = await signMailXml(contentXml, alice, date);
  const letterXml = `<letter xmlns="urn:xmpp:mail-topics:0" topic="q7m2x9k4t8v3w6z1c5b0@mail.a.example" sent="${date.toISOString()}"><subject>Cabin</subject><to jid="alice@a.example"/><to jid="bob@b.example"/><content>${signedContent}</content></letter>`;
  const sealed = await sealMailLetter({
    letterXml,
    identity: alice,
    recipients: new Map([
      ["alice@a.example", alice.publicKey],
      ["bob@b.example", bob.publicKey],
    ]),
    date,
  });

  const resealed = await resealSessionKey({
    sessionKey: sealed.sessionKey,
    certificate: carol.publicKey,
    date,
  });

  const carolIdentity = await importMailIdentity(carol.privateKeyArmored, "carol@c.example");
  const opened = await openMailLetter({
    keyPackets: [resealed],
    data: sealed.data,
    keyHash: sealed.keyHash,
    size: sealed.size,
    sha256: sealed.sha256,
    identity: carolIdentity,
    authorCertificate: alice.publicKey,
  });
  assert.equal(opened.xml, letterXml);
  assert.equal(encodeBase64(opened.sessionKey), sealed.sessionKey);

  await assert.rejects(resealSessionKey({
    sessionKey: "a3Vpeg==",
    certificate: carol.publicKey,
  }), /32 Bytes/);
});

function compressionConfig() {
  return {
    ...openpgp.config,
    v6Keys: true,
    preferredSymmetricAlgorithm: openpgp.enums.symmetric.aes256,
    preferredAEADAlgorithm: openpgp.enums.aead.ocb,
    preferredHashAlgorithm: openpgp.enums.hash.sha256,
    preferredCompressionAlgorithm: openpgp.enums.compression.zip,
    aeadProtect: true,
  };
}
