import assert from "node:assert/strict";
import { test } from "node:test";
import xml from "@xmpp/xml";
import {
  buildEncryptedMessage,
  buildEnvelope,
  parseEnvelope,
  parseXmlElement,
} from "../.test-dist/protocols/envelope.js";
import {
  buildBackupMessage,
  buildIdentityKept,
  buildNotUrgent,
  buildRegister,
  buildSingleDevice,
  isMlsControlStanza,
  parseBackupMessage,
} from "../.test-dist/protocols/mls.js";
import {
  buildCreateSpace,
  buildInfoKey,
  buildOnlyFor,
  buildReadReport,
  buildStored,
  GROUPS_NAMESPACE,
  parseCreatedSpace,
  parseGroupLogEntry,
  parseInfoKey,
  parseSpaceList,
} from "../.test-dist/protocols/groups.js";
import {
  buildGroupInfo,
  openGroupInfo,
  openGroupPicture,
  parseGroupInfo,
  sealGroupInfo,
  sealGroupPicture,
} from "../.test-dist/protocols/groups-crypto.js";
import {
  nextPaddedLength,
  padFile,
  padSpaces,
  paddedFileLength,
  trimFile,
  trimSpaces,
} from "../.test-dist/protocols/padding.js";

const decode = (value) => Uint8Array.from(Buffer.from(value, "base64"));

test("MLS and mail padding use the new bucket tables", () => {
  assert.equal(nextPaddedLength(1), 1024);
  assert.equal(nextPaddedLength(1024), 1024);
  assert.equal(nextPaddedLength(1025), 2048);
  assert.equal(nextPaddedLength(16384), 16384);
  assert.equal(nextPaddedLength(16385), 32768);
  assert.equal(nextPaddedLength(1, [512, 1024, 2048]), 512);
  assert.equal(nextPaddedLength(2049, [2048, 4096, 8192, 16384]), 4096);
  const padded = padSpaces(Buffer.from("<envelope/>"));
  assert.equal(padded.length, 1024);
  assert.equal(Buffer.from(trimSpaces(padded)).toString(), "<envelope/>");
});

test("File padding matches the published vectors", () => {
  const vectors = [
    [3, 1024],
    [1025, 1088],
    [100000, 100352],
    [2000001, 2031616],
    [2097152, 2097152],
  ];
  for (const [length, expected] of vectors) {
    assert.equal(paddedFileLength(length), expected);
    const padded = padFile(new Uint8Array(length));
    assert.equal(padded.length, expected);
    assert.equal(trimFile(padded, length).length, length);
  }
  assert.throws(() => trimFile(new Uint8Array(10), 11), /kürzer/);
});

test("MLS registration omits device names and recovery is no longer a control element", () => {
  const register = buildRegister({
    device_id: "a1b2c3d4e5f60718293a4b5c6d7e8f90",
    identity_public_key: "aWRlbnRpdHk=",
    certificate: "Y2VydGlmaWNhdGU=",
  });
  assert.equal(register.attrs.name, undefined);
  const recovery = xml("iq", { type: "set" }, xml("recovery", { xmlns: "urn:xmpp:mls:0" }, "b2s="));
  assert.equal(isMlsControlStanza(recovery), false);
  assert.equal(buildIdentityKept().getName(), "identity-kept");
  assert.equal(buildNotUrgent().getName(), "not-urgent");
  assert.equal(buildSingleDevice("a1b2c3d4e5f60718293a4b5c6d7e8f90").attrs.id, "a1b2c3d4e5f60718293a4b5c6d7e8f90");
});

test("Encrypted stanzas support single-device, read-report and no-store forms", () => {
  const single = buildEncryptedMessage({
    id: "m1",
    to: "alice@a.example",
    type: "chat",
    ciphertext: "Y2lwaGVy",
    singleDevice: "a1b2c3d4e5f60718293a4b5c6d7e8f90",
  });
  assert.equal(single.getChild("single-device", "urn:xmpp:mls:0").attrs.id, "a1b2c3d4e5f60718293a4b5c6d7e8f90");
  assert.ok(single.getChild("encryption", "urn:xmpp:eme:0"));
  const report = buildEncryptedMessage({
    id: "m2",
    to: "g7f3k2m9@groups.example.org/k3v9x2ab",
    type: "groupchat",
    ciphertext: "Y2lwaGVy",
    additionalChildren: [buildOnlyFor(["alice@a.example"])],
    notUrgent: true,
  });
  assert.ok(report.getChild("only-for", GROUPS_NAMESPACE));
  assert.ok(report.getChild("not-urgent", "urn:xmpp:mls:0"));
  assert.ok(report.getChild("store", "urn:xmpp:hints"));
  const typing = buildEncryptedMessage({
    id: "m3",
    to: "bob@b.example",
    type: "chat",
    ciphertext: "Y2lwaGVy",
    noStore: true,
  });
  assert.ok(typing.getChild("no-store", "urn:xmpp:hints"));
  assert.equal(typing.getChild("store", "urn:xmpp:hints"), undefined);
});

test("Envelopes carry control children without displaying a body", () => {
  const read = buildReadReport(1454);
  const text = buildEnvelope({
    from: "bob@b.example",
    to: "g7f3k2m9@groups.example.org/k3v9x2ab",
    body: "",
    timestamp: "2026-12-25T21:22:31Z",
    kind: "group",
    additionalChildren: [read],
  });
  const parsed = parseEnvelope(text, "group");
  assert.equal(parsed.body, "");
  assert.equal(parsed.additionalChildren.length, 1);
  assert.equal(parsed.additionalChildren[0].getName(), "read");
  assert.throws(() => buildEnvelope({
    from: "bob@b.example",
    to: "alice@a.example",
    body: "",
    timestamp: "2026-12-25T21:22:31Z",
    kind: "direct",
  }), /leer/);
});

test("Backup messages preserve direct and channel metadata", () => {
  const envelope = parseXmlElement(buildEnvelope({
    from: "bob@b.example",
    to: "alice@a.example",
    body: "Rehearsal is at seven.",
    timestamp: "2026-12-25T21:21:39Z",
    kind: "direct",
  }));
  const backup = buildBackupMessage({ envelope, name: "Bob", message: "message-1", seq: 1454 });
  const parsed = parseBackupMessage(backup);
  assert.equal(parsed.name, "Bob");
  assert.equal(parsed.message, "message-1");
  assert.equal(parsed.seq, 1454);
  assert.equal(parsed.envelope.getName(), "envelope");
});

test("Group info encryption matches the specification test vector", async () => {
  const plaintext = "<info xmlns='urn:xmpp:groups:1'>\n" +
    "  <name>Balcony</name>\n" +
    "  <description>Who waters the plants?</description>\n" +
    "  <picture id='6f1c0de58a7b4e2f93d1a4c7705be812'/>\n" +
    "</info>";
  const expected = "WYVxNuwz3RBEhnJKlNONAVnfhtm4/clN/iWfsWC9mFBoNvZSA2xWsK0V4mX3zWDveAH6sNe/GuUz" +
    "zHIhcnHrgNgCcceSKUu8YKGDm1TcEapLuzI2mSNQfwRx4XgGhJaBYYYqhApyYCvuamwOgZH90S8n" +
    "4fwn0evf00Fw1JU1t1GwRtFCE+H3FIjJh2qOBEsKG+UjU2Q7+/7IKJhwo9FYgRTBNHDK+GcyhCHB" +
    "66t3U73CzWVdpOEezwCLnEqIyI8kzfGUEtQ+CIivbtsil6CEVhpWe7xdF0qThMFMpp+gpSui+KaY" +
    "4r3XVkwxuNufbQ6ogrRyilRzIkAiEkmK7kmcM/DSq0uCWgp4MJRBwoRAf3dBkgFFHkvU227psW5g" +
    "PfyFMVgGQ/4Jd/+GU5zE+jZNtjpAj13Y9wP6Mb0fMm5OF73DqmftulZqfEsrljYNd2smMz57BY5s" +
    "kBJOyMH6RwThkhv1YIkfCJ1IJHLMbhBmouf/hZj+j2LpT+dj2yTx2uNRB6qKe3Wow4t+ywvY6hLn" +
    "1Z0yRYoRrplhLwjzaZThsIfiRhmLzURsohBYwHdl/hssh0q4AE/L0JwtF2auW80ZivBClNicemCR" +
    "7pOCdNLyLHXS79G2tkWW/Wm96kJLgk/zqIXQx/LL6ZdKF0IA45pBD7YDhB+U0J8rUGm9q5NXCdDd" +
    "wyGnKersGG6ASGQunO4rLZYxTOkjMffRdTfL";
  const key = decode("9okJC6lKhmgI33KikQOMre4DvF+vacd9NUl2ATGVC44=");
  const nonce = decode("WYVxNuwz3RBEhnJK");
  const sealed = await sealGroupInfo({ info: plaintext, key, nonce });
  assert.equal(sealed, expected);
  const info = await openGroupInfo({ sealed: expected, key });
  assert.equal(info.name, "Balcony");
  assert.equal(info.description, "Who waters the plants?");
  assert.equal(info.picture, "6f1c0de58a7b4e2f93d1a4c7705be812");
});

test("Group info and pictures roundtrip with channel-bound associated data", async () => {
  const key = new Uint8Array(32).fill(7);
  const infoElement = buildGroupInfo({ name: "openings", topic: "Everything up to the tenth move", category: "Play", position: 20 });
  const sealed = await sealGroupInfo({ info: infoElement, key, channelId: "b9n3r6t1" });
  const info = await openGroupInfo({ sealed, key, channelId: "b9n3r6t1" });
  assert.equal(info.name, "openings");
  assert.equal(info.topic, "Everything up to the tenth move");
  assert.equal(info.category, "Play");
  assert.equal(info.position, 20);
  await assert.rejects(openGroupInfo({ sealed, key, channelId: "a7d2f5h8" }));
  assert.equal(parseGroupInfo(infoElement.toString()).name, "openings");

  const id = "6f1c0de58a7b4e2f93d1a4c7705be812";
  const image = new Uint8Array([1, 2, 3, 4, 5]);
  const picture = await sealGroupPicture({ image, type: "image/png", id, key });
  const opened = await openGroupPicture({ sealed: picture, key, id });
  assert.equal(opened.type, "image/png");
  assert.deepEqual(opened.image, image);
});

test("Group creation and state use encrypted details and explicit types", () => {
  const create = buildCreateSpace({
    service: "groups.example.org",
    members: ["bob@b.example"],
    details: "ZW5jcnlwdGVk",
    type: "groupchat",
    policy: { add: "admin", readPositions: true },
  });
  assert.equal(create.getChildText("details", GROUPS_NAMESPACE), "ZW5jcnlwdGVk");
  assert.equal(create.getChild("policy", GROUPS_NAMESPACE).attrs.type, "groupchat");
  assert.equal(create.getChild("info", GROUPS_NAMESPACE), undefined);
  assert.equal(create.getChild("member", GROUPS_NAMESPACE).attrs.jid, "bob@b.example");
  assert.throws(() => buildCreateSpace({
    service: "groups.example.org",
    members: [],
    type: "groupchat",
    channels: [{ id: "a7d2f5h8" }, { id: "b9n3r6t1" }],
  }), /nur einen Channel/);

  const created = parseCreatedSpace(xml("iq", {}, xml("created", {
    xmlns: GROUPS_NAMESPACE,
    jid: "g7f3k2m9@groups.example.org",
    version: "1",
    type: "groupchat",
  }, xml("details", {}, "ZW5jcnlwdGVk"), xml("channel", { id: "k3v9x2ab" },
    xml("details", {}, "Y2hhbm5lbA==")))));
  assert.equal(created.type, "groupchat");
  assert.equal(created.details, "ZW5jcnlwdGVk");
  assert.equal(created.channels[0].details, "Y2hhbm5lbA==");

  const spaces = parseSpaceList(xml("iq", {}, xml("spaces", { xmlns: GROUPS_NAMESPACE },
    xml("space", { jid: "g7f3k2m9@groups.example.org", status: "member", type: "groupchat" },
      xml("details", {}, "ZW5jcnlwdGVk"),
      xml("channel", { id: "k3v9x2ab" }, xml("details", {}, "Y2hhbm5lbA=="))))));
  assert.equal(spaces[0].type, "groupchat");
  assert.equal(spaces[0].details, "ZW5jcnlwdGVk");
  assert.equal(spaces[0].channels[0].details, "Y2hhbm5lbA==");
});

test("Group read reports, stored confirmations and info keys use the new wire format", () => {
  assert.equal(buildReadReport(1454).attrs.seq, "1454");
  assert.equal(buildStored(1456).attrs.seq, "1456");
  const onlyFor = buildOnlyFor(["alice@a.example", "erin@e.example"]);
  assert.equal(onlyFor.getChildren("account", GROUPS_NAMESPACE).length, 2);
  assert.throws(() => buildOnlyFor([]), /Empfänger/);
  const key = new Uint8Array(32).fill(9);
  const infoKey = buildInfoKey("g7f3k2m9@groups.example.org/k3v9x2ab", key);
  const parsed = parseInfoKey(infoKey);
  assert.equal(parsed.jid, "g7f3k2m9@groups.example.org/k3v9x2ab");
  assert.deepEqual(parsed.key, key);

  const entry = parseGroupLogEntry(xml("message", {}, xml("entry", {
    xmlns: GROUPS_NAMESPACE,
    after: "1455",
    actor: "bob@b.example",
  })));
  assert.equal(entry.seq, 0);
  assert.equal(entry.after, 1455);
});
