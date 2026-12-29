import assert from "node:assert/strict";
import { test } from "node:test";
import xml from "@xmpp/xml";
import {
  buildPrepare,
  parsePrepared,
  buildPost,
  parsePosted,
  buildWanted,
  buildSupply,
  buildLetter,
  parseLetter,
  buildTopicKeysStore,
  parseTopicKeys,
  buildMailKeyStore,
  parseMailKey,
  MAIL_NAMESPACE,
  MLS_NAMESPACE,
} from "../.test-dist/protocols/mail-topics.js";

test("buildPrepare creates correct XML with device, change, recipients", () => {
  const prepare = buildPrepare({
    deviceId: "01010101010101010101010101010101",
    change: xml("start", { xmlns: MAIL_NAMESPACE }),
    recipients: ["alice@a.example", "bob@b.example"],
    groupId: "H646CWzJymG+MDpqXpHPpA==",
    epoch: 3,
  });
  assert.equal(prepare.getName(), "prepare");
  assert.equal(prepare.getNS(), MAIL_NAMESPACE);
  assert.equal(prepare.attrs.device, "01010101010101010101010101010101");
  assert.equal(prepare.attrs["group-id"], "H646CWzJymG+MDpqXpHPpA==");
  assert.equal(prepare.attrs.epoch, "3");
  assert.ok(prepare.getChild("start", MAIL_NAMESPACE));
  assert.equal(prepare.getChildren("to", MAIL_NAMESPACE).length, 2);
});

test("buildPrepare with side thread", () => {
  const prepare = buildPrepare({
    deviceId: "01010101010101010101010101010101",
    recipients: ["alice@a.example"],
    side: "e4d909c290d0fb1c",
  });
  assert.equal(prepare.attrs.side, "e4d909c290d0fb1c");
  assert.equal(prepare.attrs["group-id"], undefined);
});

test("parsePrepared handles parameters and proposals", () => {
  const stanza = xml("iq", { type: "result" },
    xml("prepared", { xmlns: MAIL_NAMESPACE },
      xml("parameters", {
        xmlns: MLS_NAMESPACE,
        suite: "0x0001",
        "group-id": "H646CWzJymG+MDpqXpHPpA==",
      }, xml("extensions", {}, "AAUAIAAAAAA=")),
      xml("proposals", { xmlns: MLS_NAMESPACE, epoch: "0" },
        xml("proposal", {}, "AAEAAQABAAE="),
        xml("proposal", {}, "AAEAAQABAAI="),
      ),
    ),
  );
  const prepared = parsePrepared(stanza);
  assert.ok(prepared.parameters);
  assert.equal(prepared.parameters.attrs["group-id"], "H646CWzJymG+MDpqXpHPpA==");
  assert.ok(prepared.proposals);
  assert.equal(prepared.proposals.getChildren("proposal", MLS_NAMESPACE).length, 2);
  assert.equal(prepared.join, false);
  assert.equal(prepared.refused.length, 0);
});

test("parsePrepared handles refused and no-device", () => {
  const stanza = xml("iq", { type: "result" },
    xml("prepared", { xmlns: MAIL_NAMESPACE },
      xml("refused", { xmlns: MAIL_NAMESPACE, jid: "mallory@m.example" }),
      xml("no-device", { xmlns: MAIL_NAMESPACE, jid: "dave@d.example" }),
    ),
  );
  const prepared = parsePrepared(stanza);
  assert.deepEqual(prepared.refused, ["mallory@m.example"]);
  assert.deepEqual(prepared.noDevice, ["dave@d.example"]);
});

test("parsePrepared handles join=true", () => {
  const stanza = xml("iq", { type: "result" },
    xml("prepared", { xmlns: MAIL_NAMESPACE, join: "true" }),
  );
  const prepared = parsePrepared(stanza);
  assert.equal(prepared.join, true);
});

test("buildPost creates correct XML with create and commit", () => {
  const post = buildPost({
    groupId: "H646CWzJymG+MDpqXpHPpA==",
    epoch: 1,
    change: xml("start", { xmlns: MAIL_NAMESPACE }),
    recipients: ["alice@a.example", "bob@b.example"],
    data: "EolrQGr+m/Ht4HMlgS9aVSdtKc8qruPZ",
    dataKey: "lN/x2zNzZ2oJB6ylfVntQ9HEvONM3IUCBTtTBxhhea5s7jIzYh4p/g==",
    dataKeyHash: "Ujq5Tqh0JK1wJDvZUdtiPQ/5wu/F+Q8PStrZ60ETmts=",
    create: xml("create", { xmlns: MLS_NAMESPACE },
      xml("group-info", {}, "AAEABAABAAA=")),
    commit: xml("commit", { xmlns: MLS_NAMESPACE, epoch: "0" },
      xml("handshake", {}, "AAEAAQABAAQ="),
      xml("welcome-message", {}, "AAEAAwABAAE="),
      xml("group-info", {}, "AAEABAABAAE=")),
  });
  assert.equal(post.getName(), "post");
  assert.equal(post.attrs["group-id"], "H646CWzJymG+MDpqXpHPpA==");
  assert.equal(post.attrs.epoch, "1");
  assert.ok(post.getChild("create", MLS_NAMESPACE));
  assert.ok(post.getChild("commit", MLS_NAMESPACE));
  const data = post.getChild("data", MAIL_NAMESPACE);
  assert.ok(data);
  assert.equal(data.attrs.key, "lN/x2zNzZ2oJB6ylfVntQ9HEvONM3IUCBTtTBxhhea5s7jIzYh4p/g==");
  assert.equal(data.attrs["key-hash"], "Ujq5Tqh0JK1wJDvZUdtiPQ/5wu/F+Q8PStrZ60ETmts=");
});

test("parsePosted extracts entry and history-missing", () => {
  const stanza = xml("iq", { type: "result" },
    xml("posted", { xmlns: MAIL_NAMESPACE },
      xml("entry", { xmlns: MAIL_NAMESPACE },
        xml("record", {}, "eyJhbGciOiJFZDI1NTE5In0.eyJ4In0.sig"),
      ),
      xml("history-missing", { xmlns: MAIL_NAMESPACE },
        xml("missing", { entry: "B4t2UE9zBXUeXE1QGYydfbIeG3dNIi1SywZPqg064nA=" }),
        xml("missing", { entry: "mg8QizVUQTUHpyKq9NqUIGQBMuUuTLzLJDwxW5NqSMs=" }),
      ),
    ),
  );
  const posted = parsePosted(stanza);
  assert.ok(posted.entry);
  assert.equal(posted.historyMissing.length, 2);
  assert.equal(posted.historyMissing[0], "B4t2UE9zBXUeXE1QGYydfbIeG3dNIi1SywZPqg064nA=");
});

test("buildWanted creates correct XML", () => {
  const wanted = buildWanted({
    entries: ["B4t2UE9zBXUeXE1QGYydfbIeG3dNIi1SywZPqg064nA="],
    side: "e4d909c290d0fb1c",
  });
  assert.equal(wanted.getName(), "wanted");
  assert.equal(wanted.attrs.side, "e4d909c290d0fb1c");
  const missing = wanted.getChildren("missing", MAIL_NAMESPACE);
  assert.equal(missing.length, 1);
  assert.equal(missing[0].attrs.entry, "B4t2UE9zBXUeXE1QGYydfbIeG3dNIi1SywZPqg064nA=");
});

test("buildWanted rejects empty and oversized requests", () => {
  assert.throws(() => buildWanted({ entries: [] }));
  assert.throws(() => buildWanted({ entries: Array(101).fill("x") }));
});

test("buildSupply creates correct XML", () => {
  const entry = xml("entry", { xmlns: MAIL_NAMESPACE },
    xml("record", {}, "eyJhbGciOiJFZDI1NTE5In0.eyJ4In0.sig"),
    xml("data", {}, "EolrQGr+m/Ht4HMlgS9aVSdtKc8qruPZ"),
  );
  const supply = buildSupply([entry]);
  assert.equal(supply.getName(), "supply");
  assert.equal(supply.getChildren("entry", MAIL_NAMESPACE).length, 1);
});

test("parseLetter extracts topic-keys from reseal letter", () => {
  const letterXml = `<letter xmlns='${MAIL_NAMESPACE}' topic='q7m2x9k4t8v3w6z1c5b0@mail.a.example' side='5b1f0a7cd2e94638' sent='2027-01-04T18:30:15Z'>
    <start/>
    <topic-keys>
      <topic-key group-id='H646CWzJymG+MDpqXpHPpA==' epoch='1'>iEYo0GrxaCwFAL6AL1Zm5AykUJRc9IjIpDl08+ytJBk=</topic-key>
      <topic-key group-id='H646CWzJymG+MDpqXpHPpA==' epoch='2'>ohuMQibR2xuv7ae39N+ILKwi1bu7vN2kYW4Mcd6jVpE=</topic-key>
    </topic-keys>
    <to jid='bob@b.example'/>
    <to jid='erin@e.example'/>
  </letter>`;
  const letter = parseLetter(letterXml);
  assert.ok(letter.topicKeys);
  assert.equal(letter.topicKeys.length, 2);
  assert.equal(letter.topicKeys[0].groupId, "H646CWzJymG+MDpqXpHPpA==");
  assert.equal(letter.topicKeys[0].epoch, 1);
  assert.equal(letter.topicKeys[0].key, "iEYo0GrxaCwFAL6AL1Zm5AykUJRc9IjIpDl08+ytJBk=");
  assert.equal(letter.topicKeys[1].epoch, 2);
});

test("buildTopicKeysStore and parseTopicKeys roundtrip", () => {
  const store = buildTopicKeysStore({
    mailKeyId: "e7b43b4aa0acfd6a9db0c499bb300f89",
    keys: [{
      topic: "q7m2x9k4t8v3w6z1c5b0@mail.a.example",
      groupId: "H646CWzJymG+MDpqXpHPpA==",
      epoch: 1,
      wrapped: "EHlus5CP3kGXwYpyYQe9YqbLHyiBu8XudKWYbr5qTvr3yVg5/whSyQ==",
    }],
  });
  assert.equal(store.getName(), "topic-keys");
  assert.equal(store.attrs["mail-key"], "e7b43b4aa0acfd6a9db0c499bb300f89");

  const stanza = xml("iq", { type: "result" }, store);
  const parsed = parseTopicKeys(stanza);
  assert.equal(parsed.mailKeyId, "e7b43b4aa0acfd6a9db0c499bb300f89");
  assert.equal(parsed.keys.length, 1);
  assert.equal(parsed.keys[0].groupId, "H646CWzJymG+MDpqXpHPpA==");
  assert.equal(parsed.keys[0].epoch, 1);
});

test("buildMailKeyStore and parseMailKey roundtrip", () => {
  const store = buildMailKeyStore({
    id: "e7b43b4aa0acfd6a9db0c499bb300f89",
    backup: "2bEN5+8fUgY33yKblWk0hTug6d4ENa7X2lTzFgAVCd6KDnbWGLOo47Bdvq5B8UGed0kzPWxLEpC5uWZYkxtk9E2/Rg6RKUi82o15EQ==",
  });
  assert.equal(store.getName(), "mail-key");
  assert.equal(store.attrs.id, "e7b43b4aa0acfd6a9db0c499bb300f89");

  const stanza = xml("iq", { type: "result" }, store);
  const parsed = parseMailKey(stanza);
  assert.ok(parsed);
  assert.equal(parsed.id, "e7b43b4aa0acfd6a9db0c499bb300f89");
  assert.ok(parsed.backup);
});

test("buildMailKeyStore with replace=lost", () => {
  const store = buildMailKeyStore({
    id: "7d1f0c5e9b3a42868f6e2d4c1a0b9e73",
    backup: "2bEN5+8fUgY33yKblWk0hTug6d4ENa7X2lTzFgAVCd6KDnbWGLOo47Bdvq5B8UGed0kzPWxLEpC5uWZYkxtk9E2/Rg6RKUi82o15EQ==",
    replace: "lost",
  });
  assert.equal(store.attrs.replace, "lost");
});
