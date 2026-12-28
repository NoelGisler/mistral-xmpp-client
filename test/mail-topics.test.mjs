import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import xml from "@xmpp/xml";
import { encodeBase64 } from "../.test-dist/protocols/binary.js";
import {
  buildHistoryRequest,
  buildLetter,
  buildMailPosition,
  buildMailboxRequest,
  buildPost,
  buildResealRequest,
  buildSupplyRequest,
  MAIL_NAMESPACE,
  parseHistoryMissing,
  parseLetter,
  parseMailbox,
  parseMailEntry,
  randomSideId,
  randomTopicJid,
  validateRecordChain,
  validateRecordTransition,
} from "../.test-dist/protocols/mail-topics.js";

const vector = JSON.parse(fs.readFileSync(new URL("./fixtures/mail-topics-vector.json", import.meta.url), "utf8"));
const topic = "q7m2x9k4t8v3w6z1c5b0@mail.a.example";

test("Topic- und Side-IDs verwenden die vorgeschriebenen Formate", () => {
  assert.match(randomTopicJid("mail.a.example"), /^[a-z0-9]{20}@mail\.a\.example$/);
  assert.match(randomSideId(), /^[0-9a-f]{16}$/);
  assert.throws(() => randomTopicJid("alice@a.example"), /Mail-Service/);
});

test("Letters behalten Topic, Mitglieder, Subject und Reactions", () => {
  const letter = buildLetter({
    topic,
    sent: "2026-01-01T00:00:00.000Z",
    subject: "Cabin in July",
    recipients: ["alice@a.example", "bob@b.example"],
    content: "c2lnbmVk",
    change: xml("start", { xmlns: MAIL_NAMESPACE }),
  });
  const parsed = parseLetter(letter.toString());
  assert.equal(parsed.topic, topic);
  assert.equal(parsed.subject, "Cabin in July");
  assert.deepEqual(parsed.recipients, ["alice@a.example", "bob@b.example"]);
  assert.equal(parsed.change.getName(), "start");
  assert.equal(parsed.content, "c2lnbmVk");

  const reaction = parseLetter(buildLetter({
    topic,
    sent: "2026-01-01T00:00:00.000Z",
    subject: "Cabin in July",
    recipients: ["alice@a.example", "bob@b.example"],
    reactions: { target: vector.expectedEntryId, emoji: "👍" },
  }).toString());
  assert.deepEqual(reaction.reactions, { target: vector.expectedEntryId, emoji: "👍" });
  assert.equal(reaction.content, undefined);
  assert.throws(() => buildLetter({
    topic,
    sent: "2026-01-01T00:00:00.000Z",
    recipients: ["alice@a.example", "bob@b.example"],
    content: "c2lnbmVk",
  }), /Subject/);
});

test("Side Letters haben keine Subjects und gültige 16-stellige IDs", () => {
  const side = randomSideId();
  const parsed = parseLetter(buildLetter({
    topic,
    side,
    sent: "2026-01-01T00:00:00.000Z",
    recipients: ["alice@a.example", "bob@b.example"],
    content: "c2lnbmVk",
    change: xml("start", { xmlns: MAIL_NAMESPACE }),
  }).toString());
  assert.equal(parsed.side, side);
  assert.equal(parsed.subject, undefined);
  assert.throws(() => buildLetter({
    topic,
    side: "not-hex",
    sent: "2026-01-01T00:00:00.000Z",
    recipients: ["alice@a.example", "bob@b.example"],
    content: "c2lnbmVk",
  }), /Side-Thread-ID/);
});

test("Posts enthalten ein Key Packet pro Mitglied und lehnen nicht hochgeladene Großdaten ab", () => {
  const post = buildPost({
    change: xml("start", { xmlns: MAIL_NAMESPACE }),
    recipients: ["alice@a.example", "bob@b.example"],
    keyPackets: new Map([
      ["alice@a.example", "YQ=="],
      ["bob@b.example", "Yg=="],
    ]),
    data: "ZGF0YQ==",
    keyHash: vector.expectedEntryId,
    size: 4,
    sha256: vector.expectedEntryId,
  });
  assert.equal(post.getChildren("to", MAIL_NAMESPACE).length, 2);
  assert.equal(post.getChild("data", MAIL_NAMESPACE).attrs["key-hash"], vector.expectedEntryId);
  assert.throws(() => buildPost({
    recipients: ["alice@a.example"],
    keyPackets: new Map([["alice@a.example", "YQ=="]]),
    data: "A".repeat(65_537),
    keyHash: vector.expectedEntryId,
    size: 4,
    sha256: vector.expectedEntryId,
  }), /HTTP File Upload/);
});

test("Mail Entries hashen die exakten Record-Bytes und lesen Data und Members", async () => {
  const entry = await parseMailEntry(xml("entry", { xmlns: MAIL_NAMESPACE, topic },
    xml("record", { signature: vector.recordSignature }, vector.record),
    xml("key", {}, vector.key),
    xml("data", {}, vector.data),
  ), topic);
  assert.equal(entry.record.id, vector.expectedEntryId);
  assert.equal(entry.record.number, 1);
  assert.equal(entry.record.part, "5f0c1d7e92a84b36");
  assert.equal(entry.record.data.size, 2119);
  assert.equal(entry.record.members.length, 4);
  assert.equal(entry.record.members[0].owner, true);
  assert.equal(entry.keyPackets[0].packet, vector.key);
  assert.doesNotThrow(() => validateRecordChain(entry.record));
});

test("Record-Übergänge prüfen Member und Owner statt nur die Hash Chain", async () => {
  const first = await parseMailEntry(xml("entry", { xmlns: MAIL_NAMESPACE, topic },
    xml("record", { signature: vector.recordSignature }, vector.record),
    xml("key", {}, vector.key),
    xml("data", {}, vector.data),
  ), topic);
  const previous = {
    jid: topic,
    subject: "Cabin in July",
    members: first.record.members,
    part: first.record.part,
    number: first.record.number,
    latestEntryId: first.record.id,
    latestReceived: first.record.received,
    ended: false,
  };
  const letter = { element: xml("letter", { xmlns: MAIL_NAMESPACE }) };
  assert.doesNotThrow(() => validateRecordTransition(first, letter));
  const second = async (members) => {
    const record = xml("record", {
      xmlns: MAIL_NAMESPACE,
      version: "1",
      topic,
      part: first.record.part,
      number: "2",
      received: "2026-12-27T20:15:07Z",
      author: "alice@a.example",
      previous: first.record.id,
    },
      first.record.element.getChild("data", MAIL_NAMESPACE),
      ...members.map((member) => xml("member", {
        jid: member.jid,
        ...(member.owner ? { owner: "true" } : {}),
      })),
    );
    return parseMailEntry(xml("entry", { xmlns: MAIL_NAMESPACE, topic },
      xml("record", { signature: vector.recordSignature }, encodeBase64(new TextEncoder().encode(record.toString()))),
    ), topic);
  };
  const valid = await second(first.record.members);
  assert.doesNotThrow(() => validateRecordChain(valid.record, previous));
  assert.doesNotThrow(() => validateRecordTransition(valid, letter, previous));
  const invalid = await second(first.record.members.map((member, index) => ({ ...member, owner: index === 1 })));
  assert.throws(() => validateRecordTransition(invalid, letter, previous), /Member- oder Owner-Liste/);
});

test("Mailbox-Cursor, Gaps, History und Entry-Hash-Positionen bleiben typgetrennt", () => {
  const request = buildMailboxRequest("opaque-881", 50);
  assert.equal(request.attrs.after, "opaque-881");
  assert.equal(request.attrs.max, "50");
  const mailbox = parseMailbox(xml("iq", {}, xml("mailbox", {
    xmlns: MAIL_NAMESPACE,
    cursor: "882",
    complete: "true",
    gap: "true",
  })));
  assert.equal(mailbox.cursor, "882");
  assert.equal(mailbox.complete, true);
  assert.equal(mailbox.gap, true);
  assert.equal(buildHistoryRequest(vector.expectedEntryId, 20).attrs.before, vector.expectedEntryId);
  const position = buildMailPosition(vector.expectedEntryId, vector.expectedEntryId);
  assert.equal(position.attrs.delivered, vector.expectedEntryId);
  assert.equal(position.attrs.read, vector.expectedEntryId);
  assert.throws(() => buildMailPosition("1454"), /Entry-IDs|Base64/);
});

test("Posts unterstützen das side-Attribut für Side Threads", () => {
  const side = randomSideId();
  const post = buildPost({
    change: xml("start", { xmlns: MAIL_NAMESPACE }),
    recipients: ["alice@a.example", "bob@b.example"],
    keyPackets: new Map([
      ["alice@a.example", "YQ=="],
      ["bob@b.example", "Yg=="],
    ]),
    data: "ZGF0YQ==",
    keyHash: vector.expectedEntryId,
    size: 4,
    sha256: vector.expectedEntryId,
    side,
  });
  assert.equal(post.attrs.side, side);
  assert.throws(() => buildPost({
    recipients: ["alice@a.example"],
    keyPackets: new Map([["alice@a.example", "YQ=="]]),
    data: "ZGF0YQ==",
    keyHash: vector.expectedEntryId,
    size: 4,
    sha256: vector.expectedEntryId,
    side: "nicht-hex",
  }), /Side-Thread-ID/);
});

test("Reseal-Requests enthalten bis zu 100 Key Packets mit Entry-IDs", () => {
  const reseal = buildResealRequest({
    jid: "erin@e.example",
    keys: [
      { entry: vector.expectedEntryId, packet: "YQ==" },
      { entry: vector.expectedEntryId, packet: "Yg==" },
    ],
  });
  assert.equal(reseal.getName(), "reseal");
  assert.equal(reseal.attrs.jid, "erin@e.example");
  assert.equal(reseal.getChildren("key", MAIL_NAMESPACE).length, 2);
  assert.equal(reseal.getChildren("key", MAIL_NAMESPACE)[0].attrs.entry, vector.expectedEntryId);

  const side = randomSideId();
  const sideReseal = buildResealRequest({
    jid: "erin@e.example",
    keys: [{ entry: vector.expectedEntryId, packet: "YQ==" }],
    side,
  });
  assert.equal(sideReseal.attrs.side, side);

  assert.throws(() => buildResealRequest({ jid: "erin@e.example", keys: [] }), /1 und 100/);
  assert.throws(() => buildResealRequest({
    jid: "erin@e.example",
    keys: Array.from({ length: 101 }, () => ({ entry: vector.expectedEntryId, packet: "YQ==" })),
  }), /1 und 100/);
  assert.throws(() => buildResealRequest({
    jid: "erin@e.example",
    keys: [{ entry: "kurz", packet: "YQ==" }],
  }), /Entry-ID/);
});

test("Supply-Requests verpacken Entries und history-missing listet fehlende IDs", () => {
  const supply = buildSupplyRequest([
    xml("entry", { xmlns: MAIL_NAMESPACE },
      xml("record", {}, vector.record),
      xml("data", {}, vector.data),
    ),
  ]);
  assert.equal(supply.getName(), "supply");
  assert.equal(supply.getChildren("entry", MAIL_NAMESPACE).length, 1);
  assert.throws(() => buildSupplyRequest([]), /ohne Entries/);

  const error = xml("iq", { type: "error" },
    xml("error", { type: "modify" },
      xml("conflict", { xmlns: "urn:ietf:params:xml:ns:xmpp-stanzas" }),
      xml("history-missing", { xmlns: MAIL_NAMESPACE },
        xml("missing", { entry: vector.expectedEntryId }),
        xml("missing", { entry: "F28ju/g5y2J8eMOvoJ+i2PuTErewQo+Y/zSZtbeKhMc=" }),
      ),
    ),
  );
  assert.deepEqual(parseHistoryMissing(error), [
    vector.expectedEntryId,
    "F28ju/g5y2J8eMOvoJ+i2PuTErewQo+Y/zSZtbeKhMc=",
  ]);
  assert.deepEqual(parseHistoryMissing(xml("iq", { type: "result" })), []);
});

test("Mehrere Adds in einem Letter und Record werden validiert", () => {
  const adds = [
    xml("add", { xmlns: MAIL_NAMESPACE, jid: "erin@e.example", history: "all" }),
    xml("add", { xmlns: MAIL_NAMESPACE, jid: "frank@f.example", history: "all" }),
  ];
  const letter = buildLetter({
    topic,
    sent: "2026-01-01T00:00:00.000Z",
    subject: "Cabin in July",
    recipients: ["alice@a.example", "bob@b.example", "erin@e.example", "frank@f.example"],
    content: "c2lnbmVk",
    change: adds,
  });
  const parsed = parseLetter(letter.toString());
  assert.equal(parsed.changes.length, 2);
  assert.equal(parsed.changes[0].getName(), "add");
  assert.equal(parsed.changes[1].attrs.jid, "frank@f.example");

  assert.throws(() => buildLetter({
    topic,
    sent: "2026-01-01T00:00:00.000Z",
    subject: "Cabin in July",
    recipients: ["alice@a.example", "bob@b.example"],
    content: "c2lnbmVk",
    change: [
      xml("add", { xmlns: MAIL_NAMESPACE, jid: "erin@e.example", history: "all" }),
      xml("remove", { xmlns: MAIL_NAMESPACE, jid: "bob@b.example" }),
    ],
  }), /eine Art/);
});
