import test from "node:test";
import assert from "node:assert/strict";
import { buildMessageStanza } from "../.test-dist/stanzas.js";

test("Direktnachricht wird als normal-Stanza mit Body gebaut", () => {
  const stanza = buildMessageStanza(
    { to: "alice@example.org", body: "Hallo <Alice>", kind: "direct" },
    "message-1"
  );
  assert.equal(stanza.name, "message");
  assert.equal(stanza.attrs.id, "message-1");
  assert.equal(stanza.attrs.to, "alice@example.org");
  assert.equal(stanza.attrs.type, "normal");
  assert.equal(stanza.getChildText("body"), "Hallo <Alice>");
  assert.equal(stanza.getChild("subject"), undefined);
  assert.match(stanza.toString(), /Hallo &lt;Alice&gt;/);
});

test("Gruppennachricht wird als groupchat-Stanza gebaut", () => {
  const stanza = buildMessageStanza(
    {
      to: "raum@groups.example.org",
      body: "Hallo Gruppe",
      kind: "group",
    },
    "message-2"
  );
  assert.equal(stanza.attrs.type, "groupchat");
  assert.equal(stanza.attrs.to, "raum@groups.example.org");
  assert.equal(stanza.getChildText("body"), "Hallo Gruppe");
});

test("Mail-Nachricht enthält Subject vor dem Body", () => {
  const stanza = buildMessageStanza(
    {
      to: "alice@example.org",
      body: "Inhalt",
      kind: "mail",
      subject: "  Projekt   Update ",
    },
    "message-3"
  );
  assert.equal(stanza.attrs.type, "normal");
  assert.equal(stanza.getChildText("subject"), "Projekt Update");
  assert.equal(stanza.getChildText("body"), "Inhalt");
  assert.deepEqual(
    stanza.children.map((child) => child.name),
    ["subject", "body"]
  );
});
