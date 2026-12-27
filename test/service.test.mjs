import test from "node:test";
import assert from "node:assert/strict";
import { XmppService } from "../.test-dist/xmpp-service.js";

test("Service validiert die JID vor einem Verbindungsversuch", async () => {
  const service = new XmppService();
  await assert.rejects(
    service.connect({
      jid: "ungueltig",
      password: "test",
      service: "wss://example.org/xmpp",
    }),
    /name@domain/
  );
});

test("Service akzeptiert nur WebSocket-URLs", async () => {
  const service = new XmppService();
  await assert.rejects(
    service.connect({
      jid: "me@example.org",
      password: "test",
      service: "xmpp://localhost:5222",
    }),
    /ws:\/\/ oder wss:\/\//
  );
});

test("Versand ohne Verbindung und Disconnect-Status werden behandelt", async () => {
  const service = new XmppService();
  await assert.rejects(
    service.sendMessage({
      to: "alice@example.org",
      body: "Hallo",
      kind: "direct",
    }),
    /keine XMPP-Verbindung/
  );

  let status;
  const unsubscribe = service.onStatus((payload) => {
    status = payload.status;
  });
  await service.disconnect();
  assert.equal(status, "disconnected");
  unsubscribe();
});
