import test from "node:test";
import assert from "node:assert/strict";
import { XmppService } from "../.test-dist/xmpp-service.js";

const account = "alice@a.example";
const ownJid = "alice@a.example/phone";

function serviceWith() {
  const service = new XmppService();
  service.account = account;
  service.ownJid = ownJid;
  service.xmpp = {};
  return service;
}

test("MLS-Fehler fällt immer in einen eingeschränkten Login zurück", async () => {
  const service = serviceWith();
  service.initializeMlsDevice = async () => { throw new Error("identity mismatch"); };
  service.completeDegradedSession = async () => ({ jid: ownJid, status: "degraded" });
  const errors = [];
  service.onError((message) => errors.push(message));
  assert.deepEqual(await service.completeMlsLogin({}), { jid: ownJid, status: "degraded" });
  assert.equal(errors.length, 1);
  assert.match(errors[0], /identity mismatch/);
});

test("Auch ein KeyPackage-/Sessionfehler fällt in den eingeschränkten Login zurück", async () => {
  const service = serviceWith();
  service.initializeMlsDevice = async () => ({ status: "ready", replace: false });
  service.completeConnectedSession = async () => { throw new Error("publish forbidden"); };
  service.completeDegradedSession = async () => ({ jid: ownJid, status: "degraded" });
  assert.deepEqual(await service.completeMlsLogin({}), { jid: ownJid, status: "degraded" });
});

test("Der normale MLS-Login bleibt unverändert", async () => {
  const service = serviceWith();
  service.initializeMlsDevice = async () => ({ status: "ready", replace: true });
  service.completeConnectedSession = async (xmpp, replace) => {
    assert.equal(replace, true);
    return { jid: ownJid, status: "connected" };
  };
  service.completeDegradedSession = async () => { throw new Error("unexpected degraded login"); };
  assert.deepEqual(await service.completeMlsLogin({}), { jid: ownJid, status: "connected" });
});

test("Linking bleibt eine direkte Pairing-Abfrage statt eines automatischen Degraded-Logins", async () => {
  const service = serviceWith();
  service.initializeMlsDevice = async () => ({ status: "linking" });
  service.completeDegradedSession = async () => { throw new Error("unexpected degraded login"); };
  assert.deepEqual(await service.completeMlsLogin({}), { jid: ownJid, status: "linking" });
});

test("Identitätskonflikt ergibt identity-choice statt Degraded-Login", async () => {
  const service = serviceWith();
  service.initializeMlsDevice = async () => ({ status: "identity-choice" });
  service.completeDegradedSession = async () => { throw new Error("unexpected degraded login"); };
  const statuses = [];
  service.onStatus((payload) => statuses.push(payload.status));
  assert.deepEqual(await service.completeMlsLogin({}), { jid: ownJid, status: "identity-choice" });
  assert.deepEqual(statuses, ["identity-choice"]);
});

test("Automatischer Degraded-Fallback bleibt best-effort und blockiert MLS-Versand", async () => {
  const service = serviceWith();
  let published = false;
  service.publishKeyPackages = async () => { published = true; };
  service.requestSpaceList = async () => { throw new Error("spaces forbidden"); };
  service.mail = { initialize: async () => { throw new Error("mail unavailable"); } };
  const statuses = [];
  const errors = [];
  service.onStatus((payload) => statuses.push(payload.status));
  service.onError((message) => errors.push(message));
  assert.deepEqual(await service.completeDegradedSession(service.xmpp), { jid: ownJid, status: "degraded" });
  assert.equal(published, false);
  assert.deepEqual(statuses, ["degraded"]);
  assert.equal(errors.some((message) => message.includes("spaces forbidden")), true);
  assert.equal(errors.some((message) => message.includes("mail unavailable")), true);
  await assert.rejects(service.sendMessage({
    to: "bob@b.example",
    body: "Hallo",
    kind: "direct",
  }), /eingeschränkten Login/);
  await service.markDisplayed("space@a.example/channel", 1);
});
