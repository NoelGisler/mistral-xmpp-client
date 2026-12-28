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

test("MLS-Fehler kann ausdrücklich in einen eingeschränkten Login münden", async () => {
  const service = serviceWith();
  service.initializeMlsDevice = async () => { throw new Error("identity mismatch"); };
  service.completeDegradedSession = async () => ({ jid: ownJid, status: "degraded" });
  const errors = [];
  service.onError((message) => errors.push(message));
  assert.deepEqual(await service.completeMlsLogin({}, true), { jid: ownJid, status: "degraded" });
  assert.equal(errors.length, 1);
  assert.match(errors[0], /identity mismatch/);
});

test("Auch ein KeyPackage-/Sessionfehler kann ausdrücklich umgangen werden", async () => {
  const service = serviceWith();
  service.initializeMlsDevice = async () => ({ status: "ready", replace: false });
  service.completeConnectedSession = async () => { throw new Error("publish forbidden"); };
  service.completeDegradedSession = async () => ({ jid: ownJid, status: "degraded" });
  assert.deepEqual(await service.completeMlsLogin({}, true), { jid: ownJid, status: "degraded" });
});

test("Der normale MLS-Login bleibt unverändert", async () => {
  const service = serviceWith();
  service.initializeMlsDevice = async () => ({ status: "ready", replace: true });
  service.completeConnectedSession = async (xmpp, replace) => {
    assert.equal(replace, true);
    return { jid: ownJid, status: "connected" };
  };
  service.completeDegradedSession = async () => { throw new Error("unexpected degraded login"); };
  assert.deepEqual(await service.completeMlsLogin({}, false), { jid: ownJid, status: "connected" });
});

test("MLS-Fehler bleibt ohne ausdrückliche Zustimmung fatal", async () => {
  const service = serviceWith();
  let degraded = false;
  service.initializeMlsDevice = async () => { throw new Error("identity mismatch"); };
  service.completeDegradedSession = async () => {
    degraded = true;
    return { jid: ownJid, status: "degraded" };
  };
  await assert.rejects(service.completeMlsLogin({}, false), /identity mismatch/);
  assert.equal(degraded, false);
});

test("Linking kann ausdrücklich umgangen werden, ohne den Standardpfad zu ändern", async () => {
  const service = serviceWith();
  service.initializeMlsDevice = async () => ({ status: "linking" });
  service.completeDegradedSession = async () => ({ jid: ownJid, status: "degraded" });
  assert.deepEqual(await service.completeMlsLogin({}, true), { jid: ownJid, status: "degraded" });
  assert.deepEqual(await service.completeMlsLogin({}, false), { jid: ownJid, status: "linking" });
});

test("Eingeschränkter Login bleibt best-effort und blockiert MLS-Versand", async () => {
  const service = serviceWith();
  let published = false;
  service.publishKeyPackages = async () => { published = true; };
  service.requestSpaceList = async () => { throw new Error("spaces forbidden"); };
  service.mail = { initialize: async () => { throw new Error("mail unavailable"); } };
  const statuses = [];
  const errors = [];
  service.onStatus((payload) => statuses.push(payload.status));
  service.onError((message) => errors.push(message));
  assert.deepEqual(await service.continueDegraded(), { jid: ownJid, status: "degraded" });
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
