import test from "node:test";
import assert from "node:assert/strict";
import xml from "@xmpp/xml";
import { XmppService } from "../.test-dist/xmpp-service.js";

const identity = {
  account: "alice@a.example",
  device_id: "a1b2c3d4e5f60718293a4b5c6d7e8f90",
  identity_public_key: "aWRlbnRpdHk=",
  signature_public_key: "c2lnbmF0dXJl",
  certificate: "Y2VydGlmaWNhdGU=",
};

function nativeMock(handler) {
  globalThis.window = {
    __TAURI_INTERNALS__: {
      invoke: async (command, args) => handler(command, args),
    },
  };
}

test("Service validiert die JID vor einem Verbindungsversuch", async () => {
  const service = new XmppService();
  await assert.rejects(
    service.connect({
      jid: "ungueltig",
      password: "test",
      service: "xmpps://example.org:5223",
    }),
    /name@domain/
  );
});

test("Service akzeptiert nur Direct-TLS-URLs", async () => {
  const service = new XmppService();
  await assert.rejects(
    service.connect({
      jid: "me@example.org",
      password: "test",
      service: "xmpp://localhost:5222",
    }),
    /xmpps:\/\/host/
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

test("Ein neues MLS-Gerät wird nach der Geräteliste registriert", async () => {
  const order = [];
  nativeMock(async (command) => {
    if (command === "logging_write") return;
    order.push(`native:${command}`);
    if (command === "mls_identity") return null;
    if (command === "mls_initialize") return identity;
    throw new Error(`Unerwarteter Befehl ${command}`);
  });
  const service = new XmppService();
  service.account = identity.account;
  const xmpp = {
    iqCaller: {
      request: async (iq) => {
        const child = iq.getChildElements()[0];
        order.push(child.getName());
        if (child.getName() === "devices") {
          return xml("iq", { type: "result" }, xml("devices", { xmlns: "urn:xmpp:mls:0" }));
        }
        if (child.getName() === "register") {
          assert.equal(child.attrs.device, identity.device_id);
          assert.equal(child.attrs["identity-key"], identity.identity_public_key);
          return xml("iq", { type: "result" },
            xml("registered", { xmlns: "urn:xmpp:mls:0", status: "active" }));
        }
        throw new Error(`Unerwarteter IQ ${child.getName()}`);
      },
    },
  };
  try {
    assert.equal(await service.initializeMlsDevice(xmpp), false);
    assert.deepEqual(order, [
      "native:mls_identity",
      "devices",
      "native:mls_initialize",
      "register",
    ]);
  } finally {
    delete globalThis.window;
  }
});

test("Aktive und dormante MLS-Geräte werden nicht erneut registriert", async () => {
  nativeMock(async (command) => {
    if (command === "mls_identity") return identity;
    throw new Error(`Unerwarteter Befehl ${command}`);
  });
  const requestFor = (status) => ({
    iqCaller: {
      request: async () => xml("iq", { type: "result" },
        xml("devices", {
          xmlns: "urn:xmpp:mls:0",
          "identity-key": identity.identity_public_key,
        }, xml("device", {
          xmlns: "urn:xmpp:mls:0",
          id: identity.device_id,
          status,
        }))),
    },
  });
  const service = new XmppService();
  service.account = identity.account;
  try {
    assert.equal(await service.initializeMlsDevice(requestFor("active")), false);
    assert.equal(await service.initializeMlsDevice(requestFor("dormant")), true);
  } finally {
    delete globalThis.window;
  }
});

test("Eine vorhandene Server-Identität wird nicht durch eine neue lokale Identität ersetzt", async () => {
  nativeMock(async (command) => {
    if (command === "mls_identity") return null;
    throw new Error(`Unerwarteter Befehl ${command}`);
  });
  const service = new XmppService();
  service.account = identity.account;
  const xmpp = {
    iqCaller: {
      request: async () => xml("iq", { type: "result" },
        xml("devices", {
          xmlns: "urn:xmpp:mls:0",
          "identity-key": "YW5kZXJl",
        })),
    },
  };
  try {
    await assert.rejects(service.initializeMlsDevice(xmpp), /Device-Linking oder Recovery/);
  } finally {
    delete globalThis.window;
  }
});
