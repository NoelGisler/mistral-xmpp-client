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

test("Ein leerer Server bietet das Konto-Aufsetzen an, ohne etwas zu registrieren", async () => {
  const order = [];
  nativeMock(async (command) => {
    if (command === "logging_write") return;
    order.push(`native:${command}`);
    if (command === "mls_identity") return null;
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
        throw new Error(`Unerwarteter IQ ${child.getName()}`);
      },
    },
  };
  try {
    assert.deepEqual(await service.initializeMlsDevice(xmpp), { status: "linking" });
    assert.deepEqual(order, ["native:mls_identity", "devices"]);
    assert.equal(service.deviceLinkState.canCreateIdentity, true);
    assert.match(service.deviceLinkState.message, /Konto mit diesem Gerät auf/);
  } finally {
    delete globalThis.window;
  }
});

test("Eine vorhandene lokale Identität wird bei leerem Server nicht automatisch registriert", async () => {
  nativeMock(async (command) => {
    if (command === "logging_write") return;
    if (command === "mls_identity") return identity;
    throw new Error(`Unerwarteter Befehl ${command}`);
  });
  const service = new XmppService();
  service.account = identity.account;
  const xmpp = {
    iqCaller: {
      request: async (iq) => {
        const child = iq.getChildElements()[0];
        if (child.getName() === "devices") {
          return xml("iq", { type: "result" }, xml("devices", { xmlns: "urn:xmpp:mls:0" }));
        }
        throw new Error(`Unerwarteter IQ ${child.getName()}`);
      },
    },
  };
  try {
    assert.deepEqual(await service.initializeMlsDevice(xmpp), { status: "linking" });
    assert.equal(service.deviceLinkState.canCreateIdentity, true);
  } finally {
    delete globalThis.window;
  }
});

test("Das Konto wird erst auf ausdrücklichen Auftrag eingerichtet und registriert", async () => {
  const order = [];
  nativeMock(async (command) => {
    if (command === "logging_write") return;
    order.push(`native:${command}`);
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
  service.xmpp = xmpp;
  service.completeConnectedSession = async () => ({ jid: "alice@a.example/phone", status: "connected" });
  try {
    assert.deepEqual(
      await service.createMlsIdentity(),
      { jid: "alice@a.example/phone", status: "connected" },
    );
    assert.deepEqual(order, ["native:mls_initialize", "register"]);
    assert.equal(service.deviceLinkState, null);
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
    assert.deepEqual(await service.initializeMlsDevice(requestFor("active")), { status: "ready", replace: false });
    assert.deepEqual(await service.initializeMlsDevice(requestFor("dormant")), { status: "ready", replace: true });
  } finally {
    delete globalThis.window;
  }
});

test("Eine Identitätsdifferenz mit lokalen Daten bietet lokales Löschen statt automatisches Löschen", async () => {
  let deletions = 0;
  nativeMock(async (command) => {
    if (command === "mls_identity") return identity;
    if (command === "mls_pending_reset") return null;
    if (command === "mls_delete_orphaned_identity") {
      deletions += 1;
      return false;
    }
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
    assert.deepEqual(await service.initializeMlsDevice(xmpp), { status: "linking" });
    assert.equal(deletions, 1);
    assert.match(service.deviceLinkState.message, /roten Knopf/);
  } finally {
    delete globalThis.window;
  }
});

test("Ein verwaister lokaler Identitätsrest wird vor dem Pairing-Angebot gelöscht", async () => {
  let identityReads = 0;
  let deletions = 0;
  nativeMock(async (command, args) => {
    if (command === "mls_identity") {
      identityReads += 1;
      return identityReads === 1 ? identity : null;
    }
    if (command === "mls_pending_reset") return null;
    if (command === "mls_delete_orphaned_identity") {
      deletions += 1;
      assert.equal(args.serverIdentityKey, "YW5kZXJl");
      return true;
    }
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
    assert.deepEqual(await service.initializeMlsDevice(xmpp), { status: "linking" });
    assert.equal(deletions, 1);
    assert.equal(identityReads, 2);
    assert.equal(service.deviceLinkState.deviceId, "");
  } finally {
    delete globalThis.window;
  }
});

test("Eine vorhandene Server-Identität bietet Pairing an, ohne vorher zu registrieren", async () => {
  nativeMock(async (command) => {
    if (command === "mls_identity") return null;
    if (command === "mls_pending_reset") return null;
    throw new Error(`Unerwarteter Befehl ${command}`);
  });
  const service = new XmppService();
  service.account = identity.account;
  const xmpp = {
    iqCaller: {
      request: async (iq) => {
        const child = iq.getChildElements()[0];
        if (child.getName() === "devices") {
          return xml("iq", { type: "result" },
            xml("devices", {
              xmlns: "urn:xmpp:mls:0",
              "identity-key": "YW5kZXJl",
            }));
        }
        throw new Error(`Unerwarteter IQ ${child.getName()}`);
      },
    },
  };
  try {
    assert.deepEqual(await service.initializeMlsDevice(xmpp), { status: "linking" });
    assert.equal(service.deviceLinkState.deviceId, "");
    assert.equal(service.deviceLinkState.certificateReady, false);
    assert.match(service.deviceLinkState.message, /Möchtest du den Code anzeigen/);
  } finally {
    delete globalThis.window;
  }
});
