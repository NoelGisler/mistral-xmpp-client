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
    assert.deepEqual(await service.initializeMlsDevice(xmpp), { status: "ready", replace: false });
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
    assert.deepEqual(await service.initializeMlsDevice(requestFor("active")), { status: "ready", replace: false });
    assert.deepEqual(await service.initializeMlsDevice(requestFor("dormant")), { status: "ready", replace: true });
  } finally {
    delete globalThis.window;
  }
});

test("Identitätsdifferenz mit lokalen Daten bietet Identitätsauswahl statt automatischem Löschen", async () => {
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
    assert.deepEqual(await service.initializeMlsDevice(xmpp), { status: "identity-choice" });
    assert.equal(deletions, 0);
    assert.equal(service.identityChoiceState.kind, "local-conflict");
    assert.equal(service.identityChoiceState.serverIdentityKey, "YW5kZXJl");
    assert.match(service.identityChoiceState.message, /andere MLS-Identität/);
  } finally {
    delete globalThis.window;
  }
});

test("Lokale Identität ohne Server-Registrierung bietet Identitätsauswahl", async () => {
  nativeMock(async (command) => {
    if (command === "mls_identity") return identity;
    if (command === "mls_pending_reset") return null;
    throw new Error(`Unerwarteter Befehl ${command}`);
  });
  const service = new XmppService();
  service.account = identity.account;
  const xmpp = {
    iqCaller: {
      request: async () => xml("iq", { type: "result" },
        xml("devices", {
          xmlns: "urn:xmpp:mls:0",
          "identity-key": identity.identity_public_key,
        })),
    },
  };
  try {
    assert.deepEqual(await service.initializeMlsDevice(xmpp), { status: "identity-choice" });
    assert.equal(service.identityChoiceState.kind, "local-conflict");
  } finally {
    delete globalThis.window;
  }
});

test("Vorhandene Server-Identität ohne lokale Identität bietet Identitätsauswahl", async () => {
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
    assert.deepEqual(await service.initializeMlsDevice(xmpp), { status: "identity-choice" });
    assert.equal(service.identityChoiceState.kind, "no-local");
    assert.equal(service.identityChoiceState.serverIdentityKey, "YW5kZXJl");
    assert.match(service.identityChoiceState.message, /bereits eine MLS-Identität/);
  } finally {
    delete globalThis.window;
  }
});

test("choosePairWithServer löscht lokale Identität und startet Pairing", async () => {
  const events = [];
  nativeMock(async (command) => {
    if (command === "mls_identity") return identity;
    if (command === "mls_delete_identity") {
      events.push("delete-local");
      return true;
    }
    if (command === "mls_pending_link") return null;
    if (command === "mls_begin_link") {
      events.push("begin-link");
      return {
        account: identity.account,
        device_id: "b2c3d4e5f60718293a4b5c6d7e8f90a1",
        signature_public_key: "c2lnbmF0dXJlLW5ldQ==",
        commitment: "Y29tbWl0bWVudA==",
        created_at: 1,
      };
    }
    throw new Error(`Unerwarteter Befehl ${command}`);
  });
  const service = new XmppService();
  service.account = identity.account;
  service.ownJid = "alice@a.example/phone";
  service.xmpp = {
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
        if (child.getName() === "register") {
          events.push("link-register");
          return xml("iq", { type: "result" },
            xml("registered", { xmlns: "urn:xmpp:mls:0", status: "pending" }));
        }
        throw new Error(`Unerwarteter IQ ${child.getName()}`);
      },
    },
  };
  service.identityChoice = {
    kind: "local-conflict",
    serverIdentityKey: "YW5kZXJl",
    message: "Konflikt",
  };
  const statuses = [];
  service.onStatus((payload) => statuses.push(payload.status));
  try {
    await service.choosePairWithServer();
    assert.deepEqual(events, ["delete-local", "begin-link", "link-register"]);
    assert.deepEqual(statuses, ["linking"]);
    assert.equal(service.identityChoiceState, null);
  } finally {
    delete globalThis.window;
  }
});

test("chooseReplaceServer registriert vorhandene lokale Identität per Reset", async () => {
  const events = [];
  nativeMock(async (command) => {
    if (command === "mls_identity") return identity;
    throw new Error(`Unerwarteter Befehl ${command}`);
  });
  const service = new XmppService();
  service.account = identity.account;
  service.ownJid = "alice@a.example/phone";
  service.xmpp = {
    iqCaller: {
      request: async (iq) => {
        const child = iq.getChildElements()[0];
        if (child.getName() === "reset-identity") {
          events.push("reset-identity");
          assert.equal(child.attrs["identity-key"], identity.identity_public_key);
          return xml("iq", { type: "result" },
            xml("registered", { xmlns: "urn:xmpp:mls:0", status: "active" }));
        }
        throw new Error(`Unerwarteter IQ ${child.getName()}`);
      },
    },
  };
  service.identityChoice = {
    kind: "local-conflict",
    serverIdentityKey: "YW5kZXJl",
    message: "Konflikt",
  };
  service.completeConnectedSession = async () => {
    events.push("connected");
    return { jid: "alice@a.example/phone", status: "connected" };
  };
  try {
    const result = await service.chooseReplaceServer();
    assert.deepEqual(events, ["reset-identity", "connected"]);
    assert.equal(result.status, "connected");
    assert.equal(service.identityChoiceState, null);
  } finally {
    delete globalThis.window;
  }
});

test("chooseReplaceServer ohne lokale Identität nutzt den Reset-Flow", async () => {
  const events = [];
  nativeMock(async (command) => {
    if (command === "mls_identity") return null;
    if (command === "mls_prepare_reset") {
      events.push("prepare-reset");
      return identity;
    }
    if (command === "mls_commit_reset") {
      events.push("commit-reset");
      return identity;
    }
    throw new Error(`Unerwarteter Befehl ${command}`);
  });
  const service = new XmppService();
  service.account = identity.account;
  service.ownJid = "alice@a.example/phone";
  service.xmpp = {
    iqCaller: {
      request: async (iq) => {
        const child = iq.getChildElements()[0];
        if (child.getName() === "reset-identity") {
          events.push("reset-identity");
          return xml("iq", { type: "result" },
            xml("registered", { xmlns: "urn:xmpp:mls:0", status: "active" }));
        }
        throw new Error(`Unerwarteter IQ ${child.getName()}`);
      },
    },
  };
  service.identityChoice = {
    kind: "no-local",
    serverIdentityKey: "YW5kZXJl",
    message: "Konflikt",
  };
  service.completeConnectedSession = async () => {
    events.push("connected");
    return { jid: "alice@a.example/phone", status: "connected" };
  };
  try {
    const result = await service.chooseReplaceServer();
    assert.deepEqual(events, ["prepare-reset", "reset-identity", "commit-reset", "connected"]);
    assert.equal(result.status, "connected");
  } finally {
    delete globalThis.window;
  }
});
