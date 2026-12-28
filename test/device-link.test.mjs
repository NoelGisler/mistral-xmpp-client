import test from "node:test";
import assert from "node:assert/strict";
import xml from "@xmpp/xml";
import { XmppService } from "../.test-dist/xmpp-service.js";

const account = "alice@a.example";
const ownJid = "alice@a.example/phone";
const identity = {
  account,
  device_id: "a1b2c3d4e5f60718293a4b5c6d7e8f90",
  identity_public_key: "aWRlbnRpdHk=",
  signature_public_key: "c2lnbmF0dXJl",
  certificate: "Y2VydGlmaWNhdGU=",
};
const pending = {
  account,
  device_id: "b2c3d4e5f60718293a4b5c6d7e8f90a1",
  signature_public_key: "c2lnbmF0dXJlLW5ldQ==",
  commitment: "Y29tbWl0bWVudA==",
  created_at: 1,
};

function nativeMock(handler) {
  globalThis.window = {
    __TAURI_INTERNALS__: {
      invoke: async (command, args) => {
        if (command === "logging_write") return null;
        return handler(command, args);
      },
    },
  };
}

function serviceWith(xmpp) {
  const service = new XmppService();
  service.account = account;
  service.ownJid = ownJid;
  service.xmpp = xmpp;
  return service;
}

function result() {
  return xml("iq", { type: "result" });
}

test("Neues Gerät reveals, zeigt den Code und bestätigt das Zertifikat ausdrücklich", async () => {
  const order = [];
  nativeMock(async (command, args) => {
    order.push(`native:${command}`);
    if (command === "mls_identity") return null;
    if (command === "mls_reveal_link") return "bmV3LW5vbmNl";
    if (command === "mls_link_number") {
      assert.equal(args.existingNonce, "ZXhpc3Rpbmctbm9uY2U=");
      return "827876";
    }
    if (command === "mls_complete_link") {
      assert.equal(args.certificate, "Y2VydA==");
      assert.equal(args.expectedIdentityKey, identity.identity_public_key);
      return identity;
    }
    throw new Error(`Unerwarteter Befehl ${command}`);
  });
  const xmpp = {
    iqCaller: {
      request: async (iq) => {
        const child = iq.getChildElements()[0];
        order.push(child.getName());
        return result();
      },
    },
  };
  const service = serviceWith(xmpp);
  service.deviceLink = {
    deviceId: pending.device_id,
    code: null,
    certificateReady: false,
    canCreateIdentity: false,
    message: "waiting",
  };
  service.linkIdentityKey = identity.identity_public_key;
  service.completeConnectedSession = async () => ({ jid: ownJid, status: "connected" });
  try {
    assert.equal(await service.handleDeviceLinkStanza(xmpp, xml("message", {
      type: "normal",
      from: account,
    }, xml("confirm", {
      xmlns: "urn:xmpp:mls:0",
      device: pending.device_id,
      "identity-key": identity.identity_public_key,
      nonce: "ZXhpc3Rpbmctbm9uY2U=",
    }))), true);
    assert.equal(service.deviceLinkState.code, "827 876");
    assert.deepEqual(order, [
      "native:mls_reveal_link",
      "reveal",
      "native:mls_link_number",
    ]);

    await service.handleDeviceListNotification(xml("message", {
      type: "headline",
      from: account,
      to: ownJid,
    }, xml("devices", {
      xmlns: "urn:xmpp:mls:0",
      "identity-key": identity.identity_public_key,
    }, xml("device", {
      id: pending.device_id,
      status: "active",
    }, xml("certificate", {}, "Y2VydA==")))));
    assert.equal(service.deviceLinkState.certificateReady, true);
    assert.deepEqual(await service.completeDeviceLink(), { jid: ownJid, status: "connected" });
    assert.equal(service.deviceLinkState, null);
  } finally {
    delete globalThis.window;
  }
});

test("Pairing-Statusaktualisierung erhält den angezeigten Code", async () => {
  nativeMock(async (command) => {
    if (command === "mls_pending_link") return pending;
    throw new Error(`Unerwarteter Befehl ${command}`);
  });
  const xmpp = {
    iqCaller: {
      request: async () => xml("iq", { type: "result" }, xml("devices", {
        xmlns: "urn:xmpp:mls:0",
        "identity-key": identity.identity_public_key,
      }, xml("device", {
        id: pending.device_id,
        status: "pending",
      }))),
    },
  };
  const service = serviceWith(xmpp);
  service.deviceLink = {
    deviceId: pending.device_id,
    code: "827 876",
    certificateReady: false,
    canCreateIdentity: false,
    message: "Gib diesen Code auf dem Bestandsgerät ein.",
  };
  service.linkIdentityKey = identity.identity_public_key;
  try {
    await service.retryDeviceLink();
    assert.equal(service.deviceLinkState.code, "827 876");
    assert.equal(service.deviceLinkState.certificateReady, false);
  } finally {
    delete globalThis.window;
  }
});

test("Bestandsgerät bestätigt erst nach Reveal und eingegebenem Code", async () => {
  const order = [];
  nativeMock(async (command, args) => {
    order.push(`native:${command}`);
    if (command === "mls_identity") return identity;
    if (command === "mls_begin_approval") {
      assert.equal(args.signatureScheme, "0x0807");
      return "ZXhpc3Rpbmctbm9uY2U=";
    }
    if (command === "mls_approve_link") {
      assert.equal(args.enteredCode, "827876");
      return "Y2VydA==";
    }
    throw new Error(`Unerwarteter Befehl ${command}`);
  });
  const xmpp = {
    iqCaller: {
      request: async (iq) => {
        order.push(iq.getChildElements()[0].getName());
        return result();
      },
    },
  };
  const service = serviceWith(xmpp);
  service.linkRequests.set(pending.device_id, {
    deviceId: pending.device_id,
    stage: "pending",
    signatureKey: pending.signature_public_key,
    signatureScheme: "0x0807",
    commitment: pending.commitment,
  });
  try {
    await service.beginDeviceApproval(pending.device_id);
    assert.equal(service.deviceLinkRequests[0].stage, "confirm-sent");
    assert.equal(await service.handleDeviceLinkStanza(xmpp, xml("message", {
      type: "normal",
      from: account,
    }, xml("reveal", {
      xmlns: "urn:xmpp:mls:0",
      device: pending.device_id,
      nonce: "bmV3LW5vbmNl",
    }))), true);
    assert.equal(service.deviceLinkRequests[0].stage, "code-required");
    await service.approveDevice(pending.device_id, "827876");
    assert.equal(service.deviceLinkRequests.length, 0);
    assert.deepEqual(order, [
      "native:mls_identity",
      "native:mls_begin_approval",
      "confirm",
      "native:mls_approve_link",
      "approve",
    ]);
  } finally {
    delete globalThis.window;
  }
});

test("Bestandsgerät übernimmt pending Anfragen aus Device-Notifications", async () => {
  nativeMock(async (command) => {
    if (command === "mls_identity") return identity;
    throw new Error(`Unerwarteter Befehl ${command}`);
  });
  const service = serviceWith({});
  try {
    assert.equal(await service.handleDeviceLinkStanza({}, xml("message", {
      type: "normal",
      from: account,
    }, xml("devices", {
      xmlns: "urn:xmpp:mls:0",
      "identity-key": identity.identity_public_key,
    },
      xml("device", { id: identity.device_id, status: "active" }),
      xml("device", {
        id: pending.device_id,
        status: "pending",
        name: "Neues Gerät",
      },
        xml("signature-key", { scheme: "0x0807" }, pending.signature_public_key),
        xml("commitment", {}, pending.commitment),
      ),
    ))), true);
    assert.equal(service.deviceLinkRequests.length, 1);
    assert.equal(service.deviceLinkRequests[0].deviceId, pending.device_id);
    assert.equal(service.deviceLinkRequests[0].stage, "pending");
  } finally {
    delete globalThis.window;
  }
});

test("Bestandsgerät übernimmt pending Anfragen aus der Login-Geräteliste", async () => {
  nativeMock(async (command) => {
    if (command === "mls_identity") return identity;
    throw new Error(`Unerwarteter Befehl ${command}`);
  });
  const xmpp = {
    iqCaller: {
      request: async () => xml("iq", { type: "result" }, xml("devices", {
        xmlns: "urn:xmpp:mls:0",
        "identity-key": identity.identity_public_key,
      },
        xml("device", { id: identity.device_id, status: "active" }),
        xml("device", {
          id: pending.device_id,
          status: "pending",
          name: "Neues Gerät",
        },
          xml("signature-key", { scheme: "0x0807" }, pending.signature_public_key),
          xml("commitment", {}, pending.commitment),
        ),
      )),
    },
  };
  const service = serviceWith(xmpp);
  try {
    assert.deepEqual(await service.initializeMlsDevice(xmpp), { status: "ready", replace: false });
    assert.equal(service.deviceLinkRequests.length, 1);
    assert.equal(service.deviceLinkRequests[0].deviceId, pending.device_id);
    assert.equal(service.deviceLinkRequests[0].stage, "pending");
  } finally {
    delete globalThis.window;
  }
});

test("Neues Gerät startet ohne Identität und löscht eine vorhandene lokale Identität ohne Bestätigungstext", async () => {
  let identityAvailable = false;
  const events = [];
  nativeMock(async (command) => {
    if (command === "mls_identity") return identityAvailable ? identity : null;
    if (command === "mls_delete_identity") {
      events.push("delete-local");
      return true;
    }
    throw new Error(`Unerwarteter Befehl ${command}`);
  });
  const service = serviceWith({});
  let retries = 0;
  service.retryDeviceLink = async () => { retries += 1; };
  try {
    await service.requestNewDevicePairing();
    assert.equal(retries, 1);
    identityAvailable = true;
    await service.requestNewDevicePairing();
    assert.deepEqual(events, ["delete-local"]);
    assert.equal(retries, 2);
  } finally {
    delete globalThis.window;
  }
});

test("Lokales Löschen entfernt kein Server-Gerät", async () => {
  const events = [];
  nativeMock(async (command) => {
    if (command === "mls_identity") return identity;
    if (command === "mls_delete_identity") {
      events.push("delete-local");
      return true;
    }
    throw new Error(`Unerwarteter Befehl ${command}`);
  });
  const xmpp = {
    iqCaller: {
      request: async () => { throw new Error("Unerwarteter Server-Eingriff"); },
    },
  };
  const service = serviceWith(xmpp);
  service.retryDeviceLink = async () => { events.push("retry"); };
  try {
    await service.requestNewDevicePairing();
    assert.deepEqual(events, ["delete-local", "retry"]);
  } finally {
    delete globalThis.window;
  }
});

test("Nach dem lokalen Löschen erklärt ein fehlgeschlagener Retry die erneute Anmeldung", async () => {
  const events = [];
  nativeMock(async (command) => {
    if (command === "mls_identity") return identity;
    if (command === "mls_delete_identity") {
      events.push("delete-local");
      return true;
    }
    throw new Error(`Unerwarteter Befehl ${command}`);
  });
  const xmpp = {
    iqCaller: {
      request: async () => { throw new Error("Unerwarteter Server-Eingriff"); },
    },
  };
  const service = serviceWith(xmpp);
  service.retryDeviceLink = async () => {
    events.push("retry");
    throw new Error("forbidden");
  };
  try {
    await assert.rejects(
      service.requestNewDevicePairing(),
      /kein Server-Gerät gelöscht[\s\S]*erneut an[\s\S]*anderes bestehendes Gerät/,
    );
    assert.deepEqual(events, ["delete-local", "retry"]);
  } finally {
    delete globalThis.window;
  }
});

test("Fehlt das lokale Löschen, bleibt der Pairing-Retry aus", async () => {
  let serverRequests = 0;
  nativeMock(async (command) => {
    if (command === "mls_identity") return identity;
    if (command === "mls_delete_identity") return false;
    throw new Error(`Unerwarteter Befehl ${command}`);
  });
  const xmpp = {
    iqCaller: {
      request: async () => {
        serverRequests += 1;
        throw new Error("Unerwarteter Server-Eingriff");
      },
    },
  };
  const service = serviceWith(xmpp);
  let retries = 0;
  service.retryDeviceLink = async () => { retries += 1; };
  try {
    await assert.rejects(
      service.requestNewDevicePairing(),
      /lokale MLS-Identität konnte nicht gelöscht/,
    );
    assert.equal(serverRequests, 0);
    assert.equal(retries, 0);
  } finally {
    delete globalThis.window;
  }
});

test("Settings aktualisiert Pairing-Anfragen über die Geräteliste", async () => {
  nativeMock(async (command) => {
    if (command === "mls_identity") return identity;
    throw new Error(`Unerwarteter Befehl ${command}`);
  });
  const xmpp = {
    iqCaller: {
      request: async (iq) => {
        const request = iq.getChildElements()[0];
        assert.equal(request.getName(), "devices");
        assert.equal(request.attrs.device, identity.device_id);
        return xml("iq", { type: "result" }, xml("devices", {
          xmlns: "urn:xmpp:mls:0",
          "identity-key": identity.identity_public_key,
        },
          xml("device", { id: identity.device_id, status: "active" }),
          xml("device", {
            id: pending.device_id,
            status: "pending",
            name: "Neues Gerät",
          },
            xml("signature-key", { scheme: "0x0807" }, pending.signature_public_key),
            xml("commitment", {}, pending.commitment),
          ),
        ));
      },
    },
  };
  const service = serviceWith(xmpp);
  try {
    await service.refreshDeviceLinkRequests();
    assert.equal(service.deviceLinkRequests.length, 1);
    assert.equal(service.deviceLinkRequests[0].deviceId, pending.device_id);
    assert.equal(service.deviceLinkRequests[0].stage, "pending");
  } finally {
    delete globalThis.window;
  }
});

test("Falscher Code entfernt die pending Registrierung", async () => {
  nativeMock(async (command) => {
    if (command === "mls_approve_link") throw new Error("link code mismatch; pending device must be removed");
    throw new Error(`Unerwarteter Befehl ${command}`);
  });
  const sent = [];
  const xmpp = {
    iqCaller: {
      request: async (iq) => {
        sent.push(iq.getChildElements()[0].getName());
        return result();
      },
    },
  };
  const service = serviceWith(xmpp);
  service.linkRequests.set(pending.device_id, {
    deviceId: pending.device_id,
    stage: "code-required",
    newNonce: "bmV3LW5vbmNl",
  });
  try {
    await assert.rejects(service.approveDevice(pending.device_id, "000000"), /link code mismatch/);
    assert.deepEqual(sent, ["remove-device"]);
    assert.equal(service.deviceLinkRequests.length, 0);
  } finally {
    delete globalThis.window;
  }
});

test("Reset committed erst nach aktivem registered-Result", async () => {
  let committed = false;
  nativeMock(async (command, args) => {
    if (command === "mls_prepare_reset") return identity;
    if (command === "mls_commit_reset") {
      assert.equal(args.expectedIdentityKey, identity.identity_public_key);
      committed = true;
      return identity;
    }
    throw new Error(`Unerwarteter Befehl ${command}`);
  });
  const xmpp = {
    iqCaller: {
      request: async (iq) => {
        const child = iq.getChildElements()[0];
        assert.equal(child.getName(), "reset-identity");
        return xml("iq", { type: "result" },
          xml("registered", { xmlns: "urn:xmpp:mls:0", status: "active" }));
      },
    },
  };
  const service = serviceWith(xmpp);
  try {
    await service.resetMlsIdentity(xmpp);
    assert.equal(committed, true);
  } finally {
    delete globalThis.window;
  }
});

test("Fehlgeschlagener Reset bricht das Staging ab", async () => {
  let aborted = false;
  nativeMock(async (command) => {
    if (command === "mls_prepare_reset") return identity;
    if (command === "mls_abort_reset") {
      aborted = true;
      return true;
    }
    throw new Error(`Unerwarteter Befehl ${command}`);
  });
  const xmpp = {
    iqCaller: {
      request: async () => { throw new Error("forbidden"); },
    },
  };
  const service = serviceWith(xmpp);
  try {
    await assert.rejects(service.resetMlsIdentity(xmpp), /forbidden/);
    assert.equal(aborted, true);
  } finally {
    delete globalThis.window;
  }
});

test("Reset benötigt die ausdrückliche RESET-Bestätigung", async () => {
  const service = new XmppService();
  await assert.rejects(service.connect({
    jid: account,
    password: "test",
    resetIdentity: true,
    resetConfirmation: "nicht RESET",
  }), /RESET/);
});

test("Ein serverseitig bestätigter staged Reset wird ohne Altidentität abgeschlossen", async () => {
  let identityReads = 0;
  nativeMock(async (command, args) => {
    if (command === "mls_identity") {
      identityReads += 1;
      return identityReads === 1 ? null : identity;
    }
    if (command === "mls_pending_reset") return identity;
    if (command === "mls_commit_reset") {
      assert.equal(args.expectedIdentityKey, identity.identity_public_key);
      return identity;
    }
    throw new Error(`Unerwarteter Befehl ${command}`);
  });
  let deviceRequests = 0;
  const xmpp = {
    iqCaller: {
      request: async () => {
        deviceRequests += 1;
        return xml("iq", { type: "result" }, xml("devices", {
          xmlns: "urn:xmpp:mls:0",
          "identity-key": identity.identity_public_key,
        }, ...(deviceRequests === 1 ? [] : [xml("device", {
          id: identity.device_id,
          status: "active",
        })])));
      },
    },
  };
  const service = serviceWith(xmpp);
  try {
    assert.deepEqual(await service.initializeMlsDevice(xmpp), { status: "ready", replace: false });
    assert.equal(deviceRequests, 2);
  } finally {
    delete globalThis.window;
  }
});

test("Fremde, falsch adressierte und weitergeleitete Device-Notifications werden ignoriert", async () => {
  const service = serviceWith({});
  const confirm = xml("confirm", {
    xmlns: "urn:xmpp:mls:0",
    device: pending.device_id,
    "identity-key": identity.identity_public_key,
    nonce: "bm9uY2U=",
  });
  const foreign = xml("message", {
    type: "headline",
    from: "bob@b.example",
    to: ownJid,
  }, confirm);
  const forwarded = xml("message", {
    type: "headline",
    from: account,
    to: ownJid,
  }, xml("forwarded", { xmlns: "urn:xmpp:forward:0" }, confirm));
  const wrongRecipient = xml("message", {
    type: "normal",
    from: account,
    to: "bob@b.example/phone",
  }, confirm);
  assert.equal(await service.handleDeviceLinkStanza({}, foreign), false);
  assert.equal(await service.handleDeviceLinkStanza({}, forwarded), false);
  assert.equal(await service.handleDeviceLinkStanza({}, wrongRecipient), false);
});
