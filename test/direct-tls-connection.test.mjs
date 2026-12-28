import test from "node:test";
import assert from "node:assert/strict";
import { client } from "@xmpp/client";
import {
  DirectTlsConnection,
  directTlsSocketParameters,
  installDirectTlsTransport,
} from "../.test-dist/direct-tls-connection.js";
import { resolveDirectTlsService } from "../.test-dist/xmpp-service.js";

function nativeMock(handler) {
  globalThis.window = {
    __TAURI_INTERNALS__: {
      invoke: async (command, args) => handler(command, args),
    },
  };
}

test("Direct-TLS-Transport wird auf dem Prototype gefunden und mit Domain und CA verbunden", async () => {
  const calls = [];
  nativeMock(async (command, args) => {
    calls.push({ command, args });
    if (command === "direct_tls_connect") return 7;
    if (command === "direct_tls_read") return new Promise(() => undefined);
    if (command === "direct_tls_close") return null;
    throw new Error(`Unerwarteter Befehl ${command}`);
  });
  try {
    const service = "xmpps://xmpp.example.net:5443";
    const xmpp = client({ service, domain: "example.org" });
    installDirectTlsTransport(xmpp, {
      domain: "example.org",
      caCertificatePem: "test-ca",
    });
    assert.equal(xmpp._findTransport(service), DirectTlsConnection);
    assert.deepEqual(xmpp.socketParameters(service), {
      host: "xmpp.example.net",
      port: 5443,
      serverName: "example.org",
      caCertificatePem: "test-ca",
    });
    assert.deepEqual(DirectTlsConnection.prototype.socketParameters(service), {
      host: "xmpp.example.net",
      port: 5443,
      serverName: "xmpp.example.net",
    });
    assert.equal(DirectTlsConnection.prototype.socketParameters("wss://example.org/xmpp"), undefined);
    assert.equal(directTlsSocketParameters("xmpps://[::1]:5223").host, "::1");

    await xmpp.connect(service);
    assert.equal(xmpp.Transport, DirectTlsConnection);
    assert.deepEqual(calls[0], {
      command: "direct_tls_connect",
      args: {
        host: "xmpp.example.net",
        port: 5443,
        serverName: "example.org",
        caCertificatePem: "test-ca",
      },
    });
    xmpp.reconnect.stop();
    await new Promise((resolve) => {
      xmpp.socket.on("close", resolve);
      xmpp.socket.end();
    });
  } finally {
    delete globalThis.window;
  }
});

test("SRV-Autodetect aendert nur Host und Port, nicht den TLS-Namen der JID-Domain", async () => {
  const calls = [];
  nativeMock(async (command, args) => {
    calls.push({ command, args });
    if (command === "direct_tls_autodetect") {
      return { host: "xmpp.example.net", port: 5443, source: "SRV _xmpps-client._tcp.example.org" };
    }
    throw new Error(`Unerwarteter Befehl ${command}`);
  });
  try {
    const url = await resolveDirectTlsService("", "example.org");
    assert.equal(url.hostname, "xmpp.example.net");
    assert.equal(url.port, "5443");
    assert.deepEqual(calls, [{
      command: "direct_tls_autodetect",
      args: { domain: "example.org" },
    }]);

    const xmpp = client({ service: url.toString(), domain: "example.org" });
    installDirectTlsTransport(xmpp, { domain: "example.org" });
    assert.equal(xmpp._findTransport(url.toString()), DirectTlsConnection);
    assert.deepEqual(xmpp.socketParameters(url.toString()), {
      host: "xmpp.example.net",
      port: 5443,
      serverName: "example.org",
      caCertificatePem: undefined,
    });
  } finally {
    delete globalThis.window;
  }
});

test("Eine manuelle Direct-TLS-URL ueberspringt die Autodetect-Abfrage", async () => {
  const calls = [];
  nativeMock(async (command) => {
    calls.push(command);
    throw new Error("Autodetect darf nicht aufgerufen werden");
  });
  try {
    const url = await resolveDirectTlsService(" xmpps://localhost:5223 ", "example.org");
    assert.equal(url.hostname, "localhost");
    assert.equal(url.port, "5223");
    assert.deepEqual(calls, []);
  } finally {
    delete globalThis.window;
  }
});

test("Ungueltige Autodetect-Ziele werden vor dem Verbindungsaufbau abgelehnt", async () => {
  nativeMock(async () => ({ host: "bad/host", port: 5223, source: "test" }));
  try {
    await assert.rejects(
      resolveDirectTlsService(undefined, "example.org"),
      /ungültiges Ziel/,
    );
  } finally {
    delete globalThis.window;
  }
});
