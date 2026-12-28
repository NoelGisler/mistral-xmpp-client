import test from "node:test";
import assert from "node:assert/strict";
import {
  getLogText,
  installErrorHooks,
  logError,
  logLine,
  onLog,
} from "../.test-dist/logger.js";

test("Logpuffer formatiert Einträge, ersetzt Zeilenumbrüche und benachrichtigt Listener", () => {
  let notifications = 0;
  const unsubscribe = onLog(() => { notifications += 1; });
  logLine("erste Zeile\nzweite Zeile", "DEBUG");
  logError("Login", new Error("forbidden"));
  unsubscribe();
  logLine("nach dem Unsubscribe");
  const text = getLogText();
  assert.match(text, /\[DEBUG\] erste Zeile zweite Zeile/);
  assert.match(text, /\[ERROR\] Login: forbidden/);
  assert.match(text, /nach dem Unsubscribe/);
  assert.equal(notifications, 2);
});

test("Globale Error-Hooks sind ohne Browser-Fenster sicher", () => {
  assert.doesNotThrow(() => installErrorHooks());
});

test("Logs entfernen Secrets und Stanza-Inhalte, aber behalten XMPP-Bedingungen", () => {
  logLine("password=TEST-SECRET", "INFO", false);
  logLine("<message><body>TEST-MESSAGE</body></message>", "INFO", false);
  logLine("-----BEGIN PGP PRIVATE KEY BLOCK-----\nTEST-KEY\n-----END PGP PRIVATE KEY BLOCK-----", "INFO", false);
  const xmppError = Object.assign(new Error("forbidden - <iq><body>TEST-MESSAGE</body></iq>"), {
    condition: "forbidden",
  });
  logError("Login", xmppError);
  const text = getLogText();
  assert.match(text, /password=\[sensible Daten entfernt\]/);
  assert.match(text, /\[XML-\/Stanza-Inhalte entfernt\]/);
  assert.match(text, /\[privater Schlüssel entfernt\]/);
  assert.match(text, /\[ERROR\] Login: forbidden/);
  assert.doesNotMatch(text, /TEST-SECRET|TEST-MESSAGE|TEST-KEY/);
});

test("Native Log-Ereignisse werden nicht erneut an das native Logging gemeldet", () => {
  const writes = [];
  globalThis.window = {
    __TAURI_INTERNALS__: {
      invoke: async (command, args) => { writes.push({ command, args }); },
    },
  };
  try {
    logLine("[rust test] bereits persistiert", "INFO", false);
    assert.deepEqual(writes, []);
    assert.match(getLogText(), /\[rust test\] bereits persistiert/);
  } finally {
    delete globalThis.window;
  }
});
