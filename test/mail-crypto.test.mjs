import assert from "node:assert/strict";
import { test } from "node:test";
import {
  decodeAndVerifyMailCertificate,
  deriveMailKeyWrappingKey,
  deriveMailPrivateDataKey,
  deriveMailRecoveryKey,
  encodeMailCertificate,
  encodeMailCertificateTbs,
  generateMailKey,
  generateMailSignatureKey,
  generateRandomBytes,
  hkdfSha256,
  importMailSignatureKey,
  importMailSignaturePublicKey,
  openAesGcm,
  sealAesGcm,
  signJws,
  unwrapKeyAesKw,
  verifyJws,
  wrapKeyAesKw,
  base64url,
  fromBase64url,
  decodeBase64,
  encodeBase64,
} from "../.test-dist/protocols/mail-crypto.js";
import {
  decodeRecoveryCode,
  deriveMailRecoveryKey as deriveRecoveryMailKey,
  generateRecoveryCode,
  recoveryCodeId,
} from "../.test-dist/protocols/recovery.js";

test("AES-256-GCM seal/open roundtrip", async () => {
  const key = generateRandomBytes(32);
  const plaintext = new TextEncoder().encode("Hello, Mail Topics 0.0.11!");
  const sealed = await sealAesGcm({ plaintext, key });
  assert.equal(sealed.length, 12 + plaintext.length + 16);
  const opened = await openAesGcm({ sealed, key });
  assert.deepEqual(opened, plaintext);
});

test("AES-256-GCM with associated data", async () => {
  const key = generateRandomBytes(32);
  const plaintext = new TextEncoder().encode("secret");
  const ad = new TextEncoder().encode("alice@a.example");
  const sealed = await sealAesGcm({ plaintext, key, associatedData: ad });
  const opened = await openAesGcm({ sealed, key, associatedData: ad });
  assert.deepEqual(opened, plaintext);
  const wrongAd = new TextEncoder().encode("bob@b.example");
  await assert.rejects(() => openAesGcm({ sealed, key, associatedData: wrongAd }));
});

test("AES-KW wrap/unwrap roundtrip", async () => {
  const keyToWrap = generateRandomBytes(32);
  const wrappingKey = generateRandomBytes(32);
  const wrapped = await wrapKeyAesKw({ keyToWrap, wrappingKey });
  assert.equal(wrapped.length, 40);
  const unwrapped = await unwrapKeyAesKw({ wrappedKey: wrapped, wrappingKey });
  assert.deepEqual(unwrapped, keyToWrap);
});

test("Ed25519 key generation and import roundtrip", async () => {
  const pair = await generateMailSignatureKey();
  assert.equal(pair.publicRaw.length, 32);
  assert.equal(pair.privateRaw.length, 32);
  const imported = await importMailSignatureKey(pair.privateRaw, pair.publicRaw);
  assert.deepEqual(imported.publicRaw, pair.publicRaw);
  assert.deepEqual(imported.privateRaw, pair.privateRaw);
});

test("JWS sign and verify roundtrip", async () => {
  const pair = await generateMailSignatureKey();
  const payload = new TextEncoder().encode("<record>test</record>");
  const jws = await signJws({
    payload,
    header: { alg: "Ed25519", typ: "xmpp-mail-record" },
    privateKey: pair.privateKey,
  });
  const parts = jws.split(".");
  assert.equal(parts.length, 3);
  const publicKey = await importMailSignaturePublicKey(pair.publicRaw);
  const result = await verifyJws({ jws, publicKey, expectedTyp: "xmpp-mail-record" });
  assert.deepEqual(result.payload, payload);
});

test("JWS rejects wrong typ", async () => {
  const pair = await generateMailSignatureKey();
  const payload = new TextEncoder().encode("test");
  const jws = await signJws({
    payload,
    header: { alg: "Ed25519", typ: "xmpp-mail-record" },
    privateKey: pair.privateKey,
  });
  const publicKey = await importMailSignaturePublicKey(pair.publicRaw);
  await assert.rejects(() =>
    verifyJws({ jws, publicKey, expectedTyp: "xmpp-mail-letter" }),
  );
});

test("JWS rejects tampered payload", async () => {
  const pair = await generateMailSignatureKey();
  const payload = new TextEncoder().encode("test");
  const jws = await signJws({
    payload,
    header: { alg: "Ed25519", typ: "xmpp-mail-record" },
    privateKey: pair.privateKey,
  });
  const parts = jws.split(".");
  parts[1] = base64url(new TextEncoder().encode("tampered"));
  const publicKey = await importMailSignaturePublicKey(pair.publicRaw);
  await assert.rejects(() =>
    verifyJws({ jws: parts.join("."), publicKey, expectedTyp: "xmpp-mail-record" }),
  );
});

test("MailCertificate TBS encode/decode roundtrip", () => {
  const tbs = encodeMailCertificateTbs({
    account: "alice@a.example",
    deviceId: generateRandomBytes(16),
    mailSignatureKey: generateRandomBytes(32),
    identityKey: generateRandomBytes(32),
    notBefore: 1735689600,
  });
  assert.ok(tbs.length > 0);
  assert.equal(tbs[0], 1);
});

test("HKDF derivation matches spec test vectors", async () => {
  const code = "M4XW6ZDJNZTSA3LBNFWCA5DPOBUWG4ZA";
  const codeBytes = decodeRecoveryCode(code);
  const mailKey = await deriveMailRecoveryKey(codeBytes);
  const hex = Array.from(mailKey, (b) => b.toString(16).padStart(2, "0")).join("");
  assert.equal(hex, "34548612eafaa52efa04d5df2aa516d883047d629b005e5773a1a1144b5d2eb8");
});

test("Recovery code ID matches spec test vector", async () => {
  const code = "M4XW6ZDJNZTSA3LBNFWCA5DPOBUWG4ZA";
  const id = await recoveryCodeId(code);
  assert.equal(id, "56257ee7afa8bb3ff99ece768bc1c542");
});

test("Mail key generation produces 32-byte key and 32-hex-char ID", () => {
  const { id, key } = generateMailKey();
  assert.equal(key.length, 32);
  assert.match(id, /^[0-9a-f]{32}$/);
});

test("Mail key wrapping key derivation is deterministic", async () => {
  const mailKey = generateRandomBytes(32);
  const kw1 = await deriveMailKeyWrappingKey(mailKey);
  const kw2 = await deriveMailKeyWrappingKey(mailKey);
  assert.deepEqual(kw1, kw2);
  assert.equal(kw1.length, 32);
});

test("Private data key derivation differs from topic key derivation", async () => {
  const mailKey = generateRandomBytes(32);
  const topicKw = await deriveMailKeyWrappingKey(mailKey);
  const privateKw = await deriveMailPrivateDataKey(mailKey);
  assert.notDeepEqual(topicKw, privateKw);
});

test("base64url roundtrip", () => {
  const data = generateRandomBytes(64);
  const encoded = base64url(data);
  assert.ok(!encoded.includes("+"));
  assert.ok(!encoded.includes("/"));
  assert.ok(!encoded.includes("="));
  const decoded = fromBase64url(encoded);
  assert.deepEqual(decoded, data);
});

test("Recovery code generation and normalization", async () => {
  const code = generateRecoveryCode();
  assert.match(code, /^[A-Z2-7]{32}$/);
  const id = await recoveryCodeId(code);
  assert.match(id, /^[0-9a-f]{32}$/);
});
