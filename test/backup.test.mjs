import assert from "node:assert/strict";
import { test } from "node:test";
import xml from "@xmpp/xml";
import {
  BACKUP_LIBRARY,
  BACKUP_NAMESPACE,
  backupCodeId,
  buildBackupCommit,
  buildBackupContent,
  buildBackupCopy,
  buildBackupEntry,
  buildBackupGone,
  buildBackupListRequest,
  buildBackupSaved,
  buildBackupSecret,
  buildBackupStateRequest,
  buildBackupUpload,
  buildBackupWanted,
  buildCreateBackup,
  buildDeleteBackup,
  buildRemoveBackupPart,
  buildReplaceBackupCode,
  deriveBackupEarlierCodesKey,
  formatBackupCode,
  generateBackupCode,
  normalizeBackupCode,
  openEarlierBackupCodes,
  parseBackupCommit,
  parseBackupList,
  parseBackupState,
  parseBackupTransfer,
  sealEarlierBackupCodes,
} from "../.test-dist/protocols/backup.js";

const firstCode = "M4XW6ZDJNZTSA3LBNFWCA5DPOBUWG4ZA";
const secondCode = "GR2WY3DFOI3HK4TFNZSWK4TBNRWGS3TF";
const firstId = "4cb1b1bd899f67f97d7795468060e460";
const secondId = "c4807cc2f7c45fa18316f441fa67b8e7";

test("Backup codes use the new ID and earlier-code vectors", async () => {
  assert.equal(await backupCodeId(firstCode), firstId);
  assert.equal(await backupCodeId(secondCode), secondId);
  assert.equal(await backupCodeId("m4xw-6zdj-nzts-a3lb-nfwc-a5dp-obuw-g4za"), firstId);
  assert.equal(formatBackupCode(firstCode), "M4XW 6ZDJ NZTS A3LB NFWC A5DP OBUW G4ZA");
  assert.equal(normalizeBackupCode(generateBackupCode()).length, 32);
  const key = await deriveBackupEarlierCodesKey(firstCode);
  assert.equal(Buffer.from(key).toString("hex"), "5d3f064f454b7f23911f08eb2ea58fe6e2edded35648eb65f76365072172d7c4");

  const earlier = "Ww58kdOiSG8cd+C0GZS1xNMCCnIyBew9IeklvLBqCqQskdSIpCJoIYar+ARgtA9m";
  assert.deepEqual(
    await openEarlierBackupCodes({ sealed: earlier, newCode: firstCode, account: "alice@a.example" }),
    [secondCode],
  );
  const sealed = await sealEarlierBackupCodes({
    codes: [secondCode],
    newCode: firstCode,
    account: "alice@a.example",
  });
  assert.deepEqual(
    await openEarlierBackupCodes({ sealed, newCode: firstCode, account: "alice@a.example" }),
    [secondCode],
  );
});

test("Backup state and part requests match version 0.0.1", () => {
  assert.equal(buildBackupStateRequest().getName(), "backup");
  const state = parseBackupState(xml("iq", { type: "result" },
    xml("backup", {
      xmlns: BACKUP_NAMESPACE,
      id: "2ea39ffd4f5cd7de4b3a3c6839dd441b",
      code: firstId,
      version: "412",
      "piece-size": "262144",
      used: "91750400",
      quota: "2147483648",
      "max-file": "104857600",
    },
      xml("part", { protocol: "urn:xmpp:mls:0", "keep-files": "365" }),
      xml("part", { protocol: "urn:xmpp:mail-topics:1" }),
    )));
  assert.equal(state.code, firstId);
  assert.equal(state.version, 412);
  assert.equal(state.pieceSize, 262144);
  assert.deepEqual(state.parts, [
    { protocol: "urn:xmpp:mls:0", keep: undefined, keepFiles: 365 },
    { protocol: "urn:xmpp:mail-topics:1", keep: undefined, keepFiles: undefined },
  ]);

  const create = buildCreateBackup(firstId, [{ protocol: "urn:xmpp:mls:0", keepFiles: 0 }]);
  assert.equal(create.getName(), "create-backup");
  assert.equal(create.attrs.code, firstId);
  assert.equal(create.getChild("part", BACKUP_NAMESPACE).attrs["keep-files"], "0");
  assert.equal(buildDeleteBackup("2ea39ffd4f5cd7de4b3a3c6839dd441b").attrs.id, "2ea39ffd4f5cd7de4b3a3c6839dd441b");
  assert.equal(buildRemoveBackupPart("urn:xmpp:mail-topics:1").attrs.protocol, "urn:xmpp:mail-topics:1");
  assert.throws(() => buildCreateBackup(firstId, []), /mindestens/);
});

test("Backup list, transfer and commit wire formats roundtrip", () => {
  const request = buildBackupListRequest("urn:xmpp:mls:0", 410);
  assert.equal(request.attrs.since, "410");
  const list = parseBackupList(xml("iq", {}, xml("list", {
    xmlns: BACKUP_NAMESPACE,
    protocol: "urn:xmpp:mls:0",
    version: "412",
  },
    xml("piece", {
      id: "f01d3dcb873083828a4e00de3e2cbb47",
      protocol: "urn:xmpp:mls:0",
      day: "2026-12-25",
      size: "1206",
      code: firstId,
      library: BACKUP_LIBRARY,
    }),
    xml("file", {
      id: "909f55cd3f3ff2a3801337ac6abae090",
      protocol: "urn:xmpp:mls:0",
      day: "2026-12-25",
      size: "2097830",
      library: BACKUP_LIBRARY,
    }),
    xml("removed", { id: "ad9f93c7cb877b28097412b69ce51cc9" }),
  )));
  assert.equal(list.version, 412);
  assert.equal(list.pieces[0].code, firstId);
  assert.equal(list.pieces[0].library, BACKUP_LIBRARY);
  assert.equal(list.files.length, 1);
  assert.deepEqual(list.removed, ["ad9f93c7cb877b28097412b69ce51cc9"]);

  const upload = buildBackupUpload("5788e6105ab12bdc89cebd47099d7915", 181472);
  assert.equal(upload.attrs.size, "181472");
  const transfer = parseBackupTransfer(xml("iq", {}, xml("upload", {
    xmlns: BACKUP_NAMESPACE,
    id: "5788e6105ab12bdc89cebd47099d7915",
    size: "181472",
    url: "https://backup.a.example/put/Zk3vQ8sN1xYw7TqLr5Hc9B",
  })), "upload");
  assert.equal(transfer.url, "https://backup.a.example/put/Zk3vQ8sN1xYw7TqLr5Hc9B");
  assert.throws(() => buildBackupUpload("5788e6105ab12bdc89cebd47099d7915", 1, "http://insecure.example/upload"), /HTTPS/);

  const commit = buildBackupCommit({
    base: 412,
    pieces: [{
      id: "5788e6105ab12bdc89cebd47099d7915",
      protocol: "urn:xmpp:mls:0",
      day: "2026-12-26",
      code: firstId,
      library: BACKUP_LIBRARY,
    }],
    removed: ["f01d3dcb873083828a4e00de3e2cbb47"],
  });
  assert.equal(commit.attrs.base, "412");
  assert.equal(commit.getChild("piece", BACKUP_NAMESPACE).attrs.code, firstId);
  assert.equal(commit.getChild("removed", BACKUP_NAMESPACE).attrs.id, "f01d3dcb873083828a4e00de3e2cbb47");
  assert.deepEqual(parseBackupCommit(xml("iq", {}, xml("commit", { xmlns: BACKUP_NAMESPACE, version: "413" }))), { version: 413 });
});

test("Backup code replacement and device-sharing elements validate IDs", () => {
  const replace = buildReplaceBackupCode({
    backup: "2ea39ffd4f5cd7de4b3a3c6839dd441b",
    previous: secondId,
    code: firstId,
    earlier: "Ww58kdOiSG8cd+C0GZS1xNMCCnIyBew9IeklvLBqCqQskdSIpCJoIYar+ARgtA9m",
  });
  assert.equal(replace.attrs.previous, secondId);
  assert.equal(replace.attrs.code, firstId);
  assert.ok(replace.getChild("earlier", BACKUP_NAMESPACE));
  assert.equal(buildBackupWanted(firstId).attrs.id, firstId);
  assert.equal(buildBackupSaved(firstId).attrs.id, firstId);
  const secret = buildBackupSecret(firstId, "YWdlLWVuY3J5cHRpb24ub3JnL3Yx");
  assert.equal(secret.getText(), "YWdlLWVuY3J5cHRpb24ub3JnL3Yx");
  assert.throws(() => buildBackupWanted("invalid"), /Code-ID/);
});

test("Backup pieces contain entries, markers and file copies", () => {
  const entry = buildBackupEntry({
    key: "bob@b.example bob@b.example 3c1f7a52-8d06-4e19-b2c4-91f0a7d35e68",
    time: "2026-12-25T21:21:40Z",
    content: xml("backup-message", { xmlns: "urn:xmpp:mls:0" }),
    copies: [buildBackupCopy({
      id: "909f55cd3f3ff2a3801337ac6abae090",
      size: 2097152,
      sha256: "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=",
      passphrase: "KRUGKIDROVUWG2ZAMJZG653OEBTG66BA",
    })],
  });
  const content = buildBackupContent({
    account: "alice@a.example",
    id: "f01d3dcb873083828a4e00de3e2cbb47",
    protocol: "urn:xmpp:mls:0",
    children: [entry, buildBackupGone("old-entry", 3)],
  });
  assert.equal(content.attrs.account, "alice@a.example");
  assert.equal(content.getChildren("entry", BACKUP_NAMESPACE).length, 1);
  assert.equal(content.getChild("gone", BACKUP_NAMESPACE).attrs.version, "3");
  assert.equal(entry.getChild("copy", BACKUP_NAMESPACE).attrs["sha-256"], "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=");
  assert.throws(() => buildBackupEntry({
    key: "key",
    time: "not-a-time",
    content: xml("backup-message", { xmlns: "urn:xmpp:mls:0" }),
  }), /Entry-Zeit/);
});
