import xml, { Element } from "@xmpp/xml";
import { MLS_NAMESPACE, SCE_NAMESPACE } from "./envelope.js";

export const MLS_CONTROL_ELEMENTS = [
  "parameters",
  "create",
  "proposals",
  "proposal",
  "commit",
  "committed",
  "welcome",
  "welcome-message",
  "state",
  "commits",
  "reset",
  "devices",
  "device",
  "register",
  "registered",
  "reset-identity",
  "confirm",
  "reveal",
  "approve",
  "remove-device",
  "identity-secret",
  "publish",
  "supply",
  "claim",
  "release",
] as const;

export function isMlsElement(element: Element | null | undefined): boolean {
  return element?.getNS() === MLS_NAMESPACE;
}

export function isMlsControlStanza(stanza: Element): boolean {
  return stanza.getChildElements().some((child) =>
    isMlsElement(child) && child.getName() !== "encrypted"
      ? MLS_CONTROL_ELEMENTS.includes(child.getName() as typeof MLS_CONTROL_ELEMENTS[number])
      : false,
  );
}

export function encryptedPayload(stanza: Element): string | null {
  const encrypted = stanza.getChild("encrypted", MLS_NAMESPACE);
  return encrypted?.getText().trim() || null;
}

export function mlsChild(stanza: Element, name: string): Element | null {
  return stanza.getChild(name, MLS_NAMESPACE) ?? null;
}

export function requireMlsChild(stanza: Element, name: string): Element {
  const child = mlsChild(stanza, name);
  if (!child) throw new Error(`MLS-Element <${name}/> fehlt.`);
  return child;
}

export function blobText(element: Element): string {
  if (element.attrs.url) throw new Error("Externe MLS-Blobs werden noch nicht unterstützt.");
  const value = element.getText().trim();
  if (!value) throw new Error(`MLS-Element <${element.getName()}/> ist leer.`);
  return value;
}

export function mlsControlChildren(stanza: Element): Element[] {
  return stanza.getChildElements().filter((child) =>
    isMlsElement(child) && child.getName() !== "encrypted" &&
    MLS_CONTROL_ELEMENTS.includes(child.getName() as typeof MLS_CONTROL_ELEMENTS[number]),
  );
}

export function buildParametersRequest(withJid?: string): Element {
  return xml("parameters", {
    xmlns: MLS_NAMESPACE,
    ...(withJid ? { with: withJid } : {}),
  });
}

export function buildStateRequest(withJid?: string): Element {
  return xml("state", {
    xmlns: MLS_NAMESPACE,
    ...(withJid ? { with: withJid } : {}),
  });
}

export function buildDevicesRequest(deviceId?: string): Element {
  return xml("devices", {
    xmlns: MLS_NAMESPACE,
    ...(deviceId ? { device: deviceId } : {}),
  });
}

function buildIdentityRegistration(
  elementName: "register" | "reset-identity",
  identity: {
    device_id: string;
    identity_public_key: string;
    certificate: string;
  },
): Element {
  if (!identity.device_id || !identity.identity_public_key || !identity.certificate) {
    throw new Error("MLS-Registrierung ist unvollständig.");
  }
  return xml(elementName, {
    xmlns: MLS_NAMESPACE,
    device: identity.device_id,
    "identity-key": identity.identity_public_key,
  }, xml("certificate", {}, identity.certificate));
}

export function buildRegister(identity: {
  device_id: string;
  identity_public_key: string;
  certificate: string;
}): Element {
  return buildIdentityRegistration("register", identity);
}

export function buildResetIdentity(identity: {
  device_id: string;
  identity_public_key: string;
  certificate: string;
}): Element {
  return buildIdentityRegistration("reset-identity", identity);
}

export interface MlsDeviceListEntry {
  id: string;
  status: string | null;
  name?: string;
  certificate?: string;
  signatureKey?: string;
  signatureScheme?: string;
  commitment?: string;
}

export function parseDeviceList(stanza: Element): {
  identityKey: string | null;
  devices: MlsDeviceListEntry[];
} {
  const list = mlsChild(stanza, "devices") ??
    (stanza.getName() === "devices" && stanza.getNS() === MLS_NAMESPACE ? stanza : null);
  if (!list) throw new Error("MLS-Antwort enthält keine Geräteliste.");
  return {
    identityKey: list.attrs["identity-key"] || null,
    devices: list.getChildren("device", MLS_NAMESPACE).map((device) => {
      const id = device.attrs.id;
      if (!id) throw new Error("MLS-Geräteliste enthält ein Gerät ohne ID.");
      const certificate = device.getChild("certificate", MLS_NAMESPACE)?.getText().trim() || undefined;
      const signature = device.getChild("signature-key", MLS_NAMESPACE);
      const signatureKey = signature?.getText().trim() || undefined;
      const commitment = device.getChild("commitment", MLS_NAMESPACE)?.getText().trim() || undefined;
      return {
        id,
        status: device.attrs.status ?? null,
        name: device.attrs.name,
        ...(certificate ? { certificate } : {}),
        ...(signatureKey ? {
          signatureKey,
          signatureScheme: signature?.attrs.scheme,
        } : {}),
        ...(commitment ? { commitment } : {}),
      };
    }),
  };
}

export function buildLinkRegister(pending: {
  device_id: string;
  signature_public_key: string;
  commitment: string;
}): Element {
  return xml("register", {
    xmlns: MLS_NAMESPACE,
    device: pending.device_id,
  },
    xml("signature-key", { scheme: "0x0807" }, pending.signature_public_key),
    xml("commitment", {}, pending.commitment),
  );
}

export function buildConfirm(deviceId: string, identityKey: string, nonce: string): Element {
  return xml("confirm", {
    xmlns: MLS_NAMESPACE,
    device: deviceId,
    "identity-key": identityKey,
    nonce,
  });
}

export function buildReveal(deviceId: string, nonce: string): Element {
  return xml("reveal", { xmlns: MLS_NAMESPACE, device: deviceId, nonce });
}

export function buildApprove(deviceId: string, certificate: string): Element {
  return xml("approve", {
    xmlns: MLS_NAMESPACE,
    device: deviceId,
  }, xml("certificate", {}, certificate));
}

export function buildRemoveDevice(deviceId: string): Element {
  return xml("remove-device", { xmlns: MLS_NAMESPACE, device: deviceId });
}

export function buildPublish(
  deviceId: string,
  packages: { message: string; lastResort?: boolean }[],
  replace = false,
): Element {
  if (!deviceId || packages.length === 0) throw new Error("KeyPackage-Veröffentlichung ist leer.");
  return xml("publish", {
    xmlns: MLS_NAMESPACE,
    device: deviceId,
    ...(replace ? { replace: "true" } : {}),
  }, ...packages.map((item) =>
    xml("key-package", item.lastResort ? { "last-resort": "true" } : {}, item.message),
  ));
}

export function buildCommit(commit: {
  epoch: number;
  handshake: string;
  welcome?: string | null;
  groupInfo?: string | null;
}, withJid?: string): Element {
  if (!Number.isSafeInteger(commit.epoch) || commit.epoch < 0 || !commit.handshake) {
    throw new Error("Ungültiger MLS-Commit.");
  }
  return xml("commit", {
    xmlns: MLS_NAMESPACE,
    ...(withJid ? { with: withJid } : {}),
    epoch: String(commit.epoch),
  },
    xml("handshake", {}, commit.handshake),
    ...(commit.welcome ? [xml("welcome-message", {}, commit.welcome)] : []),
    ...(commit.groupInfo ? [xml("group-info", {}, commit.groupInfo)] : []),
  );
}

export function epochAttribute(element: Element): number {
  const epoch = Number(element.attrs.epoch);
  if (!Number.isSafeInteger(epoch) || epoch < 0) throw new Error("Ungültige MLS-Epoche.");
  return epoch;
}

export function buildIdentityKept(): Element {
  return xml("identity-kept", { xmlns: MLS_NAMESPACE });
}

export function buildSingleDevice(deviceId: string): Element {
  if (!/^[0-9a-f]{32}$/.test(deviceId)) throw new Error("Ungültige Geräte-ID.");
  return xml("single-device", { xmlns: MLS_NAMESPACE, id: deviceId });
}

export function buildNotUrgent(): Element {
  return xml("not-urgent", { xmlns: MLS_NAMESPACE });
}

export function buildBackupMessage(input: {
  envelope: Element;
  name?: string;
  message?: string;
  seq?: number;
}): Element {
  if (input.envelope.getName() !== "envelope" || input.envelope.getNS() !== SCE_NAMESPACE) {
    throw new Error("Backup-Nachricht ohne SCE-Envelope.");
  }
  if (input.seq !== undefined && (!Number.isSafeInteger(input.seq) || input.seq < 0)) {
    throw new Error("Ungültige Backup-Sequenz.");
  }
  return xml("backup-message", {
    xmlns: MLS_NAMESPACE,
    ...(input.name !== undefined ? { name: input.name } : {}),
    ...(input.message !== undefined ? { message: input.message } : {}),
    ...(input.seq !== undefined ? { seq: String(input.seq) } : {}),
  }, input.envelope);
}

export function parseBackupMessage(element: Element): {
  envelope: Element;
  name?: string;
  message?: string;
  seq?: number;
} {
  if (element.getName() !== "backup-message" || element.getNS() !== MLS_NAMESPACE) {
    throw new Error("Ungültige Backup-Nachricht.");
  }
  const envelope = element.getChild("envelope", SCE_NAMESPACE);
  if (!envelope) throw new Error("Backup-Nachricht ohne SCE-Envelope.");
  const seq = element.attrs.seq === undefined ? undefined : Number(element.attrs.seq);
  if (seq !== undefined && (!Number.isSafeInteger(seq) || seq < 0)) {
    throw new Error("Ungültige Backup-Sequenz.");
  }
  return {
    envelope,
    name: element.attrs.name,
    message: element.attrs.message,
    seq,
  };
}
