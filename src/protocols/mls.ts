import xml, { Element } from "@xmpp/xml";
import { MLS_NAMESPACE } from "./envelope.js";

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
  "confirm",
  "reveal",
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

export function buildPublish(deviceId: string, packages: { message: string; lastResort?: boolean }[]): Element {
  if (!deviceId || packages.length === 0) throw new Error("KeyPackage-Veröffentlichung ist leer.");
  return xml("publish", { xmlns: MLS_NAMESPACE, device: deviceId }, ...packages.map((item) =>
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
