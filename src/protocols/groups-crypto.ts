import xml, { Element } from "@xmpp/xml";
import { decodeBase64, encodeBase64 } from "./binary.js";
import { parseXmlElement } from "./envelope.js";
import { generateRandomBytes, openAesGcm, sealAesGcm } from "./mail-crypto.js";
import { GROUPS_NAMESPACE } from "./groups.js";
import { padSpaces, SMALL_PADDING_LENGTHS, trimSpaces } from "./padding.js";

export interface GroupInfo {
  name?: string;
  description?: string;
  picture?: string;
  topic?: string;
  category?: string;
  position?: number;
  unknownElements: Element[];
}

export function generateGroupInfoKey(): Uint8Array {
  return generateRandomBytes(32);
}

export function buildGroupInfo(input: {
  name?: string;
  description?: string;
  picture?: string;
  topic?: string;
  category?: string;
  position?: number;
  unknownElements?: Element[];
}): Element {
  validateText(input.name, 100, "Name");
  validateText(input.description, 2048, "Beschreibung");
  validateText(input.topic, 1024, "Topic");
  validateText(input.category, 100, "Kategorie");
  if (input.picture !== undefined && !/^[0-9a-f]{32}$/.test(input.picture)) {
    throw new Error("Ungültige Picture-ID.");
  }
  if (input.position !== undefined && (!Number.isSafeInteger(input.position) || input.position < 0)) {
    throw new Error("Ungültige Channel-Position.");
  }
  return xml("info", { xmlns: GROUPS_NAMESPACE },
    ...(input.name !== undefined ? [xml("name", {}, input.name)] : []),
    ...(input.description !== undefined ? [xml("description", {}, input.description)] : []),
    ...(input.picture !== undefined ? [xml("picture", { id: input.picture })] : []),
    ...(input.topic !== undefined ? [xml("topic", {}, input.topic)] : []),
    ...(input.category !== undefined ? [xml("category", {}, input.category)] : []),
    ...(input.position !== undefined ? [xml("position", {}, String(input.position))] : []),
    ...(input.unknownElements ?? []),
  );
}

export function parseGroupInfo(xmlText: string): GroupInfo {
  const element = parseXmlElement(xmlText);
  if (element.getName() !== "info" || element.getNS() !== GROUPS_NAMESPACE) {
    throw new Error("Ungültige Gruppen-Info.");
  }
  const known = new Set(["name", "description", "picture", "topic", "category", "position"]);
  const name = optionalText(element, "name", 100, "Name");
  const description = optionalText(element, "description", 2048, "Beschreibung");
  const topic = optionalText(element, "topic", 1024, "Topic");
  const category = optionalText(element, "category", 100, "Kategorie");
  const picture = element.getChild("picture", GROUPS_NAMESPACE)?.attrs.id;
  if (picture !== undefined && !/^[0-9a-f]{32}$/.test(picture)) throw new Error("Ungültige Picture-ID.");
  const positionText = element.getChildText("position", GROUPS_NAMESPACE) ?? undefined;
  const position = positionText === undefined ? undefined : Number(positionText);
  if (position !== undefined && (!Number.isSafeInteger(position) || position < 0)) {
    throw new Error("Ungültige Channel-Position.");
  }
  return {
    name,
    description,
    picture,
    topic,
    category,
    position,
    unknownElements: element.getChildElements().filter((child) =>
      child.getNS() !== GROUPS_NAMESPACE || !known.has(child.getName()),
    ),
  };
}

export async function sealGroupInfo(input: {
  info: string | Element;
  key: Uint8Array;
  channelId?: string;
  nonce?: Uint8Array;
}): Promise<string> {
  const xmlText = typeof input.info === "string" ? input.info : input.info.toString();
  const plaintext = padSpaces(new TextEncoder().encode(xmlText), undefined, SMALL_PADDING_LENGTHS);
  const sealed = await sealAesGcm({
    plaintext,
    key: input.key,
    associatedData: new TextEncoder().encode(infoAssociatedData(input.channelId)),
    nonce: input.nonce,
  });
  return encodeBase64(sealed);
}

export async function openGroupInfo(input: {
  sealed: string;
  key: Uint8Array;
  channelId?: string;
}): Promise<GroupInfo> {
  const plaintext = await openAesGcm({
    sealed: decodeBase64(input.sealed),
    key: input.key,
    associatedData: new TextEncoder().encode(infoAssociatedData(input.channelId)),
  });
  return parseGroupInfo(new TextDecoder().decode(trimSpaces(plaintext)));
}

export async function sealGroupPicture(input: {
  image: Uint8Array;
  type: "image/jpeg" | "image/png";
  id: string;
  key: Uint8Array;
  nonce?: Uint8Array;
}): Promise<string> {
  if (!/^[0-9a-f]{32}$/.test(input.id)) throw new Error("Ungültige Picture-ID.");
  if (!["image/jpeg", "image/png"].includes(input.type)) throw new Error("Ungültiges Picture-Format.");
  if (input.image.length === 0 || input.image.length > 22500) throw new Error("Ungültige Picture-Größe.");
  const element = xml("picture", { xmlns: GROUPS_NAMESPACE, type: input.type }, encodeBase64(input.image));
  const plaintext = padSpaces(new TextEncoder().encode(element.toString()), 32768);
  const sealed = await sealAesGcm({
    plaintext,
    key: input.key,
    associatedData: new TextEncoder().encode(`XMPP Groups v1 picture ${input.id}`),
    nonce: input.nonce,
  });
  return encodeBase64(sealed);
}

export async function openGroupPicture(input: {
  sealed: string;
  key: Uint8Array;
  id: string;
}): Promise<{ image: Uint8Array; type: "image/jpeg" | "image/png" }> {
  if (!/^[0-9a-f]{32}$/.test(input.id)) throw new Error("Ungültige Picture-ID.");
  const plaintext = await openAesGcm({
    sealed: decodeBase64(input.sealed),
    key: input.key,
    associatedData: new TextEncoder().encode(`XMPP Groups v1 picture ${input.id}`),
  });
  const element = parseXmlElement(new TextDecoder().decode(trimSpaces(plaintext)));
  const type = element.attrs.type;
  if (element.getName() !== "picture" || element.getNS() !== GROUPS_NAMESPACE ||
      (type !== "image/jpeg" && type !== "image/png")) {
    throw new Error("Ungültiges verschlüsseltes Picture.");
  }
  const image = decodeBase64(element.getText().trim());
  if (image.length === 0 || image.length > 22500) throw new Error("Ungültige Picture-Größe.");
  return { image, type };
}

export function infoAssociatedData(channelId?: string): string {
  return channelId === undefined ? "XMPP Groups v1 space" : `XMPP Groups v1 channel ${channelId}`;
}

function optionalText(element: Element, name: string, max: number, label: string): string | undefined {
  const value = element.getChildText(name, GROUPS_NAMESPACE) ?? undefined;
  if (value === undefined) return undefined;
  validateText(value, max, label);
  return value;
}

function validateText(value: string | undefined, max: number, label: string): void {
  if (value !== undefined && value.length > max) throw new Error(`${label} ist zu lang.`);
}
