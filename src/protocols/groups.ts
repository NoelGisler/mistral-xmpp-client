import xml, { Element } from "@xmpp/xml";
import { bareJid } from "../messages.js";

export const GROUPS_NAMESPACE = "urn:xmpp:groups:1";
export const MAM_NAMESPACE = "urn:xmpp:mam:2";

export type SpaceStatus = "member" | "invited" | "requested" | "none";

export interface ChannelDescription {
  id: string;
  private: boolean;
  name?: string;
  topic?: string;
  category?: string;
  position: number;
  send?: "member" | "admin";
  admit?: "member" | "admin";
  expire?: number;
  version?: number;
  seq?: number;
  audience: { jid: string; since?: number }[];
}

export interface SpaceListEntry {
  jid: string;
  status: SpaceStatus;
  name?: string;
  version?: number;
  inviter?: string;
  expires?: string;
  channels: ChannelDescription[];
}

export interface GroupLogEntry {
  seq: number;
  log: "space" | "channel";
  actor?: string;
  stamp?: string;
  version?: number;
  deleted: boolean;
  stanza: Element;
}

export interface GroupGap {
  jid: string;
  after: number;
  received: number;
}

export interface GroupPosition {
  jid: string;
  channelJid: string;
  delivered: number;
  displayed?: number;
}

export function normalizeChannelJid(value: string): string {
  const trimmed = value.trim();
  const slash = trimmed.indexOf("/");
  if (slash <= 0 || slash !== trimmed.lastIndexOf("/")) {
    throw new Error("Ein Channel benötigt die Form space@service/channel.");
  }
  const space = bareJid(trimmed.slice(0, slash));
  const channel = trimmed.slice(slash + 1);
  if (!space.includes("@") || !/^[a-z0-9]{8,32}$/.test(channel)) {
    throw new Error("Ungültige Space- oder Channel-Adresse.");
  }
  return `${space}/${channel}`;
}

export function channelAddress(spaceJid: string, channelId: string): string {
  return normalizeChannelJid(`${bareJid(spaceJid)}/${channelId}`);
}

export function parseChannel(element: Element): ChannelDescription {
  const id = element.attrs.id ?? "";
  if (!/^[a-z0-9]{8,32}$/.test(id)) throw new Error("Ungültige Channel-ID.");
  const position = element.attrs.position === undefined ? 0 : Number(element.attrs.position);
  const expire = element.attrs.expire === undefined ? 0 : Number(element.attrs.expire);
  const version = optionalNumber(element.attrs.version, "Version");
  const seq = optionalNumber(element.attrs.seq, "Sequenz");
  if (!Number.isSafeInteger(position) || position < 0 || !Number.isSafeInteger(expire) || expire < 0) {
    throw new Error("Ungültige Channel-Position oder Ablaufzeit.");
  }
  return {
    id,
    private: element.attrs.private === "true",
    name: element.attrs.name,
    topic: element.attrs.topic,
    category: element.attrs.category,
    position,
    send: element.attrs.send as ChannelDescription["send"],
    admit: element.attrs.admit as ChannelDescription["admit"],
    expire,
    version,
    seq,
    audience: element.getChildren("account", GROUPS_NAMESPACE).map((account) => ({
      jid: bareJid(account.attrs.jid ?? ""),
      since: optionalNumber(account.attrs.since, "Audience-Sequenz"),
    })).filter((account) => account.jid.length > 0),
  };
}

export function parseSpaceList(stanza: Element): SpaceListEntry[] {
  const spaces = stanza.getChild("spaces", GROUPS_NAMESPACE) ??
    (stanza.getName() === "spaces" && stanza.getNS() === GROUPS_NAMESPACE ? stanza : null);
  if (!spaces) return [];
  return spaces.getChildren("space", GROUPS_NAMESPACE).map((space) => ({
    jid: bareJid(space.attrs.jid ?? ""),
    status: (space.attrs.status ?? "none") as SpaceStatus,
    name: space.attrs.name,
    version: optionalNumber(space.attrs.ver, "Listenversion"),
    inviter: space.attrs.inviter ? bareJid(space.attrs.inviter) : undefined,
    expires: space.attrs.expires,
    channels: space.getChildren("channel", GROUPS_NAMESPACE).map(parseChannel),
  })).filter((entry) => entry.jid.length > 0);
}

export function parseSpaceState(stanza: Element): { version?: number; seq?: number; channels: ChannelDescription[] } {
  const state = stanza.getChild("state", GROUPS_NAMESPACE);
  if (!state) return { channels: [] };
  return {
    version: optionalNumber(state.attrs.version, "Space-Version"),
    seq: optionalNumber(state.attrs.seq, "Space-Sequenz"),
    channels: state.getChildren("channel", GROUPS_NAMESPACE).map(parseChannel),
  };
}

export function parseGroupLogEntry(stanza: Element): GroupLogEntry | null {
  const entry = stanza.getChild("entry", GROUPS_NAMESPACE);
  if (!entry) return null;
  const rawSeq = entry.attrs.seq;
  if (!rawSeq) return null;
  const seq = Number(rawSeq);
  if (!Number.isSafeInteger(seq) || seq < 1) throw new Error("Ungültige Log-Sequenznummer.");
  const log = entry.attrs.log === undefined ? "space" : entry.attrs.log;
  if (log !== "space" && log !== "channel") throw new Error("Unbekanntes Space-Log.");
  return {
    seq,
    log,
    actor: entry.attrs.actor ? bareJid(entry.attrs.actor) : undefined,
    stamp: entry.attrs.stamp,
    version: optionalNumber(entry.attrs.version, "Entry-Version"),
    deleted: entry.attrs.deleted === "true",
    stanza,
  };
}

export class GroupSequenceTracker {
  private readonly positions = new Map<string, number>();
  private readonly seen = new Map<string, Set<number>>();
  private readonly pending = new Map<string, Map<number, GroupLogEntry>>();

  accept(logJid: string, entry: GroupLogEntry): {
    accepted: boolean;
    ready: GroupLogEntry[];
    gap?: GroupGap;
    duplicate: boolean;
  } {
    const key = logJid.toLowerCase();
    const current = this.positions.get(key) ?? 0;
    const seen = this.seen.get(key) ?? new Set<number>();
    this.seen.set(key, seen);
    if (seen.has(entry.seq) || entry.seq <= current) {
      return { accepted: false, ready: [], duplicate: true, ...this.gap(key, logJid, current) };
    }
    const pending = this.pending.get(key) ?? new Map<number, GroupLogEntry>();
    this.pending.set(key, pending);
    pending.set(entry.seq, entry);
    seen.add(entry.seq);
    const ready: GroupLogEntry[] = [];
    let next = current + 1;
    while (pending.has(next)) {
      const nextEntry = pending.get(next)!;
      pending.delete(next);
      ready.push(nextEntry);
      this.positions.set(key, next);
      next += 1;
    }
    const position = this.positions.get(key) ?? current;
    return {
      accepted: ready.length > 0,
      ready,
      duplicate: false,
      ...this.gap(key, logJid, position),
    };
  }

  position(logJid: string): number {
    return this.positions.get(logJid.toLowerCase()) ?? 0;
  }

  private gap(key: string, logJid: string, position: number): { gap?: GroupGap } {
    const pending = this.pending.get(key);
    if (!pending?.size || pending.has(position + 1)) return {};
    return { gap: { jid: logJid, after: position, received: Math.max(...pending.keys()) } };
  }
}

export function buildReadPosition(delivered: number, displayed?: number): Element {
  assertUnsigned(delivered, "Delivered-Position");
  if (displayed !== undefined) assertUnsigned(displayed, "Displayed-Position");
  return xml("position", {
    xmlns: GROUPS_NAMESPACE,
    delivered: String(delivered),
    ...(displayed !== undefined ? { displayed: String(displayed) } : {}),
  });
}

export function buildPositionRequest(): Element {
  return xml("positions", { xmlns: GROUPS_NAMESPACE });
}

export function buildSpacesRequest(): Element {
  return xml("spaces", { xmlns: GROUPS_NAMESPACE });
}

export function buildSpaceStateRequest(since?: number): Element {
  if (since !== undefined) assertUnsigned(since, "Space-Version");
  return xml("state", {
    xmlns: GROUPS_NAMESPACE,
    ...(since !== undefined ? { since: String(since) } : {}),
  });
}

export function buildCreateSpace(input: {
  service: string;
  name: string;
  members: string[];
  channelName?: string;
}): Element {
  const service = input.service.trim().toLowerCase();
  const name = input.name.trim();
  if (!service || service.includes("@") || service.includes("/") || !name) {
    throw new Error("Group-Service und Space-Name sind erforderlich.");
  }
  const members = input.members.map(bareJid).filter(Boolean);
  if (new Set(members).size !== members.length) throw new Error("Doppelte Space-Mitglieder.");
  return xml("create", { xmlns: GROUPS_NAMESPACE, service },
    xml("info", {}, xml("name", {}, name)),
    ...members.map((jid) => xml("member", { jid })),
    ...(input.channelName?.trim() ? [xml("channel", { name: input.channelName.trim() })] : []),
  );
}

export function parseCreatedSpace(stanza: Element): { jid: string; version: number; channels: ChannelDescription[] } {
  const created = stanza.getChild("created", GROUPS_NAMESPACE);
  const jid = bareJid(created?.attrs.jid ?? "");
  const version = Number(created?.attrs.version);
  if (!created || !jid || !Number.isSafeInteger(version) || version < 0) {
    throw new Error("Ungültige Created-Antwort.");
  }
  const channels = created.getChildren("channel", GROUPS_NAMESPACE).map(parseChannel);
  if (!channels.some((channel) => !channel.private)) throw new Error("Der Space hat keinen offenen Channel.");
  return { jid, version, channels };
}

export function buildGapQuery(firstSeq: number, lastSeq: number, queryId: string): Element {
  if (!Number.isSafeInteger(firstSeq) || !Number.isSafeInteger(lastSeq) ||
      firstSeq < 1 || lastSeq < firstSeq || !queryId) {
    throw new Error("Ungültiger Gruppen-Archivbereich.");
  }
  return xml("query", { xmlns: MAM_NAMESPACE, queryid: queryId },
    xml("x", { xmlns: "jabber:x:data", type: "submit" },
      xml("field", { var: "FORM_TYPE", type: "hidden" },
        xml("value", {}, MAM_NAMESPACE)),
      xml("field", { var: `{${GROUPS_NAMESPACE}}first-seq` },
        xml("value", {}, String(firstSeq))),
      xml("field", { var: `{${GROUPS_NAMESPACE}}last-seq` },
        xml("value", {}, String(lastSeq))),
    ),
  );
}

export function parsePositions(stanza: Element, channelJid: string): GroupPosition[] {
  const positions = stanza.getChild("positions", GROUPS_NAMESPACE);
  if (!positions) return [];
  const channel = normalizeChannelJid(channelJid);
  return positions.getChildren("position", GROUPS_NAMESPACE).map((position) => ({
    jid: bareJid(position.attrs.jid ?? ""),
    channelJid: channel,
    delivered: Number(position.attrs.delivered),
    displayed: position.attrs.displayed === undefined ? undefined : Number(position.attrs.displayed),
  })).filter((position) => position.jid && Number.isSafeInteger(position.delivered) && position.delivered >= 0 &&
    (position.displayed === undefined || (Number.isSafeInteger(position.displayed) && position.displayed >= 0)));
}

function optionalNumber(value: string | undefined, label: string): number | undefined {
  if (value === undefined) return undefined;
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < 0) throw new Error(`Ungültige ${label}.`);
  return parsed;
}

function assertUnsigned(value: number, label: string): void {
  if (!Number.isSafeInteger(value) || value < 0) throw new Error(`Ungültige ${label}.`);
}
