import xml, { Element } from "@xmpp/xml";

export const GROUPS_NAMESPACE = "urn:xmpp:groups:0";
export const MAM_NAMESPACE = "urn:xmpp:mam:2";

export interface GroupListEntry {
  jid: string;
  status: "member" | "invited" | "requested" | "none";
  name?: string;
  version?: number;
}

export interface GroupLogEntry {
  seq: number;
  actor?: string;
  id?: string;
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
  delivered: number;
  displayed?: number;
}

export class GroupSequenceTracker {
  private readonly positions = new Map<string, number>();
  private readonly seen = new Map<string, Set<number>>();
  private readonly pending = new Map<string, Map<number, GroupLogEntry>>();

  accept(jid: string, entry: GroupLogEntry): {
    accepted: boolean;
    ready: GroupLogEntry[];
    gap?: GroupGap;
    duplicate: boolean;
  } {
    const key = jid.toLowerCase();
    const current = this.positions.get(key) ?? 0;
    const seen = this.seen.get(key) ?? new Set<number>();
    this.seen.set(key, seen);
    if (seen.has(entry.seq) || entry.seq <= current) {
      const pending = this.pending.get(key);
      const gap = pending?.size && !pending.has(current + 1)
        ? { jid, after: current, received: Math.max(...pending.keys()) }
        : undefined;
      return { accepted: false, ready: [], duplicate: true, ...(gap ? { gap } : {}) };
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
    const gap = pending.size > 0 && !pending.has(position + 1)
      ? {
          jid,
          after: position,
          received: Math.max(...pending.keys()),
        }
      : undefined;
    return {
      accepted: ready.length > 0,
      ready,
      duplicate: false,
      ...(gap ? { gap } : {}),
    };
  }

  position(jid: string): number {
    return this.positions.get(jid.toLowerCase()) ?? 0;
  }
}

export function parseGroupList(stanza: Element): GroupListEntry[] {
  const groups = stanza.getChild("groups", GROUPS_NAMESPACE) ?? stanza;
  if (groups.getNS() !== GROUPS_NAMESPACE) return [];
  return groups.getChildren("group", GROUPS_NAMESPACE).map((group) => ({
    jid: group.attrs.jid ?? "",
    status: (group.attrs.status ?? "none") as GroupListEntry["status"],
    name: group.attrs.name,
    version: group.attrs.ver ? Number(group.attrs.ver) : undefined,
  })).filter((entry) => entry.jid.length > 0);
}

export function parseGroupLogEntry(stanza: Element): GroupLogEntry | null {
  const entry = stanza.getChild("entry", GROUPS_NAMESPACE);
  if (!entry) return null;
  const rawSeq = entry.attrs.seq;
  if (!rawSeq) return null;
  const seq = Number(rawSeq);
  if (!Number.isSafeInteger(seq) || seq < 1) throw new Error("Ungültige Gruppen-Sequenznummer.");
  return {
    seq,
    actor: entry.attrs.actor,
    id: entry.attrs.id,
    deleted: entry.attrs.deleted === "true",
    stanza,
  };
}

export function buildReadPosition(delivered: number, displayed?: number, jid?: string): Element {
  if (!Number.isSafeInteger(delivered) || delivered < 0 ||
      (displayed !== undefined && (!Number.isSafeInteger(displayed) || displayed < 0))) {
    throw new Error("Ungültige Leseposition.");
  }
  return xml("position", {
    xmlns: GROUPS_NAMESPACE,
    ...(jid ? { jid } : {}),
    delivered: String(delivered),
    ...(displayed !== undefined ? { displayed: String(displayed) } : {}),
  });
}

export function buildPositionRequest(): Element {
  return xml("positions", { xmlns: GROUPS_NAMESPACE });
}

export function buildGroupsRequest(version?: number): Element {
  return xml("groups", {
    xmlns: GROUPS_NAMESPACE,
    ...(version !== undefined ? { ver: String(version) } : {}),
  });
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

export function parsePositions(stanza: Element): GroupPosition[] {
  const positions = stanza.getChild("positions", GROUPS_NAMESPACE);
  if (!positions) return [];
  return positions.getChildren("position", GROUPS_NAMESPACE).map((position) => ({
    jid: position.attrs.jid ?? "",
    delivered: Number(position.attrs.delivered),
    displayed: position.attrs.displayed === undefined ? undefined : Number(position.attrs.displayed),
  })).filter((position) => position.jid && Number.isSafeInteger(position.delivered));
}
