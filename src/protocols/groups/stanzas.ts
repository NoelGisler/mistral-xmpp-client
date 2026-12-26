/**
 * Groups Stanza Builders - XML construction for urn:xmpp:groups:0
 * All stanza formats per Account-Based Group Chat ProtoXEP 0.0.4.
 */

import xml from "@xmpp/xml";
import {
  GROUPS_NS,
  type GroupPolicy,
  type GroupInfo,
  type GroupRole,
} from "./types";

// ─── Account Side (sent to own server, no 'to' attribute) ─────────

export function buildGetGroups(knownVer?: string) {
  const attrs: Record<string, string> = { xmlns: GROUPS_NS };
  if (knownVer) attrs.ver = knownVer;
  return xml("iq", { type: "get", id: `groups-${Date.now()}` },
    xml("groups", attrs)
  );
}

export function buildCreateGroup(
  service: string,
  info?: GroupInfo,
  policy?: Partial<GroupPolicy>,
  members?: string[]
) {
  const children: any[] = [];

  if (info) {
    const infoChildren: any[] = [];
    if (info.name) infoChildren.push(xml("name", {}, info.name));
    if (info.description) infoChildren.push(xml("description", {}, info.description));
    if (info.avatar) {
      infoChildren.push(xml("avatar", {
        url: info.avatar.url,
        type: info.avatar.type,
        size: String(info.avatar.size),
        sha256: info.avatar.sha256,
      }));
    }
    children.push(xml("info", {}, ...infoChildren));
  }

  if (policy) {
    children.push(xml("policy", buildPolicyAttrs(policy)));
  }

  if (members) {
    for (const jid of members) {
      children.push(xml("member", { jid }));
    }
  }

  return xml("iq", { type: "set", id: `create-${Date.now()}` },
    xml("create", { xmlns: GROUPS_NS, service }, ...children)
  );
}

export function buildAcceptInvitation(groupJid: string) {
  return xml("iq", { type: "set", id: `accept-${Date.now()}` },
    xml("accept", { xmlns: GROUPS_NS, group: groupJid })
  );
}

export function buildDeclineInvitation(groupJid: string) {
  return xml("iq", { type: "set", id: `decline-${Date.now()}` },
    xml("decline", { xmlns: GROUPS_NS, group: groupJid })
  );
}

export function buildJoinGroup(groupJid: string, token?: string) {
  const attrs: Record<string, string> = { xmlns: GROUPS_NS, group: groupJid };
  if (token) attrs.token = token;
  return xml("iq", { type: "set", id: `join-${Date.now()}` },
    xml("join", attrs)
  );
}

export function buildLeaveGroup(groupJid: string) {
  return xml("iq", { type: "set", id: `leave-${Date.now()}` },
    xml("leave", { xmlns: GROUPS_NS, group: groupJid })
  );
}

export function buildGroupSettings(groupJid: string, settingsXml: string) {
  return xml("iq", { type: "set", id: `settings-${Date.now()}` },
    xml("group", { xmlns: GROUPS_NS, jid: groupJid },
      xml("settings", {}, settingsXml)
    )
  );
}

// ─── Group Side (sent to the group JID) ───────────────────────────

export function buildGetGroupState(groupJid: string, since?: number) {
  const attrs: Record<string, string> = { xmlns: GROUPS_NS };
  if (since !== undefined) attrs.since = String(since);
  return xml("iq", { type: "get", id: `state-${Date.now()}`, to: groupJid },
    xml("state", attrs)
  );
}

export function buildPreviewGroup(groupJid: string, token?: string) {
  const attrs: Record<string, string> = { xmlns: GROUPS_NS };
  if (token) attrs.token = token;
  return xml("iq", { type: "get", id: `preview-${Date.now()}`, to: groupJid },
    xml("preview", attrs)
  );
}

export function buildChangeGroup(
  groupJid: string,
  change: {
    info?: GroupInfo;
    policy?: Partial<GroupPolicy>;
    add?: { jid: string; role?: GroupRole; name?: string }[];
    remove?: string[];
    ban?: string[];
    unban?: string[];
    role?: { jid: string; role: GroupRole }[];
    name?: string;
    newLink?: boolean;
    delete?: boolean;
  }
) {
  const children: any[] = [];

  if (change.info) {
    const infoChildren: any[] = [];
    if (change.info.name) infoChildren.push(xml("name", {}, change.info.name));
    if (change.info.description) infoChildren.push(xml("description", {}, change.info.description));
    children.push(xml("info", {}, ...infoChildren));
  }

  if (change.policy) {
    children.push(xml("policy", buildPolicyAttrs(change.policy)));
  }

  if (change.add) {
    for (const m of change.add) {
      const attrs: Record<string, string> = { jid: m.jid };
      if (m.role) attrs.role = m.role;
      if (m.name) attrs.name = m.name;
      children.push(xml("add", attrs));
    }
  }

  if (change.remove) {
    for (const jid of change.remove) {
      children.push(xml("remove", { jid }));
    }
  }

  if (change.ban) {
    for (const jid of change.ban) {
      children.push(xml("ban", { jid }));
    }
  }

  if (change.unban) {
    for (const jid of change.unban) {
      children.push(xml("unban", { jid }));
    }
  }

  if (change.role) {
    for (const r of change.role) {
      children.push(xml("role", { jid: r.jid, role: r.role }));
    }
  }

  if (change.name) {
    children.push(xml("name", {}, change.name));
  }

  if (change.newLink) {
    children.push(xml("new-link"));
  }

  if (change.delete) {
    children.push(xml("delete"));
  }

  return xml("iq", { type: "set", id: `change-${Date.now()}`, to: groupJid },
    xml("change", { xmlns: GROUPS_NS }, ...children)
  );
}

export function buildGetLog(
  groupJid: string,
  opts: { firstSeq?: number; lastSeq?: number; limit?: number }
) {
  const attrs: Record<string, string> = { xmlns: GROUPS_NS };
  if (opts.firstSeq !== undefined) attrs["first-seq"] = String(opts.firstSeq);
  if (opts.lastSeq !== undefined) attrs["last-seq"] = String(opts.lastSeq);
  if (opts.limit !== undefined) attrs.limit = String(opts.limit);

  return xml("iq", { type: "get", id: `log-${Date.now()}`, to: groupJid },
    xml("log", attrs)
  );
}

export function buildReportReadPosition(
  groupJid: string,
  delivered?: number,
  displayed?: number
) {
  const attrs: Record<string, string> = { xmlns: GROUPS_NS };
  if (delivered !== undefined) attrs.delivered = String(delivered);
  if (displayed !== undefined) attrs.displayed = String(displayed);

  return xml("iq", { type: "set", id: `pos-${Date.now()}`, to: groupJid },
    xml("position", attrs)
  );
}

export function buildGetReadPositions(groupJid: string) {
  return xml("iq", { type: "get", id: `positions-${Date.now()}`, to: groupJid },
    xml("positions", { xmlns: GROUPS_NS })
  );
}

// ─── Message with group entry ─────────────────────────────────────

export function buildGroupMessage(
  groupJid: string,
  stanzaId: string,
  encryptedB64?: string,
  bodyText?: string
) {
  const children: any[] = [];

  if (encryptedB64) {
    children.push(xml("encrypted", { xmlns: "urn:xmpp:mls:0" }, encryptedB64));
    children.push(xml("encryption", {
      xmlns: "urn:xmpp:eme:0",
      namespace: "urn:xmpp:mls:0",
      name: "MLS",
    }));
  } else if (bodyText) {
    children.push(xml("body", {}, bodyText));
  }

  children.push(xml("store", { xmlns: "urn:xmpp:hints" }));

  return xml("message", { type: "groupchat", id: stanzaId, to: groupJid }, ...children);
}

// ─── Helpers ──────────────────────────────────────────────────────

function buildPolicyAttrs(policy: Partial<GroupPolicy>): Record<string, string> {
  const attrs: Record<string, string> = {};
  if (policy.send) attrs.send = policy.send;
  if (policy.editInfo) attrs["edit-info"] = policy.editInfo;
  if (policy.add) attrs.add = policy.add;
  if (policy.join) attrs.join = policy.join;
  if (policy.approval !== undefined) attrs.approval = String(policy.approval);
  if (policy.encryption) attrs.encryption = policy.encryption;
  if (policy.readPositions !== undefined) attrs["read-positions"] = String(policy.readPositions);
  if (policy.expire !== undefined) attrs.expire = String(policy.expire);
  return attrs;
}

/** Parse a group join link: xmpp:g7f3k2m9@groups.example.org?group-join;token=abc */
export function parseGroupJoinLink(uri: string): { groupJid: string; token?: string } | null {
  const match = uri.match(/^xmpp:([^?]+)\?group-join(?:;token=(.+))?$/);
  if (!match) return null;
  return {
    groupJid: match[1],
    token: match[2],
  };
}

/** Build a group join link */
export function buildGroupJoinLink(groupJid: string, token?: string): string {
  if (token) {
    return `xmpp:${groupJid}?group-join;token=${token}`;
  }
  return `xmpp:${groupJid}?group-join`;
}
