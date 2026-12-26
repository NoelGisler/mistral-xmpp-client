/**
 * Account-Based Group Chat - ProtoXEP 0.0.4
 * Namespace: urn:xmpp:groups:0
 *
 * Type definitions for the groups protocol module.
 */

export const GROUPS_NS = "urn:xmpp:groups:0";
export const GROUPS_ACCOUNT_NS = "urn:xmpp:groups:account:0";

// ─── Roles & Policy ───────────────────────────────────────────────

export type GroupRole = "owner" | "admin" | "member";
export type GroupStatus = "member" | "invited" | "requested" | "banned" | "failed" | "none";
export type JoinPolicy = "invite" | "link" | "open";
export type Threshold = "member" | "admin";

export interface GroupPolicy {
  send: Threshold;           // default: member
  editInfo: Threshold;       // default: member
  add: Threshold;            // default: member
  join: JoinPolicy;          // default: invite
  approval: boolean;         // default: false
  encryption: "mls" | "none"; // default: mls
  readPositions: boolean;    // default: true
  expire: number;            // seconds, 0 = never
}

export const DEFAULT_POLICY: GroupPolicy = {
  send: "member",
  editInfo: "member",
  add: "member",
  join: "invite",
  approval: false,
  encryption: "mls",
  readPositions: true,
  expire: 0,
};

// ─── Group Info ───────────────────────────────────────────────────

export interface GroupInfo {
  name?: string;
  description?: string;
  avatar?: {
    url: string;
    type: string;
    size: number;
    sha256: string;
  };
}

export interface GroupMember {
  jid: string;
  role: GroupRole;
  status?: GroupStatus;
  since?: number;
  name?: string;
}

// ─── Group List Entry (account side) ──────────────────────────────

export interface GroupListEntry {
  jid: string;
  status: GroupStatus;
  name?: string;
  inviter?: string;
  expires?: string;
  settings?: Record<string, unknown>;
}

// ─── Group State (group side) ─────────────────────────────────────

export interface GroupState {
  jid: string;
  version: number;
  seq: number;
  info: GroupInfo;
  policy: GroupPolicy;
  members: GroupMember[];
  linkToken?: string;
}

// ─── Log Entries ──────────────────────────────────────────────────

export interface GroupLogEntry {
  seq: number;
  version?: number;
  actor?: string;
  stamp?: string;
  expire?: number;
  deleted?: boolean;
  change?: GroupChange;
  /** The message stanza if this entry is a message */
  message?: {
    stanzaId: string;
    body: string;
    from: string;
    encrypted: boolean;
  };
}

export interface GroupChange {
  version?: number;
  actor?: string;
  info?: GroupInfo;
  policy?: Partial<GroupPolicy>;
  add?: { jid: string; role?: GroupRole; name?: string };
  remove?: { jid: string };
  ban?: { jid: string };
  unban?: { jid: string };
  role?: { jid: string; role: GroupRole };
  name?: string;
  newLink?: boolean;
  delete?: boolean;
}

// ─── Read Positions ───────────────────────────────────────────────

export interface ReadPosition {
  jid: string;
  delivered?: number;
  displayed?: number;
}

// ─── Join Link ────────────────────────────────────────────────────

export interface GroupJoinLink {
  groupJid: string;
  token?: string;
}

export interface GroupPreview {
  info: GroupInfo;
  members: number;
  approval: boolean;
}

// ─── Events ───────────────────────────────────────────────────────

export interface GroupsProtocolEvents {
  onGroupListUpdated: (groups: GroupListEntry[], ver?: string) => void;
  onGroupStateUpdated: (state: GroupState) => void;
  onLogEntry: (groupJid: string, entry: GroupLogEntry) => void;
  onGroupInvitation: (entry: GroupListEntry) => void;
  onGroupRemoved: (groupJid: string, reason: string, actor?: string) => void;
  onMemberAdded: (groupJid: string, member: GroupMember) => void;
  onMemberRemoved: (groupJid: string, jid: string, actor?: string) => void;
  onRoleChanged: (groupJid: string, jid: string, role: GroupRole) => void;
  onReadPositionsUpdated: (groupJid: string, positions: ReadPosition[]) => void;
  onError: (error: Error) => void;
}
