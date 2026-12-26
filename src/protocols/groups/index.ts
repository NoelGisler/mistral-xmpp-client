/**
 * Groups Protocol Module - urn:xmpp:groups:0 (ProtoXEP 0.0.4)
 *
 * Self-contained module for Account-Based Group Chat.
 * Handles: group list, group state, log entries, read positions,
 * member management, invitations, join links.
 *
 * Architecture (per spec Section 5):
 * - Client -> own account server: group list, create, join, accept, decline, leave
 * - Client -> group JID: messages, member management, state, MLS requests
 * - Account server -> group: passes on requests in the name of the bare JID
 * - Group -> account server: offers, membership changes, log entries
 */

import xml from "@xmpp/xml";
import {
  GROUPS_NS,
  DEFAULT_POLICY,
  type GroupListEntry,
  type GroupState,
  type GroupLogEntry,
  type GroupMember,
  type GroupPolicy,
  type GroupInfo,
  type GroupRole,
  type GroupStatus,
  type GroupChange,
  type ReadPosition,
  type GroupPreview,
  type GroupsProtocolEvents,
} from "./types";
import * as stanzas from "./stanzas";

export class GroupsProtocol {
  private groups: Map<string, GroupListEntry> = new Map();
  private groupStates: Map<string, GroupState> = new Map();
  private groupListVer: string = "";
  private lastSeq: Map<string, number> = new Map();
  private events: Partial<GroupsProtocolEvents> = {};
  private processedEntries: Set<string> = new Set(); // "groupJid:seq" for dedup

  constructor(
    private sendIq: (stanza: any) => Promise<any>,
    private sendStanza: (stanza: any) => void,
    private bareJid: string
  ) {}

  on<K extends keyof GroupsProtocolEvents>(event: K, handler: GroupsProtocolEvents[K]): void {
    this.events[event] = handler;
  }

  // ─── Group List (Section 8.1) ──────────────────────────────────

  /**
   * Request the group list from our account server.
   * If knownVer is provided, the server MAY return only changed entries.
   */
  async refreshGroupList(): Promise<GroupListEntry[]> {
    try {
      const result = await this.sendIq(
        stanzas.buildGetGroups(this.groupListVer || undefined)
      );
      const groupsEl = result.getChild("groups", GROUPS_NS);
      if (!groupsEl) return [];

      this.groupListVer = groupsEl.attrs.ver ?? "";
      const isPartial = groupsEl.attrs.partial === "true";

      const entries: GroupListEntry[] = groupsEl
        .getChildren("group")
        .map((g: any) => this.parseGroupListEntry(g));

      if (isPartial) {
        // Merge partial updates
        for (const entry of entries) {
          if (entry.status === "none") {
            this.groups.delete(entry.jid);
          } else {
            this.groups.set(entry.jid, entry);
          }
        }
      } else {
        // Full refresh
        this.groups.clear();
        for (const entry of entries) {
          this.groups.set(entry.jid, entry);
        }
      }

      const allGroups = Array.from(this.groups.values());
      this.events.onGroupListUpdated?.(allGroups, this.groupListVer);
      return allGroups;
    } catch (err) {
      this.events.onError?.(err as Error);
      return [];
    }
  }

  private parseGroupListEntry(el: any): GroupListEntry {
    return {
      jid: el.attrs.jid,
      status: (el.attrs.status ?? "none") as GroupStatus,
      name: el.attrs.name,
      inviter: el.attrs.inviter,
      expires: el.attrs.expires,
      settings: el.getChild("settings")?.children,
    };
  }

  // ─── Create Group (Section 8.2) ────────────────────────────────

  async createGroup(
    service: string,
    name: string,
    memberJids: string[],
    policy?: Partial<GroupPolicy>
  ): Promise<{ jid: string; version: number }> {
    const result = await this.sendIq(
      stanzas.buildCreateGroup(
        service,
        { name },
        policy,
        memberJids
      )
    );

    const createdEl = result.getChild("created", GROUPS_NS);
    if (!createdEl) throw new Error("Group creation failed");

    const jid = createdEl.attrs.jid;
    const version = parseInt(createdEl.attrs.version ?? "1", 10);

    // Add to local list
    this.groups.set(jid, { jid, status: "member", name });

    return { jid, version };
  }

  // ─── Invitations (Section 8.3, 8.7) ────────────────────────────

  async acceptInvitation(groupJid: string): Promise<void> {
    await this.sendIq(stanzas.buildAcceptInvitation(groupJid));
    const entry = this.groups.get(groupJid);
    if (entry) {
      entry.status = "member";
      this.events.onGroupListUpdated?.(Array.from(this.groups.values()), this.groupListVer);
    }
  }

  async declineInvitation(groupJid: string): Promise<void> {
    await this.sendIq(stanzas.buildDeclineInvitation(groupJid));
    this.groups.delete(groupJid);
    this.events.onGroupListUpdated?.(Array.from(this.groups.values()), this.groupListVer);
  }

  // ─── Join by Link (Section 8.4) ────────────────────────────────

  async previewGroup(groupJid: string, token?: string): Promise<GroupPreview> {
    const result = await this.sendIq(stanzas.buildPreviewGroup(groupJid, token));
    const previewEl = result.getChild("preview", GROUPS_NS);
    if (!previewEl) throw new Error("Preview failed");

    const infoEl = previewEl.getChild("info");
    return {
      info: {
        name: infoEl?.getChildText("name"),
        description: infoEl?.getChildText("description"),
      },
      members: parseInt(previewEl.attrs.members ?? "0", 10),
      approval: previewEl.attrs.approval === "true",
    };
  }

  async joinGroup(groupJid: string, token?: string): Promise<GroupStatus> {
    const result = await this.sendIq(stanzas.buildJoinGroup(groupJid, token));
    const joinedEl = result.getChild("joined", GROUPS_NS);
    const status = (joinedEl?.attrs.status ?? "requested") as GroupStatus;

    this.groups.set(groupJid, { jid: groupJid, status });
    return status;
  }

  // ─── Leave (Section 8.5) ───────────────────────────────────────

  async leaveGroup(groupJid: string): Promise<void> {
    // Leaving always works - the account server replies at once
    await this.sendIq(stanzas.buildLeaveGroup(groupJid));
    this.groups.delete(groupJid);
    this.groupStates.delete(groupJid);
    this.lastSeq.delete(groupJid);
    this.events.onGroupListUpdated?.(Array.from(this.groups.values()), this.groupListVer);
  }

  // ─── Group State (Section 9.1) ─────────────────────────────────

  async refreshGroupState(groupJid: string): Promise<GroupState> {
    const lastKnownSeq = this.lastSeq.get(groupJid);
    const result = await this.sendIq(
      stanzas.buildGetGroupState(groupJid, lastKnownSeq)
    );

    const stateEl = result.getChild("state", GROUPS_NS);
    if (!stateEl) throw new Error("Failed to get group state");

    const state = this.parseGroupState(groupJid, stateEl);
    this.groupStates.set(groupJid, state);
    this.lastSeq.set(groupJid, state.seq);

    this.events.onGroupStateUpdated?.(state);
    return state;
  }

  private parseGroupState(groupJid: string, stateEl: any): GroupState {
    const infoEl = stateEl.getChild("info");
    const policyEl = stateEl.getChild("policy");
    const linkEl = stateEl.getChild("link");

    const members: GroupMember[] = stateEl
      .getChildren("member")
      .map((m: any) => ({
        jid: m.attrs.jid,
        role: (m.attrs.role ?? "member") as GroupRole,
        status: m.attrs.status as GroupStatus | undefined,
        since: m.attrs.since ? parseInt(m.attrs.since, 10) : undefined,
        name: m.attrs.name,
      }));

    return {
      jid: groupJid,
      version: parseInt(stateEl.attrs.version ?? "0", 10),
      seq: parseInt(stateEl.attrs.seq ?? "0", 10),
      info: {
        name: infoEl?.getChildText("name"),
        description: infoEl?.getChildText("description"),
      },
      policy: policyEl ? this.parsePolicy(policyEl) : { ...DEFAULT_POLICY },
      members,
      linkToken: linkEl?.attrs.token,
    };
  }

  private parsePolicy(policyEl: any): GroupPolicy {
    return {
      send: (policyEl.attrs.send ?? "member") as GroupPolicy["send"],
      editInfo: (policyEl.attrs["edit-info"] ?? "member") as GroupPolicy["editInfo"],
      add: (policyEl.attrs.add ?? "member") as GroupPolicy["add"],
      join: (policyEl.attrs.join ?? "invite") as GroupPolicy["join"],
      approval: policyEl.attrs.approval === "true",
      encryption: (policyEl.attrs.encryption ?? "mls") as GroupPolicy["encryption"],
      readPositions: policyEl.attrs["read-positions"] !== "false",
      expire: parseInt(policyEl.attrs.expire ?? "0", 10),
    };
  }

  // ─── Group Management (Section 9) ──────────────────────────────

  async addMembers(groupJid: string, jids: string[], role?: GroupRole): Promise<void> {
    await this.sendIq(
      stanzas.buildChangeGroup(groupJid, {
        add: jids.map((jid) => ({ jid, role })),
      })
    );
  }

  async removeMember(groupJid: string, jid: string): Promise<void> {
    await this.sendIq(
      stanzas.buildChangeGroup(groupJid, { remove: [jid] })
    );
  }

  async banMember(groupJid: string, jid: string): Promise<void> {
    await this.sendIq(
      stanzas.buildChangeGroup(groupJid, { ban: [jid] })
    );
  }

  async changeRole(groupJid: string, jid: string, role: GroupRole): Promise<void> {
    await this.sendIq(
      stanzas.buildChangeGroup(groupJid, { role: [{ jid, role }] })
    );
  }

  async updateGroupInfo(groupJid: string, info: GroupInfo): Promise<void> {
    await this.sendIq(
      stanzas.buildChangeGroup(groupJid, { info })
    );
  }

  async updatePolicy(groupJid: string, policy: Partial<GroupPolicy>): Promise<void> {
    await this.sendIq(
      stanzas.buildChangeGroup(groupJid, { policy })
    );
  }

  async regenerateLink(groupJid: string): Promise<void> {
    await this.sendIq(
      stanzas.buildChangeGroup(groupJid, { newLink: true })
    );
  }

  async deleteGroup(groupJid: string): Promise<void> {
    await this.sendIq(
      stanzas.buildChangeGroup(groupJid, { delete: true })
    );
  }

  // ─── Log (Section 10) ──────────────────────────────────────────

  /**
   * Fetch log entries from the group.
   * Uses first-seq/last-seq for pagination.
   */
  async fetchLog(
    groupJid: string,
    opts: { firstSeq?: number; lastSeq?: number; limit?: number } = {}
  ): Promise<GroupLogEntry[]> {
    const result = await this.sendIq(stanzas.buildGetLog(groupJid, opts));
    const logEl = result.getChild("log", GROUPS_NS);
    if (!logEl) return [];

    const entries: GroupLogEntry[] = logEl
      .getChildren("entry")
      .map((e: any) => this.parseLogEntry(e));

    for (const entry of entries) {
      this.processLogEntry(groupJid, entry);
    }

    return entries;
  }

  private parseLogEntry(el: any): GroupLogEntry {
    const changeEl = el.getChild("change");
    const messageEl = el.getChild("message");

    return {
      seq: parseInt(el.attrs.seq ?? "0", 10),
      version: el.attrs.version ? parseInt(el.attrs.version, 10) : undefined,
      actor: el.attrs.actor,
      stamp: el.attrs.stamp,
      expire: el.attrs.expire ? parseInt(el.attrs.expire, 10) : undefined,
      deleted: el.attrs.deleted === "true",
      change: changeEl ? this.parseChange(changeEl) : undefined,
      message: messageEl
        ? {
            stanzaId: messageEl.attrs.id ?? "",
            body: messageEl.getChildText("body") ?? "",
            from: messageEl.attrs.from ?? "",
            encrypted: !!messageEl.getChild("encrypted", "urn:xmpp:mls:0"),
          }
        : undefined,
    };
  }

  private parseChange(changeEl: any): GroupChange {
    const change: GroupChange = {
      version: changeEl.attrs.version
        ? parseInt(changeEl.attrs.version, 10)
        : undefined,
      actor: changeEl.attrs.actor,
    };

    const infoEl = changeEl.getChild("info");
    if (infoEl) {
      change.info = {
        name: infoEl.getChildText("name"),
        description: infoEl.getChildText("description"),
      };
    }

    const policyEl = changeEl.getChild("policy");
    if (policyEl) {
      change.policy = this.parsePolicy(policyEl);
    }

    const addEl = changeEl.getChild("add");
    if (addEl) {
      change.add = {
        jid: addEl.attrs.jid,
        role: addEl.attrs.role as GroupRole | undefined,
        name: addEl.attrs.name,
      };
    }

    const removeEl = changeEl.getChild("remove");
    if (removeEl) change.remove = { jid: removeEl.attrs.jid };

    const banEl = changeEl.getChild("ban");
    if (banEl) change.ban = { jid: banEl.attrs.jid };

    const unbanEl = changeEl.getChild("unban");
    if (unbanEl) change.unban = { jid: unbanEl.attrs.jid };

    const roleEl = changeEl.getChild("role");
    if (roleEl) {
      change.role = { jid: roleEl.attrs.jid, role: roleEl.attrs.role as GroupRole };
    }

    if (changeEl.getChild("new-link")) change.newLink = true;
    if (changeEl.getChild("delete")) change.delete = true;

    const nameEl = changeEl.getChild("name");
    if (nameEl) change.name = nameEl.text();

    return change;
  }

  /**
   * Process a log entry from a live message or archive.
   * Handles dedup by seq (per handoff note #6: repeated messages
   * come back with the same seq - take as confirmation, don't show twice).
   */
  processLogEntry(groupJid: string, entry: GroupLogEntry): void {
    const key = `${groupJid}:${entry.seq}`;
    if (this.processedEntries.has(key)) {
      // Duplicate - this is a confirmation of a message we sent
      return;
    }
    this.processedEntries.add(key);

    // Track last seq
    const current = this.lastSeq.get(groupJid) ?? 0;
    if (entry.seq > current) {
      this.lastSeq.set(groupJid, entry.seq);
    }

    // Detect gaps
    if (entry.seq > current + 1 && current > 0) {
      // Gap detected - fetch missing entries
      this.fetchLog(groupJid, {
        firstSeq: current + 1,
        lastSeq: entry.seq - 1,
      }).catch(() => {});
    }

    this.events.onLogEntry?.(groupJid, entry);

    // Process state changes
    if (entry.change) {
      this.applyChange(groupJid, entry.change);
    }
  }

  private applyChange(groupJid: string, change: GroupChange): void {
    const state = this.groupStates.get(groupJid);

    if (change.add) {
      this.events.onMemberAdded?.(groupJid, {
        jid: change.add.jid,
        role: change.add.role ?? "member",
        name: change.add.name,
      });
      if (state) {
        state.members.push({
          jid: change.add.jid,
          role: change.add.role ?? "member",
          name: change.add.name,
        });
      }
    }

    if (change.remove) {
      this.events.onMemberRemoved?.(groupJid, change.remove.jid, change.actor);
      if (state) {
        state.members = state.members.filter((m) => m.jid !== change.remove!.jid);
      }
    }

    if (change.role) {
      this.events.onRoleChanged?.(groupJid, change.role.jid, change.role.role);
      if (state) {
        const member = state.members.find((m) => m.jid === change.role!.jid);
        if (member) member.role = change.role.role;
      }
    }

    if (change.info && state) {
      state.info = { ...state.info, ...change.info };
    }

    if (change.policy && state) {
      state.policy = { ...state.policy, ...change.policy };
    }

    if (change.version !== undefined && state) {
      state.version = change.version;
    }

    if (state) {
      this.events.onGroupStateUpdated?.(state);
    }
  }

  // ─── Read Positions (Section 12) ───────────────────────────────

  async reportReadPosition(
    groupJid: string,
    displayedSeq: number
  ): Promise<void> {
    const delivered = this.lastSeq.get(groupJid);
    await this.sendIq(
      stanzas.buildReportReadPosition(groupJid, delivered, displayedSeq)
    );
  }

  async fetchReadPositions(groupJid: string): Promise<ReadPosition[]> {
    const result = await this.sendIq(stanzas.buildGetReadPositions(groupJid));
    const positionsEl = result.getChild("positions", GROUPS_NS);
    if (!positionsEl) return [];

    const positions: ReadPosition[] = positionsEl
      .getChildren("position")
      .map((p: any) => ({
        jid: p.attrs.jid,
        delivered: p.attrs.delivered ? parseInt(p.attrs.delivered, 10) : undefined,
        displayed: p.attrs.displayed ? parseInt(p.attrs.displayed, 10) : undefined,
      }));

    this.events.onReadPositionsUpdated?.(groupJid, positions);
    return positions;
  }

  // ─── Incoming Stanza Processing ────────────────────────────────

  /**
   * Process an incoming stanza that may contain group data.
   * Call this from the main stanza handler.
   */
  async processStanza(stanza: any): Promise<boolean> {
    // Headline message with group list changes
    const groupsEl = stanza.getChild?.("groups", GROUPS_NS);
    if (groupsEl && stanza.attrs.type === "headline") {
      const entries = groupsEl
        .getChildren("group")
        .map((g: any) => this.parseGroupListEntry(g));

      for (const entry of entries) {
        if (entry.status === "none") {
          this.groups.delete(entry.jid);
        } else {
          const existing = this.groups.get(entry.jid);
          const isNewInvitation =
            entry.status === "invited" && existing?.status !== "invited";
          this.groups.set(entry.jid, entry);
          if (isNewInvitation) {
            this.events.onGroupInvitation?.(entry);
          }
        }
      }

      this.events.onGroupListUpdated?.(
        Array.from(this.groups.values()),
        groupsEl.attrs.ver
      );
      return true;
    }

    // Group removal notification
    const removedEl = stanza.getChild?.("removed", GROUPS_NS);
    if (removedEl) {
      const groupJid = stanza.attrs.from?.split("/")[0];
      if (groupJid) {
        this.groups.delete(groupJid);
        this.events.onGroupRemoved?.(
          groupJid,
          removedEl.attrs.reason ?? "removed",
          removedEl.attrs.actor
        );
      }
      return true;
    }

    // Groupchat message with log entry
    if (stanza.attrs.type === "groupchat") {
      const entryEl = stanza.getChild?.("entry", GROUPS_NS);
      if (entryEl) {
        const groupJid = stanza.attrs.from?.split("/")[0];
        if (groupJid && this.groups.has(groupJid)) {
          const entry = this.parseLogEntry(entryEl);
          this.processLogEntry(groupJid, entry);
          return true;
        }
      }
    }

    // Read positions update
    const positionsEl = stanza.getChild?.("positions", GROUPS_NS);
    if (positionsEl) {
      const groupJid = stanza.attrs.from?.split("/")[0];
      if (groupJid) {
        const positions: ReadPosition[] = positionsEl
          .getChildren("position")
          .map((p: any) => ({
            jid: p.attrs.jid,
            delivered: p.attrs.delivered
              ? parseInt(p.attrs.delivered, 10)
              : undefined,
            displayed: p.attrs.displayed
              ? parseInt(p.attrs.displayed, 10)
              : undefined,
          }));
        this.events.onReadPositionsUpdated?.(groupJid, positions);
        return true;
      }
    }

    return false;
  }

  // ─── Getters ───────────────────────────────────────────────────

  getGroupList(): GroupListEntry[] {
    return Array.from(this.groups.values());
  }

  getGroupState(groupJid: string): GroupState | undefined {
    return this.groupStates.get(groupJid);
  }

  getLastSeq(groupJid: string): number {
    return this.lastSeq.get(groupJid) ?? 0;
  }

  isMember(groupJid: string): boolean {
    return this.groups.get(groupJid)?.status === "member";
  }

  getMyRole(groupJid: string): GroupRole | undefined {
    const state = this.groupStates.get(groupJid);
    return state?.members.find((m) => m.jid === this.bareJid)?.role;
  }
}
