// ============================================================
// features/proxy-groups/labels.ts
// Presentation helpers for proxy groups: who references a group, what a
// member's desired/effective state reads as, and whether a group may be
// picked for a target on a given engine. Every domain answer (membership
// resolution, validation, target sync) stays in Rust; these only name what
// the state already says.
// ============================================================

import type { CoreEngine, ExcludedProxyGroupMember } from "../../generated/bindings";
import type { Vars } from "../../i18n/runtime";
import type { DictKey } from "../../i18n/types";
import type {
  ActiveTarget,
  ProxyGroup,
  ProxyGroupMember,
  ProxyGroupRuntimeStatus,
  Route,
  RouteTarget,
  RuleBlock,
} from "../../lib/bridge";

/** Where a proxy group is referenced from, for the delete guard. */
export interface ProxyGroupReferences {
  isActiveTarget: boolean;
  routeFinalNames: string[];
  ruleRefs: { blockName: string; ruleRemarks: string }[];
}

export function proxyGroupReferences(
  groupId: string,
  activeTarget: ActiveTarget | null | undefined,
  routes: Route[],
  ruleBlocks: RuleBlock[],
): ProxyGroupReferences {
  const isGroupTarget = (t: RouteTarget | null | undefined) =>
    t?.kind === "proxyGroup" && t.id === groupId;
  return {
    isActiveTarget: activeTarget?.kind === "proxyGroup" && activeTarget.id === groupId,
    routeFinalNames: routes.filter((r) => isGroupTarget(r.finalTarget)).map((r) => r.name),
    ruleRefs: ruleBlocks.flatMap((block) =>
      block.rules
        .filter((rule) => isGroupTarget(rule.target))
        .map((rule) => ({ blockName: block.name, ruleRemarks: rule.remarks })),
    ),
  };
}

/** The reserved legacy-tag prefix the backend projects a group target into
 *  (`group:<id>` in `outboundTag`/`finalOutbound`): decoded here only to give
 *  an existing string tag a name; picks always write the typed target. */
export const PROXY_GROUP_TAG_PREFIX = "group:";

export function proxyGroupIdFromTag(tag: string): string | null {
  const trimmed = tag.trim();
  if (!trimmed.startsWith(PROXY_GROUP_TAG_PREFIX)) return null;
  const id = trimmed.slice(PROXY_GROUP_TAG_PREFIX.length);
  return id ? id : null;
}

/** Is this group usable as a target on the engine that would run it? */
export function groupEngineMismatch(group: ProxyGroup, runningEngine: CoreEngine | null): boolean {
  return runningEngine != null && group.engine !== runningEngine;
}

/** The member a Manual group desires: the persisted selection, else the
 *  first resolved member (the core's own fallback when nothing is chosen). */
export function desiredMemberKey(
  group: ProxyGroup,
  resolvedMembers: ProxyGroupMember[],
): string | null {
  if (group.mode !== "manual") return null;
  return group.selectedMemberKey ?? resolvedMembers[0]?.key ?? null;
}

/** Whether the running core's proven member diverges from the Manual desire,
 *  including "unknown" after an unverifiable switch. */
export function runtimeMismatch(runtime: ProxyGroupRuntimeStatus): boolean {
  if (runtime.mode !== "manual") return false;
  if (runtime.error) return true;
  return runtime.desiredMemberKey !== runtime.effectiveMemberKey;
}

/** The resolver's member-availability judgement as a picker blocklist:
 *  profile id -> why it cannot join the group. A profile absent from the
 *  map is one the resolver deems available — the judgement is the domain's
 *  (engine, chain hops, conflicts), never re-derived here. */
export function memberUnavailableReasons(
  unavailable: readonly ExcludedProxyGroupMember[],
  format: (e: ExcludedProxyGroupMember) => string = (e) => e.reason,
): ReadonlyMap<string, string> {
  return new Map(unavailable.map((e) => [e.profileId, format(e)]));
}

/** Localized picker text for one structured incompatibility; legacy rows
 *  without the structured form keep the resolver's sentence. */
export function unavailableReasonText(
  e: ExcludedProxyGroupMember,
  t: (key: DictKey, args?: Vars) => string,
  profileName: (profileId: string) => string,
): string {
  switch (e.structured?.kind) {
    case "custom":
      return t("profilePicker.unavailable.custom");
    case "wrongEngine":
      return t("profilePicker.unavailable.wrongEngine", {
        name: profileName(e.structured.profile_id),
        locked: e.structured.locked,
        engine: e.structured.engine,
      });
    case "unbuildable": {
      const base = t("profilePicker.unavailable.unbuildable", { engine: e.structured.engine });
      const cause = e.structured.cause;
      const causeText =
        cause.kind === "brokenChain"
          ? t("profilePicker.unavailable.cause.brokenChain", {
              name: profileName(cause.profile_id),
            })
          : cause.kind === "chainLoop"
            ? t("profilePicker.unavailable.cause.chainLoop")
            : cause.kind === "customHop"
              ? t("profilePicker.unavailable.cause.customHop", {
                  name: profileName(cause.profile_id),
                })
              : cause.kind === "coreConflict"
                ? t("profilePicker.unavailable.cause.coreConflict", {
                    conflict: cause.conflict.kind,
                  })
                : cause.kind === "singBoxOnly"
                  ? t("profilePicker.unavailable.cause.singBoxOnly")
                  : t("profilePicker.unavailable.cause.customConfig");
      return `${base}: ${causeText}`;
    }
    default:
      return e.reason;
  }
}

/** Why a member row reads as unavailable: no resolved profile, the
 *  provider withdrew it, or its key is preserved for a profile outside the
 *  current membership. `null` when it resolves. */
export function memberUnavailableReason(
  member: ProxyGroupMember,
): "withdrawn" | "unavailable" | null {
  if (member.withdrawn) return "withdrawn";
  if (member.preserved || member.profileId == null) return "unavailable";
  return null;
}

/** Why an editor draft cannot be saved yet, in the order the sheet should
 *  surface it. `null` means the draft may save. */
export type GroupDraftBlocker = "name" | "filter" | "selection" | "resolution";

export function groupDraftSaveBlocker(args: {
  name: string;
  filterValid: boolean | null;
  /** Saving persists the members of the CURRENT domain resolution (profile
   *  ids re-signed by identity), for explicit lists too: a draft's member
   *  snapshots can be stale after a subscription refresh recreated ids. */
  resolving: boolean;
  resolveFailed: boolean;
  hasCurrentResolution: boolean;
  selectionStale: boolean;
}): GroupDraftBlocker | null {
  if (!args.name.trim()) return "name";
  if (args.filterValid === false) return "filter";
  if (args.resolving || args.resolveFailed || !args.hasCurrentResolution) {
    return "resolution";
  }
  if (args.selectionStale) return "selection";
  return null;
}

/** Whether the draft's Manual selection is the stored group's own selection,
 *  untouched together with the group's engine/mode/membership. Such a
 *  selection may legitimately be unresolved today (a subscription refresh
 *  removed its member from the source): the domain keeps it visible rather
 *  than forcing a re-pick before any unrelated edit (a rename) can save. */
export function isPreservedSelection(stored: ProxyGroup | undefined, draft: ProxyGroup): boolean {
  return (
    stored != null &&
    draft.mode === "manual" &&
    stored.mode === "manual" &&
    draft.selectedMemberKey != null &&
    draft.selectedMemberKey === stored.selectedMemberKey &&
    draft.engine === stored.engine &&
    JSON.stringify(draft.membership) === JSON.stringify(stored.membership)
  );
}

/** The members a save persists: the domain resolution, which already keeps
 *  pending subscription members within the cap and drops removed/excluded
 *  ones. Before a resolution exists the draft list is carried through. */
export function membersForSave(
  currentResolved: readonly ProxyGroupMember[] | null,
  draftMembers: readonly ProxyGroupMember[],
): ProxyGroupMember[] {
  return currentResolved ? [...currentResolved] : [...draftMembers];
}

/** The draft patch for picking a member row: the key and its member snapshot
 *  travel together. A row that exists only in the dynamic resolution is
 *  otherwise stored as a key with no draft member, and the next resolution
 *  reserves that key without a claimant. */
export function selectDraftMember(
  draftMembers: readonly ProxyGroupMember[],
  member: ProxyGroupMember,
): Pick<ProxyGroup, "members" | "selectedMemberKey"> {
  return {
    members: draftMembers.some((m) => m.key === member.key)
      ? [...draftMembers]
      : [...draftMembers, member],
    selectedMemberKey: member.key,
  };
}

/** A membership's sources in one shape, whatever dynamic variant stored
 *  them. */
export interface MembershipSources {
  folderIds: string[];
  subIds: string[];
  filter: string | null;
}

const NO_SOURCES: MembershipSources = { folderIds: [], subIds: [], filter: null };

function distinctIds(ids: readonly string[]): string[] {
  return [...new Set(ids.filter((id) => id !== ""))];
}

/** The folder/subscription sources of a membership (empty for an explicit
 *  member list), with the shared name filter. Ids are kept as stored even
 *  when the folder or subscription they name is gone: the label still counts
 *  them and the backend reports the missing reference. */
export function membershipSources(
  membership: ProxyGroup["membership"] | null | undefined,
): MembershipSources {
  if (!membership || membership.kind === "explicit") return NO_SOURCES;
  const folderIds = "folderIds" in membership ? (membership.folderIds ?? []) : [];
  const subIds = "subIds" in membership ? (membership.subIds ?? []) : [];
  const filter = membership.filter ?? null;
  return {
    folderIds: distinctIds(folderIds),
    subIds: distinctIds(subIds),
    filter: filter?.trim() ? filter : null,
  };
}

/** Localized counted summary of a group's sources for the list row, e.g.
 *  "2 folders", "1 subscription" or "2 folders · 1 subscription"; `null`
 *  when the group lists picked profiles instead. */
export function membershipSourceLabel(
  membership: ProxyGroup["membership"] | null | undefined,
  t: (key: DictKey, args?: Vars) => string,
): string | null {
  if (!membership || membership.kind === "explicit") return null;
  const { folderIds, subIds } = membershipSources(membership);
  const parts: string[] = [];
  if (folderIds.length > 0) {
    parts.push(t("proxyGroups.membership.folderCount", { count: folderIds.length }));
  }
  if (subIds.length > 0) {
    parts.push(t("proxyGroups.membership.subscriptionCount", { count: subIds.length }));
  }
  // A dynamic group with no source picked is not an explicit one: say so
  // instead of letting the row claim "picked profiles".
  return parts.length > 0 ? parts.join(" · ") : t("proxyGroups.editor.noSource");
}

/** Members to SHOW: the domain resolution (which already carries pending
 *  subscription members and the Manual selection under the cap), or the
 *  stored list before a resolution exists. */
export function displayMembers(
  resolved: readonly ProxyGroupMember[] | null,
  stored: readonly ProxyGroupMember[],
): ProxyGroupMember[] {
  return resolved ? [...resolved] : [...stored];
}

/** The engine that would run the saved active target right now: the active
 *  group's bound engine, else the active profile's resolved core, else the
 *  running core's engine. `null` when none is known. */
export function activeEngine(args: {
  activeId: string | null;
  activeTarget: ActiveTarget | null | undefined;
  proxyGroups: readonly ProxyGroup[];
  resolutions: Readonly<Record<string, { resolved?: CoreEngine }>>;
  serviceEngine?: CoreEngine | null;
}): CoreEngine | null {
  if (args.activeTarget?.kind === "proxyGroup") {
    const group = args.proxyGroups.find((g) => g.id === args.activeTarget?.id);
    if (group) return group.engine;
  }
  if (args.activeId) {
    const resolved = args.resolutions[args.activeId]?.resolved;
    if (resolved) return resolved;
  }
  return args.serviceEngine ?? null;
}
