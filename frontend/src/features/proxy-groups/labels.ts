// ============================================================
// features/proxy-groups/labels.ts
// Presentation helpers for proxy groups: who references a group, what a
// member's desired/effective state reads as, and whether a group may be
// picked for a target on a given engine. Every domain answer (membership
// resolution, validation, target sync) stays in Rust; these only name what
// the state already says.
// ============================================================

import type { CoreEngine } from "../../generated/bindings";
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

/** Why a member row reads as unavailable: no resolved profile, or the
 *  provider withdrew it. `null` when it resolves. */
export function memberUnavailableReason(
  member: ProxyGroupMember,
): "withdrawn" | "unavailable" | null {
  if (member.withdrawn) return "withdrawn";
  if (member.profileId == null) return "unavailable";
  return null;
}
