// ============================================================
// src/lib/proxy-groups.ts
// Proxy group helpers: effective member resolution, latency fallback,
// usage tracking, and profile group membership checks.
// ============================================================

import type {
  ActiveTarget,
  CoreEngine,
  CoreResolution,
  GroupMemberHealth,
  GroupRuntime,
  Profile,
  ProxyGroup,
  ProxyGroupMember,
  Route,
  RuleBlock,
} from "../generated/bindings";
/** Resolve the effective member key for a group based strictly on native runtime state. Null stays null. */
export function resolveEffectiveMemberKey(runtime?: GroupRuntime): string | null {
  return runtime?.effectiveMemberKey ?? null;
}

/** Resolve the desired member preference for a manual group (saved in config or requested at runtime). */
export function resolveDesiredMemberKey(group: ProxyGroup, runtime?: GroupRuntime): string | null {
  if (group.mode === "autoLatency") {
    return null;
  }
  return runtime?.desiredMemberKey ?? group.selectedMemberKey ?? null;
}

/** Get latency for a group member, prioritizing core native health observation, then store testResults. */
export function getMemberLatency(
  group: ProxyGroup,
  memberKey: string,
  runtime?: GroupRuntime,
  testResults?: Record<string, { ping?: number | null }>,
): number | null {
  const memberHealth = runtime?.members?.find((m) => m.memberKey === memberKey);
  if (memberHealth?.delayMs != null) {
    return memberHealth.delayMs;
  }
  const member = group.members.find((m) => m.key === memberKey);
  if (member?.profileId && testResults?.[member.profileId]?.ping != null) {
    return testResults[member.profileId].ping ?? null;
  }
  return null;
}

/** Get native member health from runtime state if available. */
export function getMemberHealth(
  runtime: GroupRuntime | undefined,
  memberKey: string,
): GroupMemberHealth | undefined {
  return runtime?.members?.find((m) => m.memberKey === memberKey);
}

/** Determine the display name for a member. */
export function getMemberDisplayName(
  member: ProxyGroupMember,
  profiles: readonly Profile[],
): string {
  if (member.profileId) {
    const profile = profiles.find((p) => p.meta.id === member.profileId);
    if (profile?.meta.remarks) return profile.meta.remarks;
  }
  if (member.identity.remarks) return member.identity.remarks;
  if (member.sourceTag) return member.sourceTag;
  return member.key;
}

/** Resolve the active engine from the root active target. */
export function resolveRootEngine(
  activeTarget: ActiveTarget | null,
  proxyGroups: readonly ProxyGroup[],
  coreResolutions: Readonly<Record<string, CoreResolution>>,
): CoreEngine | null {
  if (!activeTarget) return null;
  if (activeTarget.kind === "proxyGroup") {
    const group = proxyGroups.find((g) => g.id === activeTarget.id);
    return group?.engine ?? null;
  }
  if (activeTarget.kind === "profile") {
    return coreResolutions[activeTarget.id]?.resolved ?? null;
  }
  return null;
}

/** Detail of a proxy group reference in rules or routes. */
export type ProxyGroupUsage = {
  isActive: boolean;
  attachedRoutes: Route[];
  finalTargetRoutes: Route[];
  referencingRules: { routeName: string; ruleRemarks: string }[];
};

/** Find all places where a proxy group is in use. */
export function findProxyGroupUsages(
  groupId: string,
  state: {
    activeTarget: ActiveTarget | null;
    routes: readonly Route[];
    ruleBlocks: readonly RuleBlock[];
  },
): ProxyGroupUsage {
  const isActive = state.activeTarget?.kind === "proxyGroup" && state.activeTarget.id === groupId;
  const attachedRoutes = state.routes.filter((r) => (r.proxyGroups ?? []).includes(groupId));
  const finalTargetRoutes = state.routes.filter(
    (r) => r.finalTarget?.kind === "proxyGroup" && r.finalTarget.id === groupId,
  );

  const referencingRules: { routeName: string; ruleRemarks: string }[] = [];

  for (const block of state.ruleBlocks) {
    for (const rule of block.rules ?? []) {
      if (rule.target?.kind !== "proxyGroup" || rule.target.id !== groupId) continue;

      const routesUsingBlock = state.routes.filter((r) =>
        (r.blocks ?? []).some((b) => b.blockId === block.id),
      );

      if (routesUsingBlock.length > 0) {
        for (const route of routesUsingBlock) {
          referencingRules.push({
            routeName: route.name,
            ruleRemarks: rule.remarks || rule.id,
          });
        }
      } else {
        referencingRules.push({
          routeName: block.name,
          ruleRemarks: rule.remarks || rule.id,
        });
      }
    }
  }

  return {
    isActive,
    attachedRoutes,
    finalTargetRoutes,
    referencingRules,
  };
}

/** Check if a profile belongs to any proxy group. */
export function findProfileProxyGroups(
  profileId: string,
  proxyGroups: readonly ProxyGroup[],
): ProxyGroup[] {
  return proxyGroups.filter((g) => g.members.some((m) => m.profileId === profileId));
}
