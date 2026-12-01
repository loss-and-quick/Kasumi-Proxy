// ============================================================
// features/profiles/groupTap.ts
// What a tap on a proxy-group row does, decided outside the view.
// ============================================================

import type { ActiveTarget, ProxyGroup } from "../../generated/bindings";

/** A tap activates the group, or manages the connection when it already is active. */
export type GroupRowTap = "activate" | "manage";

export function groupRowTap(group: ProxyGroup, activeTarget: ActiveTarget | null): GroupRowTap {
  return activeTarget?.kind === "proxyGroup" && activeTarget.id === group.id
    ? "manage"
    : "activate";
}
