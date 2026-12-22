// ============================================================
// listOrder.ts
// View-only ordering for the proxy-group tab: the fuzzy search ranking the
// profile list uses, and the shared name/ping comparator. Nothing here
// touches the saved group or member order.
// ============================================================

import type { ProxyGroup } from "../../lib/bridge";
import { fuzzyFilterSort } from "../../lib/fuzzy";
import { compareByNamePing } from "../profiles/order";
import type { SortMode } from "../profiles/types";

/**
 * Best (lowest) valid ping among `ids`, or null when none has one. A failed
 * (-1) or absent result never wins, and 0 is a real measurement.
 */
export function bestPing(
  ids: readonly string[] | undefined,
  testResults: Readonly<Record<string, { ping?: number | null } | undefined>>,
): number | null {
  let best: number | null = null;
  for (const id of ids ?? []) {
    const ping = testResults[id]?.ping;
    if (ping == null || ping < 0) continue;
    if (best == null || ping < best) best = ping;
  }
  return best;
}

/**
 * The group list as shown: while searching, fuzzy relevance (like the profile
 * list); otherwise the chosen sort over the aggregate ping, with a group that
 * has no valid member test sorted last.
 */
export function arrangeProxyGroups(
  groups: readonly ProxyGroup[],
  query: string,
  sort: SortMode,
  pingOf: (groupId: string) => number | null,
): ProxyGroup[] {
  if (query.trim()) return fuzzyFilterSort(groups, query, (group) => group.name);
  return groups
    .map((group) => ({ group, name: group.name, ping: pingOf(group.id) }))
    .sort((left, right) => compareByNamePing(left, right, sort))
    .map((entry) => entry.group);
}
