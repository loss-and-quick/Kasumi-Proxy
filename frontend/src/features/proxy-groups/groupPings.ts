import { useMemo } from "react";
import type { ProxyGroup } from "../../lib/bridge";
import { useAppStore } from "../../store/useAppStore";
import { bestPing } from "./listOrder";
import { proxyGroupPingPlan } from "./ping";

/** The committed state already contains the members resolved by Rust. Do not
 * send the entire state back to the bridge once per row to sort the list. */
export function useProxyGroupPings(groups: readonly ProxyGroup[]) {
  const results = useAppStore((s) => s.testResults);
  return useMemo(() => {
    const pings = new Map<string, number | null>();
    for (const group of groups) {
      const { ids } = proxyGroupPingPlan(group.members);
      pings.set(group.id, bestPing(ids, results));
    }
    return (id: string) => pings.get(id) ?? null;
  }, [groups, results]);
}
