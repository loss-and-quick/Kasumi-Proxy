// ============================================================
// hooks.ts
// The persisted-state slice as one AppState for the domain queries the
// editor needs (membership resolution), and the debounced resolution call.
// Resolution itself is Rust/WASM's; this only batches the asking.
// ============================================================

import { useEffect, useState } from "react";
import type { AppState, ResolvedProxyGroupMembers } from "../../lib/bridge";
import { bridge } from "../../lib/bridge-provider";
import { useAppStore } from "../../store/useAppStore";

/** The store's persisted slice as the AppState the domain queries take. */
export function useAppStateSnapshot(): AppState {
  const profiles = useAppStore((s) => s.profiles);
  const groups = useAppStore((s) => s.groups);
  const subscriptions = useAppStore((s) => s.subscriptions);
  const ruleBlocks = useAppStore((s) => s.ruleBlocks);
  const routes = useAppStore((s) => s.routes);
  const assetFiles = useAppStore((s) => s.assetFiles);
  const settings = useAppStore((s) => s.settings);
  const activeId = useAppStore((s) => s.activeId);
  const activeTarget = useAppStore((s) => s.activeTarget);
  const proxyGroups = useAppStore((s) => s.proxyGroups);
  const version = useAppStore((s) => s.version);
  return {
    profiles,
    groups,
    subscriptions,
    ruleBlocks,
    routes,
    assetFiles,
    settings,
    activeId,
    activeTarget,
    proxyGroups,
    version,
  };
}

export interface ResolvedMembersState {
  resolved: ResolvedProxyGroupMembers | null;
  error: string | null;
  loading: boolean;
}

/** Resolve a group's membership against `state`, debounced so typing a
 *  filter does not call the domain on every keystroke. A resolution the
 *  domain rejects (a missing folder/subscription source) surfaces as the
 *  error line instead of an empty member list. */
export function useResolvedProxyGroupMembers(
  state: AppState,
  groupId: string,
): ResolvedMembersState {
  const [resolved, setResolved] = useState<ResolvedProxyGroupMembers | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  useEffect(() => {
    let alive = true;
    setLoading(true);
    const timer = setTimeout(() => {
      bridge
        .resolveProxyGroupMembers(state, groupId)
        .then((r) => {
          if (!alive) return;
          setResolved(r);
          setError(null);
          setLoading(false);
        })
        .catch((e: unknown) => {
          if (!alive) return;
          setResolved(null);
          setError(e instanceof Error ? e.message : String(e));
          setLoading(false);
        });
    }, 250);
    return () => {
      alive = false;
      clearTimeout(timer);
    };
  }, [state, groupId]);
  return { resolved, error, loading };
}
