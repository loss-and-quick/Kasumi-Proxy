// ============================================================
// hooks.ts
// The persisted-state slice as one AppState for the domain queries the
// editor needs (membership resolution), and the debounced resolution call.
// The snapshot is memoized on its slices, and each resolution outcome is
// tagged with the fingerprint of the state it belongs to: a status tick or
// an unrelated slice change neither re-asks the domain nor paints a stale
// answer over the current draft. Resolution itself is Rust/WASM's.
// ============================================================

import { useEffect, useMemo, useRef, useState } from "react";
import type { AppState, ResolvedProxyGroupMembers } from "../../lib/bridge";
import { bridge } from "../../lib/bridge-provider";
import { profileAddress, profilePort } from "../../lib/profile-utils";
import { useAppStore } from "../../store/useAppStore";

/** The store's persisted slice as the AppState the domain queries take.
 *  Memoized per slice: the returned identity changes only when a slice the
 *  resolution can read actually changes, so consumers keyed on it do not
 *  re-run on every store write or status tick. */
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
  return useMemo(
    () => ({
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
    }),
    [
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
    ],
  );
}

/** What a membership resolution can actually observe: the group's own
 *  definition (source, filter, engine, stored members) and the profile
 *  facts resolution reads (folder/subscription home, identity, chain hop).
 *  Two states with the same fingerprint resolve identically, so an outcome
 *  tagged with it is current exactly while the fingerprint matches. */
export function resolutionFingerprint(state: AppState, groupId: string): string {
  const group = (state.proxyGroups ?? []).find((g) => g.id === groupId);
  return JSON.stringify([
    groupId,
    group?.engine ?? null,
    group?.mode ?? null,
    group?.origin ?? null,
    group?.membership ?? null,
    (group?.members ?? []).map((m) => [
      m.key,
      m.profileId ?? null,
      m.identity,
      m.withdrawn ?? false,
    ]),
    (state.groups ?? []).map((g) => g.id),
    (state.subscriptions ?? []).map((s) => s.id),
    (state.profiles ?? []).map((p) => [
      p.meta.id,
      p.meta.groupId,
      p.meta.subId ?? null,
      p.meta.remarks,
      p.meta.via ?? null,
      p.protocol,
      profileAddress(p),
      profilePort(p),
    ]),
  ]);
}

interface ResolutionOutcome {
  fingerprint: string;
  resolved: ResolvedProxyGroupMembers | null;
  error: string | null;
}

export interface ResolvedMembersState {
  /** The resolution for the current fingerprint; `null` while it is still
   *  in flight (or after it failed — see `error`). Never a stale answer
   *  from an earlier state. */
  resolved: ResolvedProxyGroupMembers | null;
  error: string | null;
  loading: boolean;
  fingerprint: string;
}

/** Resolve a group's membership against `state`, debounced so typing a
 *  filter does not call the domain on every keystroke. Only the latest
 *  request may publish; a repeat answer identical to the current one does
 *  not dispatch, so rendering cannot feed the next request. A resolution
 *  the domain rejects (a missing folder/subscription source) surfaces as
 *  the error line instead of an empty member list. */
export function useResolvedProxyGroupMembers(
  state: AppState,
  groupId: string,
): ResolvedMembersState {
  const fingerprint = useMemo(() => resolutionFingerprint(state, groupId), [state, groupId]);
  const [outcome, setOutcome] = useState<ResolutionOutcome | null>(null);
  const requestSeq = useRef(0);
  useEffect(() => {
    const mySeq = ++requestSeq.current;
    let alive = true;
    const timer = setTimeout(() => {
      bridge
        .resolveProxyGroupMembers(state, groupId)
        .then((resolved) => {
          if (!alive || requestSeq.current !== mySeq) return;
          setOutcome((prev) =>
            prev?.fingerprint === fingerprint &&
            JSON.stringify(prev.resolved) === JSON.stringify(resolved)
              ? prev
              : { fingerprint, resolved, error: null },
          );
        })
        .catch((e: unknown) => {
          if (!alive || requestSeq.current !== mySeq) return;
          const error = e instanceof Error ? e.message : String(e);
          setOutcome((prev) =>
            prev?.fingerprint === fingerprint && prev.error === error
              ? prev
              : { fingerprint, resolved: null, error },
          );
        });
    }, 250);
    return () => {
      alive = false;
      clearTimeout(timer);
    };
  }, [state, groupId, fingerprint]);
  const current = outcome?.fingerprint === fingerprint ? outcome : null;
  return {
    resolved: current?.resolved ?? null,
    error: current?.error ?? null,
    loading: current === null,
    fingerprint,
  };
}
