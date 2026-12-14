// ============================================================
// hooks.ts
// The persisted-state slice as one AppState for the domain queries, and the
// debounced membership-resolution call. The snapshot is memoized on its
// slices; resolution outcomes are tagged with the store's committed-state
// revision (#536) plus the caller's draft key, so ANY committed change
// (a credential rotation, a subscription moving profiles) invalidates the
// previous answer, while status ticks and uncommitted renders do not.
// Resolution itself is Rust/WASM's.
// ============================================================

import { useEffect, useMemo, useRef, useState } from "react";
import type { ResolvedProxyGroupMembers_Serialize } from "../../generated/bindings";
import type { AppState } from "../../lib/bridge";
import { bridge } from "../../lib/bridge-provider";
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

/** The invalidation key for a resolution: the committed-state revision
 *  (any backend commit advances it, including ones this client did not
 *  originate) plus the caller's own draft key for not-yet-committed state.
 *  No second, hand-maintained model of the domain's observable fields. */
export function resolutionFingerprint(
  stateRevision: number,
  groupId: string,
  draftKey = "",
): string {
  return `${stateRevision}:${groupId}:${draftKey}`;
}

/** A stable key for an unsaved editor draft: the fields the draft itself
 *  contributes to resolution (its definition and authored members). */
export function draftResolutionKey(draft: {
  engine: string;
  mode: string;
  membership: unknown;
  members: readonly { key: string; profileId?: string | null; identity: unknown }[];
}): string {
  return JSON.stringify([
    draft.engine,
    draft.mode,
    draft.membership,
    draft.members.map((m) => [m.key, m.profileId ?? null, m.identity]),
  ]);
}

interface ResolutionOutcome {
  fingerprint: string;
  resolved: ResolvedProxyGroupMembers_Serialize | null;
  error: string | null;
}

export interface ResolvedMembersState {
  /** The resolution for the current fingerprint; `null` while it is still
   *  in flight (or after it failed — see `error`). Never a stale answer
   *  from an earlier committed state. */
  resolved: ResolvedProxyGroupMembers_Serialize | null;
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
  draftKey = "",
): ResolvedMembersState {
  const stateRevision = useAppStore((s) => s.stateRevision);
  const fingerprint = resolutionFingerprint(stateRevision, groupId, draftKey);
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
