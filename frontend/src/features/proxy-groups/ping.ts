import type { ProxyGroupMember } from "../../lib/bridge";
import { memberUnavailableReason } from "./labels";

/** Which profiles a proxy-group ping may test, and why others are skipped. */
export interface ProxyGroupPingPlan {
  /** Unique, available member profile ids, in member order. */
  ids: string[];
  /** Members the resolver could not map to an available profile. */
  unavailable: number;
}

/**
 * The ping targets of one proxy group: its resolved members, never an
 * ordinary group's profiles. Repeated profile ids count once (a profile can
 * be a member through more than one key), and withdrawn/unresolved members
 * are skipped rather than tested by key.
 */
export function proxyGroupPingPlan(
  members: readonly ProxyGroupMember[] | null | undefined,
): ProxyGroupPingPlan {
  const ids: string[] = [];
  let unavailable = 0;
  for (const member of members ?? []) {
    if (memberUnavailableReason(member) != null || member.profileId == null) {
      unavailable += 1;
      continue;
    }
    if (!ids.includes(member.profileId)) ids.push(member.profileId);
  }
  return { ids, unavailable };
}

/** Why a proxy-group ping can or cannot run right now. */
export type ProxyGroupPingStatus = "resolving" | "failed" | "empty" | "ready";

/**
 * The availability of a proxy-group ping. A committed-state revision advance
 * invalidates the previous resolution (the hook reports loading again), so an
 * already-open ping sheet turns back into `resolving` instead of keeping the
 * old member ids: test actions must be blocked until a current resolution
 * yields at least one target.
 */
export function proxyGroupPingStatus(args: {
  resolved: boolean;
  loading: boolean;
  error: string | null;
  ids: number;
}): ProxyGroupPingStatus {
  if (args.error) return "failed";
  if (args.loading || !args.resolved) return "resolving";
  if (args.ids === 0) return "empty";
  return "ready";
}

/**
 * Whether a stored scope failure still blocks retrying. A revision conflict
 * belongs to the revision it was seen at: once the state has advanced and the
 * current resolution is ready again, it stays visible but no longer blocks a
 * new attempt. Other failures never block, and an unresolved plan always does.
 */
export function scopeFailureBlocks(args: {
  blocking: boolean;
  revision: number;
  stateRevision: number;
  status: ProxyGroupPingStatus;
}): boolean {
  if (!args.blocking) return false;
  if (args.status !== "ready") return true;
  return args.revision >= args.stateRevision;
}

/** The notice a ping sheet shows: a currently blocking reason wins over an
 *  older, non-blocking failure message. */
export function pingNotice(args: { blockedReason?: string; notice?: string }): string | undefined {
  return args.blockedReason ?? args.notice;
}

/** The sub-line of the proxy-group ping action: a currently blocking reason
 *  wins over an older scope notice, which wins over the plan text. */
export function proxyGroupPingSub(args: {
  blockedReason?: string;
  scopeNotice?: string;
  pingSub: string;
}): string {
  return args.blockedReason ?? args.scopeNotice ?? args.pingSub;
}

/** Whether a late diagnosticScope reply still belongs to the mounted sheet of
 *  the same group: an older request (or a reply after close / a switch to
 *  another group) must neither close the current sheet nor start a test. */
export function isCurrentScopeRequest(args: {
  mounted: boolean;
  request: number;
  currentRequest: number;
  groupId: string;
  currentGroupId: string;
}): boolean {
  return (
    args.mounted && args.request === args.currentRequest && args.groupId === args.currentGroupId
  );
}
