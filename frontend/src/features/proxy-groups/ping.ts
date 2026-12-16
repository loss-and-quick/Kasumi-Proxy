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
