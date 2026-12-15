// ============================================================
// features/profiles/locate.ts
// Pure helper to plan revealing the currently active profile.
// Determines whether groupFilter or search query need to be
// updated so the active card is rendered in the list.
// ============================================================

import type { Group, Profile } from "../../generated/bindings";
import { fuzzyScore, NO_MATCH } from "../../lib/fuzzy";
import { profileSearchText } from "../../lib/profile-utils";

export type LocateReason = "group_changed" | "search_cleared" | "both_changed";

export type LocatePlan = {
  targetId: string;
  nextGroupFilter?: string;
  nextQuery?: string;
  reason?: LocateReason;
};

export function planLocateActive({
  activeProfile,
  currentGroupFilter,
  currentQuery,
  groups,
  inProxyGroups = false,
}: {
  activeProfile: Profile | null | undefined;
  /** The ordinary group currently picked (already resolved to an existing one). */
  currentGroupFilter: string;
  currentQuery: string;
  groups: Group[];
  /** The proxy-groups section is showing instead of any profiles. */
  inProxyGroups?: boolean;
}): LocatePlan | null {
  if (!activeProfile) {
    return null;
  }

  const targetId = activeProfile.meta.id;
  const targetGroup = activeProfile.meta.groupId;
  let nextGroupFilter: string | undefined;

  if (inProxyGroups || currentGroupFilter !== targetGroup) {
    // Reveal the active profile by showing the profiles half on its group;
    // a group that no longer exists falls back to the one already picked.
    // A fallback equal to the picked group is no change at all: emitting it
    // would re-apply the same filter forever (the caller re-runs on every
    // apply) and locate would never scroll or clear. The one exception is
    // leaving the proxy-groups section, where re-applying the picked group
    // is exactly the switch back to the profiles half.
    const groupExists = groups.some((g) => g.id === targetGroup);
    const candidate = groupExists ? targetGroup : currentGroupFilter;
    if (candidate !== currentGroupFilter || inProxyGroups) {
      nextGroupFilter = candidate;
    }
  }

  let nextQuery: string | undefined;
  if (currentQuery.trim()) {
    const text = profileSearchText(activeProfile);
    const matches = fuzzyScore(text, currentQuery) > NO_MATCH;
    if (!matches) {
      nextQuery = "";
    }
  }

  const groupChanged = nextGroupFilter !== undefined;
  const searchCleared = nextQuery !== undefined;

  let reason: LocateReason | undefined;
  if (groupChanged && searchCleared) {
    reason = "both_changed";
  } else if (groupChanged) {
    reason = "group_changed";
  } else if (searchCleared) {
    reason = "search_cleared";
  }

  return {
    targetId,
    nextGroupFilter,
    nextQuery,
    reason,
  };
}
