// ============================================================
// features/profiles/order.ts
// The order the Profiles screen shows profiles in: group by group, and
// inside a group by the sort picked there (name, or ping). Other screens that
// list profiles use the same order, so a profile is found where it is
// expected.
// ============================================================

import { useMemo } from "react";
import type { Group, Profile } from "../../generated/bindings";
import { type ProfileTest, useAppStore } from "../../store/useAppStore";
import type { SortMode } from "./types";
import { useProfilesView } from "./viewState";

/**
 * Rank of a ping for sorting: a measurement is its own value (0 is a valid
 * measurement, not "missing"), while a failed (-1) or absent ping sorts last.
 */
export function pingRank(ping: number | null | undefined): number {
  return ping != null && ping >= 0 ? ping : Number.MAX_SAFE_INTEGER;
}

/** The order every profile/member/group list shares: by name, or by ping
 *  (fastest valid first, untested last, name breaking ties). */
export function compareByNamePing(
  left: { name: string; ping: number | null | undefined },
  right: { name: string; ping: number | null | undefined },
  sort: SortMode,
): number {
  const byName = left.name.localeCompare(right.name);
  return sort === "ping" ? pingRank(left.ping) - pingRank(right.ping) || byName : byName;
}

export function sortProfiles<P extends Pick<Profile, "meta">>(
  profiles: P[],
  sort: SortMode,
  testResults: Record<string, Pick<ProfileTest, "ping">>,
): P[] {
  return [...profiles].sort((left, right) =>
    compareByNamePing(
      { name: left.meta.remarks, ping: testResults[left.meta.id]?.ping },
      { name: right.meta.remarks, ping: testResults[right.meta.id]?.ping },
      sort,
    ),
  );
}

/** Sorted, then grouped in the order of `groups` (profiles of a missing group last). */
export function orderProfiles<P extends Pick<Profile, "meta">>(
  profiles: P[],
  groups: Pick<Group, "id">[],
  sort: SortMode,
  testResults: Record<string, Pick<ProfileTest, "ping">>,
): P[] {
  const rank = new Map(groups.map((g, i) => [g.id, i]));
  const at = (p: P) => rank.get(p.meta.groupId) ?? groups.length;
  // Array.sort is stable, so the sort above survives within each group.
  return sortProfiles(profiles, sort, testResults).sort((a, b) => at(a) - at(b));
}

/** Every profile, in the Profiles screen's order. */
export function useOrderedProfiles(): Profile[] {
  const profiles = useAppStore((s) => s.profiles);
  const groups = useAppStore((s) => s.groups);
  const testResults = useAppStore((s) => s.testResults);
  const sort = useProfilesView((s) => s.sort);
  return useMemo(
    () => orderProfiles(profiles, groups, sort, testResults),
    [profiles, groups, sort, testResults],
  );
}

/**
 * `list` split under the groups it falls in, in the order of `groups`; each
 * group keeps the order `list` gives its profiles. Groups left empty are skipped.
 */
export function groupSections<P extends Pick<Profile, "meta">, G extends Pick<Group, "id">>(
  list: P[],
  groups: G[],
): { group: G; profiles: P[] }[] {
  const byGroup = new Map<string, P[]>();
  for (const p of list) {
    const members = byGroup.get(p.meta.groupId);
    if (members) members.push(p);
    else byGroup.set(p.meta.groupId, [p]);
  }
  return groups.flatMap((group) => {
    const profiles = byGroup.get(group.id);
    return profiles ? [{ group, profiles }] : [];
  });
}
