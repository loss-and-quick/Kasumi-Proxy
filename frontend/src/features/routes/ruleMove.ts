import type { RulePlacement } from "../../generated/bindings";

/** What a drag drop resolves to, in the order the user saw it. */
export interface RuleMove {
  from: number;
  to: number;
  placement: RulePlacement;
}

/**
 * Resolve a drag gesture of `activeId` onto `overId`, against the order and
 * revision captured when the gesture started and the ones on screen now.
 *
 * Returns null when the gesture no longer belongs to the displayed list: a
 * list that changed mid-drag is cancelled, never reinterpreted against a
 * different order, and the caller sends nothing.
 */
export function resolveRuleMove(
  base: { ids: readonly string[]; revision: number },
  current: { ids: readonly string[]; revision: number },
  activeId: string,
  overId: string,
): RuleMove | null {
  if (activeId === overId) return null;
  if (base.revision !== current.revision) return null;
  if (base.ids.length !== current.ids.length) return null;
  if (base.ids.some((id, index) => id !== current.ids[index])) return null;
  const from = current.ids.indexOf(activeId);
  const to = current.ids.indexOf(overId);
  if (from === -1 || to === -1) return null;
  const next = [...current.ids];
  const [moved] = next.splice(from, 1);
  if (moved === undefined) return null;
  next.splice(to, 0, moved);
  // Address the destination by the rule that follows it, or explicit append:
  // a missing anchor is the backend's error, never a guessed index.
  const anchor = next[next.indexOf(moved) + 1];
  return {
    from,
    to,
    placement: anchor === undefined ? { kind: "append" } : { kind: "before", id: anchor },
  };
}
