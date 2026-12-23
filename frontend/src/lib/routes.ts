// ============================================================
// src/lib/routes.ts
// Rule blocks and routes as the UI reads them. Rust (`kasumi_core::route`) owns
// the model, mutations, sharing packages, and route resolution; these helpers
// answer display questions for the UI.
// ============================================================

import type {
  BlockPlacement,
  Route,
  Route_Serialize,
  RouteBlockRef,
  RoutePackage_Serialize,
  RoutingRule,
  RuleBlock_Serialize,
} from "../generated/bindings";
import { DEFAULT_ROUTE_ID } from "../generated/defaults";

export { DEFAULT_ROUTE_ID };

/** A block as the UI holds it (every field present). */
export type RuleBlock = RuleBlock_Serialize;

export type RoutePackage = RoutePackage_Serialize;

/** Unmatched traffic goes here unless a route names another outbound. */
export const PROXY_OUTBOUND = "proxy";

export const isDefaultRoute = (route: Pick<Route, "id">) => route.id === DEFAULT_ROUTE_ID;

export const routeBlocks = (route: Route): RouteBlockRef[] => route.blocks ?? [];
export const routeProfiles = (route: Route): string[] => route.profiles ?? [];
export const routeGroups = (route: Route): string[] => route.groups ?? [];
export const routeEnabled = (route: Route) => route.enabled ?? true;
export const refEnabled = (ref: RouteBlockRef) => ref.enabled ?? true;
export const routeFinal = (route: Route) => route.finalOutbound || PROXY_OUTBOUND;

export function newRoute(id: string, name: string): Route_Serialize {
  return {
    id,
    name,
    enabled: true,
    profiles: [],
    groups: [],
    blocks: [],
    finalOutbound: PROXY_OUTBOUND,
    sourceSubId: null,
  };
}

/** The placement that puts a block at `index` of `ids`, addressed by the
 *  stable id of the block now there (or the end). */
export function placementAt(ids: readonly string[], index: number): BlockPlacement {
  const anchor = ids[index];
  return anchor === undefined ? { kind: "end" } : { kind: "before", id: anchor };
}

/** A rule placement as the block placement it means on a route chain. */
export function blockPlacement(placement: {
  kind: "before" | "after" | "append";
  id?: string;
}): BlockPlacement {
  if (placement.kind === "append" || placement.id === undefined) return { kind: "end" };
  return placement.kind === "after"
    ? { kind: "after", id: placement.id }
    : { kind: "before", id: placement.id };
}

/** The routes a block sits in. */
export const routesUsing = (routes: Route[], blockId: string) =>
  routes.filter((r) => routeBlocks(r).some((b) => b.blockId === blockId));

/**
 * Per block id, the ids of its rules that match every connection: the backend's
 * answer (`catchAllRules`), since only the rule builder knows which entries a
 * rule really keeps.
 */
export type CatchAllRules = Record<string, readonly string[]>;

export const isCatchAll = (catchAll: CatchAllRules, blockId: string, ruleId: string) =>
  catchAll[blockId]?.includes(ruleId) ?? false;

/**
 * Whether the catch-all marker may claim redundancy. The backend's verdict
 * describes the saved order, so while a reorder is only projected (the rows on
 * screen differ from the saved ids) it falls back to the plain warning rather
 * than pairing the verdict with a different row.
 */
export function catchAllRedundantOnScreen(
  redundant: boolean,
  savedIds: readonly string[],
  shownIds: readonly string[],
): boolean {
  const sameOrder =
    shownIds.length === savedIds.length && shownIds.every((id, index) => id === savedIds[index]);
  return redundant && sameOrder;
}

/**
 * Where a route stops being reachable: the index of the block holding the first
 * enabled catch-all rule (every later block and the final outbound never see
 * traffic), or -1 when the end of the route is reached.
 */
export function catchAllBlockIndex(route: Route, catchAll: CatchAllRules): number {
  return routeBlocks(route).findIndex(
    (ref) => refEnabled(ref) && (catchAll[ref.blockId]?.length ?? 0) > 0,
  );
}

/** Same name and the same rules (ids aside): importing it again reuses the block. */
export function sameBlock(a: RuleBlock, b: { name: string; rules: RoutingRule[] }): boolean {
  const strip = (rules: RoutingRule[]) => JSON.stringify(rules.map(({ id: _, ...r }) => r));
  return a.name === b.name && strip(a.rules) === strip(b.rules);
}
