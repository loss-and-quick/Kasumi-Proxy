// ============================================================
// src/lib/routes.ts
// Rule blocks and routes as the UI reads them. Rust (`kasumi_core::route`) owns
// the model and resolves what a profile runs with; these helpers answer the
// same questions for display (which route a profile is on, where a route's
// rules stop being reachable) and back the mock bridge's copy of the reducer.
// ============================================================

import type {
  ActiveTarget,
  Profile,
  Route,
  RouteBlockRef,
  RoutePackage_Serialize,
  RouteTarget,
  RoutingRule_Serialize as RoutingRule,
  RuleBlock_Serialize,
} from "../generated/bindings";
import { DEFAULT_ROUTE_ID } from "../generated/defaults";

export { DEFAULT_ROUTE_ID };

/** A block as the UI holds it (every field present). */
export type RuleBlock = RuleBlock_Serialize;

/** Unmatched traffic goes here unless a route names another outbound. */
export const PROXY_OUTBOUND = "proxy";

export const isDefaultRoute = (route: Pick<Route, "id">) => route.id === DEFAULT_ROUTE_ID;

export const routeBlocks = (route: Route): RouteBlockRef[] => route.blocks ?? [];
export const routeProfiles = (route: Route): string[] => route.profiles ?? [];
export const routeGroups = (route: Route): string[] => route.groups ?? [];
export const routeProxyGroups = (route: Route): string[] => route.proxyGroups ?? [];
export const routeEnabled = (route: Route) => route.enabled ?? true;
export const refEnabled = (ref: RouteBlockRef) => ref.enabled ?? true;
export const routeFinal = (route: Route): RouteTarget => route.finalTarget ?? { kind: "active" };

/** Codec helper: map a legacy string outbound tag to a typed RouteTarget. */
export function routeTargetFromLegacy(
  tag?: string | null,
  knownProxyGroupIds?: ReadonlySet<string>,
): RouteTarget {
  const trimmed = tag?.trim() ?? "";
  if (trimmed === "" || trimmed === "proxy" || trimmed === "active") {
    return { kind: "active" };
  }
  if (trimmed === "direct") return { kind: "direct" };
  if (trimmed === "block") return { kind: "block" };
  if (trimmed.startsWith("group:")) {
    return { kind: "proxyGroup", id: trimmed.slice(6) };
  }
  if (knownProxyGroupIds?.has(trimmed)) {
    return { kind: "proxyGroup", id: trimmed };
  }
  return { kind: "profile", id: trimmed };
}

/** Codec helper: map a RouteTarget to a legacy string outbound tag. */
export function routeTargetToLegacy(target?: RouteTarget | null): string {
  if (!target) return PROXY_OUTBOUND;
  switch (target.kind) {
    case "active":
      return PROXY_OUTBOUND;
    case "direct":
      return "direct";
    case "block":
      return "block";
    case "profile":
      return target.id;
    case "proxyGroup":
      return `group:${target.id}`;
  }
}

export function newRoute(id: string, name: string): Route {
  return {
    id,
    name,
    enabled: true,
    profiles: [],
    groups: [],
    proxyGroups: [],
    blocks: [],
    finalTarget: { kind: "active" },
  };
}

/**
 * Mock bridge only: the route listing the profile, else its group's, else the default.
 */
export function routeFor(
  routes: readonly Route[],
  profile: Pick<Profile, "meta"> | undefined,
): Route | undefined {
  const fallback = routes.find(isDefaultRoute);
  if (!profile) return fallback;
  const live = routes.filter(routeEnabled);
  return (
    live.find((r) => routeProfiles(r).includes(profile.meta.id)) ??
    live.find((r) => routeGroups(r).includes(profile.meta.groupId)) ??
    fallback
  );
}

// Mock bridge only; live clients ask the backend.
export function routeForTarget(
  routes: Route[],
  target: ActiveTarget | null,
  profiles: readonly Profile[],
): Route | undefined {
  if (!target) return undefined;
  if (target.kind === "profile") {
    const profile = profiles.find((p) => p.meta.id === target.id);
    return profile ? routeFor(routes, profile) : undefined;
  }
  return (
    routes.find((r) => routeEnabled(r) && r.proxyGroups?.includes(target.id)) ??
    routes.find(isDefaultRoute)
  );
}

/** How a profile came to its route: listed itself, through its group, or neither. */
export function routeReason(
  route: Route | undefined,
  profile: Pick<Profile, "meta">,
): "profile" | "group" | "default" {
  if (!route) return "default";
  if (routeProfiles(route).includes(profile.meta.id)) return "profile";
  return isDefaultRoute(route) ? "default" : "group";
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
 * Where a route stops being reachable: the index of the block holding the first
 * enabled catch-all rule (every later block and the final outbound never see
 * traffic), or -1 when the end of the route is reached.
 */
export function catchAllBlockIndex(route: Route, catchAll: CatchAllRules): number {
  return routeBlocks(route).findIndex(
    (ref) => refEnabled(ref) && (catchAll[ref.blockId]?.length ?? 0) > 0,
  );
}

/** Mirrors `upsert_route`: the route's profiles, groups and proxy groups leave
 * every other route (an id is assigned to at most one). */
export function upsertRoute(routes: Route[], route: Route): Route[] {
  const profiles = new Set(routeProfiles(route));
  const groups = new Set(routeGroups(route));
  const proxyGroups = new Set(routeProxyGroups(route));
  const next = routes.map((r) =>
    r.id === route.id
      ? route
      : {
          ...r,
          profiles: routeProfiles(r).filter((id) => !profiles.has(id)),
          groups: routeGroups(r).filter((id) => !groups.has(id)),
          proxyGroups: routeProxyGroups(r).filter((id) => !proxyGroups.has(id)),
        },
  );
  return next.some((r) => r.id === route.id) ? next : [...next, route];
}

/** Mirrors `set_profile_route`. */
export function setProfileRoute(
  routes: Route[],
  profileId: string,
  routeId: string | null,
): Route[] {
  return routes.map((r) => {
    const profiles = routeProfiles(r).filter((id) => id !== profileId);
    if (r.id === routeId) profiles.push(profileId);
    return { ...r, profiles };
  });
}

/**
 * Mirrors `normalize_routes` for the mock bridge: a legacy flat rule list
 * becomes a block of the default route, the default route comes first, and no
 * route names a missing block, profile or group, or one another route took.
 */
export function normalizeRoutes<
  S extends {
    routes: Route[];
    ruleBlocks: RuleBlock[];
    routingRules?: RoutingRule[];
    profiles: Profile[];
    groups: { id: string }[];
    proxyGroups?: { id: string }[];
  },
>(state: S, newBlockId: () => string): S {
  let routes = [...state.routes];
  let ruleBlocks = [...state.ruleBlocks];
  if (!routes.some(isDefaultRoute)) routes.unshift(newRoute(DEFAULT_ROUTE_ID, "Default"));
  routes.sort((a, b) => Number(isDefaultRoute(b)) - Number(isDefaultRoute(a)));
  if (state.routingRules?.length) {
    const id = newBlockId();
    ruleBlocks = [...ruleBlocks, { id, name: "My rules", rules: state.routingRules }];
    routes[0] = {
      ...routes[0],
      blocks: [...routeBlocks(routes[0]), { blockId: id, enabled: true }],
    };
  }
  const blocks = new Set(ruleBlocks.map((b) => b.id));
  const profiles = new Set(state.profiles.map((p) => p.meta.id));
  const groups = new Set(state.groups.map((g) => g.id));
  const proxyGroups = new Set(state.proxyGroups?.map((g) => g.id) ?? []);
  const takenProfiles = new Set<string>();
  const takenGroups = new Set<string>();
  const takenProxyGroups = new Set<string>();
  routes = routes.map((r) => {
    const seen = new Set<string>();
    const refs = routeBlocks(r).filter(
      (b) => blocks.has(b.blockId) && !seen.has(b.blockId) && seen.add(b.blockId),
    );
    const keep = (ids: string[], live: Set<string>, taken: Set<string>) =>
      ids.filter((id) => live.has(id) && !taken.has(id) && taken.add(id));
    if (isDefaultRoute(r)) {
      return {
        ...r,
        blocks: refs,
        profiles: keep(routeProfiles(r), profiles, takenProfiles),
        groups: [],
        proxyGroups: keep(routeProxyGroups(r), proxyGroups, takenProxyGroups),
        enabled: true,
      };
    }
    return {
      ...r,
      blocks: refs,
      profiles: keep(routeProfiles(r), profiles, takenProfiles),
      groups: keep(routeGroups(r), groups, takenGroups),
      proxyGroups: keep(routeProxyGroups(r), proxyGroups, takenProxyGroups),
    };
  });
  return { ...state, routes, ruleBlocks, routingRules: undefined };
}

/** Same name and the same rules (ids aside): importing it again reuses the block. */
export function sameBlock(a: RuleBlock, b: { name: string; rules: RoutingRule[] }): boolean {
  const strip = (rules: RoutingRule[]) => JSON.stringify(rules.map(({ id: _, ...r }) => r));
  return a.name === b.name && strip(a.rules) === strip(b.rules);
}

// ---- sharing a route ----
// A route travels without the profiles and groups it applies to. Typed rule
// and final targets are preserved; device-local target ids need re-selection
// after import.

const PACKAGE_KEY = "kasumiRoute";
const PACKAGE_VERSION = 1;

export type RoutePackage = RoutePackage_Serialize;

/** Whether a shared route names a device-local outbound. */
export function routeNamesTarget(
  route: Route,
  blocks: RuleBlock[],
  kind: "profile" | "proxyGroup",
): boolean {
  if (routeFinal(route).kind === kind) return true;
  return routeBlocks(route).some((ref) =>
    blocks.find((b) => b.id === ref.blockId)?.rules.some((r) => r.target.kind === kind),
  );
}

export function routePackageNamesTarget(
  pkg: RoutePackage,
  kind: "profile" | "proxyGroup",
): boolean {
  return (
    pkg.finalTarget.kind === kind ||
    pkg.blocks.some((block) => block.rules.some((rule) => rule.target.kind === kind))
  );
}

export function exportRoutePackage(route: Route, blocks: RuleBlock[]): string {
  const pkg = {
    [PACKAGE_KEY]: PACKAGE_VERSION,
    name: route.name,
    finalOutbound: routeTargetToLegacy(routeFinal(route)),
    finalTarget: routeFinal(route),
    blocks: routeBlocks(route).flatMap((ref) => {
      const block = blocks.find((b) => b.id === ref.blockId);
      if (!block) return [];
      return [
        {
          name: block.name,
          enabled: refEnabled(ref),
          rules: block.rules,
        },
      ];
    }),
  };
  return JSON.stringify(pkg, null, 2);
}

/**
 * The route's rules as one flat list, the way the core sees them, for clients
 * (or the Custom mode) that take a plain rule array. The final target
 * becomes a last rule matching every connection.
 */
export function flattenRoute(route: Route, blocks: RuleBlock[]): string {
  const rules: RoutingRule[] = routeBlocks(route)
    .filter(refEnabled)
    .flatMap((ref) => blocks.find((b) => b.id === ref.blockId)?.rules ?? []);
  const last = routeFinal(route);
  if (last.kind !== "active")
    rules.push({
      id: "route-final",
      remarks: "",
      enabled: true,
      target: last,
      network: "tcp,udp",
    });
  return JSON.stringify(rules, null, 2);
}

/** A shared route package, or `null` when the text isn't one. */
export function parseRoutePackage(text: string): RoutePackage | null {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    return null;
  }
  if (!value || typeof value !== "object" || !(PACKAGE_KEY in value)) return null;
  const raw = value as Record<string, unknown>;
  if (raw[PACKAGE_KEY] !== PACKAGE_VERSION) return null;
  if (!Array.isArray(raw.blocks)) return null;
  const blocks: RoutePackage["blocks"] = [];
  for (const item of raw.blocks) {
    if (!item || typeof item !== "object") return null;
    const b = item as Record<string, unknown>;
    if (typeof b.name !== "string" || typeof b.enabled !== "boolean" || !Array.isArray(b.rules))
      return null;
    const rules: RoutingRule[] = [];
    for (const value of b.rules) {
      const rule = parsePackageRule(value);
      if (!rule) return null;
      rules.push(rule);
    }
    blocks.push({ name: b.name, enabled: b.enabled, rules });
  }
  const rawFinal = raw.finalTarget ?? raw.finalOutbound;
  const finalTarget = parsePackageTarget(rawFinal);
  if (!finalTarget) return null;

  return {
    name: typeof raw.name === "string" && raw.name.trim() ? raw.name : "Route",
    finalTarget,
    blocks,
  };
}

function parsePackageTarget(value: unknown): RouteTarget | null {
  if (typeof value === "string") return routeTargetFromLegacy(value);
  if (value == null) return { kind: "active" };
  if (typeof value !== "object") return null;
  const target = value as Record<string, unknown>;
  switch (target.kind) {
    case "active":
      return { kind: "active" };
    case "direct":
      return { kind: "direct" };
    case "block":
      return { kind: "block" };
    case "profile":
      return typeof target.id === "string" ? { kind: "profile", id: target.id } : null;
    case "proxyGroup":
      return typeof target.id === "string" ? { kind: "proxyGroup", id: target.id } : null;
    default:
      return null;
  }
}

function parsePackageRule(value: unknown): RoutingRule | null {
  if (!value || typeof value !== "object") return null;
  const raw = value as Record<string, unknown>;
  if (
    typeof raw.id !== "string" ||
    typeof raw.remarks !== "string" ||
    typeof raw.enabled !== "boolean"
  )
    return null;
  const target = parsePackageTarget(raw.target ?? raw.outboundTag);
  if (!target) return null;
  const domain = packageStringList(raw.domain);
  const ip = packageStringList(raw.ip);
  const protocol = packageStringList(raw.protocol);
  const process = packageStringList(raw.process);
  const packageName = packageStringList(raw.packageName);
  const sourceIp = packageStringList(raw.sourceIp);
  const network = packageNetwork(raw.network);
  return {
    id: raw.id,
    remarks: raw.remarks,
    enabled: raw.enabled,
    target,
    ...(domain ? { domain } : {}),
    ...(ip ? { ip } : {}),
    ...(typeof raw.port === "string" ? { port: raw.port } : {}),
    ...(network ? { network } : {}),
    ...(protocol ? { protocol } : {}),
    ...(process ? { process } : {}),
    ...(packageName ? { packageName } : {}),
    ...(sourceIp ? { sourceIp } : {}),
  };
}

function packageStringList(value: unknown): string[] | undefined {
  if (!Array.isArray(value)) return undefined;
  const items: unknown[] = value;
  return items.every((item): item is string => typeof item === "string") ? items : undefined;
}

function packageNetwork(value: unknown): RoutingRule["network"] {
  return value === "tcp" || value === "udp" || value === "tcp,udp" ? value : undefined;
}
