// ============================================================
// src/lib/apply-mutation.ts
// Dev-only TS port of the backend's `kasumi_core::mutate::apply_mutation` plus its
// write-side middleware chain (FixupDanglingActiveId, FixupRoutes). The real
// transports round-trip a MutationIntent to the Rust backend and render the
// canonical AppState it returns; the mock bridge has no backend, so it applies the
// same intent locally here. Production never imports this — it is the mock's
// stand-in for the one source of truth that lives in Rust. Keep it in sync with
// `crates/kasumi-core/src/mutate.rs`.
// ============================================================

import type {
  Group,
  Profile,
  Route,
  RouteAssignment,
  RouteBlockRef,
  RouteReason,
  RoutingRule,
  RuleBlock_Serialize,
  SubOwnershipInfo,
} from "../generated/bindings";
import { EMPTY_PROFILES, EMPTY_TRANSPORTS, NEW_SUB_DEFAULTS } from "../generated/defaults";
import { mergeSettings } from "../store/defaults";
import type { AppState, ChangeAction, MutationIntent, RoutingImport, Subscription } from "./bridge";
import { profileAddress, profilePort, uid } from "./profile-utils";
import {
  DEFAULT_ROUTE_ID,
  isDefaultRoute,
  newRoute,
  PROXY_OUTBOUND,
  type RoutePackage,
  routeBlocks,
  routeGroups,
  routeProfiles,
  setProfileRoute,
  upsertRoute,
} from "./routes";

const BASE_GROUP_ID = "g-main";
const LEGACY_BLOCK_ID = "block-main";
const LEGACY_BLOCK_NAME = "My rules";

const DEFAULT_TLS = "tls" in EMPTY_PROFILES.trojan ? EMPTY_PROFILES.trojan.tls : undefined;
const OFF_TLS = "tls" in EMPTY_PROFILES.shadowsocks ? EMPTY_PROFILES.shadowsocks.tls : undefined;

function definedOnly<T extends Record<string, unknown>>(obj: T | undefined): Partial<T> {
  if (!obj) return {};
  const out: Partial<T> = {};
  for (const [k, v] of Object.entries(obj)) {
    if (v !== undefined) (out as Record<string, unknown>)[k] = v;
  }
  return out;
}

function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map((v) => (v === undefined ? "null" : canonicalJson(v))).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  const parts: string[] = [];
  for (const k of keys) {
    const v = obj[k];
    if (v === undefined) continue;
    parts.push(`${JSON.stringify(k)}:${canonicalJson(v)}`);
  }
  return `{${parts.join(",")}}`;
}

export function normalizeProfile(p: Profile): Profile {
  const base = EMPTY_PROFILES[p.protocol];
  const out: Record<string, unknown> = {
    ...(base as Record<string, unknown>),
    ...definedOnly(p as Record<string, unknown>),
  };
  out.meta = {
    id: p.meta.id,
    remarks: p.meta.remarks,
    groupId: p.meta.groupId,
    subId: p.meta.subId ?? null,
    coreType: p.meta.coreType ?? null,
    via: p.meta.via ?? null,
  };
  if ("endpoint" in base && base.endpoint) {
    const ep = "endpoint" in p ? p.endpoint : undefined;
    out.endpoint = { ...base.endpoint, ...definedOnly(ep) };
  }
  if ("tls" in base && base.tls) {
    const tlsBase = p.protocol === "shadowsocks" ? OFF_TLS : DEFAULT_TLS;
    const tls = "tls" in p ? p.tls : undefined;
    out.tls = { ...tlsBase, ...definedOnly(tls) };
  }
  if ("transport" in base && base.transport) {
    const rawT = "transport" in p ? p.transport : undefined;
    const kind = rawT?.kind ?? "tcp";
    out.transport = {
      ...EMPTY_TRANSPORTS[kind],
      ...definedOnly(rawT as Record<string, unknown> | undefined),
    };
  }
  return out as Profile;
}

function dedupKey(p: Profile): string {
  const norm = normalizeProfile(p);
  const { meta: _meta, ...rest } = norm;
  return canonicalJson({ ...rest, meta: {} });
}

function forgetRealityPick(v: unknown): void {
  if (!v || typeof v !== "object") return;
  if (Array.isArray(v)) {
    for (const item of v) forgetRealityPick(item);
    return;
  }
  const obj = v as Record<string, unknown>;
  const reality = obj.realitySettings;
  if (reality && typeof reality === "object" && !Array.isArray(reality)) {
    const r = reality as Record<string, unknown>;
    delete r.serverName;
    delete r.shortId;
  }
  for (const val of Object.values(obj)) forgetRealityPick(val);
}

function providerOutboundsIdentity(raw: string): string | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
  const outbounds = (parsed as Record<string, unknown>).outbounds;
  if (!Array.isArray(outbounds)) return null;
  const cloned = outbounds.map((ob) => {
    const copy = JSON.parse(JSON.stringify(ob)) as unknown;
    if (copy && typeof copy === "object" && !Array.isArray(copy)) {
      delete (copy as Record<string, unknown>).tag;
    }
    forgetRealityPick(copy);
    return copy;
  });
  return canonicalJson(cloned);
}

function sameProfileIdentity(a: Profile, b: Profile): boolean {
  const aProv = a.protocol === "custom" && a.origin === "provider";
  const bProv = b.protocol === "custom" && b.origin === "provider";
  if (aProv || bProv) {
    if (!aProv || !bProv) return false;
    const ia = providerOutboundsIdentity(a.raw ?? "");
    const ib = providerOutboundsIdentity(b.raw ?? "");
    return ia !== null && ia === ib;
  }
  return (
    a.protocol === b.protocol &&
    profileAddress(a) === profileAddress(b) &&
    profilePort(a) === profilePort(b) &&
    a.meta.remarks === b.meta.remarks
  );
}

/** Mirrors `owned_group_is_empty`: the group was made for `subId` and nothing
 *  else is left in it. `state` is taken after the sub and its profiles are gone. */
export function ownedGroupIsEmpty(state: AppState, subId: string, group: string): boolean {
  return (
    group !== BASE_GROUP_ID &&
    state.groups.some((g) => g.id === group && g.subId === subId) &&
    !state.profiles.some((p) => p.meta.groupId === group) &&
    !state.subscriptions.some((s) => s.id !== subId && s.groupId === group)
  );
}

/** Mirrors `owned_group_left_empty`: the group made for `subId` if removing
 *  `subId` would leave it empty. */
export function ownedGroupLeftEmpty(
  state: Pick<AppState, "groups" | "profiles" | "subscriptions">,
  subId: string,
): Group | null {
  const sub = state.subscriptions.find((s) => s.id === subId);
  const group = state.groups.find((g) => g.id === sub?.groupId && g.subId === subId);
  if (!group || group.id === BASE_GROUP_ID) return null;
  const othersInGroup = state.profiles.some(
    (p) => p.meta.groupId === group.id && p.meta.subId !== subId,
  );
  const sharedWithSub = state.subscriptions.some((s) => s.id !== subId && s.groupId === group.id);
  return othersInGroup || sharedWithSub ? null : group;
}

/** Mirrors `provider_configs_of`: provider-imported custom configs owned by `sub`
 *  in its group. */
export function providerConfigsOf(
  profiles: Profile[],
  sub: Pick<Subscription, "id" | "groupId">,
): Profile[] {
  return profiles.filter(
    (p) =>
      p.protocol === "custom" &&
      p.origin === "provider" &&
      p.meta.subId === sub.id &&
      (sub.groupId == null || p.meta.groupId === sub.groupId),
  );
}

/** Mirrors `Command::SubOwnership`. */
export function subOwnership(
  state: Pick<AppState, "groups" | "profiles" | "subscriptions">,
  subId: string,
): SubOwnershipInfo {
  const sub = state.subscriptions.find((s) => s.id === subId);
  return {
    emptyOwnedGroup: ownedGroupLeftEmpty(state, subId),
    providerConfigCount: sub ? providerConfigsOf(state.profiles, sub).length : 0,
  };
}

function routeForWithReason(
  routes: Route[],
  profile: Profile,
): { route: Route; reason: RouteReason } | undefined {
  const live = routes.filter((r) => r.enabled ?? true);
  const byProfile = live.find((r) => routeProfiles(r).includes(profile.meta.id));
  if (byProfile) return { route: byProfile, reason: "profile" };
  const byGroup = live.find((r) => routeGroups(r).includes(profile.meta.groupId));
  if (byGroup) return { route: byGroup, reason: "group" };
  const fallback = routes.find(isDefaultRoute);
  return fallback ? { route: fallback, reason: "default" } : undefined;
}

/** Mirrors `resolve_route_assignments`. */
export function resolveRouteAssignments(
  state: Pick<AppState, "profiles" | "routes">,
): Record<string, RouteAssignment> {
  const out: Record<string, RouteAssignment> = Object.create(null);
  const seen = new Set<string>();
  for (const p of state.profiles) {
    if (seen.has(p.meta.id)) continue;
    seen.add(p.meta.id);
    const resolved = routeForWithReason(state.routes, p);
    if (resolved) {
      out[p.meta.id] = { routeId: resolved.route.id, reason: resolved.reason };
    }
  }
  return out;
}

/** Drop duplicate endpoints within scope, always keeping the active one. */
function deduplicate(
  profiles: Profile[],
  activeId: string | null,
  groupId?: string | null,
): Profile[] {
  const inScope = (p: Profile) => !groupId || groupId === "all" || p.meta.groupId === groupId;
  const keep = new Map<string, string>();
  for (const p of profiles) {
    if (!inScope(p)) continue;
    const k = dedupKey(p);
    if (!keep.has(k) || p.meta.id === activeId) keep.set(k, p.meta.id);
  }
  return profiles.filter((p) => !inScope(p) || keep.get(dedupKey(p)) === p.meta.id);
}

function moveItem<T>(items: T[], from: number, to: number): T[] {
  if (from === to || from < 0 || to < 0 || from >= items.length || to >= items.length) return items;
  const next = [...items];
  const [item] = next.splice(from, 1);
  next.splice(to, 0, item);
  return next;
}

function upsertById<T extends { id: string }>(items: T[], item: T): T[] {
  const i = items.findIndex((x) => x.id === item.id);
  if (i < 0) return [...items, item];
  const next = [...items];
  next[i] = item;
  return next;
}

function uniqueId(taken: Set<string>, base: string): string {
  if (!taken.has(base)) return base;
  let n = 2;
  while (taken.has(`${base}-${n}`)) n += 1;
  return `${base}-${n}`;
}

function trimRustWhitespace(s: string): string {
  return s.replace(/^\p{White_Space}+|\p{White_Space}+$/gu, "");
}

function ensureDefaultRoute(routes: Route[] = []): Route[] {
  const idx = routes.findIndex(isDefaultRoute);
  if (idx === 0) return routes;
  if (idx > 0) {
    const next = [...routes];
    const [def] = next.splice(idx, 1);
    return [def, ...next];
  }
  return [newRoute(DEFAULT_ROUTE_ID, "Default"), ...routes];
}

function foldLegacyRulesWithId<
  S extends {
    routes?: Route[];
    ruleBlocks?: RuleBlock_Serialize[];
    routingRules?: RoutingRule[];
  },
>(state: S, extraTakenIds?: Iterable<string>): { state: S; foldedId: string | null } {
  if (!state.routingRules?.length) return { state, foldedId: null };
  const normalizedRoutes = ensureDefaultRoute(state.routes ?? []);
  const existingBlocks = state.ruleBlocks ?? [];
  const taken = new Set(existingBlocks.map((b) => b.id));
  if (extraTakenIds) {
    for (const id of extraTakenIds) taken.add(id);
  }
  const id = uniqueId(taken, LEGACY_BLOCK_ID);
  const ruleBlocks = [
    ...existingBlocks,
    { id, name: LEGACY_BLOCK_NAME, rules: state.routingRules },
  ];
  const routes = [
    {
      ...normalizedRoutes[0],
      blocks: [...routeBlocks(normalizedRoutes[0]), { blockId: id, enabled: true }],
    },
    ...normalizedRoutes.slice(1),
  ];
  return { state: { ...state, routes, ruleBlocks, routingRules: undefined }, foldedId: id };
}

function foldLegacyRules<
  S extends {
    routes?: Route[];
    ruleBlocks?: RuleBlock_Serialize[];
    routingRules?: RoutingRule[];
  },
>(state: S, extraTakenIds?: Iterable<string>): S {
  return foldLegacyRulesWithId(state, extraTakenIds).state;
}

/**
 * Mirrors `normalize_routes` for the mock bridge: a legacy flat rule list
 * becomes a block of the default route, the default route comes first, and no
 * route names a missing block, profile or group, or one another route took.
 */
export function normalizeRoutes<
  S extends {
    routes: Route[];
    ruleBlocks: RuleBlock_Serialize[];
    routingRules?: RoutingRule[];
    profiles: Profile[];
    groups: { id: string }[];
  },
>(state: S): S {
  const folded = foldLegacyRules(state);
  let routes = ensureDefaultRoute(folded.routes);
  const ruleBlocks = folded.ruleBlocks;
  const blocks = new Set(ruleBlocks.map((b) => b.id));
  const profiles = new Set(state.profiles.map((p) => p.meta.id));
  const groups = new Set(state.groups.map((g) => g.id));
  const takenProfiles = new Set<string>();
  const takenGroups = new Set<string>();
  routes = routes.map((r) => {
    const seen = new Set<string>();
    const refs = routeBlocks(r)
      .filter((b) => blocks.has(b.blockId) && !seen.has(b.blockId) && seen.add(b.blockId))
      .map((b) => ({ blockId: b.blockId, enabled: b.enabled ?? true }));
    const keep = (ids: string[], live: Set<string>, taken: Set<string>) =>
      ids.filter((id) => live.has(id) && !taken.has(id) && taken.add(id));
    const base: Route = {
      id: r.id,
      name: r.name,
      enabled: isDefaultRoute(r) ? true : (r.enabled ?? true),
      profiles: keep(routeProfiles(r), profiles, takenProfiles),
      groups: isDefaultRoute(r) ? [] : keep(routeGroups(r), groups, takenGroups),
      blocks: refs,
      finalOutbound: r.finalOutbound || PROXY_OUTBOUND,
      sourceSubId: r.sourceSubId ?? null,
    };
    return base;
  });
  return { ...folded, routes, ruleBlocks, routingRules: undefined };
}

function sameRuleBlock(a: RuleBlock_Serialize, b: { name: string; rules: RoutingRule[] }): boolean {
  if (a.name !== b.name || a.rules.length !== b.rules.length) return false;
  const normRule = (r: RoutingRule) => ({
    remarks: r.remarks ?? "",
    enabled: r.enabled ?? true,
    outboundTag: r.outboundTag ?? "",
    domain: r.domain ?? null,
    ip: r.ip ?? null,
    port: r.port ?? null,
    network: r.network ?? null,
    protocol: r.protocol ?? null,
    process: r.process ?? null,
    packageName: r.packageName ?? null,
    sourceIp: r.sourceIp ?? null,
  });
  return a.rules.every(
    (r, i) => canonicalJson(normRule(r)) === canonicalJson(normRule(b.rules[i])),
  );
}

function editBlock(
  state: AppState,
  blockId: string,
  edit: (rules: RoutingRule[]) => RoutingRule[],
): AppState {
  return {
    ...state,
    ruleBlocks: state.ruleBlocks.map((b) =>
      b.id === blockId ? { ...b, rules: edit(b.rules) } : b,
    ),
  };
}

function sameRulesExact(a: RoutingRule[], b: RoutingRule[]): boolean {
  if (a.length !== b.length) return false;
  const normRule = (r: RoutingRule) => ({
    id: r.id,
    remarks: r.remarks ?? "",
    enabled: r.enabled ?? true,
    outboundTag: r.outboundTag ?? "",
    domain: r.domain ?? null,
    ip: r.ip ?? null,
    port: r.port ?? null,
    network: r.network ?? null,
    protocol: r.protocol ?? null,
    process: r.process ?? null,
    packageName: r.packageName ?? null,
    sourceIp: r.sourceIp ?? null,
  });
  return a.every((r, i) => canonicalJson(normRule(r)) === canonicalJson(normRule(b[i])));
}

function reuseEquivalentFoldedBlock<
  S extends {
    routes?: Route[];
    ruleBlocks?: RuleBlock_Serialize[];
  },
>(state: S, foldedId: string, existingBlocks: RuleBlock_Serialize[], existingRoutes: Route[]): S {
  const folded = (state.ruleBlocks ?? []).find((b) => b.id === foldedId);
  if (!folded) return state;
  const disabledOnDefault = (routes: Route[], blockId: string) => {
    const defaultRoute = routes.find((r) => r.id === DEFAULT_ROUTE_ID);
    return (
      defaultRoute != null &&
      routeBlocks(defaultRoute).some((b) => b.blockId === blockId && !(b.enabled ?? true))
    );
  };
  const existing = existingBlocks.find(
    (b) =>
      b.sourceSubId == null &&
      b.name === folded.name &&
      sameRulesExact(b.rules, folded.rules) &&
      !disabledOnDefault(existingRoutes, b.id) &&
      !disabledOnDefault(state.routes ?? [], b.id),
  );
  if (!existing) return state;
  return {
    ...state,
    ruleBlocks: (state.ruleBlocks ?? []).map((b) =>
      b.id === foldedId ? { ...b, id: existing.id } : b,
    ),
    routes: (state.routes ?? []).map((r) => ({
      ...r,
      blocks: routeBlocks(r).map((ref) =>
        ref.blockId === foldedId ? { ...ref, blockId: existing.id } : ref,
      ),
    })),
  };
}

/** Mirrors `merge_routes`: the backup's blocks and routes join the current ones. */
function mergeRoutes(state: AppState, raw: AppState): Pick<AppState, "ruleBlocks" | "routes"> {
  const { state: folded, foldedId } = foldLegacyRulesWithId(
    raw,
    state.ruleBlocks.map((b) => b.id),
  );
  const incoming = foldedId
    ? reuseEquivalentFoldedBlock(folded, foldedId, state.ruleBlocks, state.routes)
    : folded;
  const blockIds = new Set(state.ruleBlocks.map((b) => b.id));
  const ruleBlocks = [
    ...state.ruleBlocks,
    ...(incoming.ruleBlocks ?? []).filter((b) => !blockIds.has(b.id)),
  ];
  let routes = [...state.routes];
  for (const route of incoming.routes ?? []) {
    if (route.id === DEFAULT_ROUTE_ID) {
      const idx = routes.findIndex((r) => r.id === DEFAULT_ROUTE_ID);
      if (idx >= 0) {
        const existingBlockIds = new Set((routes[idx].blocks ?? []).map((b) => b.blockId));
        routes[idx] = {
          ...routes[idx],
          blocks: [
            ...(routes[idx].blocks ?? []),
            ...(route.blocks ?? []).filter((b) => !existingBlockIds.has(b.blockId)),
          ],
        };
      } else {
        routes = [route, ...routes];
      }
    } else if (!routes.some((r) => r.id === route.id)) {
      routes.push(route);
    }
  }
  return { ruleBlocks, routes };
}

function matchedIds<T>(
  current: T[],
  incoming: T[],
  same: (a: T, b: T) => boolean,
  idOf: (item: T) => string,
): Map<string, string> {
  const map = new Map<string, string>();
  for (const item of incoming) {
    const itemId = idOf(item);
    const kept =
      current.find((old) => idOf(old) === itemId) ?? current.find((old) => same(old, item));
    if (kept) map.set(itemId, idOf(kept));
  }
  return map;
}

function mergeBackup(state: AppState, rawIncoming: AppState): AppState {
  const { state: incoming, foldedId } = foldLegacyRulesWithId(
    rawIncoming,
    state.ruleBlocks.map((b) => b.id),
  );
  const groupsMap = matchedIds(
    state.groups,
    incoming.groups,
    (a, b) => a.id === b.id || a.name === b.name,
    (g) => g.id,
  );
  const subsMap = matchedIds(
    state.subscriptions,
    incoming.subscriptions,
    (a, b) => a.id === b.id || (a.url !== "" && a.url === b.url),
    (s) => s.id,
  );
  const assetsMap = matchedIds(
    state.assetFiles,
    incoming.assetFiles,
    (a, b) => a.id === b.id || (a.url !== "" && a.url === b.url),
    (a) => a.id,
  );
  const profilesMap = matchedIds(
    state.profiles,
    incoming.profiles,
    (a, b) => a.meta.id === b.meta.id || sameProfileIdentity(a, b),
    (p) => p.meta.id,
  );
  const follow = (map: Map<string, string>, id: string) => map.get(id) ?? id;
  const followOpt = (map: Map<string, string>, id: string | null | undefined) =>
    id != null ? follow(map, id) : id;

  const repointedGroups = incoming.groups.map((g) => ({
    ...g,
    ...(g.subId != null ? { subId: follow(subsMap, g.subId) } : {}),
  }));
  const repointedSubs = incoming.subscriptions.map((s) => ({
    ...s,
    groupId: followOpt(groupsMap, s.groupId),
  }));
  const repointedProfiles = incoming.profiles.map((p) => ({
    ...p,
    meta: {
      ...p.meta,
      groupId: follow(groupsMap, p.meta.groupId),
      subId: followOpt(subsMap, p.meta.subId),
      via: followOpt(profilesMap, p.meta.via),
    },
  }));
  const repointedRoutes = (incoming.routes ?? []).map((r) => ({
    ...r,
    groups: (r.groups ?? []).map((g) => follow(groupsMap, g)),
    sourceSubId: followOpt(subsMap, r.sourceSubId),
    profiles: (r.profiles ?? []).map((id) => follow(profilesMap, id)),
    finalOutbound: follow(profilesMap, r.finalOutbound || PROXY_OUTBOUND),
  }));
  const repointedBlocks = (incoming.ruleBlocks ?? []).map((b) => ({
    ...b,
    ...(b.sourceSubId != null ? { sourceSubId: follow(subsMap, b.sourceSubId) } : {}),
    rules: b.rules.map((rule) => ({
      ...rule,
      outboundTag: follow(profilesMap, rule.outboundTag),
    })),
  }));

  const repointedIncoming: AppState = {
    ...incoming,
    groups: repointedGroups,
    subscriptions: repointedSubs,
    profiles: repointedProfiles,
    routes: repointedRoutes,
    ruleBlocks: repointedBlocks,
  };
  const reusedIncoming = foldedId
    ? reuseEquivalentFoldedBlock(repointedIncoming, foldedId, state.ruleBlocks, state.routes)
    : repointedIncoming;

  return {
    ...state,
    groups: [...state.groups, ...repointedGroups.filter((g) => !groupsMap.has(g.id))],
    subscriptions: [...state.subscriptions, ...repointedSubs.filter((s) => !subsMap.has(s.id))],
    assetFiles: [...state.assetFiles, ...incoming.assetFiles.filter((a) => !assetsMap.has(a.id))],
    profiles: [...state.profiles, ...repointedProfiles.filter((p) => !profilesMap.has(p.meta.id))],
    ...mergeRoutes(state, reusedIncoming),
    settings: mergeSettings(incoming.settings),
  };
}

function normalizeSub(s: Subscription): Subscription {
  return {
    ...s,
    groupId: s.groupId ?? null,
    autoUpdate: s.autoUpdate ?? NEW_SUB_DEFAULTS.autoUpdate,
    interval: s.interval ?? NEW_SUB_DEFAULTS.interval,
    updateMode: s.updateMode ?? "auto",
    lastError: s.lastError ?? null,
    prevProfile: s.prevProfile ?? null,
    nextProfile: s.nextProfile ?? null,
    provider: s.provider ?? null,
    manualTitle: s.manualTitle ?? false,
    providerIntervalHours: s.providerIntervalHours ?? null,
    intervalOverride: s.intervalOverride ?? false,
    requestTimeoutSecs: s.requestTimeoutSecs ?? null,
    bodyEncrypted: s.bodyEncrypted ?? false,
    warnings: s.warnings ?? [],
    lastErrorKind: s.lastErrorKind ?? null,
    request: s.request ?? {},
    client: s.client ?? "happ",
    pendingChanges: s.pendingChanges ?? [],
    decisions: s.decisions ?? [],
    audit: s.audit ?? [],
    fallbackUrl: s.fallbackUrl ?? null,
    insecureByProvider: s.insecureByProvider ?? false,
    allowProviderConfigs: s.allowProviderConfigs ?? false,
  };
}

const SUB_USER_KEYS: (keyof Subscription)[] = [
  "remarks",
  "url",
  "enabled",
  "groupId",
  "autoUpdate",
  "interval",
  "allowInsecure",
  "userAgent",
  "filter",
  "updateMode",
  "manualTitle",
  "intervalOverride",
  "request",
  "client",
  "fallbackUrl",
  "insecureByProvider",
  "allowProviderConfigs",
];

/** Mirrors `merge_sub_edit`: fetch results and provider proposals stay as stored,
 *  and with `original` so does every setting the edit left as it was. */
function mergeSubEdit(
  next: Subscription,
  stored: Subscription,
  original?: Subscription | null,
): Subscription {
  const edited: Subscription = { ...next };
  if (original) {
    const normNext = normalizeSub(next);
    const normOrig = normalizeSub(original);
    for (const key of SUB_USER_KEYS) {
      if (canonicalJson(normNext[key]) === canonicalJson(normOrig[key])) {
        Object.assign(edited, { [key]: stored[key] });
      }
    }
  }
  return {
    ...edited,
    lastUpdated: stored.lastUpdated,
    count: stored.count,
    lastError: stored.lastError,
    lastErrorKind: stored.lastErrorKind,
    prevProfile: stored.prevProfile,
    nextProfile: stored.nextProfile,
    provider: stored.provider,
    providerIntervalHours: stored.providerIntervalHours,
    requestTimeoutSecs: stored.requestTimeoutSecs,
    bodyEncrypted: stored.bodyEncrypted,
    warnings: stored.warnings,
    pendingChanges: stored.pendingChanges,
    decisions: stored.decisions,
    audit: stored.audit,
  };
}

type ResolveIntent = Extract<MutationIntent, { kind: "resolveSubChange" }>;

const AUDIT_MAX = 50;
const DECISIONS_MAX = 100;
const SUMMARY_MAX = 200;

/** Mirrors `remove_provider_routing`: drop what a subscription's routing imported. */
function removeProviderRouting(state: AppState, subId: string): AppState {
  const gone = new Set(state.ruleBlocks.filter((b) => b.sourceSubId === subId).map((b) => b.id));
  return {
    ...state,
    ruleBlocks: state.ruleBlocks.filter((b) => b.sourceSubId !== subId),
    routes: state.routes
      .filter((r) => r.sourceSubId !== subId)
      .map((r) => ({ ...r, blocks: (r.blocks ?? []).filter((b) => !gone.has(b.blockId)) })),
  };
}

type RoutingTarget = {
  blockId: string;
  routeId: string;
  group: string;
  sourceSubId: string | null;
};

/** Mirrors `provider_ids`. */
const providerTarget = (sub: Subscription): RoutingTarget => ({
  blockId: `sub-block-${sub.id}`,
  routeId: `sub-route-${sub.id}`,
  group: sub.groupId ?? BASE_GROUP_ID,
  sourceSubId: sub.id,
});

/** Mirrors `import_routing_link`. */
const linkTarget = (group: string): RoutingTarget => ({
  blockId: `link-block-${group}`,
  routeId: `link-route-${group}`,
  group,
  sourceSubId: null,
});

/** Mirrors `routing_rules`: block, direct, proxy, Happ's default order. */
function routingRules(idPrefix: string, r: RoutingImport): RoutingRule[] {
  const lists: [string, string, string[], boolean][] = [
    ["BlockSites", "block", r.blockSites, true],
    ["BlockIp", "block", r.blockIp, false],
    ["DirectSites", "direct", r.directSites, true],
    ["DirectIp", "direct", r.directIp, false],
    ["ProxySites", "proxy", r.proxySites, true],
    ["ProxyIp", "proxy", r.proxyIp, false],
  ];
  return lists
    .filter(([, , entries]) => entries.length > 0)
    .map(([name, outbound, entries, sites]) => ({
      id: `${idPrefix}-${name.toLowerCase()}`,
      remarks: name,
      enabled: true,
      outboundTag: outbound,
      domain: sites ? entries : null,
      ip: sites ? null : entries,
    }));
}

const routingFinal = (r: RoutingImport) => (r.globalProxy === false ? "direct" : "proxy");

/** Mirrors `routing_package`. */
export function routingPackage(r: RoutingImport): RoutePackage {
  return {
    name: r.name,
    finalOutbound: routingFinal(r),
    blocks: [{ name: r.name, enabled: true, rules: routingRules("happ", r) }],
  };
}

/** Mirrors `import_routing`: one block (when rules exist) and one route per target. */
function importRouting(
  state: AppState,
  { blockId, routeId, group, sourceSubId }: RoutingTarget,
  r: RoutingImport,
  enabled: boolean,
): AppState {
  const rules = routingRules(blockId, r);
  const hasRules = rules.length > 0;
  const ruleBlocks = hasRules
    ? upsertById(state.ruleBlocks, {
        id: blockId,
        name: r.name,
        rules,
        ...(sourceSubId != null ? { sourceSubId } : {}),
      })
    : state.ruleBlocks.filter((b) => b.id !== blockId);
  const route: Route = {
    id: routeId,
    name: r.name,
    enabled,
    profiles: [],
    groups: [group],
    blocks: hasRules ? [{ blockId, enabled: true }] : [],
    finalOutbound: routingFinal(r),
    sourceSubId,
  };
  return {
    ...state,
    ruleBlocks,
    routes: upsertRoute(state.routes, route),
  };
}

/** Mirrors `apply_action` for one accepted change. */
function applyChange(
  state: AppState,
  sub: Subscription,
  action: ChangeAction,
  activate: boolean | null | undefined,
): AppState {
  const withSub = (patch: Partial<Subscription>) => ({
    ...state,
    subscriptions: state.subscriptions.map((s) => (s.id === sub.id ? { ...s, ...patch } : s)),
  });
  switch (action.kind) {
    case "replaceUrl":
    case "replaceDomain":
      return withSub({ url: action.url });
    case "setFallbackUrl":
      return withSub({ fallbackUrl: action.url });
    case "lockUserAgent":
      return action.on ? withSub({ userAgent: "" }) : state;
    case "setInsecure":
      return withSub({ allowInsecure: action.on, insecureByProvider: action.on });
    case "allowProviderConfigs":
      return withSub({ allowProviderConfigs: true });
    case "setRoutingEnabled":
      return {
        ...state,
        routes: state.routes.map((r) =>
          r.sourceSubId === sub.id ? { ...r, enabled: action.on } : r,
        ),
      };
    case "importRouting":
      return importRouting(state, providerTarget(sub), action.routing, activate ?? action.activate);
    case "tunnelSetting": {
      const s = action.setting;
      const patch: Partial<AppState["settings"]> =
        s.kind === "mux"
          ? { mux: s.on }
          : s.kind === "fragment"
            ? { fragment: s.on }
            : s.kind === "sniffing"
              ? { domainSniffing: s.on }
              : s.kind === "fragmentPackets"
                ? { fragmentPackets: s.value }
                : s.kind === "fragmentLength"
                  ? { fragmentLength: s.value }
                  : { fragmentDelay: s.value };
      return { ...state, settings: { ...state.settings, ...patch } };
    }
    default:
      return state;
  }
}

/** Mirrors `resolve_changes`: record each answer, audit it, apply what was accepted. */
function resolveSubChange(state: AppState, intent: ResolveIntent): AppState {
  let next = state;
  for (const digest of intent.digests) {
    const sub = next.subscriptions.find((s) => s.id === intent.subId);
    const change = sub?.pendingChanges?.find((p) => p.digest === digest);
    if (!sub || !change) continue;
    const accepted = intent.accept && change.action.kind !== "unsupported";
    const answered: Subscription = {
      ...sub,
      pendingChanges: (sub.pendingChanges ?? []).filter((p) => p.digest !== digest),
      decisions: [
        { key: change.key, digest, accepted, at: intent.at },
        ...(sub.decisions ?? []),
      ].slice(0, DECISIONS_MAX),
      audit: [
        {
          at: intent.at,
          key: change.key,
          outcome: accepted ? ("accepted" as const) : ("rejected" as const),
          summary: [...change.value].slice(0, SUMMARY_MAX).join(""),
        },
        ...(sub.audit ?? []),
      ].slice(0, AUDIT_MAX),
    };
    next = { ...next, subscriptions: upsertById(next.subscriptions, answered) };
    if (accepted) next = applyChange(next, answered, change.action, intent.activate);
  }
  return next;
}

function withdrawProviderConfigsFromState(state: AppState, subId: string): AppState {
  const sub = state.subscriptions.find((s) => s.id === subId);
  if (!sub) return state;
  const gone = new Set(providerConfigsOf(state.profiles, sub).map((p) => p.meta.id));
  let activeId = state.activeId;
  if (activeId && gone.has(activeId)) {
    const old = state.profiles.find((p) => p.meta.id === activeId);
    const left = state.profiles.filter((p) => p.meta.subId === subId && !gone.has(p.meta.id));
    const replacement = old
      ? (left.find((p) => sameProfileIdentity(p, old)) ??
        left.find((p) => p.protocol === old.protocol && p.meta.remarks === old.meta.remarks))
      : undefined;
    activeId = replacement?.meta.id ?? null;
  }
  return {
    ...state,
    activeId,
    profiles: state.profiles.filter((p) => !gone.has(p.meta.id)),
    subscriptions: upsertById(state.subscriptions, { ...sub, allowProviderConfigs: false }),
  };
}

/** Apply one intent to `state`, returning a new state. Mirrors Rust `apply_mutation`. */
function applyIntent(state: AppState, intent: MutationIntent): AppState {
  switch (intent.kind) {
    case "upsertProfile": {
      const incoming = intent.profile as Profile;
      const i = state.profiles.findIndex((x) => x.meta.id === incoming.meta.id);
      if (i >= 0) {
        const prev = state.profiles[i];
        const next =
          prev.protocol === "custom" && prev.origin === "provider" && incoming.protocol === "custom"
            ? { ...incoming, origin: "provider" as const }
            : incoming;
        return { ...state, profiles: state.profiles.map((x, j) => (j === i ? next : x)) };
      }
      return { ...state, profiles: [incoming, ...state.profiles] };
    }
    case "removeProfiles": {
      const ids = new Set(intent.ids);
      return { ...state, profiles: state.profiles.filter((p) => !ids.has(p.meta.id)) };
    }
    case "cloneProfile": {
      if (state.profiles.some((p) => p.meta.id === intent.newId)) {
        throw new Error(`duplicate profile id: ${intent.newId}`);
      }
      const i = state.profiles.findIndex((p) => p.meta.id === intent.id);
      if (i < 0) return state;
      const copy: Profile = {
        ...state.profiles[i],
        meta: {
          ...state.profiles[i].meta,
          id: intent.newId,
          remarks: intent.remarks,
          subId: null,
        },
      };
      const profiles = [...state.profiles];
      profiles.splice(i + 1, 0, copy);
      return { ...state, profiles };
    }
    case "moveProfiles": {
      const ids = new Set(intent.ids);
      return {
        ...state,
        profiles: state.profiles.map((p) =>
          ids.has(p.meta.id) ? { ...p, meta: { ...p.meta, groupId: intent.groupId } } : p,
        ),
      };
    }
    case "addProfiles": {
      const seen = new Set(state.profiles.map((p) => p.meta.id));
      for (const p of intent.profiles as Profile[]) {
        if (seen.has(p.meta.id)) {
          throw new Error(`duplicate profile id: ${p.meta.id}`);
        }
        seen.add(p.meta.id);
      }
      return { ...state, profiles: [...(intent.profiles as Profile[]), ...state.profiles] };
    }
    case "deduplicateProfiles":
      return {
        ...state,
        profiles: deduplicate(state.profiles, intent.activeId ?? null, intent.groupId),
      };

    case "addGroup":
      return {
        ...state,
        groups: [
          ...state.groups,
          {
            id: intent.id,
            name: intent.name,
            ...(intent.subId != null ? { subId: intent.subId } : {}),
          },
        ],
      };
    case "ensureGroup": {
      const trimmed = trimRustWhitespace(intent.name);
      if (!trimmed) return state;
      const key = trimmed.toLowerCase();
      if (state.groups.some((g) => trimRustWhitespace(g.name).toLowerCase() === key)) return state;
      if (state.groups.some((g) => g.id === intent.id)) {
        throw new Error(`duplicate group id: ${intent.id}`);
      }
      return {
        ...state,
        groups: [
          ...state.groups,
          {
            id: intent.id,
            name: trimmed,
            ...(intent.subId != null ? { subId: intent.subId } : {}),
          },
        ],
      };
    }
    case "renameGroup":
      return {
        ...state,
        groups: state.groups.map((g) => (g.id === intent.id ? { ...g, name: intent.name } : g)),
      };
    case "removeGroup":
      if (intent.id === BASE_GROUP_ID) return state;
      return {
        ...state,
        groups: state.groups.filter((g) => g.id !== intent.id),
        profiles: state.profiles.filter((p) => p.meta.groupId !== intent.id),
        subscriptions: state.subscriptions.map((s) =>
          s.groupId === intent.id ? { ...s, groupId: BASE_GROUP_ID } : s,
        ),
      };
    case "reorderGroups": {
      const pinned = state.groups[0]?.id === BASE_GROUP_ID ? 1 : 0;
      if (intent.from < pinned) return state;
      return { ...state, groups: moveItem(state.groups, intent.from, Math.max(pinned, intent.to)) };
    }

    case "upsertSub": {
      // The intent drags the sub's profiles with its group (mirrors the Rust
      // UpsertSub arm): the sub still in state is the old one here.
      const old = state.subscriptions.find((s) => s.id === intent.subscription.id);
      let sub = old ? mergeSubEdit(intent.subscription, old, intent.original) : intent.subscription;
      let nextGroups = state.groups;
      if (intent.createGroup) {
        const trimmed = trimRustWhitespace(intent.createGroup.name);
        if (!trimmed) {
          sub = { ...sub, groupId: BASE_GROUP_ID };
        } else {
          const key = trimmed.toLowerCase();
          const existing = state.groups.find(
            (g) => trimRustWhitespace(g.name).toLowerCase() === key,
          );
          if (existing) {
            sub = { ...sub, groupId: existing.id };
          } else {
            if (state.groups.some((g) => g.id === intent.createGroup?.id)) {
              throw new Error(`duplicate group id: ${intent.createGroup.id}`);
            }
            nextGroups = [
              ...state.groups,
              { id: intent.createGroup.id, name: trimmed, subId: sub.id },
            ];
            sub = { ...sub, groupId: intent.createGroup.id };
          }
        }
      }
      let workingState: AppState = { ...state, groups: nextGroups };
      if (!sub.allowProviderConfigs) {
        workingState = withdrawProviderConfigsFromState(workingState, sub.id);
      }
      let profiles = workingState.profiles;
      const newG = sub.groupId ?? null;
      if (old && newG != null) {
        const oldG = old.groupId ?? null;
        if (oldG != null && oldG !== newG) {
          profiles = profiles.map((p) =>
            p.meta.subId === sub.id && p.meta.groupId === oldG
              ? { ...p, meta: { ...p.meta, groupId: newG } }
              : p,
          );
        } else if (oldG == null) {
          profiles = profiles.map((p) =>
            p.meta.subId === sub.id && p.meta.groupId !== newG
              ? { ...p, meta: { ...p.meta, groupId: newG } }
              : p,
          );
        }
      }
      // A group made for the sub follows its renames while it still has the old name.
      const groups =
        old && old.remarks !== sub.remarks
          ? workingState.groups.map((g) =>
              g.id === newG && g.subId === old.id && g.name === old.remarks
                ? { ...g, name: sub.remarks }
                : g,
            )
          : workingState.groups;
      return {
        ...workingState,
        groups,
        profiles,
        subscriptions: upsertById(workingState.subscriptions, sub),
      };
    }
    case "setSubError":
      return {
        ...state,
        subscriptions: state.subscriptions.map((s) =>
          s.id === intent.id ? { ...s, lastError: intent.message, lastErrorKind: null } : s,
        ),
      };
    case "removeSub": {
      const sub = state.subscriptions.find((s) => s.id === intent.id);
      const group = sub?.groupId ?? null;
      const profiles = state.profiles.filter((p) => {
        if (p.meta.subId !== intent.id) return true;
        if (group != null && p.meta.groupId !== group) return true;
        return false;
      });
      const subscriptions = state.subscriptions.filter((s) => s.id !== intent.id);
      const dropGroup =
        intent.deleteGroup &&
        group != null &&
        ownedGroupIsEmpty({ ...state, profiles, subscriptions }, intent.id, group);
      const groups = state.groups
        .filter((g) => !(dropGroup && g.id === group))
        .map((g) => (g.subId === intent.id ? { id: g.id, name: g.name } : g));
      return removeProviderRouting({ ...state, groups, profiles, subscriptions }, intent.id);
    }
    case "resolveSubChange":
      return resolveSubChange(state, intent);
    case "withdrawProviderConfigs":
      return withdrawProviderConfigsFromState(state, intent.subId);

    case "upsertRoutingRule":
      return editBlock(state, intent.blockId, (rules) => upsertById(rules, intent.rule));
    case "removeRoutingRule":
      return editBlock(state, intent.blockId, (rules) => rules.filter((r) => r.id !== intent.id));
    case "reorderRoutingRules":
      return editBlock(state, intent.blockId, (rules) => moveItem(rules, intent.from, intent.to));
    case "importRoutingRules":
      return editBlock(state, intent.blockId, (rules) =>
        intent.mode === "replace" ? intent.rules : [...rules, ...intent.rules],
      );

    case "upsertRuleBlock":
      return { ...state, ruleBlocks: upsertById(state.ruleBlocks, intent.block) };
    case "removeRuleBlock":
      return {
        ...state,
        ruleBlocks: state.ruleBlocks.filter((b) => b.id !== intent.id),
        routes: state.routes.map((r) => ({
          ...r,
          blocks: (r.blocks ?? []).filter((b) => b.blockId !== intent.id),
        })),
      };
    case "upsertRoute":
      return { ...state, routes: upsertRoute(state.routes, intent.route) };
    case "removeRoute":
      return intent.id === DEFAULT_ROUTE_ID
        ? state
        : { ...state, routes: state.routes.filter((r) => r.id !== intent.id) };
    case "importRoutingLink":
      return importRouting(state, linkTarget(intent.groupId), intent.routing, intent.activate);
    case "importRoutePackage": {
      const pkg = intent.package;
      const takenRoutes = new Set(state.routes.map((r) => r.id));
      const given = intent.id?.trim();
      const routeId = given
        ? takenRoutes.has(given)
          ? uniqueId(takenRoutes, given)
          : given
        : uniqueId(takenRoutes, "route");
      const ruleBlocks = [...state.ruleBlocks];
      const takenBlocks = new Set(ruleBlocks.map((b) => b.id));
      const blocks: RouteBlockRef[] = [];
      for (const incoming of pkg.blocks) {
        const same = ruleBlocks.find((b) => b.sourceSubId == null && sameRuleBlock(b, incoming));
        if (same) {
          blocks.push({ blockId: same.id, enabled: incoming.enabled });
        } else {
          const blockId = uniqueId(takenBlocks, "block");
          takenBlocks.add(blockId);
          ruleBlocks.push({
            id: blockId,
            name: incoming.name,
            rules: incoming.rules,
            sourceSubId: null,
          });
          blocks.push({ blockId, enabled: incoming.enabled });
        }
      }
      const route: Route = {
        id: routeId,
        name: pkg.name,
        enabled: true,
        profiles: [],
        groups: [],
        blocks,
        finalOutbound: pkg.finalOutbound,
        sourceSubId: null,
      };
      return { ...state, ruleBlocks, routes: [...state.routes, route] };
    }
    case "setProfileRoute":
      return {
        ...state,
        routes: setProfileRoute(state.routes, intent.profileId, intent.routeId ?? null),
      };

    case "upsertAssetFile":
      return { ...state, assetFiles: upsertById(state.assetFiles, intent.asset) };
    case "removeAssetFile":
      return { ...state, assetFiles: state.assetFiles.filter((a) => a.id !== intent.id) };

    case "setSettings":
      return { ...state, settings: intent.settings };
    case "setActive":
      return { ...state, activeId: intent.id ?? null };

    case "importBackup": {
      const existingIds = new Set(state.profiles.map((p) => p.meta.id));
      const seen = new Set<string>();
      for (const p of intent.incoming.profiles as Profile[]) {
        if (existingIds.has(p.meta.id)) continue;
        if (seen.has(p.meta.id)) {
          throw new Error(`duplicate profile id: ${p.meta.id}`);
        }
        seen.add(p.meta.id);
      }
      const { schemaVersion: _sv, ...incoming } = intent.incoming;
      if (intent.mode === "replace") {
        // Current profiles stay; the backup's are added unless one shares an id.
        const known = new Set(state.profiles.map((p) => p.meta.id));
        return {
          ...incoming,
          profiles: [...state.profiles, ...incoming.profiles.filter((p) => !known.has(p.meta.id))],
          settings: mergeSettings(incoming.settings),
        };
      }
      return mergeBackup(state, incoming);
    }
    case "replaceState": {
      const seen = new Set<string>();
      for (const p of intent.state.profiles as Profile[]) {
        if (seen.has(p.meta.id)) {
          throw new Error(`duplicate profile id: ${p.meta.id}`);
        }
        seen.add(p.meta.id);
      }
      const { schemaVersion: _sv, ...rest } = intent.state;
      return rest;
    }
    default:
      return state;
  }
}

/** Null a dangling active id (mirrors `FixupDanglingActiveId`). */
function fixupActiveId(next: AppState): AppState {
  if (next.activeId && !next.profiles.some((p) => p.meta.id === next.activeId)) {
    return { ...next, activeId: null };
  }
  return next;
}

/** Apply an intent and run the write-side chain, mirroring the backend `Mutate`. */
export function applyMutation(prev: AppState, intent: MutationIntent): AppState {
  let next = applyIntent(prev, intent);
  next = fixupActiveId(next);
  next = normalizeRoutes(next);
  return next;
}

export { uid };
