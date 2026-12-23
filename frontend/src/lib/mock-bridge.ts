// ============================================================
// src/lib/mock-bridge.ts
// Mock implementation of the Bridge interface for dev.
// Swaps in at import time when VITE_BRIDGE_MODE=mock (default).
// Domain logic (mutations, share links, route resolution, core resolution,
// validation, request identity, backup migration) runs in kasumi-core via
// kasumi-wasm; only simulated network/process/service state lives here.
// ============================================================

import type {
  AssetDraftInput,
  AssetDraftIssue,
  BlockCatchAllReport,
  DiagnosticScopeInput,
  Endpoint,
  Meta,
  Profile,
  ProfileFieldIssue,
  Protocol,
  ResolvedImport_Serialize as ResolvedImport,
  RoutingRule,
  SubscriptionUrlSecurity,
  Tls,
  Transport,
} from "../generated/bindings";
import { CommandFailure, errorCode } from "../store/errors";
import type {
  AppState,
  Bridge,
  ConnectionProbe,
  MutationIntent,
  ProbeTlsCertRequest,
  ProxyGroup,
  ProxyGroupMember,
  ProxyGroupRuntimeStatus,
  ReadinessReport,
  ResourceUpdateMode,
  Route,
  RoutePackage,
  RouteSharePayload,
  RuleBlock,
  ServiceStatus,
  StateSnapshot,
  TlsCertInfo,
} from "./bridge";
import * as wasm from "./kasumi-wasm";
import { emptyProfile, type ProfileOf } from "./profile-utils";
import { assertStableRevision } from "./revision-guard";
import { seedAppState } from "./seed";
import { uid } from "./utils";

/** Build a nested mock profile with sub-object + root-field overrides. */
function mk<P extends Protocol>(
  protocol: P,
  o: {
    meta?: Partial<Meta>;
    endpoint?: Partial<Endpoint>;
    tls?: Partial<Tls>;
    transport?: Transport;
    root?: Record<string, unknown>;
  } = {},
): ProfileOf<P> {
  const base = emptyProfile(protocol) as ProfileOf<P>;
  base.meta = { ...base.meta, id: uid(), ...o.meta };
  if (o.endpoint && "endpoint" in base) base.endpoint = { ...base.endpoint, ...o.endpoint };
  if (o.tls && "tls" in base) base.tls = { ...base.tls, ...o.tls };
  if (o.transport && "transport" in base) base.transport = o.transport;
  if (o.root) Object.assign(base, o.root);
  return base;
}

/** Simulated state (in-memory, lost on reload) */
let state: AppState = seedAppState();
/** The state as launched: runtime statuses are built from the configuration
 *  the simulated core actually started with, so a saved structural edit
 *  (pending restart) cannot rewrite the running group's mode, members or
 *  reachability before the restart — exactly like the real backend, which
 *  reads them from its running snapshot. */
let launchedSnapshot: AppState | null = null;

let serviceState: ServiceStatus = {
  state: "stopped",
  activeId: null,
  runningId: null,
  runningTarget: null,
  uploadBytes: 0,
  downloadBytes: 0,
  uptimeSec: 0,
  core: "Xray 25.5.16",
  engine: "xray",
  pendingRestart: false,
  latencyMs: null,
  tetherOffloadBypass: false,
  proxyGroups: [],
};

/** Tail of the queue of state transitions waiting to run. */
let pending: Promise<unknown> = Promise.resolve();
let uptimeTimer: ReturnType<typeof setInterval> | null = null;

/**
 * Run one read-modify-write of `state` after every earlier one. A transition reads
 * `state` before awaiting the domain logic, so two overlapping calls would otherwise
 * both start from the same snapshot and the later one would drop the earlier one.
 */
function serialized<T>(transition: () => Promise<T>): Promise<T> {
  const next = pending.then(transition, transition);
  pending = next.catch(() => undefined);
  return next;
}

/** The committed generation counter, advanced by every write like the real
 *  StateStore revision, so the store's ordering guard sees the same contract. */
let revision = 0;

/** The state as a caller gets it: copies of the collections it may edit. */
function snapshot(): AppState {
  return {
    ...state,
    profiles: [...state.profiles],
    groups: [...state.groups],
    subscriptions: [...state.subscriptions],
    ruleBlocks: [...state.ruleBlocks],
    routes: [...state.routes],
    assetFiles: [...state.assetFiles],
    proxyGroups: (state.proxyGroups ?? []).map((g) => ({
      ...g,
      members: [...g.members],
    })),
  };
}

function snapshotReply(): StateSnapshot {
  return { revision, state: snapshot() };
}

function cloneServiceStatus(): ServiceStatus {
  return {
    ...serviceState,
    proxyGroups: (serviceState.proxyGroups ?? []).map((g) => ({
      ...g,
      members: g.members?.map((m) => ({ ...m })),
    })),
  };
}

/** The groups a simulated core materializes: exactly the reachable set the
 *  shared Rust routing plan compiles for the saved active root (root group
 *  plus groups the selected route's rules reach) — never a scan of every
 *  group a route merely mentions. On a plan error only the root group is
 *  simulated, so a broken start still fails at selection verification. */
async function materializedGroupIds(s: AppState, strict = false): Promise<string[]> {
  let ids: string[];
  try {
    ids = await wasm.materializedProxyGroups(s);
  } catch (e) {
    // At startup a plan failure is the launch verdict (an unresolved member
    // rejects the build); mid-run rebuilds keep the launched set instead.
    if (strict) throw e;
    ids = [];
  }
  const known = new Set((s.proxyGroups ?? []).map((g) => g.id));
  const reachable = ids.filter((id) => known.has(id));
  if (
    reachable.length === 0 &&
    s.activeTarget?.kind === "proxyGroup" &&
    known.has(s.activeTarget.id)
  ) {
    return [s.activeTarget.id];
  }
  return reachable;
}

/** One simulated core-reported health verdict per resolved member. */
function simMemberHealth(members: ProxyGroupMember[]): ProxyGroupRuntimeStatus["members"] {
  return members.map((m) => {
    const available = m.profileId != null && !m.withdrawn;
    const alive = available && Math.random() >= 0.1;
    return {
      memberKey: m.key,
      alive: available ? alive : false,
      delayMs: alive ? simPing() : null,
      lastError: available ? null : "member unavailable",
      stale: false,
    };
  });
}

/**
 * Runtime statuses for the mock core. Membership comes from Rust/WASM
 * resolution; only the health verdicts and the live-switch outcome are
 * simulated. A switch to a member with no resolved profile fails the way the
 * real control plane would: the previous effective member stays, the desired
 * one is shown beside the error.
 */
async function buildGroupRuntimeStatuses(
  s: AppState,
  previous: ProxyGroupRuntimeStatus[],
  liveSwitchGroupId?: string,
  opts: { strictPlan?: boolean; desiredByGroup?: ReadonlyMap<string, string | null> } = {},
): Promise<ProxyGroupRuntimeStatus[]> {
  const out: ProxyGroupRuntimeStatus[] = [];
  for (const groupId of await materializedGroupIds(s, opts.strictPlan ?? false)) {
    const group = (s.proxyGroups ?? []).find((g) => g.id === groupId) as ProxyGroup;
    const resolved = await wasm.resolveProxyGroupMembers(s, groupId).catch(() => null);
    const members = (resolved?.members ?? group.members) as ProxyGroupMember[];
    const prev = previous.find((g) => g.groupId === groupId);
    const firstKey = members[0]?.key ?? null;
    // Auto has no desired member — the core's effective choice is the only
    // truth, and it is named only when a resolved member can be it. A live
    // switch's desire comes from the just-committed state, while membership
    // still resolves against the launched configuration. Groups whose saved
    // mode no longer matches the launched one keep the previous runtime
    // desire until restart.
    const desired =
      group.mode === "manual"
        ? opts.desiredByGroup?.has(groupId)
          ? (opts.desiredByGroup.get(groupId) ?? firstKey)
          : (prev?.desiredMemberKey ?? group.selectedMemberKey ?? firstKey)
        : null;
    let effective = prev?.effectiveMemberKey ?? null;
    let effectiveKnown = prev?.effectiveKnown ?? false;
    let error: string | null = prev?.error ?? null;
    if (group.mode === "autoLatency") {
      effective = members.find((m) => m.profileId != null && !m.withdrawn)?.key ?? null;
      effectiveKnown = effective != null;
      error = null;
    } else if (!prev) {
      const wanted = members.find((m) => m.key === desired);
      effective = wanted?.profileId != null ? desired : null;
      effectiveKnown = effective != null;
      error = effective == null && desired != null ? "selected member unavailable" : null;
    } else if (liveSwitchGroupId === groupId) {
      const wanted = members.find((m) => m.key === desired);
      if (wanted?.profileId != null && !wanted.withdrawn) {
        effective = desired;
        effectiveKnown = true;
        error = null;
      } else {
        error = "member unavailable";
      }
    }
    out.push({
      groupId,
      mode: group.mode,
      desiredMemberKey: desired,
      effectiveMemberKey: effective,
      effectiveKnown,
      error,
      members: simMemberHealth(members),
      healthError: null,
      stale: false,
    });
  }
  return out;
}

/** Simulated ping latencies by profile ID (randomized each call) */
function simPing(): number {
  return Math.floor(Math.random() * 200) + 10 + Math.floor(Math.random() * 150);
}

/** Start the simulated service with a proxy group as the active root. */
async function simStartGroup(groupId: string): Promise<ServiceStatus> {
  const group = (state.proxyGroups ?? []).find((g) => g.id === groupId);
  if (!group) throw new Error(`proxy group not found: ${groupId}`);
  if (uptimeTimer) {
    clearInterval(uptimeTimer);
    uptimeTimer = null;
  }
  serviceState = {
    ...serviceState,
    state: "connecting",
    activeId: null,
    runningId: null,
    runningTarget: { kind: "proxyGroup", id: groupId },
    engine: group.engine,
    proxyGroups: [],
  };
  await new Promise((r) => setTimeout(r, 600));
  let statuses: ProxyGroupRuntimeStatus[];
  try {
    statuses = await buildGroupRuntimeStatuses(state, [], undefined, { strictPlan: true });
  } catch (e) {
    // A plan compilation failure (e.g. an unresolved member) is the launch
    // verdict: settle stopped instead of falling back to a partial status.
    launchedSnapshot = null;
    serviceState = { ...serviceState, state: "stopped", runningTarget: null, proxyGroups: [] };
    throw e;
  }
  const mine = statuses.find((g) => g.groupId === groupId);
  if (group.mode === "manual" && mine && !mine.effectiveKnown) {
    launchedSnapshot = null;
    serviceState = { ...serviceState, state: "stopped", runningTarget: null, proxyGroups: [] };
    throw new Error("selected proxy group member unavailable");
  }
  launchedSnapshot = snapshot();
  serviceState = {
    ...serviceState,
    state: "connected",
    pendingRestart: false,
    uploadBytes: Math.floor(Math.random() * 500000),
    downloadBytes: Math.floor(Math.random() * 2000000),
    uptimeSec: 0,
    latencyMs: simPing(),
    core: group.engine === "sing-box" ? "sing-box (mock)" : "Xray (mock)",
    proxyGroups: statuses,
  };
  uptimeTimer = setInterval(() => {
    serviceState.uptimeSec++;
    serviceState.uploadBytes += Math.floor(Math.random() * 100);
    serviceState.downloadBytes += Math.floor(Math.random() * 500);
  }, 1000);
  return cloneServiceStatus();
}

/** Start the simulated service for `profileId` (or the saved active target
 *  when no id is given). Runs inside the transition queue. */
async function simStart(
  profileId: string | undefined,
  { persistSelection = true }: { persistSelection?: boolean } = {},
): Promise<ServiceStatus> {
  if (!profileId) {
    const target = state.activeTarget;
    if (target?.kind === "proxyGroup") return simStartGroup(target.id);
    profileId = target?.kind === "profile" ? target.id : (state.activeId ?? undefined);
    if (!profileId) throw new Error("no active profile selected");
  }
  if (!state.profiles.some((p) => p.meta.id === profileId)) {
    throw new Error(`profile not found: ${profileId}`);
  }
  if (uptimeTimer) {
    clearInterval(uptimeTimer);
    uptimeTimer = null;
  }
  if (persistSelection) {
    state.activeId = profileId;
    state.activeTarget = { kind: "profile", id: profileId };
    // The selection changed: the next snapshot must carry a newer revision
    // than the state it replaces, per the store's ordering contract.
    revision += 1;
  }
  serviceState = {
    ...serviceState,
    state: "connecting",
    activeId: profileId,
    runningId: profileId,
    runningTarget: { kind: "profile", id: profileId },
  };
  await new Promise((r) => setTimeout(r, 600));
  const launched = snapshot();
  if (!persistSelection) {
    // A restart onto a replacement profile (subscription refresh) must plan
    // from the profile actually launching, not the saved active target —
    // which may name a group this launch never roots at. The persisted
    // selection itself is untouched; only this launch snapshot is repointed.
    launched.activeTarget = { kind: "profile", id: profileId };
    launched.activeId = profileId;
  }
  let statuses: ProxyGroupRuntimeStatus[];
  try {
    // A profile root whose active route reaches a broken group fails the
    // launch exactly like a group root does — never a silent connected core
    // with no groups materialized.
    statuses = await buildGroupRuntimeStatuses(launched, [], undefined, { strictPlan: true });
  } catch (e) {
    launchedSnapshot = null;
    serviceState = {
      ...serviceState,
      state: "stopped",
      runningId: null,
      runningTarget: null,
      proxyGroups: [],
    };
    throw e;
  }
  launchedSnapshot = launched;
  serviceState = {
    ...serviceState,
    state: "connected",
    pendingRestart: false,
    uploadBytes: Math.floor(Math.random() * 500000),
    downloadBytes: Math.floor(Math.random() * 2000000),
    uptimeSec: 0,
    latencyMs: simPing(),
    proxyGroups: statuses,
  };
  uptimeTimer = setInterval(() => {
    serviceState.uptimeSec++;
    serviceState.uploadBytes += Math.floor(Math.random() * 100);
    serviceState.downloadBytes += Math.floor(Math.random() * 500);
  }, 1000);
  return cloneServiceStatus();
}

/** Stop the simulated service. Runs inside the transition queue. */
async function simStop(): Promise<ServiceStatus> {
  launchedSnapshot = null;
  if (uptimeTimer) {
    clearInterval(uptimeTimer);
    uptimeTimer = null;
  }
  serviceState = {
    ...serviceState,
    state: "stopped",
    activeId: null,
    runningId: null,
    runningTarget: null,
    pendingRestart: false,
    uploadBytes: 0,
    downloadBytes: 0,
    uptimeSec: 0,
    latencyMs: null,
    proxyGroups: [],
  };
  return cloneServiceStatus();
}

function viaChain(profileId: string, profiles: readonly Profile[]): string[] {
  const byId = new Map<string, Profile>();
  for (const p of profiles) {
    if (!byId.has(p.meta.id)) byId.set(p.meta.id, p);
  }
  const chain: string[] = [];
  const seen = new Set<string>([profileId]);
  let cur = byId.get(profileId);
  while (cur?.meta.via) {
    const hopId = cur.meta.via;
    if (seen.has(hopId)) break;
    seen.add(hopId);
    const hop = byId.get(hopId);
    if (!hop) {
      chain.push(`missing:${hopId}`);
      break;
    }
    chain.push(JSON.stringify(hop));
    cur = hop;
  }
  return chain;
}

/** Simulate a subscription fetch: return a few nested profiles */
function simFetchSub(url: string): Profile[] {
  const tag = url.slice(0, 20);
  return [
    mk("vless", {
      meta: { remarks: `Fetched #1 (${tag})` },
      endpoint: { address: "node1.fetched.example.com", port: 443 },
      transport: { kind: "tcp" },
      tls: { security: "reality", sni: "www.apple.com", publicKey: "pbk-mock" },
      root: { uuid: uid() },
    }),
    mk("vmess", {
      meta: { remarks: `Fetched #2 (${tag})` },
      endpoint: { address: "node2.fetched.example.com", port: 443 },
      transport: { kind: "ws", path: "/vm" },
      tls: { security: "tls" },
      root: { uuid: uid() },
    }),
    mk("shadowsocks", {
      meta: { remarks: `Fetched #3 (${tag})` },
      endpoint: { address: "node3.fetched.example.com", port: 8388 },
      root: { password: uid(), method: "aes-256-gcm" },
    }),
  ];
}

/**
 * The mock's per-probe scope check, mirroring the backend: the named revision
 * must still be current and the profile must still be an available member of
 * the group, checked before and after the simulated probe so a mid-batch
 * mutation cannot record a stale result.
 */
async function enforceMockScope(
  scope: DiagnosticScopeInput | undefined,
  profileId: string,
): Promise<void> {
  if (!scope) return;
  const before = revision;
  assertStableRevision(scope.expectedRevision, before, before);
  const resolved = await wasm.resolveProxyGroupMembers(snapshot(), scope.groupId);
  assertStableRevision(scope.expectedRevision, before, revision);
  const isMember = diagnosticScopePlan(resolved).memberProfileIds.includes(profileId);
  if (!isMember) {
    throw new CommandFailure(
      "revisionConflict",
      `profile ${profileId} is no longer a member of proxy group ${scope.groupId} at revision ${before}`,
    );
  }
}

/** The members a group-scoped diagnostic may probe, mirroring the native
 *  admission: withdrawn, preserved and engine-excluded members are counted
 *  unavailable, never admitted. */
export function diagnosticScopePlan(resolved: {
  members: readonly ProxyGroupMember[];
  excluded: readonly { profileId: string }[];
}): { memberProfileIds: string[]; unavailableMembers: number } {
  const memberProfileIds: string[] = [];
  let unavailableMembers = 0;
  const excluded = new Set(resolved.excluded.map((e) => e.profileId));
  for (const member of resolved.members) {
    if (
      member.profileId == null ||
      member.withdrawn ||
      member.preserved ||
      excluded.has(member.profileId)
    ) {
      unavailableMembers += 1;
      continue;
    }
    if (!memberProfileIds.includes(member.profileId)) {
      memberProfileIds.push(member.profileId);
    }
  }
  return { memberProfileIds, unavailableMembers };
}

/** Apply one mutation serialized against every other mock write. With
 *  `expectedRevision`, the check runs inside the same transition as the write,
 *  so a concurrent commit between the caller's read and this write fails with a
 *  typed conflict instead of being applied to newer state. */
function runMockMutation(
  requested: MutationIntent,
  expectedRevision?: number,
): Promise<StateSnapshot> {
  return serialized(async () => {
    if (expectedRevision !== undefined && expectedRevision !== revision) {
      throw new CommandFailure(
        "revisionConflict",
        `state changed concurrently (expected revision ${expectedRevision}, found ${revision})`,
      );
    }

    state = await wasm.applyMutation(state, requested, false);
    revision += 1;
    if (requested.kind === "setSettings" && serviceState.state === "connected") {
      serviceState = { ...serviceState, pendingRestart: true };
    }
    // Proxy-group structure edits follow the ordinary restart policy; a
    // member selection is the live operation and never waits for one — it
    // lands in the simulated core now, or fails beside the old member.
    const up = serviceState.state !== "stopped" && serviceState.state !== "failed";
    const structural = [
      "upsertProxyGroup",
      "removeProxyGroup",
      "cloneProxyGroup",
      "reorderProxyGroups",
      "setActiveTarget",
      "setRoutingRuleTarget",
      "setRouteFinalTarget",
    ].includes(requested.kind);
    // Desires worth publishing for groups whose SAVED mode still matches
    // the launched mode: a saved mode change applies at restart, so until
    // then the running projection keeps its previous desire. Every other
    // manual sibling keeps its committed desire across rebuilds — never
    // its launch-time one.
    // An unset selection desires the saved membership's first resolved
    // member (the backend's compiled initial member), not the launched
    // configuration's — a reorder of the saved group is a pending change
    // the status must show, not hide behind the launched first member.
    const committedDesires = async (): Promise<Map<string, string | null>> =>
      new Map(
        await Promise.all(
          (state.proxyGroups ?? [])
            .filter(
              (g) =>
                g.mode === "manual" &&
                launchedSnapshot?.proxyGroups?.find((lg) => lg.id === g.id)?.mode === "manual",
            )
            .map(async (g): Promise<[string, string | null]> => {
              if (g.selectedMemberKey) return [g.id, g.selectedMemberKey];
              const resolved = await wasm.resolveProxyGroupMembers(state, g.id).catch(() => null);
              const first = (resolved?.members ?? g.members).find(
                (m) => m.profileId != null && !m.withdrawn,
              );
              return [g.id, first?.key ?? g.members[0]?.key ?? null];
            }),
        ),
      );
    if (up && requested.kind === "setProxyGroupMemberSelection") {
      // Live switching applies to the launched configuration: membership
      // resolves against what the core started with, and only the desire
      // comes from the just-committed state. A group the launch did not
      // materialize is untouched.
      if (launchedSnapshot) {
        serviceState = {
          ...serviceState,
          proxyGroups: await buildGroupRuntimeStatuses(
            launchedSnapshot,
            serviceState.proxyGroups ?? [],
            requested.groupId,
            { desiredByGroup: await committedDesires() },
          ),
        };
      }
    } else if (up && structural) {
      // Structural edits wait for restart: mode, members and reachability
      // stay launched, but a Manual selection changed by the edit is the
      // backend's committed desire — publish it beside the still-effective
      // launched member (desired != effective until restart).
      serviceState = {
        ...serviceState,
        pendingRestart: true,
        proxyGroups: launchedSnapshot
          ? await buildGroupRuntimeStatuses(
              launchedSnapshot,
              serviceState.proxyGroups ?? [],
              undefined,
              { desiredByGroup: await committedDesires() },
            )
          : (serviceState.proxyGroups ?? []),
      };
    }
    return snapshotReply();
  });
}

export const mockBridge: Bridge = {
  start(profileId?: string) {
    return serialized(() => simStart(profileId));
  },

  stop() {
    return serialized(simStop);
  },

  restart() {
    return serialized(async () => {
      if (state.activeTarget?.kind === "proxyGroup") {
        await simStop();
        return simStartGroup(state.activeTarget.id);
      }
      // Restart runs the saved profile selection without persisting it.
      const runningId = state.activeId ?? serviceState.runningId;
      await simStop();
      return runningId ? simStart(runningId, { persistSelection: false }) : cloneServiceStatus();
    });
  },

  async status(): Promise<ServiceStatus> {
    return cloneServiceStatus();
  },

  onStatus(cb: (s: ServiceStatus) => void): () => void {
    const interval = setInterval(async () => {
      cb(await this.status());
    }, 2000);
    return () => clearInterval(interval);
  },

  async capabilities() {
    return {
      bridge: "mock",
      xrayVersion: "Xray (mock)",
      singboxVersion: "sing-box (mock)",
      tun: false,
    };
  },

  async ping(_profileId: string): Promise<number> {
    await new Promise((r) => setTimeout(r, 300 + Math.random() * 700));
    return simPing();
  },

  async diagnosticScope(groupId: string, expectedRevision: number) {
    const before = revision;
    assertStableRevision(expectedRevision, before, before);
    const s = snapshot();
    // Resolver errors keep their own message: a missing group is not renamed
    // into a generic one here.
    const resolved = await wasm.resolveProxyGroupMembers(s, groupId);
    // A commit may land while the resolver awaits: the reply must describe one
    // revision, not a read of two moments.
    assertStableRevision(expectedRevision, before, revision);
    const { memberProfileIds, unavailableMembers } = diagnosticScopePlan(resolved);
    return { groupId, revision: before, memberProfileIds, unavailableMembers };
  },

  async pingAll(
    ids: string[],
    onResult?: (id: string, value: number) => void,
    scope?: DiagnosticScopeInput,
    onAdmitted?: () => void,
  ): Promise<Record<string, number>> {
    if (scope) assertStableRevision(scope.expectedRevision, revision, revision);
    onAdmitted?.();
    const results: Record<string, number> = {};
    const want = new Set(ids);
    const profiles = state.profiles.filter((p) => want.has(p.meta.id));
    const CONCURRENCY = 10;
    let i = 0;
    let stopped = false;
    const worker = async () => {
      while (!stopped && i < profiles.length) {
        const p = profiles[i++];
        try {
          await enforceMockScope(scope, p.meta.id);
          await new Promise((r) => setTimeout(r, 300 + Math.random() * 700));
          await enforceMockScope(scope, p.meta.id);
        } catch (e) {
          if (errorCode(e) === "revisionConflict") stopped = true;
          throw e;
        }
        const ms = simPing();
        results[p.meta.id] = ms;
        onResult?.(p.meta.id, ms);
      }
    };
    const settled = await Promise.allSettled(Array.from({ length: CONCURRENCY }, worker));
    const failure = settled.find((r) => r.status === "rejected");
    if (failure) throw failure.reason;
    return results;
  },

  async realPing(_profileId: string): Promise<number> {
    await new Promise((r) => setTimeout(r, 800 + Math.random() * 1200));
    return Math.random() < 0.15 ? -1 : simPing();
  },

  async probeConnection(): Promise<ConnectionProbe> {
    await new Promise((r) => setTimeout(r, 300 + Math.random() * 500));
    return {
      profileId: serviceState.runningId ?? null,
      latencyMs: serviceState.state === "connected" ? simPing() : null,
    };
  },

  async realPingAll(
    ids: string[],
    onResult?: (id: string, value: number) => void,
    scope?: DiagnosticScopeInput,
    onAdmitted?: () => void,
  ): Promise<Record<string, number>> {
    if (scope) assertStableRevision(scope.expectedRevision, revision, revision);
    onAdmitted?.();
    const results: Record<string, number> = {};
    const CONCURRENCY = 3;
    const want = new Set(ids);
    const profiles = state.profiles.filter((x) => want.has(x.meta.id));
    let i = 0;
    let stopped = false;
    const worker = async () => {
      while (!stopped && i < profiles.length) {
        const p = profiles[i++];
        try {
          await enforceMockScope(scope, p.meta.id);
          await new Promise((r) => setTimeout(r, 400 + Math.random() * 600));
          await enforceMockScope(scope, p.meta.id);
        } catch (e) {
          if (errorCode(e) === "revisionConflict") stopped = true;
          throw e;
        }
        const ms = Math.random() < 0.15 ? -1 : simPing();
        results[p.meta.id] = ms;
        onResult?.(p.meta.id, ms);
      }
    };
    const settled = await Promise.allSettled(Array.from({ length: CONCURRENCY }, worker));
    const failure = settled.find((r) => r.status === "rejected");
    if (failure) throw failure.reason;
    return results;
  },

  async speedTest(_profileId: string): Promise<number> {
    await new Promise((r) => setTimeout(r, 3000 + Math.random() * 5000));
    return Math.random() < 0.15 ? -1 : Math.floor(500_000 + Math.random() * 9_500_000);
  },

  async speedTestAll(
    ids: string[],
    onResult?: (id: string, value: number) => void,
    scope?: DiagnosticScopeInput,
    onAdmitted?: () => void,
  ): Promise<Record<string, number>> {
    if (scope) assertStableRevision(scope.expectedRevision, revision, revision);
    onAdmitted?.();
    const results: Record<string, number> = {};
    const want = new Set(ids);
    for (const p of state.profiles.filter((x) => want.has(x.meta.id))) {
      await enforceMockScope(scope, p.meta.id);
      const bps = await this.speedTest(p.meta.id);
      await enforceMockScope(scope, p.meta.id);
      results[p.meta.id] = bps;
      onResult?.(p.meta.id, bps);
    }
    return results;
  },

  log(input): Promise<string> {
    const target = input?.target ?? "daemon";
    const lines = input?.lines ?? 200;
    return Promise.resolve(`[${new Date().toISOString()}] [MOCK:${target}] Service status: ${serviceState.state}
[${new Date().toISOString()}] [MOCK:${target}] Active profile: ${state.activeId ?? "none"}
[${new Date().toISOString()}] [MOCK:${target}] Xray 25.5.16 running (pid: ${Math.floor(Math.random() * 99999)})
[${new Date().toISOString()}] [MOCK:${target}] TUN engine helper running (pid: ${Math.floor(Math.random() * 99999)})
[${new Date().toISOString()}] [MOCK:${target}] Traffic: ↑ ${serviceState.uploadBytes} B · ↓ ${serviceState.downloadBytes} B
-- Mock log lines above (${lines}) --`);
  },

  testLog(_profileId, kind): Promise<string> {
    const stamp = new Date().toISOString();
    return Promise.resolve(`${stamp} [MOCK:${kind}] starting test core on 127.0.0.1:24600
${stamp} [MOCK:${kind}] [Warning] failed to dial to upstream: dial tcp: i/o timeout
${stamp} [MOCK:${kind}] transport/internet: connection ends, reading error`);
  },

  async clearLogs() {
    return { ok: true };
  },

  readState(): Promise<StateSnapshot> {
    return Promise.resolve(snapshotReply());
  },

  mutate(intent) {
    // The caller may still hold the intent it passed: write what it said at the time.
    return runMockMutation(structuredClone(intent));
  },

  mutateAtRevision(expectedRevision, intent) {
    return runMockMutation(structuredClone(intent), expectedRevision);
  },

  async fetchSubscription(url: string): Promise<Profile[]> {
    await new Promise((r) => setTimeout(r, 800));
    return simFetchSub(url);
  },

  applySubscription(subId: string): Promise<StateSnapshot> {
    return serialized(async () => {
      const sub = state.subscriptions.find((x) => x.id === subId);
      if (!sub) throw new Error(`subscription not found: ${subId}`);
      const runningId = serviceState.runningId;
      const prevProfiles = state.profiles;
      await new Promise((r) => setTimeout(r, 800));
      const fresh = simFetchSub(sub.url);
      // Where the running profile points once the fetch lands, by the same resolution
      // the refresh itself uses, so a re-created hop is restarted rather than stopped.
      const refreshed = runningId ? await wasm.refreshedProfileIds(state, subId, fresh) : {};
      state = await wasm.applySubscriptionProfiles(state, subId, fresh, new Date().toISOString());
      // Pair the new state with its revision immediately: reads landing during
      // the restart below must not observe new profiles at the old revision.
      revision += 1;
      if (serviceState.state !== "stopped" && runningId) {
        const replacement = refreshed[runningId] === undefined ? runningId : refreshed[runningId];
        if (!replacement) {
          await simStop();
        } else if (replacement !== runningId) {
          await simStop();
          await simStart(replacement, { persistSelection: false });
        } else {
          const prevChain = viaChain(runningId, prevProfiles);
          const nextChain = viaChain(runningId, state.profiles);
          if (JSON.stringify(prevChain) !== JSON.stringify(nextChain)) {
            await simStop();
            await simStart(runningId, { persistSelection: false });
          }
        }
      }
      return snapshotReply();
    });
  },

  async openUrl(url: string): Promise<void> {
    window.open(url, "_blank", "noopener,noreferrer");
  },

  async resolveRequestIdentity({ subId, input }) {
    const sub = subId ? state.subscriptions.find((x) => x.id === subId) : undefined;
    const client = input?.client ?? sub?.client ?? "happ";
    const isIncy = client === "incy";
    return wasm.resolveRequestIdentity({
      state,
      subId: subId ?? null,
      input: input ?? null,
      facts: {
        os: "Android",
        osVersion: "16",
        model: "Pixel 9",
        locale: "ru-RU",
        build: {
          manufacturer: "",
          brand: "",
          device: "",
          product: "",
          board: "",
          hardware: "",
        },
        desktop: null,
      },
      autoHwid: isIncy ? "6B1F0C2E-94D3-4A7B-8C15-2E9F0A7D4B31" : "3f9c2a7be1d04c58",
      autoHwidSource: isIncy ? "incyDerived" : "happComputed",
      metaEntries: sub?.id === "s-nodes" ? [["subscription-always-hwid-enable", "1"]] : [],
    });
  },

  onSubApplied() {
    return () => {};
  },

  onAssetsUpdated() {
    return () => {};
  },

  async downloadAsset(
    filename: string,
    _url: string,
    _mode: ResourceUpdateMode = "auto",
  ): Promise<{ ok: boolean; error?: string }> {
    await new Promise((r) => setTimeout(r, 1500));
    if (!state.assetFiles.some((asset) => asset.remarks === filename)) {
      return { ok: false, error: "Asset not tracked" };
    }
    return { ok: true };
  },

  async listAssets(): Promise<string[]> {
    return state.assetFiles.map((asset) => asset.remarks);
  },

  async listApps() {
    return [
      { pkg: "com.google.android.youtube", uid: 10001, system: false },
      { pkg: "org.telegram.messenger", uid: 10002, system: false },
      { pkg: "com.android.chrome", uid: 10003, system: false },
      { pkg: "com.google.android.gms", uid: 10004, system: true },
      { pkg: "com.netflix.mediaclient", uid: 10005, system: false },
    ];
  },

  async reloadAppFilter() {
    return { ok: true };
  },

  resolveCores(profiles: Profile[]) {
    return wasm.resolveCores(profiles, state.profiles, state.settings);
  },

  chainCandidates(profile: Profile) {
    return wasm.chainCandidates(profile, state.profiles);
  },

  chainConflicts(profile: Profile) {
    return wasm.chainConflicts(profile, state.profiles);
  },

  checkReadiness(profileId?: string): Promise<ReadinessReport> {
    return wasm.checkReadiness(state, profileId ?? null, false);
  },

  checkLocalPorts(settings) {
    return wasm.checkLocalPorts(settings, false);
  },

  catchAllRules(rules) {
    return wasm.catchAllRules(rules);
  },

  resolveRoutes() {
    return wasm.resolveRouteAssignments(state.profiles, state.routes);
  },

  subOwnership(subId: string) {
    return wasm.subOwnership(state.groups, state.profiles, state.subscriptions, subId);
  },

  async resolveProxyGroupMembers(s: AppState, groupId: string) {
    const resolved = await wasm.resolveProxyGroupMembers(s, groupId);
    return { ...resolved, members: resolved.members as ProxyGroupMember[] };
  },

  validateProxyGroups(s: AppState): Promise<string[]> {
    return wasm.validateProxyGroups(s);
  },

  validateProfile(profile: Profile): Promise<ProfileFieldIssue[]> {
    return wasm.validateProfile(profile);
  },

  switchProfileProtocol(cur: Profile, proto: Protocol): Promise<Profile> {
    return wasm.switchProfileProtocol(cur, proto);
  },

  buildRouteShare(
    route: Route,
    blocks: RuleBlock[],
    profileIds: string[],
  ): Promise<RouteSharePayload> {
    return wasm.buildRouteShare(route, blocks, profileIds);
  },

  parseRoutePackage(text: string): Promise<RoutePackage | null> {
    return wasm.parseRoutePackage(text);
  },

  validateAssetDraft(draft: AssetDraftInput, takenNames: string[]): Promise<AssetDraftIssue[]> {
    return wasm.validateAssetDraft(draft, takenNames);
  },

  analyzeRuleBlocks(blocks: RuleBlock[]): Promise<BlockCatchAllReport[]> {
    return wasm.analyzeRuleBlocks(blocks);
  },

  parseRoutingRules(text: string): Promise<RoutingRule[]> {
    return wasm.parseRoutingRules(text);
  },

  async probeTlsCert(req: ProbeTlsCertRequest): Promise<TlsCertInfo> {
    const target = req.sni || req.host || "example.com";
    return {
      sha256Hex: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      sha256Base64: "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
      subject: `CN=${target}`,
      issuer: `CN=${target}`,
      validUntil: "2030-01-01T00:00:00Z",
    };
  },

  validateFilterRegex(pattern: string): Promise<boolean> {
    return wasm.validateFilterRegex(pattern);
  },

  checkSubscriptionUrlSecurity(urlString: string): Promise<SubscriptionUrlSecurity> {
    return wasm.checkSubscriptionUrlSecurity(urlString);
  },

  parseShareLinks(text: string): Promise<Profile[]> {
    return wasm.parseShareLinks(text);
  },

  resolveImportInput(text: string): Promise<ResolvedImport> {
    return wasm.resolveImportInput(text);
  },

  revealSubscriptionUrl(url: string): Promise<string> {
    return wasm.revealSubscriptionUrl(url);
  },

  buildShareLink(p: Profile): Promise<string> {
    return wasm.buildShareLink(p);
  },

  async exportBackup(): Promise<Blob> {
    const json = JSON.stringify((await this.readState()).state, null, 2);
    return new Blob([json], { type: "application/json" });
  },

  importBackup(backup, mode) {
    // The caller may still hold the backup it passed: import what it said at the time.
    const input = structuredClone(backup);
    return serialized(async () => {
      const restored = await wasm.importBackup(state, input, mode, false);
      state = restored.state;
      revision += 1;
      return { ...restored, revision, state: structuredClone(restored.state) };
    });
  },

  importBackupAtRevision(expectedRevision, backup, mode) {
    const input = structuredClone(backup);
    return serialized(async () => {
      if (expectedRevision !== revision) {
        throw new CommandFailure(
          "revisionConflict",
          `state changed concurrently (expected revision ${expectedRevision}, found ${revision})`,
        );
      }
      const restored = await wasm.importBackup(state, input, mode, false);
      state = restored.state;
      revision += 1;
      // A conditional replace stops the service only after its commit lands.
      if (
        mode === "replace" &&
        serviceState.state !== "stopped" &&
        serviceState.state !== "failed"
      ) {
        await simStop();
      }
      return { ...restored, revision, state: structuredClone(restored.state) };
    });
  },
};
