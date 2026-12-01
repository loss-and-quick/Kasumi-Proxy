// ============================================================
// src/store/useAppStore.ts
// Zustand store — the single in-memory source the UI reads from.
// It hydrates from the bridge (app-state.json on device, mock in
// dev) and writes through on every mutation (debounced).
// ============================================================

import { create } from "zustand";
import type { AppState_Serialize, Profile, Route, TestKind } from "../generated/bindings";
import { SCHEMA_VERSION } from "../generated/defaults";
import { translateCurrent } from "../i18n";
import type {
  ActiveTarget,
  AdvancedSettings,
  AppState,
  AssetFile,
  AssetsUpdatedEvent,
  BackupRestored,
  Capabilities,
  CoreResolution,
  GroupRuntime,
  MutationIntent,
  ProxyGroup,
  ProxyGroupMember,
  ReadinessReport,
  ResourceUpdateMode,
  RoutingImport,
  RoutingRule,
  ServiceStatus,
  SubAppliedEvent,
  Subscription,
} from "../lib/bridge";
import { isServiceUp, normalizeActiveTarget } from "../lib/bridge";
import { bridge } from "../lib/bridge-provider";
import { BASE_GROUP_ID, type GroupChoice, groupNamed } from "../lib/groups";
import { showNativeToast } from "../lib/ksu-webui";
import { errorStack, logError, logWarn } from "../lib/logger";
import {
  type CatchAllRules,
  newRoute,
  type RoutePackage,
  refEnabled,
  routeBlocks,
} from "../lib/routes";
import { uid } from "../lib/utils";
import type { ActivityEvent } from "./activity";
import { ActivityService } from "./activity";
import { EMPTY_SETTINGS, mergeSettings } from "./defaults";
import { errorMessage, ReportedError } from "./errors";

/** A queued, auto-dismissing notification shown by the <Toaster>. */
export interface ToastItem {
  id: string;
  msg: string;
}

/** A profile's last test result. Ephemeral, session-only frontend state keyed by
 *  profile id — never persisted (a ping/speed is a point-in-time measurement that
 *  goes stale the moment it lands), so it lives here, outside the canonical state. */
export interface ProfileTest {
  ping: number | null; // ms; -1 unreachable, -2 probe failed, null no result
  speed: number | null; // bytes/sec; -2 probe failed, null no result
}

// Most toasts the stack shows at once; older ones drop off as new ones arrive.
const TOAST_LIMIT = 3;
const TOAST_DURATION_MS = 2600;

interface Store extends AppState {
  service: ServiceStatus;
  uploadRate: number;
  downloadRate: number;
  caps: Capabilities | null;
  hydrated: boolean;
  busy: boolean; // true while a service lifecycle op is in flight
  pinging: Set<string>; // profile ids currently being pinged
  updatingSubs: Set<string>; // subscription ids being fetched
  speedTesting: Set<string>; // profile ids currently being speed-tested
  testResults: Record<string, ProfileTest>; // last ping/speed per profile id (ephemeral)
  // Which core each profile runs on, resolved by the backend (`resolveCores`) and
  // keyed by profile id. Refreshed whenever profiles/settings change; the UI reads
  // it instead of re-implementing the resolution matrix.
  coreResolutions: Record<string, CoreResolution>;
  // Which rules match every connection, per block: the backend's answer
  // (`catchAllRules`), refreshed whenever the rule blocks change.
  catchAllRules: CatchAllRules;
  // Whether the first catch-all rule in each block is redundant (repeating proxy fallback).
  redundantCatchAll: Record<string, boolean>;
  readinessReport: ReadinessReport | null;
  readinessChecking: boolean;
  readinessFailed: boolean;
  toasts: ToastItem[];
  recentActivity: ActivityEvent[];
  recentProfileIds: string[]; // most-recently-activated first, for the tray quick-switch
  recentTargets: ActiveTarget[];
  groupRuntimes: Record<string, GroupRuntime>;
  resolvedRouteId: string | null;

  // Convenience getter for profile-oriented screens
  activeId: string | null;
  activeProfileId: string | null;

  hydrate: () => Promise<void>;
  refreshReadiness: () => void;
  notify: (msg: string) => void;
  dismissToast: (id: string) => void;

  // service
  setActiveTarget: (target: ActiveTarget | string | null) => Promise<void>;
  setActive: (id: string | null) => Promise<void>;
  toggleService: () => Promise<void>;
  restart: () => Promise<void>;
  refreshStatus: () => Promise<void>;

  // proxy groups
  addProxyGroup: (group: ProxyGroup) => Promise<void>;
  updateProxyGroup: (group: ProxyGroup) => Promise<void>;
  removeProxyGroup: (id: string) => Promise<void>;
  cloneProxyGroup: (id: string, newId: string, name: string) => Promise<void>;
  reorderProxyGroups: (from: number, to: number) => Promise<void>;
  setProxyGroupMembers: (id: string, members: ProxyGroupMember[]) => Promise<void>;
  selectGroupMember: (groupId: string, memberKey: string | null) => Promise<void>;

  // profiles
  upsertProfile: (p: Profile) => Promise<void>;
  removeProfile: (id: string) => Promise<void>;
  removeProfiles: (ids: string[]) => Promise<void>;
  cloneProfile: (id: string) => Promise<void>;
  moveProfiles: (ids: string[], groupId: string) => Promise<void>;
  addProfiles: (profiles: Profile[]) => Promise<void>;
  // One profile / a whole group, parameterised by which diagnostic to run
  // (tcp-ping · real-ping · speed-test) — see the `TestKind` enum shared with Rust.
  testProfile: (id: string, kind: TestKind) => Promise<void>;
  testAll: (kind: TestKind, groupId?: string) => Promise<void>;
  // Re-check the running connection now and refresh the active profile's ping.
  probeActive: () => Promise<void>;
  removeUnreachable: (groupId?: string) => Promise<void>;
  removeDuplicates: (groupId?: string) => Promise<void>;
  selectBest: (groupId?: string) => Promise<void>;

  // groups
  /** Add a group; `subId` marks it as made for that subscription. */
  addGroup: (name: string, subId?: string) => Promise<string>;
  /** The id a form's group choice saves to, creating the group when it's new
   *  (or reusing one with the same name). An empty name falls back to `fallbackName`. */
  resolveGroup: (choice: GroupChoice, fallbackName: string, subId?: string) => Promise<string>;
  renameGroup: (id: string, name: string) => Promise<void>;
  removeGroup: (id: string) => Promise<void>;
  reorderGroups: (from: number, to: number) => Promise<void>;

  // subscriptions
  /** With `original`, the copy the edit started from, only what differs from it is saved. */
  upsertSub: (s: Subscription, original?: Subscription) => Promise<void>;
  /** With `deleteGroup`, the group made for the subscription goes too when it's left empty. */
  removeSub: (id: string, deleteGroup?: boolean) => Promise<void>;
  /** Accept or reject provider-proposed changes; `activate` answers a routing import. */
  resolveSubChange: (
    subId: string,
    digests: string[],
    accept: boolean,
    activate?: boolean,
  ) => Promise<void>;
  /** Make a routing profile from a pasted `happ://routing` link the route of a group. */
  importRoutingLink: (routing: RoutingImport, groupId: string, activate: boolean) => Promise<void>;
  /** Save a subscription into its chosen group, creating the group if it's new. */
  saveSubscription: (
    sub: Subscription,
    group: GroupChoice,
    original?: Subscription,
  ) => Promise<void>;
  updateSub: (id: string) => Promise<void>;
  updateAllSubs: () => Promise<void>;

  // routing rules (each lives in a block)
  addRoutingRule: (blockId: string, rule: RoutingRule) => Promise<void>;
  updateRoutingRule: (blockId: string, id: string, patch: Partial<RoutingRule>) => Promise<void>;
  removeRoutingRule: (blockId: string, id: string) => Promise<void>;
  reorderRoutingRules: (blockId: string, from: number, to: number) => Promise<void>;
  importRoutingRules: (
    blockId: string,
    rules: RoutingRule[],
    mode: "merge" | "replace",
  ) => Promise<void>;

  // rule blocks and routes
  /** Create a block and, with `place`, put it into that route (at `index`, else last). */
  addRuleBlock: (
    name: string,
    rules?: RoutingRule[],
    place?: { routeId: string; index?: number },
  ) => Promise<string>;
  renameRuleBlock: (id: string, name: string) => Promise<void>;
  removeRuleBlock: (id: string) => Promise<void>;
  /** Give `routeId` its own copy of a shared block; other routes keep the original. */
  forkRuleBlock: (blockId: string, routeId: string) => Promise<string>;
  saveRoute: (route: Route) => Promise<void>;
  addRoute: (name: string, init?: Partial<Route>) => Promise<string>;
  removeRoute: (id: string) => Promise<void>;
  /** Run a profile with `routeId`; `null` leaves it to its group's route or the default. */
  setProfileRoute: (profileId: string, routeId: string | null) => Promise<void>;
  /** Add a route shared as a package; blocks identical to the user's own are reused. */
  importRoutePackage: (pkg: RoutePackage) => Promise<string>;

  // asset files
  addAssetFile: (asset: AssetFile) => Promise<void>;
  updateAssetFile: (id: string, patch: Partial<AssetFile>) => Promise<void>;
  removeAssetFile: (id: string) => Promise<void>;
  downloadAsset: (id: string, mode?: ResourceUpdateMode) => Promise<void>;

  // settings
  setSetting: <K extends keyof AdvancedSettings>(k: K, v: AdvancedSettings[K]) => Promise<void>;
  setAppFilterMode: (key: string, mode: "force-proxy" | "bypass" | null) => Promise<void>;

  // backup
  importBackup: (json: string, mode: "merge" | "replace") => Promise<void>;
}

/** Profiles in the group (all of them for none / "all") whose last ping failed. */
export function unreachableIds(
  profiles: Profile[],
  testResults: Record<string, ProfileTest>,
  groupId?: string,
): Set<string> {
  const inScope =
    !groupId || groupId === "all" ? profiles : profiles.filter((p) => p.meta.groupId === groupId);
  return new Set(inScope.filter((p) => testResults[p.meta.id]?.ping === -1).map((p) => p.meta.id));
}

export const useAppStore = create<Store>((set, get) => {
  const activity = new ActivityService();
  const pushActivity = (icon: string, text: string, color?: string) => {
    set({ recentActivity: activity.add(icon, text, color) });
  };
  // Merge one profile's test result into the map, defaulting the untouched metric.
  const withTest = (
    s: Pick<Store, "testResults">,
    id: string,
    patch: Partial<ProfileTest>,
  ): Record<string, ProfileTest> => ({
    ...s.testResults,
    [id]: { ...(s.testResults[id] ?? { ping: null, speed: null }), ...patch },
  });
  // Re-resolve every profile's core through the backend and adopt the answer.
  // Fire-and-forget: the engine tags render/refresh once the reply lands.
  const refreshCoreResolutions = (profiles: Profile[]) => {
    bridge
      .resolveCores(profiles)
      .then((rs) =>
        set({
          coreResolutions: Object.fromEntries(profiles.map((p, i) => [p.meta.id, rs[i]])),
        }),
      )
      .catch((e: unknown) => logError("core resolution failed", {}, errorStack(e)));
  };
  type RouteInputs = Pick<AppState, "activeTarget" | "routes" | "profiles">;
  let routeResolution: (RouteInputs & { request: Promise<string | null> }) | undefined;
  const resolveRoute = ({ activeTarget, routes, profiles }: RouteInputs) => {
    if (
      routeResolution &&
      routeResolution.activeTarget === activeTarget &&
      routeResolution.routes === routes &&
      routeResolution.profiles === profiles
    )
      return routeResolution.request;
    const request = activeTarget
      ? bridge.resolvedRoute(activeTarget).catch((e: unknown) => {
          logError("route resolution failed", {}, errorStack(e));
          return null;
        })
      : Promise.resolve("");
    routeResolution = { activeTarget, routes, profiles, request };
    return request;
  };
  const refreshResolvedRoute = (state: RouteInputs) => {
    const request = resolveRoute(state);
    void request.then((id) => {
      if (routeResolution?.request === request) set({ resolvedRouteId: id || null });
    });
    return request;
  };
  // Adopt the canonical persisted-state slice the backend returned (the rest of
  // the store — service status, toasts, etc. — is UI-only and left untouched).
  const applyState = (next: AppState) => {
    refreshCoreResolutions(next.profiles);
    set((s) => {
      // testResults is keyed by id and lives only here; drop entries for profiles
      // that no longer exist so the map can't grow without bound (cheap no-op when
      // nothing went stale, to avoid re-rendering subscribers on every mutation).
      const ids = new Set(next.profiles.map((p) => p.meta.id));
      const stale = Object.keys(s.testResults).some((id) => !ids.has(id));
      const testResults = stale
        ? Object.fromEntries(Object.entries(s.testResults).filter(([id]) => ids.has(id)))
        : s.testResults;
      const activeProfileId = next.activeTarget?.kind === "profile" ? next.activeTarget.id : null;
      return {
        profiles: next.profiles,
        groups: next.groups,
        subscriptions: next.subscriptions,
        ruleBlocks: next.ruleBlocks,
        routes: next.routes,
        resolvedRouteId: null,
        assetFiles: next.assetFiles,
        settings: mergeSettings(next.settings),
        activeTarget: next.activeTarget,
        proxyGroups: next.proxyGroups,
        activeId: activeProfileId,
        activeProfileId,
        version: next.version ?? __MODULE_VERSION__,
        testResults,
      };
    });
    get().refreshReadiness();
    return refreshResolvedRoute(next);
  };
  // The single write path: dispatch one domain intent and render the canonical
  // AppState the backend returns. No local invariant logic, no full-state shipping.
  // A rejected write is never silent: the user hears about it here, once, and
  // the caller still sees the failure (as a ReportedError) for its own flow.
  const blockOf = (id: string) => get().ruleBlocks.find((b) => b.id === id);
  // Routing edits that cannot reach the running data path (a route the active
  // profile doesn't run, a block that route doesn't use) apply with nothing to
  // restart; silence there reads as "the toggle got lost", so say so. Edits
  // that do reach it flip pending_restart and the status frame toasts the cue.
  const ROUTING_KINDS = new Set([
    "upsertRoute",
    "removeRoute",
    "setProfileRoute",
    "upsertRuleBlock",
    "removeRuleBlock",
    "upsertRoutingRule",
    "removeRoutingRule",
    "reorderRoutingRules",
    "importRoutingRules",
  ]);
  const routingEditTouchesRunningPath = (
    intent: MutationIntent,
    state: RouteInputs,
    id: string,
  ) => {
    const { routes, activeTarget } = state;
    const activeRoute = routes.find((route) => route.id === id);
    if (!activeRoute) return false;
    const uses = (blockId: string) =>
      routeBlocks(activeRoute).some((r) => r.blockId === blockId && refEnabled(r));
    switch (intent.kind) {
      case "upsertRoute":
        return intent.route.id === activeRoute.id;
      case "removeRoute":
        return intent.id === activeRoute.id;
      case "setProfileRoute":
        return activeTarget?.kind === "profile" && intent.profileId === activeTarget.id;
      case "upsertRuleBlock":
        return uses(intent.block.id);
      case "removeRuleBlock":
        return uses(intent.id);
      case "upsertRoutingRule":
      case "removeRoutingRule":
      case "reorderRoutingRules":
      case "importRoutingRules":
        return uses(intent.blockId);
      default:
        return true;
    }
  };
  const mutate = async (intent: MutationIntent) => {
    const before = get();
    const beforeId =
      ROUTING_KINDS.has(intent.kind) && isServiceUp(before.service.state)
        ? await resolveRoute(before)
        : null;
    try {
      const next = await bridge.mutate(intent);
      const after = applyState(next);
      if (beforeId === null || routingEditTouchesRunningPath(intent, before, beforeId)) return;
      const afterId = await after;
      if (
        afterId !== null &&
        routeResolution?.request === after &&
        isServiceUp(get().service.state) &&
        !routingEditTouchesRunningPath(intent, next, afterId)
      )
        get().notify(translateCurrent("store.routingEditNoRestart"));
    } catch (e: unknown) {
      get().notify(translateCurrent("store.write.failed", { error: errorMessage(e) }));
      throw new ReportedError(e);
    }
  };
  // Settings edits are merged and written in order. Each write sends the whole
  // settings block, built from the store, which only updates once the backend
  // answers; two edits in a row (or in one tick) would otherwise each start from
  // the old block and the second would undo the first.
  let targetSwitchChain: Promise<void> = Promise.resolve();
  let settingsPatch: Partial<AdvancedSettings> | null = null;
  let settingsChain: Promise<void> = Promise.resolve();
  const writeSettings = (patch: Partial<AdvancedSettings>): Promise<void> => {
    const startsFlush = settingsPatch === null;
    settingsPatch = { ...(settingsPatch ?? {}), ...patch };
    if (startsFlush) {
      settingsChain = settingsChain
        .catch(() => {})
        .then(() => {
          const merged = settingsPatch ?? {};
          settingsPatch = null;
          return mutate({ kind: "setSettings", settings: { ...get().settings, ...merged } });
        });
    }
    return settingsChain;
  };
  // Fetch one subscription and reflect the result (the body of `updateSub`).
  const fetchSub = async (id: string): Promise<void> => {
    const { subscriptions, service } = get();
    const sub = subscriptions.find((x) => x.id === id);
    if (!sub) return;

    // "proxy" mode can only fetch through a live core — guard it client-side so
    // the failure is explained up front rather than as a fetch timeout (the
    // backend can't tell a stopped proxy from an unreachable URL).
    if (sub.updateMode === "proxy" && !isServiceUp(service.state)) {
      await mutate({
        kind: "setSubError",
        id,
        message: translateCurrent("common.proxyNotRunning"),
      });
      get().notify(translateCurrent("common.proxyNotRunning"));
      return;
    }

    get().notify(translateCurrent("store.sub.updating", { name: sub.remarks }));
    let next: AppState;
    try {
      // The backend fetches, maps, dedups, applies, persists, and restarts the
      // active data-path when affected; we just reflect the result.
      next = await bridge.applySubscription(id);
    } catch (e: unknown) {
      await mutate({ kind: "setSubError", id, message: errorMessage(e) });
      get().notify(translateCurrent("store.sub.updateFailed", { name: sub.remarks }));
      return;
    }

    applyState(next);
    await get().refreshStatus();

    const updated = next.subscriptions.find((x) => x.id === id);
    if (updated?.lastError) {
      get().notify(translateCurrent("store.sub.updateFailed", { name: sub.remarks }));
      return;
    }
    const subGroups = (next.proxyGroups ?? []).filter(
      (g) => g.origin.kind === "subscription" && g.origin.subId === id,
    );
    get().notify(
      translateCurrent("store.sub.updatedProfiles", {
        count: updated?.count ?? 0,
        groups: subGroups.length,
        name: sub.remarks,
      }),
    );
    pushActivity("cloud_sync", translateCurrent("activity.subUpdated", { name: sub.remarks }));
  };
  let lastTrafficSample: { uploadBytes: number; downloadBytes: number; at: number } | null = null;
  // hydrate() can run more than once (tests, dev StrictMode) — register the
  // background watchers a single time.
  let daemonPushWatchStarted = false;
  let readinessSeq = 0;
  const syncService = (service: ServiceStatus) => {
    const now = Date.now();
    let uploadRate = 0;
    let downloadRate = 0;

    if (isServiceUp(service.state) && lastTrafficSample) {
      const elapsedSec = Math.max((now - lastTrafficSample.at) / 1000, 0.001);
      const uploadDelta =
        service.uploadBytes >= lastTrafficSample.uploadBytes
          ? service.uploadBytes - lastTrafficSample.uploadBytes
          : 0;
      const downloadDelta =
        service.downloadBytes >= lastTrafficSample.downloadBytes
          ? service.downloadBytes - lastTrafficSample.downloadBytes
          : 0;
      uploadRate = Math.round(uploadDelta / elapsedSec);
      downloadRate = Math.round(downloadDelta / elapsedSec);
    }

    lastTrafficSample = isServiceUp(service.state)
      ? { uploadBytes: service.uploadBytes, downloadBytes: service.downloadBytes, at: now }
      : null;

    // While this client drives a start/stop, the restart it's running is the
    // answer to any "restart to apply" — a frame from just before it (the saved
    // profile switch) must not flash the cue. The closing refreshStatus reports
    // the settled flag.
    const pendingRestart = service.pendingRestart && !get().busy;
    // The backend's connectivity check measures the live path of the active
    // profile, so its round trip is that profile's current ping.
    const { activeId, latencyMs } = service;
    const freshPing =
      activeId && latencyMs != null && get().testResults[activeId]?.ping !== latencyMs
        ? { testResults: withTest(get(), activeId, { ping: latencyMs }) }
        : {};
    const groupRuntimes: Record<string, GroupRuntime> = Object.fromEntries(
      (service.groups ?? []).map((g) => [g.groupId, g]),
    );
    const wasPending = get().service.pendingRestart;
    set({
      service: { ...service, pendingRestart },
      uploadRate,
      downloadRate,
      groupRuntimes,
      ...freshPing,
    });
    // The cue also lands as a toast on the flip, so it reaches whichever
    // screen the edit was made from, not only Settings and Overview.
    if (!wasPending && pendingRestart) get().notify(translateCurrent("overview.pendingRestart"));
  };
  // The daemon fetched & applied a subscription headlessly (it owns the restart
  // decision too) — re-read the persisted state so the UI reflects the new
  // profiles. Safe to overwrite in-memory data: every user mutation writes
  // through immediately, so at most an in-flight edit races this.
  const onDaemonSubApplied = async (info: SubAppliedEvent) => {
    try {
      applyState(await bridge.readState());
    } catch {
      return;
    }
    pushActivity("cloud_sync", translateCurrent("activity.subUpdated", { name: info.remarks }));
  };
  // The daemon refreshed the geo assets headlessly: it stamped each asset's
  // `lastUpdated` and may have restarted the core, so re-read the persisted state
  // the same way a headless sub-apply does.
  const onDaemonAssetsUpdated = async (info: AssetsUpdatedEvent) => {
    try {
      const state = await bridge.readState();
      set({ assetFiles: state.assetFiles, settings: mergeSettings(state.settings) });
      get().refreshReadiness();
    } catch {
      return;
    }
    for (const name of info.remarks) {
      pushActivity("folder_zip", translateCurrent("activity.assetDownloaded", { name }));
    }
    // The running core keeps the old data until the user restarts it.
    if (info.restartPending) {
      pushActivity("restart_alt", translateCurrent("activity.assetRestartPending"));
    }
  };
  const waitForUiPaint = () =>
    new Promise<void>((resolve) => {
      if (typeof window !== "undefined" && typeof window.requestAnimationFrame === "function") {
        window.requestAnimationFrame(() => setTimeout(resolve, 0));
        return;
      }
      setTimeout(resolve, 0);
    });
  const showStartingState = async (nextTarget: ActiveTarget | null) => {
    lastTrafficSample = null;
    const nextActiveId = nextTarget?.kind === "profile" ? nextTarget.id : null;
    set((s) => ({
      busy: true,
      uploadRate: 0,
      downloadRate: 0,
      service: {
        ...s.service,
        state: "connecting",
        activeId: nextActiveId,
        activeTarget: nextTarget,
        pendingRestart: false,
        latencyMs: null,
      },
    }));
    await waitForUiPaint();
  };

  const stopServiceIfRunning = async (reason?: string) => {
    if (!isServiceUp(get().service.state)) return;
    set({ busy: true });
    try {
      syncService(await bridge.stop());
      if (reason) get().notify(reason);
    } finally {
      set({ busy: false });
      await get().refreshStatus();
    }
  };

  // The backend removes the configs and picks the next active profile; the data
  // path only changes when the active one was among them.
  const withdrawProviderConfigs = async (subId: string) => {
    const curActiveId = get().activeId;
    const before =
      get().activeTarget ?? (curActiveId ? { kind: "profile" as const, id: curActiveId } : null);
    await mutate({ kind: "withdrawProviderConfigs", subId });
    const nextActiveId = get().activeId;
    const after =
      get().activeTarget ?? (nextActiveId ? { kind: "profile" as const, id: nextActiveId } : null);
    if (
      (before?.kind === after?.kind && before?.id === after?.id) ||
      !isServiceUp(get().service.state)
    )
      return;
    if (after) await get().setActiveTarget(after);
    else await stopServiceIfRunning(translateCurrent("store.service.stoppedProviderConfigs"));
  };

  return {
    profiles: [],
    groups: [],
    subscriptions: [],
    ruleBlocks: [],
    routes: [],
    resolvedRouteId: null,
    assetFiles: [],
    settings: EMPTY_SETTINGS,
    activeTarget: null,
    proxyGroups: [],
    activeId: null,
    activeProfileId: null,
    groupRuntimes: {},
    hydrated: false,
    busy: false,
    pinging: new Set<string>(),
    updatingSubs: new Set<string>(),
    speedTesting: new Set<string>(),
    testResults: {},
    coreResolutions: {},
    catchAllRules: {},
    redundantCatchAll: {},
    readinessReport: null,
    readinessChecking: false,
    readinessFailed: false,
    toasts: [],
    recentActivity: [],
    recentProfileIds: [],
    recentTargets: [],
    caps: null,
    uploadRate: 0,
    downloadRate: 0,
    service: {
      state: "stopped",
      activeId: null,
      activeTarget: null,
      groups: [],
      uploadBytes: 0,
      downloadBytes: 0,
      uptimeSec: 0,
      core: "",
      engine: null,
      pendingRestart: false,
      latencyMs: null,
      tetherOffloadBypass: false,
    },

    async hydrate() {
      const state = await bridge.readState();
      const needsMigration = !state.version;
      // Base group, legacy subscription intervals, default assets and a dangling
      // active_id are normalized by the backend read path; the frontend just renders
      // what it returns.
      const assetFiles0 = state.assetFiles;
      const settings = mergeSettings(state.settings);
      const activeProfileId = state.activeTarget?.kind === "profile" ? state.activeTarget.id : null;
      set({
        ...state,
        assetFiles: assetFiles0,
        settings,
        version: __MODULE_VERSION__,
        hydrated: true,
        resolvedRouteId: null,
        activeId: activeProfileId,
        activeProfileId,
        recentTargets: state.activeTarget ? [state.activeTarget] : [],
        recentProfileIds: activeProfileId ? [activeProfileId] : [],
      });
      refreshCoreResolutions(state.profiles);
      get().refreshReadiness();
      refreshResolvedRoute(state);
      // Status/caps first — fast and needed for UI responsiveness.
      bridge.onStatus((service) => syncService(service));
      try {
        syncService(await bridge.status());
      } catch (e: unknown) {
        logWarn("status unavailable at startup", {}, errorStack(e));
      }
      try {
        set({ caps: await bridge.capabilities() });
      } catch (e: unknown) {
        logWarn("capabilities unavailable at startup", {}, errorStack(e));
      }
      // Post-hydrate: verify asset files on disk, write if migration needed.
      let assetFiles = assetFiles0;
      try {
        const onDisk = new Set(await bridge.listAssets());
        assetFiles = assetFiles0.map((a) =>
          a.lastUpdated != null && !onDisk.has(a.remarks) ? { ...a, lastUpdated: null } : a,
        );
      } catch (e: unknown) {
        logWarn("could not list the asset files on disk", {}, errorStack(e));
      }
      if (
        needsMigration ||
        assetFiles.length !== state.assetFiles.length ||
        assetFiles.some((a, i) => a.lastUpdated !== state.assetFiles[i]?.lastUpdated) ||
        settings.routingMode !== state.settings.routingMode
      ) {
        set({ assetFiles });
        // One-time client migration: persist the corrected state wholesale via the
        // bulk replace intent (the only non-granular write path).
        await mutate({
          kind: "replaceState",
          // The UI doesn't carry `schemaVersion` (backend-owned); assert the all-fields
          // phase the intent wants, which the backend re-stamps on write.
          state: {
            ...state,
            assetFiles,
            settings,
            version: __MODULE_VERSION__,
          } as AppState_Serialize,
        });
      }
      // The daemon fetches subscriptions and geo assets headlessly; reload the
      // persisted state whenever it pushes about one.
      if (!daemonPushWatchStarted) {
        daemonPushWatchStarted = true;
        bridge.onSubApplied((info) => void onDaemonSubApplied(info));
        bridge.onAssetsUpdated((info) => void onDaemonAssetsUpdated(info));
      }
    },
    refreshReadiness() {
      const activeTarget = get().activeTarget;
      const seq = ++readinessSeq;
      set({
        readinessReport: null,
        readinessChecking: true,
        readinessFailed: false,
      });
      bridge
        .checkReadiness(activeTarget)
        .then((report) => {
          if (
            seq === readinessSeq &&
            ((!activeTarget && !report.target && !report.profileId) ||
              (activeTarget &&
                (report.target
                  ? report.target.kind === activeTarget.kind && report.target.id === activeTarget.id
                  : report.profileId === activeTarget.id)))
          ) {
            set({
              readinessReport: report,
              readinessChecking: false,
              readinessFailed: false,
            });
          }
        })
        .catch((e: unknown) => {
          if (seq === readinessSeq) {
            set({
              readinessReport: null,
              readinessChecking: false,
              readinessFailed: true,
            });
          }
          logError("readiness check failed", {}, errorStack(e));
        });
    },

    notify(msg) {
      showNativeToast(msg);
      const id = uid();
      set((s) => ({ toasts: [...s.toasts, { id, msg }].slice(-TOAST_LIMIT) }));
      setTimeout(() => {
        get().dismissToast(id);
      }, TOAST_DURATION_MS);
    },
    dismissToast(id) {
      set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) }));
    },

    async refreshStatus() {
      try {
        syncService(await bridge.status());
      } catch {
        /* ignore */
      }
    },

    async setActiveTarget(target) {
      const norm = normalizeActiveTarget(target);
      if (norm) {
        set((s) => ({
          recentTargets: [
            norm,
            ...s.recentTargets.filter((x) => !(x.kind === norm.kind && x.id === norm.id)),
          ].slice(0, 5),
          recentProfileIds:
            norm.kind === "profile"
              ? [norm.id, ...s.recentProfileIds.filter((x) => x !== norm.id)].slice(0, 5)
              : s.recentProfileIds,
        }));
      }
      const run = async () => {
        await mutate({ kind: "setActiveTarget", target: norm });
        if (!isServiceUp(get().service.state)) return;
        try {
          await showStartingState(norm);
          syncService(await bridge.start(norm));
          let remarks = norm?.id ?? "";
          if (norm?.kind === "profile") {
            remarks = get().profiles.find((p) => p.meta.id === norm.id)?.meta.remarks ?? norm.id;
          } else if (norm?.kind === "proxyGroup") {
            remarks = get().proxyGroups.find((g) => g.id === norm.id)?.name ?? norm.id;
          }
          pushActivity(
            "swap_horiz",
            translateCurrent("activity.profileSwitched", { remarks }),
            "var(--primary)",
          );
          get().notify(translateCurrent("store.service.switched"));
        } catch (e: unknown) {
          get().notify(translateCurrent("store.service.restartFailed", { error: errorMessage(e) }));
        } finally {
          set({ busy: false });
          await get().refreshStatus();
        }
      };
      const operation = targetSwitchChain.catch(() => {}).then(run);
      targetSwitchChain = operation.catch(() => {});
      await operation;
    },
    async setActive(id) {
      await get().setActiveTarget(id ? { kind: "profile", id } : null);
    },
    async toggleService() {
      const { service } = get();
      const curId = get().activeId;
      const activeTarget =
        get().activeTarget ?? (curId ? { kind: "profile" as const, id: curId } : null);
      try {
        if (isServiceUp(service.state)) {
          set({ busy: true });
          syncService(await bridge.stop());
          pushActivity("stop_circle", translateCurrent("activity.serviceStopped"), "var(--error)");
          get().notify(translateCurrent("store.service.stopped"));
        } else if (activeTarget) {
          await showStartingState(activeTarget);
          syncService(await bridge.start(activeTarget));
          let remarks = activeTarget.id;
          if (activeTarget.kind === "profile") {
            remarks =
              get().profiles.find((p) => p.meta.id === activeTarget.id)?.meta.remarks ??
              activeTarget.id;
          } else if (activeTarget.kind === "proxyGroup") {
            remarks =
              get().proxyGroups.find((g) => g.id === activeTarget.id)?.name ?? activeTarget.id;
          }
          pushActivity(
            "play_circle",
            translateCurrent("activity.serviceStarted", { remarks }),
            "var(--running)",
          );
          get().notify(translateCurrent("store.service.started"));
        } else {
          get().notify(translateCurrent("store.service.selectActiveFirst"));
        }
      } catch (e: unknown) {
        get().notify(translateCurrent("store.service.error", { error: errorMessage(e) }));
      } finally {
        set({ busy: false });
        await get().refreshStatus();
      }
    },
    async restart() {
      const { service } = get();
      const curId = get().activeId;
      const activeTarget =
        get().activeTarget ?? (curId ? { kind: "profile" as const, id: curId } : null);
      const target =
        activeTarget ??
        service.activeTarget ??
        (service.activeId ? { kind: "profile" as const, id: service.activeId } : null);
      try {
        if (target) {
          await showStartingState(target);
          syncService(await bridge.start(target));
        } else {
          await showStartingState(service.activeTarget ?? null);
          syncService(await bridge.restart());
        }
        let remarks = target?.id ?? "";
        if (target?.kind === "profile") {
          remarks = get().profiles.find((p) => p.meta.id === target.id)?.meta.remarks ?? target.id;
        } else if (target?.kind === "proxyGroup") {
          remarks = get().proxyGroups.find((g) => g.id === target.id)?.name ?? target.id;
        }
        pushActivity(
          "restart_alt",
          translateCurrent("activity.serviceRestarted", { remarks }),
          "var(--warn)",
        );
        get().notify(translateCurrent("store.service.restarted"));
      } catch (e: unknown) {
        get().notify(translateCurrent("store.service.restartFailed", { error: errorMessage(e) }));
      } finally {
        set({ busy: false });
        await get().refreshStatus();
      }
    },

    async upsertProfile(p) {
      await mutate({ kind: "upsertProfile", profile: p });
      pushActivity(
        "edit_note",
        translateCurrent("activity.profileSaved", { remarks: p.meta.remarks }),
      );
    },
    async removeProfile(id) {
      const activeId = get().activeProfileId ?? get().activeId;
      if (activeId === id)
        await stopServiceIfRunning(translateCurrent("store.service.stoppedProfileRemoved"));
      await mutate({ kind: "removeProfiles", ids: [id] });
    },
    async removeProfiles(ids) {
      const activeId = get().activeProfileId ?? get().activeId;
      if (activeId != null && ids.includes(activeId))
        await stopServiceIfRunning(translateCurrent("store.service.stoppedProfileDeleted"));
      await mutate({ kind: "removeProfiles", ids });
    },
    cloneProfile(id) {
      const src = get().profiles.find((p) => p.meta.id === id);
      if (!src) return Promise.resolve();
      return mutate({
        kind: "cloneProfile",
        id,
        newId: uid(),
        remarks: `${src.meta.remarks} (${translateCurrent("store.profile.copySuffix")})`,
      });
    },
    moveProfiles(ids, groupId) {
      return mutate({ kind: "moveProfiles", ids, groupId });
    },
    async addProfiles(profiles) {
      if (!profiles.length) return;
      await mutate({ kind: "addProfiles", profiles });
      pushActivity(
        "download",
        translateCurrent("activity.profileImported", { count: profiles.length }),
      );
      get().notify(translateCurrent("store.profile.imported", { count: profiles.length }));
    },

    async probeActive() {
      const id = get().service.activeId;
      if (!id || get().pinging.has(id)) return;
      set((s) => ({ pinging: new Set([...s.pinging, id]) }));
      // The answer belongs to the profile whose core it went through: not `id`
      // while a saved switch is still restarting.
      let measured: string | null = id;
      let value: number;
      try {
        const probe = await bridge.probeConnection();
        measured = probe.profileId;
        value = probe.latencyMs ?? -1;
      } catch (e) {
        value = -2;
        get().notify(translateCurrent("store.ping.testFailed", { error: errorMessage(e) }));
      }
      set((s) => ({
        ...(measured ? { testResults: withTest(s, measured, { ping: value }) } : {}),
        pinging: new Set([...s.pinging].filter((x) => x !== id)),
      }));
    },

    // One diagnostic on one profile. tcp-ping and real-ping write `meta.ping`;
    // speed-test writes `meta.speed`. Only the core-backed tests (real-ping /
    // speed-test) can fail with a surfaced error → the infra-failure sentinel
    // (-2 → "err") plus a toast; tcp-ping just drops its spinner (its `0`/unreachable
    // result already maps to null/"✗").
    async testProfile(id, kind) {
      const speed = kind === "speed";
      if ((speed ? get().speedTesting : get().pinging).has(id)) return;
      set((s) =>
        speed
          ? { speedTesting: new Set([...s.speedTesting, id]) }
          : { pinging: new Set([...s.pinging, id]) },
      );
      const finish = (value: number | null) =>
        set((s) => ({
          testResults: withTest(s, id, speed ? { speed: value } : { ping: value }),
          ...(speed
            ? { speedTesting: new Set([...s.speedTesting].filter((x) => x !== id)) }
            : { pinging: new Set([...s.pinging].filter((x) => x !== id)) }),
        }));
      try {
        const v =
          kind === "tcpPing"
            ? await bridge.ping(id)
            : kind === "realPing"
              ? await bridge.realPing(id)
              : await bridge.speedTest(id);
        // tcp-ping treats 0 as "no result" (→ null); the core tests keep their value.
        finish(kind === "tcpPing" ? v || null : v);
      } catch (e) {
        if (kind === "tcpPing") {
          set((s) => ({ pinging: new Set([...s.pinging].filter((x) => x !== id)) }));
          return;
        }
        finish(-2);
        get().notify(translateCurrent("store.ping.testFailed", { error: errorMessage(e) }));
      }
    },

    // The same diagnostic across a group (or all). Batch concurrency + port
    // allocation live inside the bridge (so the on-demand test cores never collide
    // on a SOCKS port — see ws-bridge realPingAll); each result streams back via the
    // callback the moment it resolves, so we update that one profile and clear its
    // spinner progressively instead of waiting for the whole run.
    async testAll(kind, groupId) {
      const speed = kind === "speed";
      if ((speed ? get().speedTesting : get().pinging).size) return;
      const ids = get()
        .profiles.filter((p) => !groupId || groupId === "all" || p.meta.groupId === groupId)
        .map((p) => p.meta.id);
      if (!ids.length) return;
      get().notify(translateCurrent(speed ? "store.speed.started" : "store.ping.started"));
      set(speed ? { speedTesting: new Set(ids) } : { pinging: new Set(ids) });
      const apply = (id: string, value: number) =>
        set((s) => ({
          testResults: withTest(
            s,
            id,
            speed ? { speed: value } : { ping: kind === "tcpPing" ? value || null : value },
          ),
          ...(speed
            ? { speedTesting: new Set([...s.speedTesting].filter((x) => x !== id)) }
            : { pinging: new Set([...s.pinging].filter((x) => x !== id)) }),
        }));
      try {
        if (kind === "tcpPing") await bridge.pingAll(ids, apply);
        else if (kind === "realPing") await bridge.realPingAll(ids, apply);
        else await bridge.speedTestAll(ids, apply);
      } finally {
        set(speed ? { speedTesting: new Set() } : { pinging: new Set() });
      }
      get().notify(translateCurrent(speed ? "store.speed.complete" : "store.ping.complete"));
      pushActivity(
        "speed",
        translateCurrent(speed ? "activity.speedTestComplete" : "activity.pingComplete", {
          count: ids.length,
        }),
      );
    },

    async removeUnreachable(groupId?: string) {
      const { profiles, activeProfileId, testResults } = get();
      const unreachable = unreachableIds(profiles, testResults, groupId);
      if (!unreachable.size) {
        get().notify(translateCurrent("store.ping.noUnreachable"));
        return;
      }
      if (activeProfileId != null && unreachable.has(activeProfileId))
        await stopServiceIfRunning(translateCurrent("store.service.stoppedProfileRemoved"));
      // Test results live only in the frontend store, so the backend can't tell
      // which profiles are unreachable — remove them by the ids we resolved here.
      await mutate({ kind: "removeProfiles", ids: [...unreachable] });
      pushActivity(
        "delete_sweep",
        translateCurrent("activity.unreachableRemoved", { count: unreachable.size }),
        "var(--error)",
      );
      get().notify(translateCurrent("store.ping.removeUnreachable", { count: unreachable.size }));
    },

    async selectBest(groupId?: string) {
      const { profiles, testResults } = get();
      const ping = (id: string) => testResults[id]?.ping ?? null;
      const candidates =
        !groupId || groupId === "all"
          ? profiles
          : profiles.filter((p) => p.meta.groupId === groupId);
      const best = candidates
        .filter((p) => ping(p.meta.id) != null && (ping(p.meta.id) as number) > 0)
        .sort((a, b) => (ping(a.meta.id) ?? Infinity) - (ping(b.meta.id) ?? Infinity))[0];
      if (!best) {
        get().notify(translateCurrent("store.ping.noPingData"));
        return;
      }
      const done = get().setActive(best.meta.id);
      pushActivity(
        "stars",
        translateCurrent("activity.bestSelected", { remarks: best.meta.remarks }),
        "var(--primary)",
      );
      get().notify(translateCurrent("store.ping.selectBest"));
      await done;
    },

    async removeDuplicates(groupId?: string) {
      const { profiles, activeProfileId } = get();
      const before = profiles.length;
      // Dedup runs server-side and always keeps the active profile, so the running
      // data-path is never affected.
      await mutate({
        kind: "deduplicateProfiles",
        activeId: activeProfileId,
        groupId: groupId ?? null,
      });
      const removed = before - get().profiles.length;
      if (!removed) {
        get().notify(translateCurrent("store.dedup.none"));
        return;
      }
      pushActivity(
        "content_cut",
        translateCurrent("activity.duplicatesRemoved", { count: removed }),
      );
      get().notify(translateCurrent("store.dedup.done", { count: removed }));
    },

    async addProxyGroup(group) {
      await mutate({ kind: "addProxyGroup", group });
    },
    async updateProxyGroup(group) {
      await mutate({ kind: "updateProxyGroup", group });
    },
    async removeProxyGroup(id) {
      const { activeTarget } = get();
      if (activeTarget?.kind === "proxyGroup" && activeTarget.id === id) {
        await stopServiceIfRunning(translateCurrent("store.service.stoppedSubRemoved"));
      }
      await mutate({ kind: "removeProxyGroup", id });
    },
    async cloneProxyGroup(id, newId, name) {
      await mutate({ kind: "cloneProxyGroup", id, newId, name });
    },
    async reorderProxyGroups(from, to) {
      await mutate({ kind: "reorderProxyGroups", from, to });
    },
    async setProxyGroupMembers(id, members) {
      await mutate({ kind: "setProxyGroupMembers", id, members });
    },
    async selectGroupMember(groupId, memberKey) {
      const switchResult = await bridge.selectGroupMember(groupId, memberKey).then(
        (result) => ({ kind: "result" as const, result }),
        (error: unknown) => ({ kind: "error" as const, error }),
      );
      try {
        applyState(await bridge.readState());
        await get().refreshStatus();
      } catch (error) {
        if (switchResult.kind === "result" && switchResult.result.ok) throw error;
      }
      if (switchResult.kind === "error") throw switchResult.error;
      if (!switchResult.result.ok) throw new Error(translateCurrent("overview.failed"));
    },

    async addGroup(name, subId) {
      const id = uid();
      await mutate({ kind: "addGroup", id, name, subId: subId ?? null });
      return id;
    },
    async resolveGroup(choice, fallbackName, subId) {
      if ("id" in choice) return choice.id;
      const name = choice.newName.trim() || fallbackName.trim();
      if (!name) return BASE_GROUP_ID;
      const existing = groupNamed(get().groups, name);
      return existing ? existing.id : get().addGroup(name, subId);
    },
    renameGroup(id, name) {
      return mutate({ kind: "renameGroup", id, name });
    },
    reorderGroups(from, to) {
      return mutate({ kind: "reorderGroups", from, to });
    },
    async removeGroup(id) {
      if (id === "g-main") return;
      const { profiles, activeProfileId } = get();
      const activeProfile = profiles.find((p) => p.meta.id === activeProfileId);
      // The group holding the active profile is protected from deletion.
      if (activeProfile?.meta.groupId === id) {
        get().notify(translateCurrent("profiles.groups.lockedActive"));
        return;
      }
      await mutate({ kind: "removeGroup", id });
    },

    async upsertSub(sub, original) {
      // The daemon's auto-update loop re-reads state every tick, so a new or
      // edited subscription is picked up within a minute — no wakeup needed.
      await mutate({ kind: "upsertSub", subscription: sub, original });
    },
    async saveSubscription(sub, group, original) {
      const groupId = await get().resolveGroup(group, sub.remarks, sub.id);
      const withdrawn =
        !sub.allowProviderConfigs &&
        get().subscriptions.some((s) => s.id === sub.id && s.allowProviderConfigs);
      await mutate({ kind: "upsertSub", subscription: { ...sub, groupId }, original });
      if (withdrawn) await withdrawProviderConfigs(sub.id);
    },
    async removeSub(id, deleteGroup = false) {
      const { profiles } = get();
      const curId = get().activeId;
      const activeTarget =
        get().activeTarget ?? (curId ? { kind: "profile" as const, id: curId } : null);
      if (activeTarget?.kind === "profile") {
        const activeProfile = profiles.find((p) => p.meta.id === activeTarget.id);
        if (activeProfile?.meta.subId === id)
          await stopServiceIfRunning(translateCurrent("store.service.stoppedSubRemoved"));
      } else if (activeTarget?.kind === "proxyGroup") {
        const group = get().proxyGroups.find((g) => g.id === activeTarget.id);
        if (group?.origin.kind === "subscription" && group.origin.subId === id)
          await stopServiceIfRunning(translateCurrent("store.service.stoppedSubRemoved"));
      }
      await mutate({ kind: "removeSub", id, deleteGroup });
    },
    async resolveSubChange(subId, digests, accept, activate) {
      if (!digests.length) return;
      const pending = get().subscriptions.find((s) => s.id === subId)?.pendingChanges ?? [];
      // Allowed configs are fetched right away rather than at the next scheduled update.
      const fetchConfigs =
        accept &&
        pending.some((p) => digests.includes(p.digest) && p.action.kind === "allowProviderConfigs");
      await mutate({
        kind: "resolveSubChange",
        subId,
        digests,
        accept,
        activate: activate ?? null,
        at: new Date().toISOString(),
      });
      if (fetchConfigs) void get().updateSub(subId);
    },
    importRoutingLink(routing, groupId, activate) {
      return mutate({ kind: "importRoutingLink", routing, groupId, activate });
    },
    async updateSub(id) {
      // One fetch per subscription at a time; a second tap waits for the first.
      if (get().updatingSubs.has(id)) return;
      set((s) => ({ updatingSubs: new Set([...s.updatingSubs, id]) }));
      try {
        await fetchSub(id);
      } finally {
        set((s) => ({ updatingSubs: new Set([...s.updatingSubs].filter((x) => x !== id)) }));
      }
    },
    async updateAllSubs() {
      const enabled = get().subscriptions.filter((s) => s.enabled);
      if (!enabled.length) {
        get().notify(translateCurrent("store.sub.noneEnabled"));
        return;
      }
      for (const sub of enabled) await get().updateSub(sub.id);
    },

    async addRoutingRule(blockId, rule) {
      const before = blockOf(blockId)?.rules ?? [];
      const isNew = !before.some((r) => r.id === rule.id);
      const caught = get().catchAllRules[blockId] ?? [];
      const catchAll = before.findIndex((r) => caught.includes(r.id));
      await mutate({ kind: "upsertRoutingRule", blockId, rule });
      // Appended below a rule that matches everything, a new rule would never
      // match; it goes just above that rule instead.
      if (!isNew || catchAll < 0) return;
      const [itself] = await bridge.catchAllRules([rule]).catch(() => [false]);
      if (itself) return;
      const at = blockOf(blockId)?.rules.findIndex((r) => r.id === rule.id) ?? -1;
      if (at <= catchAll) return;
      await mutate({ kind: "reorderRoutingRules", blockId, from: at, to: catchAll });
      get().notify(
        translateCurrent("store.rule.addedAboveCatchAll", { name: before[catchAll].remarks }),
      );
    },
    updateRoutingRule(blockId, id, rulePatch) {
      const rule = blockOf(blockId)?.rules.find((r) => r.id === id);
      if (!rule) return Promise.resolve();
      return mutate({
        kind: "upsertRoutingRule",
        blockId,
        rule: {
          ...rule,
          ...rulePatch,
          target: rulePatch.target ?? rule.target,
        },
      });
    },
    removeRoutingRule(blockId, id) {
      return mutate({ kind: "removeRoutingRule", blockId, id });
    },
    reorderRoutingRules(blockId, from, to) {
      return mutate({ kind: "reorderRoutingRules", blockId, from, to });
    },
    importRoutingRules(blockId, rules, mode) {
      // Re-id imported rules so they never collide with existing ones.
      const incoming: RoutingRule[] = rules.map((rule) => ({
        ...rule,
        id: uid(),
        target: rule.target ?? { kind: "active" },
      }));
      return mutate({ kind: "importRoutingRules", blockId, rules: incoming, mode });
    },

    async addRuleBlock(name, rules = [], place) {
      const id = uid();
      const block = {
        id,
        name,
        rules: rules.map((rule) => ({
          ...rule,
          id: uid(),
          target: rule.target ?? { kind: "active" },
        })),
      };
      await mutate({ kind: "upsertRuleBlock", block });
      const route = place && get().routes.find((r) => r.id === place.routeId);
      if (route) {
        const refs = [...routeBlocks(route)];
        refs.splice(place.index ?? refs.length, 0, { blockId: id, enabled: true });
        await mutate({ kind: "upsertRoute", route: { ...route, blocks: refs } });
      }
      return id;
    },
    renameRuleBlock(id, name) {
      const block = blockOf(id);
      if (!block) return Promise.resolve();
      return mutate({ kind: "upsertRuleBlock", block: { ...block, name } });
    },
    removeRuleBlock(id) {
      return mutate({ kind: "removeRuleBlock", id });
    },
    async forkRuleBlock(blockId, routeId) {
      const block = blockOf(blockId);
      const route = get().routes.find((r) => r.id === routeId);
      if (!block || !route) return blockId;
      const id = uid();
      const copy = {
        id,
        name: translateCurrent("routes.block.copyName", { name: block.name }),
        rules: block.rules.map((rule) => ({ ...rule, id: uid() })),
      };
      await mutate({ kind: "upsertRuleBlock", block: copy });
      const blocks = routeBlocks(route).map((ref) =>
        ref.blockId === blockId ? { ...ref, blockId: id } : ref,
      );
      await mutate({ kind: "upsertRoute", route: { ...route, blocks } });
      return id;
    },
    saveRoute(route) {
      return mutate({ kind: "upsertRoute", route });
    },
    async addRoute(name, init = {}) {
      const id = uid();
      await mutate({ kind: "upsertRoute", route: { ...newRoute(id, name), ...init, id } });
      return id;
    },
    removeRoute(id) {
      return mutate({ kind: "removeRoute", id });
    },
    setProfileRoute(profileId, routeId) {
      return mutate({ kind: "setProfileRoute", profileId, routeId });
    },
    async importRoutePackage(pkg) {
      let id = uid();
      while (get().routes.some((route) => route.id === id)) {
        id = uid();
      }
      const routePackage = {
        name: pkg.name,
        finalTarget: pkg.finalTarget ?? { kind: "active" as const },
        blocks: pkg.blocks.map((b) => ({
          name: b.name,
          enabled: b.enabled !== false,
          rules: b.rules.map((r) => ({
            ...r,
            target: r.target ?? { kind: "active" as const },
          })),
        })),
      };
      await mutate({ kind: "importRoutePackage", id, package: routePackage });
      return id;
    },

    addAssetFile(asset) {
      return mutate({ kind: "upsertAssetFile", asset });
    },
    updateAssetFile(id, assetPatch) {
      const asset = get().assetFiles.find((a) => a.id === id);
      if (!asset) return Promise.resolve();
      return mutate({ kind: "upsertAssetFile", asset: { ...asset, ...assetPatch } });
    },
    removeAssetFile(id) {
      return mutate({ kind: "removeAssetFile", id });
    },
    async downloadAsset(id, mode = "auto") {
      const asset = get().assetFiles.find((item) => item.id === id);
      if (!asset) return;
      const result = await bridge.downloadAsset(asset.remarks, asset.url, mode);
      if (!result.ok) {
        get().notify(
          result.error
            ? translateCurrent("store.asset.downloadFailedReason", {
                mode,
                name: asset.remarks,
                reason: result.error,
              })
            : translateCurrent("store.asset.downloadFailed", { mode, name: asset.remarks }),
        );
        return;
      }
      await mutate({
        kind: "upsertAssetFile",
        asset: { ...asset, lastUpdated: Date.now() },
      });
      get().refreshReadiness();
      pushActivity(
        "file_download_done",
        translateCurrent("activity.assetDownloaded", { name: asset.remarks }),
      );
      get().notify(translateCurrent("store.asset.updated", { mode, name: asset.remarks }));
    },

    setSetting(k, v) {
      return writeSettings({ [k]: v });
    },

    setAppFilterMode(key, mode) {
      // Start from an edit still waiting to be written, so quick taps add up.
      const appFilter = { ...(settingsPatch?.appFilter ?? get().settings.appFilter ?? {}) };
      if (mode === null) delete appFilter[key];
      else appFilter[key] = mode;
      return writeSettings({ appFilter });
    },

    async importBackup(json, mode) {
      let parsedJson: unknown;
      try {
        parsedJson = JSON.parse(json);
      } catch {
        get().notify(translateCurrent("store.backup.invalidJson"));
        return;
      }
      const { BackupSchema } = await import("../lib/backup-schema");
      const parsed = BackupSchema.safeParse(parsedJson);
      if (!parsed.success) {
        get().notify(translateCurrent("store.backup.invalidStructure"));
        return;
      }
      // Narrow to the all-fields phase the importBackup intent carries.
      const { profiles, ...rest } = parsed.data;
      const parsedState = rest as Omit<AppState_Serialize, "profiles">;
      // The backend refuses it as well; checking first keeps a running service up.
      if ((parsedState.schemaVersion ?? 0) > SCHEMA_VERSION) {
        get().notify(translateCurrent("store.backup.newerVersion"));
        return;
      }
      // Older backups carry no routing rules or resource files. Reading those as
      // "none" would wipe the current ones on Replace, so they stay as they are.
      // A backup from before routes carries a flat rule list instead, which the
      // backend turns into a block of the default route.
      const raw = parsedJson as Record<string, unknown>;
      const hasRoutes = "routes" in raw;
      const keepRoutes = !hasRoutes && !("routingRules" in raw);
      const incoming: AppState_Serialize = {
        ...parsedState,
        // Possibly an older shape; the backend migrates them before typing them.
        profiles: (profiles ?? []) as Profile[],
        ruleBlocks: keepRoutes ? get().ruleBlocks : (parsedState.ruleBlocks ?? []),
        routes: keepRoutes ? get().routes : (parsedState.routes ?? []),
        routingRules: hasRoutes ? undefined : parsedState.routingRules,
        assetFiles: "assetFiles" in raw ? parsedState.assetFiles : get().assetFiles,
      };
      if (mode === "replace" && isServiceUp(get().service.state)) {
        await stopServiceIfRunning(translateCurrent("store.service.stoppedBeforeBackupRestore"));
      }
      let restored: BackupRestored;
      try {
        restored = await bridge.importBackup(incoming, mode);
      } catch (e: unknown) {
        get().notify(translateCurrent("store.write.failed", { error: errorMessage(e) }));
        throw new ReportedError(e);
      }
      applyState(restored.state);
      pushActivity("backup", translateCurrent("activity.backupRestored"));
      get().notify(
        restored.skippedProfiles > 0
          ? translateCurrent("store.backup.profilesSkipped", { count: restored.skippedProfiles })
          : translateCurrent(mode === "replace" ? "store.backup.restored" : "store.backup.merged"),
      );
    },
  };
});

// Every path that replaces the rule blocks (a mutation, hydrate, a subscription
// refresh) re-asks the backend which rules catch everything and whether they are redundant.
useAppStore.subscribe((state, prev) => {
  if (state.ruleBlocks === prev.ruleBlocks) return;
  const blocks = state.ruleBlocks;
  bridge
    .analyzeRuleBlocks(blocks)
    .then((reports) => {
      if (useAppStore.getState().ruleBlocks !== blocks) return;
      const catchAllRules: CatchAllRules = {};
      const redundantCatchAll: Record<string, boolean> = {};
      for (const r of reports) {
        catchAllRules[r.blockId] = r.catchAllRuleIds;
        redundantCatchAll[r.blockId] = r.redundant;
      }
      useAppStore.setState({ catchAllRules, redundantCatchAll });
    })
    .catch((e: unknown) => {
      logError("catch-all rules not loaded", {}, errorStack(e));
      if (useAppStore.getState().ruleBlocks !== blocks) return;
      useAppStore.setState({ catchAllRules: {}, redundantCatchAll: {} });
    });
});

export type StoreProfile = Profile & { subId: string | null };
