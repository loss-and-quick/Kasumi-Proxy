// ============================================================
// src/store/useAppStore.ts
// Zustand store — the single in-memory source the UI reads from.
// It hydrates from the bridge (app-state.json on device, mock in
// dev) and writes through on every mutation (debounced).
// ============================================================

import { create } from "zustand";
import type {
  AppState_Serialize,
  DiagnosticScopeInput,
  Profile,
  Route,
  Route_Serialize,
  TestKind,
} from "../generated/bindings";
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
  MutationIntent,
  ProxyGroup,
  ReadinessReport,
  ResourceUpdateMode,
  RouteAssignment,
  RouteTarget,
  RoutingImport,
  RoutingRule,
  ServiceStatus,
  StateSnapshot,
  SubAppliedEvent,
  Subscription,
} from "../lib/bridge";
import { isServiceUp } from "../lib/bridge";
import { bridge } from "../lib/bridge-provider";
import { BASE_GROUP_ID, type GroupChoice } from "../lib/groups";
import { showNativeToast } from "../lib/ksu-webui";
import { errorStack, logError, logWarn } from "../lib/logger";
import { type CatchAllRules, newRoute, type RoutePackage, routeBlocks } from "../lib/routes";
import { trimRustWhitespace, uid } from "../lib/utils";
import type { ActivityEvent } from "./activity";
import { ActivityService } from "./activity";
import { EMPTY_SETTINGS, mergeSettings } from "./defaults";
import {
  CommandFailure,
  errorCode,
  errorMessage,
  isErrorSaveFailed,
  isSuperseded,
  isUnconfirmedState,
  ReportedError,
  UnconfirmedState,
} from "./errors";

/** A queued, auto-dismissing notification shown by the <Toaster>. */
export interface ToastItem {
  id: string;
  msg: string;
}

/** A profile's last test result. Keyed by profile id. Fresh measurements are
 *  marked non-restored for that metric; persisted measurements are rehydrated as
 *  restored with a visible age. Freshness is tracked per metric so a speed test
 *  does not overwrite an old ping's age. */
export interface ProfileTest {
  ping: number | null; // ms; -1 unreachable, -2 probe failed, null no result
  speed: number | null; // bytes/sec; -2 probe failed, null no result
  pingMeasuredAt: number | null; // epoch ms when ping was measured
  speedMeasuredAt: number | null; // epoch ms when speed was measured
  pingRestored: boolean; // true when ping loaded from a previous session
  speedRestored: boolean; // true when speed loaded from a previous session
  /** Only on-demand checks have a corresponding test log or failure detail. */
  pingKind?: Exclude<TestKind, "speed"> | null;
  /** State revision the ping was measured at, when the run was scoped. An
   *  optional field: documents written before it restore as unscoped. */
  pingScopeRevision?: number | null;
  /** State revision the speed result was measured at, when scoped. */
  speedScopeRevision?: number | null;
}

const TEST_RESULTS_STORAGE_KEY = "kasumi-proxy.test-results.v2";
const TEST_RESULTS_STORAGE_VERSION = 2;
const TEST_RESULTS_STORAGE_KEY_V1 = "kasumi-proxy.test-results.v1";
// Ping tombstones live apart from the results: a cleared target may have no
// result entry at all, and it must survive a reload so a cached status frame
// cannot resurrect the latency a run dropped.
const PING_INVALIDATIONS_STORAGE_KEY = "kasumi-proxy.ping-invalidations.v1";
const PING_INVALIDATIONS_STORAGE_VERSION = 1;
const TEST_RESULTS_STORAGE_VERSION_V1 = 1;
const MAX_PERSISTED_TEST_RESULTS = 500;

interface StoredProfileTest {
  ping: number | null;
  speed: number | null;
  pingMeasuredAt: number | null;
  speedMeasuredAt: number | null;
  pingKind?: ProfileTest["pingKind"];
  pingScopeRevision?: number | null;
  speedScopeRevision?: number | null;
}

interface StoredTestResults {
  v: number;
  results: Record<string, StoredProfileTest>;
}

function isFiniteNumber(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value);
}

function isPingTestKind(value: unknown): value is NonNullable<ProfileTest["pingKind"]> {
  return value === "tcpPing" || value === "realPing";
}

function isMeasuredAt(value: unknown): value is number | null {
  return value === null || (isFiniteNumber(value) && value > 0);
}

function isStoredProfileTest(value: unknown): value is StoredProfileTest {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const r = value as Record<string, unknown>;
  const pingOk = r.ping === null || isFiniteNumber(r.ping);
  const speedOk = r.speed === null || isFiniteNumber(r.speed);
  const pingMeasuredAtOk = isMeasuredAt(r.pingMeasuredAt);
  const speedMeasuredAtOk = isMeasuredAt(r.speedMeasuredAt);
  const pingScopeOk = r.pingScopeRevision == null || isFiniteNumber(r.pingScopeRevision);
  const speedScopeOk = r.speedScopeRevision == null || isFiniteNumber(r.speedScopeRevision);
  const pingKindOk = r.pingKind == null || isPingTestKind(r.pingKind);
  if (!pingOk || !speedOk || !pingMeasuredAtOk || !speedMeasuredAtOk) return false;
  if (!pingScopeOk || !speedScopeOk || !pingKindOk) return false;
  // A value and its timestamp must agree: measured value => timestamp, no value => no timestamp.
  if ((r.ping === null) !== (r.pingMeasuredAt === null)) return false;
  if ((r.speed === null) !== (r.speedMeasuredAt === null)) return false;
  // The log kind describes the ping that produced it: no ping, no kind.
  if (r.ping === null && r.pingKind != null) return false;
  return true;
}

interface StoredProfileTestV1 {
  ping: number | null;
  speed: number | null;
  measuredAt: number;
}

function isStoredProfileTestV1(value: unknown): value is StoredProfileTestV1 {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const r = value as Record<string, unknown>;
  const pingOk = r.ping === null || isFiniteNumber(r.ping);
  const speedOk = r.speed === null || isFiniteNumber(r.speed);
  return pingOk && speedOk && isFiniteNumber(r.measuredAt) && r.measuredAt > 0;
}

function parseStoredTestResultsV1(raw: string): Record<string, StoredProfileTestV1> | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return null;
  const obj = parsed as Record<string, unknown>;
  if (obj.v !== TEST_RESULTS_STORAGE_VERSION_V1) return null;
  if (typeof obj.results !== "object" || obj.results === null || Array.isArray(obj.results)) {
    return null;
  }
  const results = obj.results as Record<string, unknown>;
  const out: Record<string, StoredProfileTestV1> = {};
  for (const [id, value] of Object.entries(results)) {
    if (!isStoredProfileTestV1(value)) return null;
    out[id] = { ping: value.ping, speed: value.speed, measuredAt: value.measuredAt };
  }
  return out;
}

function migrateStoredTestResultsV1(
  v1: Record<string, StoredProfileTestV1>,
): Record<string, ProfileTest> {
  const out: Record<string, ProfileTest> = {};
  for (const [id, value] of Object.entries(v1)) {
    out[id] = {
      ping: value.ping,
      speed: value.speed,
      pingMeasuredAt: value.ping !== null ? value.measuredAt : null,
      speedMeasuredAt: value.speed !== null ? value.measuredAt : null,
      pingRestored: value.ping !== null,
      speedRestored: value.speed !== null,
    };
  }
  return out;
}

function parseStoredTestResults(raw: string): Record<string, StoredProfileTest> | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return null;
  const obj = parsed as Record<string, unknown>;
  if (obj.v !== TEST_RESULTS_STORAGE_VERSION) return null;
  if (typeof obj.results !== "object" || obj.results === null || Array.isArray(obj.results)) {
    return null;
  }
  const results = obj.results as Record<string, unknown>;
  const out: Record<string, StoredProfileTest> = {};
  for (const [id, value] of Object.entries(results)) {
    if (!isStoredProfileTest(value)) return null;
    out[id] = {
      ping: value.ping,
      speed: value.speed,
      pingMeasuredAt: value.pingMeasuredAt,
      speedMeasuredAt: value.speedMeasuredAt,
      pingKind: value.pingKind ?? null,
      pingScopeRevision: value.pingScopeRevision ?? null,
      speedScopeRevision: value.speedScopeRevision ?? null,
    };
  }
  return out;
}

function availableLocalStorage(): Storage | null {
  try {
    return typeof localStorage !== "undefined" ? localStorage : null;
  } catch {
    return null;
  }
}

function hasAnyMeasurement(value: Pick<ProfileTest, "pingMeasuredAt" | "speedMeasuredAt">) {
  return value.pingMeasuredAt !== null || value.speedMeasuredAt !== null;
}

function latestMeasuredAt(value: Pick<ProfileTest, "pingMeasuredAt" | "speedMeasuredAt">) {
  return Math.max(value.pingMeasuredAt ?? 0, value.speedMeasuredAt ?? 0);
}

/** Drop measurements attributed to a state revision older than `revision`.
 *  A result that landed just before a same-id endpoint edit must not stay
 *  attached to the edited profile; unscoped measurements (no attribution) are
 *  left untouched. */
interface ScopedMetricRemoval {
  id: string;
  metric: "ping" | "speed";
  /** The stale local entry the removal is based on. */
  local: ProfileTest;
}

/** Drop measurements attributed to a state revision older than `revision`.
 *  A result that landed just before a same-id endpoint edit must not stay
 *  attached to the edited profile; unscoped measurements (no attribution) are
 *  left untouched. The returned removals let persistence delete only what this
 *  instance actually owned. */
function pruneScopedMeasurements(
  results: Record<string, ProfileTest>,
  revision: number,
): { results: Record<string, ProfileTest>; changed: boolean; removals: ScopedMetricRemoval[] } {
  let changed = false;
  const removals: ScopedMetricRemoval[] = [];
  const out: Record<string, ProfileTest> = { ...results };
  for (const [id, value] of Object.entries(out)) {
    let next = value;
    if (value.pingScopeRevision != null && value.pingScopeRevision < revision) {
      removals.push({ id, metric: "ping", local: value });
      next = {
        ...next,
        ping: null,
        pingMeasuredAt: null,
        pingRestored: false,
        pingKind: null,
        pingScopeRevision: null,
      };
    }
    if (value.speedScopeRevision != null && value.speedScopeRevision < revision) {
      removals.push({ id, metric: "speed", local: value });
      next = {
        ...next,
        speed: null,
        speedMeasuredAt: null,
        speedRestored: false,
        speedScopeRevision: null,
      };
    }
    if (next !== value) {
      out[id] = next;
      changed = true;
    }
  }
  return { results: out, changed, removals };
}

function storedToProfileTests(
  parsed: Record<string, StoredProfileTest>,
): Record<string, ProfileTest> {
  const out: Record<string, ProfileTest> = {};
  for (const [id, value] of Object.entries(parsed)) {
    out[id] = {
      ping: value.ping,
      speed: value.speed,
      pingMeasuredAt: value.pingMeasuredAt,
      speedMeasuredAt: value.speedMeasuredAt,
      pingRestored: value.pingMeasuredAt !== null,
      speedRestored: value.speedMeasuredAt !== null,
      ...(value.pingKind != null ? { pingKind: value.pingKind } : {}),
      ...(value.pingScopeRevision != null ? { pingScopeRevision: value.pingScopeRevision } : {}),
      ...(value.speedScopeRevision != null ? { speedScopeRevision: value.speedScopeRevision } : {}),
    };
  }
  return out;
}

export function readStoredTestResults(): Record<string, ProfileTest> {
  const storage = availableLocalStorage();
  if (!storage) return {};
  try {
    const raw = storage.getItem(TEST_RESULTS_STORAGE_KEY);
    if (raw !== null) {
      const parsed = parseStoredTestResults(raw);
      if (parsed === null) {
        logWarn("test results in storage are corrupt or unreadable, ignoring", {});
        return {};
      }
      return storedToProfileTests(parsed);
    }

    const rawV1 = storage.getItem(TEST_RESULTS_STORAGE_KEY_V1);
    if (rawV1 === null) return {};
    const parsedV1 = parseStoredTestResultsV1(rawV1);
    if (parsedV1 === null) {
      logWarn("test results in storage are corrupt or unreadable, ignoring", {});
      return {};
    }
    const migrated = migrateStoredTestResultsV1(parsedV1);
    const persisted = persistTestResults(migrated);
    if (persisted) {
      try {
        storage.removeItem(TEST_RESULTS_STORAGE_KEY_V1);
      } catch {
        // Best-effort cleanup; v2 is already persisted.
      }
    }
    return migrated;
  } catch (e: unknown) {
    logWarn("test results in storage are unreadable, ignoring", {}, errorStack(e));
    return {};
  }
}

export function persistTestResults(results: Record<string, ProfileTest>): boolean {
  const storage = availableLocalStorage();
  if (!storage) return false;
  try {
    const entries = Object.entries(results).filter(([, v]) => hasAnyMeasurement(v));
    entries.sort((a, b) => latestMeasuredAt(b[1]) - latestMeasuredAt(a[1]));
    const capped = entries.slice(0, MAX_PERSISTED_TEST_RESULTS);
    const out: Record<string, StoredProfileTest> = {};
    for (const [id, v] of capped) {
      out[id] = {
        ping: v.ping,
        speed: v.speed,
        pingMeasuredAt: v.pingMeasuredAt,
        speedMeasuredAt: v.speedMeasuredAt,
        ...(v.pingKind != null ? { pingKind: v.pingKind } : {}),
        ...(v.pingScopeRevision != null ? { pingScopeRevision: v.pingScopeRevision } : {}),
        ...(v.speedScopeRevision != null ? { speedScopeRevision: v.speedScopeRevision } : {}),
      };
    }
    const payload: StoredTestResults = { v: TEST_RESULTS_STORAGE_VERSION, results: out };
    storage.setItem(TEST_RESULTS_STORAGE_KEY, JSON.stringify(payload));
    return true;
  } catch (e: unknown) {
    logWarn("failed to persist test results", {}, errorStack(e));
    return false;
  }
}

/** Whether a stored metric is the one a local entry describes (value, timestamp
 *  and scope attribution all agree). A mismatch means another instance wrote a
 *  newer measurement that this one must not delete. */
function storedMetricMatches(
  stored: StoredProfileTest,
  local: ProfileTest,
  metric: "ping" | "speed",
): boolean {
  return metric === "ping"
    ? stored.ping === local.ping &&
        stored.pingMeasuredAt === (local.pingMeasuredAt ?? null) &&
        (stored.pingKind ?? null) === (local.pingKind ?? null) &&
        (stored.pingScopeRevision ?? null) === (local.pingScopeRevision ?? null)
    : stored.speed === local.speed &&
        stored.speedMeasuredAt === (local.speedMeasuredAt ?? null) &&
        (stored.speedScopeRevision ?? null) === (local.speedScopeRevision ?? null);
}

/**
 * Ownership-preserving persistence for pruned results: re-read the stored map
 * and apply only the removals this instance owns. A newer external measurement
 * (another app instance committed at a higher revision) or another profile's
 * entry is left exactly as stored. Unlike `persistTestResults`, this never
 * rewrites the whole map from local memory.
 */
function persistTestResultsPrune(args: {
  dropIds?: Map<string, ProfileTest>;
  metricRemovals?: ScopedMetricRemoval[];
}): boolean {
  const storage = availableLocalStorage();
  if (!storage) return false;
  try {
    const raw = storage.getItem(TEST_RESULTS_STORAGE_KEY);
    if (raw === null) return true;
    const parsed = parseStoredTestResults(raw);
    if (parsed === null) return false;
    let changed = false;
    for (const [id, local] of args.dropIds ?? []) {
      const stored = parsed[id];
      if (!stored) continue;
      if (
        storedMetricMatches(stored, local, "ping") &&
        storedMetricMatches(stored, local, "speed")
      ) {
        delete parsed[id];
        changed = true;
      }
    }
    for (const removal of args.metricRemovals ?? []) {
      const stored = parsed[removal.id];
      if (!stored || !storedMetricMatches(stored, removal.local, removal.metric)) continue;
      if (removal.metric === "ping") {
        stored.ping = null;
        stored.pingMeasuredAt = null;
        stored.pingKind = null;
        stored.pingScopeRevision = null;
      } else {
        stored.speed = null;
        stored.speedMeasuredAt = null;
        stored.speedScopeRevision = null;
      }
      changed = true;
    }
    if (changed) {
      storage.setItem(
        TEST_RESULTS_STORAGE_KEY,
        JSON.stringify({ v: TEST_RESULTS_STORAGE_VERSION, results: parsed }),
      );
    }
    return true;
  } catch (e: unknown) {
    logWarn("failed to prune test results", {}, errorStack(e));
    return false;
  }
}

/** Ping tombstones from the previous session. Absent or older documents read
 *  as empty, so a device without the key keeps its old behaviour. */
export function readStoredPingInvalidations(): Record<string, number> {
  const storage = availableLocalStorage();
  if (!storage) return {};
  try {
    const raw = storage.getItem(PING_INVALIDATIONS_STORAGE_KEY);
    if (raw === null) return {};
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== "object") return {};
    const doc = parsed as { v?: unknown; at?: unknown };
    if (doc.v !== PING_INVALIDATIONS_STORAGE_VERSION || !doc.at || typeof doc.at !== "object") {
      return {};
    }
    const out: Record<string, number> = {};
    for (const [id, value] of Object.entries(doc.at as Record<string, unknown>)) {
      if (typeof value === "number" && Number.isFinite(value)) out[id] = value;
    }
    return out;
  } catch (e: unknown) {
    logWarn("ping invalidations in storage are unreadable, ignoring", {}, errorStack(e));
    return {};
  }
}

export function persistPingInvalidations(at: Record<string, number>): boolean {
  const storage = availableLocalStorage();
  if (!storage) return false;
  try {
    if (Object.keys(at).length === 0) {
      storage.removeItem(PING_INVALIDATIONS_STORAGE_KEY);
      return true;
    }
    storage.setItem(
      PING_INVALIDATIONS_STORAGE_KEY,
      JSON.stringify({ v: PING_INVALIDATIONS_STORAGE_VERSION, at }),
    );
    return true;
  } catch (e: unknown) {
    logWarn("failed to persist ping invalidations", {}, errorStack(e));
    return false;
  }
}

// Most toasts the stack shows at once; older ones drop off as new ones arrive.
const TOAST_LIMIT = 3;
const TOAST_DURATION_MS = 2600;
// How long a failed write's canonical re-read may hold its caller. The read is
// one local RPC on the transport the write just used, so a healthy daemon
// answers in milliseconds; the bound exists because a live WebSocket can keep
// delivering other frames while this reply never arrives, and the caller's
// list-edit lock (transient-order) is held until its save promise settles.
// Expiring the wait does not cancel the read: a late snapshot still applies
// through the revision guard.
const RECOVERY_READ_TIMEOUT_MS = 10_000;
// How long the catch-all classification probe may delay the placement reorder
// once the insert has been acknowledged. The probe is a local backend call that
// runs alongside the insert, so this only covers a reply that trails it; the
// block lock is held meanwhile, hence a short bound with an explicit report.
const PROBE_TIMEOUT_MS = 1_000;

interface Store extends AppState {
  service: ServiceStatus;
  uploadRate: number;
  downloadRate: number;
  caps: Capabilities | null;
  hydrated: boolean;
  hydrateError: string | null;
  busy: boolean; // true while a service lifecycle op is in flight
  pinging: Set<string>; // profile ids currently being pinged
  updatingSubs: Set<string>; // subscription ids being fetched
  speedTesting: Set<string>; // profile ids currently being speed-tested
  testResults: Record<string, ProfileTest>; // last ping/speed per profile id
  /** Epoch ms at which a run cleared a profile's ping: a status frame whose
   *  verdict is not newer must not put the old latency back. */
  pingInvalidatedAt: Record<string, number>;
  // Which core each profile runs on, resolved by the backend (`resolveCores`) and
  // keyed by profile id. Refreshed whenever profiles/settings change; the UI reads
  // it instead of re-implementing the resolution matrix.
  coreResolutions: Record<string, CoreResolution>;
  // Which rules match every connection, per block: the backend's answer
  // (`catchAllRules`), refreshed whenever the rule blocks change.
  catchAllRules: CatchAllRules;
  // Whether the first catch-all rule in each block is redundant (repeating proxy fallback).
  redundantCatchAll: Record<string, boolean>;
  // Active route and assignment reason per profile id, resolved by the backend.
  routeAssignments: Record<string, RouteAssignment>;
  readinessReport: ReadinessReport | null;
  readinessChecking: boolean;
  readinessFailed: boolean;
  toasts: ToastItem[];
  recentActivity: ActivityEvent[];
  recentProfileIds: string[]; // most-recently-activated first, for the tray quick-switch
  recentGroupIds: string[]; // proxy groups most recently made the active target, for the tray
  /** Revision of the newest applied snapshot (#536 ordering counter): any
   *  committed state change advances it, so it is the invalidation key for
   *  domain answers computed against the persisted slice. */
  stateRevision: number;

  hydrate: () => Promise<void>;
  /** Re-read canonical state after a revision conflict (no replay). */
  refreshState: () => Promise<void>;
  refreshReadiness: () => void;
  notify: (msg: string) => void;
  dismissToast: (id: string) => void;

  // service
  setActive: (id: string) => Promise<void>;
  toggleService: () => Promise<void>;
  restart: () => Promise<void>;
  stopService: () => Promise<void>;
  refreshStatus: () => Promise<void>;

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
  /** The same diagnostics over an explicit set of profiles (proxy-group
   *  members, a bulk selection): ids are deduplicated. A `scope` makes every
   *  probe revalidate that named snapshot in the backend before it runs. */
  testProfiles: (
    ids: string[],
    kind: TestKind,
    scope?: DiagnosticScopeInput,
    onAdmitted?: () => void,
  ) => Promise<void>;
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

  // proxy groups (native core groups, distinct from the folders above)
  /** Make a profile or a proxy group the active target, restarting a running core onto it. */
  setActiveTarget: (target: ActiveTarget) => Promise<void>;
  upsertProxyGroup: (group: ProxyGroup) => Promise<void>;
  removeProxyGroup: (id: string) => Promise<void>;
  /** Copy a group into a fresh user-owned, editable one. */
  cloneProxyGroup: (id: string, name: string) => Promise<void>;
  reorderProxyGroups: (from: number, to: number) => Promise<void>;
  /**
   * Switch a Manual group's member live. Resolves true only once the running
   * core's verified effective member matches the new desire; a group the core
   * did not materialize (or a switch that did not land) resolves false and
   * leaves desired-vs-effective divergence to the status frame.
   */
  switchProxyGroupMember: (groupId: string, memberKey: string) => Promise<boolean>;
  setRouteFinalTarget: (routeId: string, target: RouteTarget) => Promise<void>;
  setRoutingRuleTarget: (blockId: string, ruleId: string, target: RouteTarget) => Promise<void>;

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
  /** Create a block and, with `place`, put it into that route at the gap
   *  between `beforeId` and `afterId` (resolved on confirmed state), else last. */
  addRuleBlock: (
    name: string,
    rules?: RoutingRule[],
    place?: { routeId: string; beforeId?: string | null; afterId?: string | null },
  ) => Promise<string>;
  renameRuleBlock: (id: string, name: string) => Promise<void>;
  removeRuleBlock: (id: string) => Promise<void>;
  /** Give `routeId` its own copy of a shared block; other routes keep the original. */
  forkRuleBlock: (blockId: string, routeId: string) => Promise<string>;
  saveRoute: (route: Route_Serialize) => Promise<void>;
  /** Apply `edit` to the canonical route, after failed-write state is confirmed.
   *  Rejects when confirmation is refused. */
  editRoute: (id: string, edit: (route: Route_Serialize) => Route_Serialize) => Promise<void>;
  addRoute: (name: string, init?: Partial<Route_Serialize>) => Promise<string>;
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
  // Freshness is tracked per metric so a speed test does not overwrite an old
  // ping's age (and vice versa).
  const withTest = (
    s: Pick<Store, "testResults">,
    id: string,
    patch: Partial<
      Pick<ProfileTest, "ping" | "speed" | "pingScopeRevision" | "speedScopeRevision">
    >,
    /** The check behind a ping patch; ignored for speed patches. */
    kind?: TestKind,
    /** When the ping was measured, if the caller knows better than the
     *  receipt time (a status verdict carries the backend's check time). */
    measuredAt?: number,
  ): Record<string, ProfileTest> => {
    const prev = s.testResults[id] ?? {
      ping: null,
      speed: null,
      pingMeasuredAt: null,
      speedMeasuredAt: null,
      pingRestored: false,
      speedRestored: false,
      pingKind: null,
      pingScopeRevision: null,
      speedScopeRevision: null,
    };
    const now = Date.now();
    const nextEntry: ProfileTest = { ...prev, ...patch };
    if ("ping" in patch) {
      nextEntry.pingMeasuredAt = patch.ping === null ? null : (measuredAt ?? now);
      nextEntry.pingRestored = false;
      nextEntry.pingKind = patch.ping != null && isPingTestKind(kind) ? kind : null;
      nextEntry.pingScopeRevision = patch.ping === null ? null : (patch.pingScopeRevision ?? null);
    }
    if ("speed" in patch) {
      nextEntry.speedMeasuredAt = patch.speed === null ? null : now;
      nextEntry.speedRestored = false;
      nextEntry.speedScopeRevision =
        patch.speed === null ? null : (patch.speedScopeRevision ?? null);
    }
    const next = { ...s.testResults, [id]: nextEntry };
    persistTestResults(next);
    return next;
  };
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
  // Adopt the canonical persisted-state slice the backend returned (the rest of
  // the store — service status, toasts, etc. — is UI-only and left untouched).
  // Ordering contract: every snapshot carries the StateStore revision it was
  // committed at, and only a generation at least as new as the newest applied
  // one may become the store slice. Completions arriving out of order on
  // either transport (a delayed hydrate, a daemon-push read, a failed-write
  // re-read, a subscription apply that fetched before a newer edit committed)
  // therefore cannot overwrite newer state, whatever order replies land in.
  let appliedRevision: number | null = null;
  // Canonical confirmation generations. A recovery gets a sequence number and
  // only the newest settled verdict decides whether state is confirmed, so an
  // older success cannot clear a newer failure. A later successful canonical
  // snapshot (a mutation reply, a daemon push) supersedes older recoveries,
  // even ones whose read never settles; those keep running under the revision
  // guard.
  let canonicalSeq = 0;
  let newestSettledSeq = 0;
  let newestFailedSeq = 0;
  let recoveryApplying = false;
  const canonicalConfirmed = (): boolean =>
    newestFailedSeq === 0 || newestSettledSeq > newestFailedSeq;
  // Woken when a recovery settles or a newer snapshot supersedes one, so a
  // dependent wait does not sleep through a confirmation that became available.
  const confirmationWaiters = new Set<() => void>();
  const announceConfirmation = (): void => {
    for (const wake of [...confirmationWaiters]) wake();
  };
  const settleCanonical = (seq: number, confirmed: boolean): void => {
    if (seq < newestSettledSeq) return;
    newestSettledSeq = seq;
    if (!confirmed) newestFailedSeq = seq;
    announceConfirmation();
  };
  /** The generation of a bridge request, fixed when it starts: its reply is
   *  ordered by the request, never by when it happens to arrive. */
  const requestGeneration = (): number => ++canonicalSeq;
  // Live-switch supersession: only the newest switch request may publish its
  // verification (status frame sync, success/mismatch toast). A sheet-local
  // guard would reset on close/reopen; the store epoch survives both.
  let switchEpoch = 0;
  const applyState = (snapshot: StateSnapshot, writeSeq?: number): boolean => {
    if (appliedRevision !== null && snapshot.revision < appliedRevision) return false;
    appliedRevision = snapshot.revision;
    const next = snapshot.state;
    refreshCoreResolutions(next.profiles);
    set((s) => {
      // Drop test results for profiles that no longer exist so memory and storage
      // can't grow without bound (cheap no-op when nothing went stale).
      const ids = new Set(next.profiles.map((p) => p.meta.id));
      const stale = Object.keys(s.testResults).some((id) => !ids.has(id));
      const baseResults = stale
        ? Object.fromEntries(Object.entries(s.testResults).filter(([id]) => ids.has(id)))
        : s.testResults;
      // Measurements attributed to an older state revision belong to a
      // configuration that no longer exists (a same-id endpoint edit).
      const {
        results: testResults,
        changed: scopedChanged,
        removals,
      } = pruneScopedMeasurements(baseResults, snapshot.revision);
      const removedIds = stale
        ? new Map(Object.entries(s.testResults).filter(([id]) => !ids.has(id)))
        : undefined;
      if (stale || scopedChanged) {
        persistTestResultsPrune({ dropIds: removedIds, metricRemovals: removals });
      }
      const staleInvalidations = Object.keys(s.pingInvalidatedAt).some((id) => !ids.has(id));
      const pingInvalidatedAt = staleInvalidations
        ? Object.fromEntries(Object.entries(s.pingInvalidatedAt).filter(([id]) => ids.has(id)))
        : s.pingInvalidatedAt;
      if (staleInvalidations) persistPingInvalidations(pingInvalidatedAt);
      return {
        profiles: next.profiles,
        groups: next.groups,
        subscriptions: next.subscriptions,
        ruleBlocks: next.ruleBlocks,
        routes: next.routes,
        assetFiles: next.assetFiles,
        settings: mergeSettings(next.settings),
        activeId: next.activeId,
        activeTarget: next.activeTarget ?? null,
        proxyGroups: next.proxyGroups ?? [],
        pingInvalidatedAt,
        version: next.version ?? __MODULE_VERSION__,
        stateRevision: snapshot.revision,
        testResults,
      };
    });
    get().refreshReadiness();
    // Order an applied write by when it was requested, not when its reply
    // arrived: a delayed older reply must not supersede a newer recovery. A
    // non-write apply (hydrate, daemon push) is ordered by arrival.
    if (!recoveryApplying) settleCanonical(writeSeq ?? ++canonicalSeq, true);
    return true;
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
    prevRouteId: string | undefined,
    prevActiveRoute: Route | undefined,
    assignmentsSettled: boolean,
  ): boolean => {
    const { routes, activeId, routeAssignments } = get();
    if (activeId === null) return false;
    // A dispatch-time assignment from a refresh that has not landed yet may already be
    // stale; like a missing id, it is no evidence the edit stays off the running path.
    if (!assignmentsSettled) return true;
    const nextRouteId = routeAssignments[activeId]?.routeId;
    // If route resolution failed or omitted the active profile, assume the edit reaches it.
    if (!prevRouteId || !prevActiveRoute || !nextRouteId) return true;
    if (prevRouteId !== nextRouteId) return true;
    const activeRoute = routes.find((r) => r.id === nextRouteId);
    if (!activeRoute) return true;
    const uses = (blockId: string) =>
      routeBlocks(activeRoute).some((r) => r.blockId === blockId) ||
      routeBlocks(prevActiveRoute).some((r) => r.blockId === blockId);
    switch (intent.kind) {
      case "upsertRoute":
        return intent.route.id === nextRouteId || intent.route.id === prevRouteId;
      case "removeRoute":
        return intent.id === nextRouteId || intent.id === prevRouteId;
      case "setProfileRoute":
        return intent.profileId === activeId;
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
  const captureRoutingContext = () => {
    const prevActiveId = get().activeId;
    const prevRouteId = prevActiveId ? get().routeAssignments[prevActiveId]?.routeId : undefined;
    const prevActiveRoute = prevRouteId
      ? get().routes.find((r) => r.id === prevRouteId)
      : undefined;
    return { prevRouteId, prevActiveRoute, assignmentsSettled: routeAssignmentsAreSettled() };
  };
  const notifyRoutingIfUntouched = async (
    intent: MutationIntent,
    prevRouteId: string | undefined,
    prevActiveRoute: Route | undefined,
    assignmentsSettled: boolean,
  ): Promise<void> => {
    if (!ROUTING_KINDS.has(intent.kind) || !isServiceUp(get().service.state)) return;
    await routeAssignmentsPromise;
    // The service can stop while assignments resolve; a notice about a path
    // that no longer runs would be false.
    if (!isServiceUp(get().service.state)) return;
    if (!routingEditTouchesRunningPath(intent, prevRouteId, prevActiveRoute, assignmentsSettled)) {
      get().notify(translateCurrent("store.routingEditNoRestart"));
    }
  };
  // The notice is a follow-up to the write, not part of it: route-assignment
  // resolution can stall on a live transport, and awaiting it would hold the
  // caller's admission (and any list-edit lock) indefinitely.
  const announceRoutingIfUntouched = (
    intent: MutationIntent,
    prevRouteId: string | undefined,
    prevActiveRoute: Route | undefined,
    assignmentsSettled: boolean,
  ): void => {
    void notifyRoutingIfUntouched(intent, prevRouteId, prevActiveRoute, assignmentsSettled).catch(
      (e: unknown) => logWarn("routing notice failed", {}, errorStack(e)),
    );
  };
  // A failed write may still have committed — only its reply may have been
  // lost — so the in-memory slice is not evidence of backend state. Re-read
  // the canonical state and render it; the intent itself is never
  // re-dispatched, since re-sending a relative reorder, a clone or a backup
  // import could apply it twice (docs/mutation-outcomes.md). A failed re-read
  // only logs: it must not mask the original write error. The re-read goes
  // through the same revision guard as every other apply, so when a newer
  // dispatch (or a daemon-driven refresh) has since landed, this older
  // snapshot is dropped instead of overwriting it.
  // `bounded` gives up after RECOVERY_READ_TIMEOUT_MS: a stalled reply must not
  // keep an editor, route graph or share entry locked. Expiry logs and returns,
  // but the read keeps running, so its snapshot still applies when it lands.
  // `canonical` is the same read without the bound, for callers (queued settings
  // writes, route edits) that must not act on unconfirmed state.
  const boundedWait = async <T>(
    work: Promise<T>,
    ms = RECOVERY_READ_TIMEOUT_MS,
  ): Promise<T | null> => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const bound = new Promise<null>((resolve) => {
      timer = setTimeout(() => resolve(null), ms);
    });
    try {
      return await Promise.race([work, bound]);
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }
  };
  // Reads still running after failed writes, with their sequence numbers. An
  // operation that depends on current state waits only for reads newer than
  // the newest settled verdict: a newer canonical refresh supersedes a stalled
  // older read, which keeps running under the revision guard.
  const pendingCanonicalReads = new Map<Promise<boolean>, number>();
  const startCanonicalRecovery = (): {
    canonical: Promise<boolean>;
    bounded: Promise<void>;
  } => {
    const seq = ++canonicalSeq;
    const canonical = (async () => {
      const snapshot = await bridge.readState();
      recoveryApplying = true;
      try {
        applyState(snapshot);
      } finally {
        recoveryApplying = false;
      }
      return true;
    })()
      .catch((e: unknown) => {
        logWarn("could not re-read canonical state after a failed write", {}, errorStack(e));
        return false;
      })
      .then((confirmed) => {
        settleCanonical(seq, confirmed);
        return confirmed;
      });
    pendingCanonicalReads.set(canonical, seq);
    void canonical.finally(() => pendingCanonicalReads.delete(canonical));
    const bounded = (async () => {
      const settled = await boundedWait(canonical.then(() => true));
      if (settled === null) {
        logWarn("canonical re-read after a failed write is still pending; releasing the caller", {
          timeoutMs: RECOVERY_READ_TIMEOUT_MS,
        });
      }
    })();
    return { canonical, bounded };
  };
  const rehydrateAfterFailedWrite = (): Promise<void> => startCanonicalRecovery().bounded;
  /** Whether a read newer than the newest settled verdict is still running. */
  const canonicalPending = (): boolean => {
    for (const seq of pendingCanonicalReads.values()) if (seq > newestSettledSeq) return true;
    return false;
  };
  /** Whether the store's state is confirmed: no unsuperseded read is still
   *  running and the newest verdict is a success. A failed read is retried once
   *  (bounded); when it still cannot be confirmed, callers must refuse rather
   *  than act on a snapshot the backend may have moved past. */
  const confirmCanonicalState = async (): Promise<boolean> => {
    for (;;) {
      const settledSeq = newestSettledSeq;
      const unsuperseded = [...pendingCanonicalReads]
        .filter(([, seq]) => seq > settledSeq)
        .map(([read]) => read);
      if (unsuperseded.length === 0) break;
      if (!(await waitForConfirmation(unsuperseded))) return false;
    }
    if (canonicalConfirmed()) return true;
    const retry = startCanonicalRecovery().canonical;
    let retrySettled = false;
    void retry.then(() => {
      retrySettled = true;
    });
    for (;;) {
      if (canonicalConfirmed()) return true;
      // Wake on the retry's own settlement or on a newer snapshot superseding it.
      if (!(await waitForConfirmation([retry]))) return false;
      if (canonicalConfirmed()) return true;
      if (retrySettled) return false;
    }
  };
  /** Wait for `reads`, returning early when a newer verdict supersedes them.
   *  False when the recovery bound expires first. */
  const waitForConfirmation = (reads: Promise<boolean>[]): Promise<boolean> =>
    new Promise((resolve) => {
      let done = false;
      let timer: ReturnType<typeof setTimeout> | undefined;
      const wake = () => finish(true);
      const finish = (changed: boolean) => {
        if (done) return;
        done = true;
        if (timer !== undefined) clearTimeout(timer);
        confirmationWaiters.delete(wake);
        resolve(changed);
      };
      confirmationWaiters.add(wake);
      timer = setTimeout(() => finish(false), RECOVERY_READ_TIMEOUT_MS);
      void Promise.all(reads).then(() => finish(true));
    });
  /** Run `fn` against confirmed state. `fn` reads state, builds its payload and
   *  dispatches synchronously, in the same tick as the last confirmation check:
   *  a recovery that started in a microtask while the wait resolved is caught
   *  by the re-check instead of being read around. A recovery starting after
   *  the dispatch belongs to a later write and cannot invalidate what was sent. */
  const withCanonicalState = async <T>(fn: () => T): Promise<T> => {
    if (!(await confirmCanonicalState()) || canonicalPending() || !canonicalConfirmed()) {
      get().notify(translateCurrent("store.write.unconfirmed"));
      throw new UnconfirmedState();
    }
    return fn();
  };
  // The persisted slice as the store currently holds it — the canonical state
  // a caller must see after a dispatch attempt, even when that dispatch's own
  // snapshot was dropped as stale behind a newer generation.
  const currentAppState = (): AppState => {
    const s = get();
    return {
      profiles: s.profiles,
      groups: s.groups,
      subscriptions: s.subscriptions,
      ruleBlocks: s.ruleBlocks,
      routes: s.routes,
      assetFiles: s.assetFiles,
      settings: s.settings,
      activeId: s.activeId,
      activeTarget: s.activeTarget,
      proxyGroups: s.proxyGroups,
      version: s.version,
    };
  };
  const mutateState = (
    intent: MutationIntent,
    opts: { notifyRouting?: boolean } = {},
  ): Promise<AppState> => {
    const { notifyRouting = true } = opts;
    const { prevRouteId, prevActiveRoute, assignmentsSettled } = captureRoutingContext();
    // The generation of this request, fixed at dispatch: its reply is ordered
    // by when the write started.
    const writeSeq = requestGeneration();
    return bridge
      .mutate(intent)
      .then((snapshot) => {
        applyState(snapshot, writeSeq);
        if (notifyRouting) {
          // The notice is a follow-up to the write, not part of it: it waits
          // for route-assignment resolution, which can stall indefinitely on a
          // live transport. Keeping it out of the returned promise means the
          // caller's admission (and any list-edit lock) ends with the
          // acknowledged snapshot; a late notice still evaluates the newest
          // assignments when they finally land.
          announceRoutingIfUntouched(intent, prevRouteId, prevActiveRoute, assignmentsSettled);
        }
        return currentAppState();
      })
      .catch(async (e: unknown) => {
        get().notify(translateCurrent("store.write.failed", { error: errorMessage(e) }));
        const { canonical, bounded } = startCanonicalRecovery();
        await bounded;
        // The canonical read keeps running past the bound; a caller that must
        // not act on unconfirmed state (queued settings, relative reorder)
        // awaits it through the error.
        throw new ReportedError(e, canonical);
      });
  };
  const mutate = (intent: MutationIntent, opts?: { notifyRouting?: boolean }): Promise<void> =>
    mutateState(intent, opts).then(() => undefined);
  // Settings edits are written in order, one batch per dispatch. A batch is
  // built from the settings the store holds right before it is sent, never from
  // the copy captured at click time: a lost reply's canonical re-read may have
  // changed a field since, and a captured block would revert it. Each batch
  // owns its completion promise, so a later batch's failure cannot reject an
  // earlier caller (or the other way around).
  type SettingsBatch = {
    build: (settings: AdvancedSettings) => Partial<AdvancedSettings>;
    resolve: () => void;
    reject: (error: unknown) => void;
  };
  const settingsQueue: SettingsBatch[] = [];
  let settingsFlushing = false;
  const flushSettings = async (): Promise<void> => {
    if (settingsFlushing) return;
    settingsFlushing = true;
    try {
      while (settingsQueue.length > 0) {
        const batch = settingsQueue.shift();
        if (!batch) return;
        try {
          // Build and dispatch inside the confirmed boundary: a recovery that
          // starts while the wait resolves must not be read around.
          await withCanonicalState(() => {
            const settings = get().settings;
            return mutate({
              kind: "setSettings",
              settings: { ...settings, ...batch.build(settings) },
            });
          });
          batch.resolve();
        } catch (e: unknown) {
          batch.reject(e);
          if (e instanceof UnconfirmedState) {
            // Sending a block built from stale settings could revert a
            // committed field, so the queued edits are dropped - but their
            // callers must hear that they were not saved.
            for (const rest of settingsQueue.splice(0)) {
              get().notify(translateCurrent("store.write.unconfirmed"));
              rest.reject(e);
            }
            return;
          }
        }
      }
    } finally {
      settingsFlushing = false;
    }
  };
  const writeSettings = (
    build: (settings: AdvancedSettings) => Partial<AdvancedSettings>,
  ): Promise<void> => {
    const done = new Promise<void>((resolve, reject) => {
      settingsQueue.push({ build, resolve, reject });
    });
    void flushSettings();
    return done;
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
    let next: StateSnapshot;
    const subSeq = requestGeneration();
    try {
      // The backend fetches, maps, dedups, applies, persists, and restarts the
      // active data-path when affected; we just reflect the result.
      next = await bridge.applySubscription(id);
    } catch (e: unknown) {
      // A superseded update fetched the old source, and a failed error-save
      // must not come back through setSubError by id either (the source may have
      // changed since). Both still surface the failure below.
      if (!isSuperseded(e) && !isErrorSaveFailed(e)) {
        await mutate({ kind: "setSubError", id, message: errorMessage(e) });
      }
      get().notify(translateCurrent("store.sub.updateFailed", { name: sub.remarks }));
      return;
    }

    applyState(next, subSeq);
    await get().refreshStatus();

    // Read the outcome from the slice the store actually holds: this apply's
    // snapshot may have been dropped behind a newer generation.
    const updated = get().subscriptions.find((x) => x.id === id);
    if (updated?.lastError) {
      get().notify(translateCurrent("store.sub.updateFailed", { name: sub.remarks }));
      return;
    }
    get().notify(
      translateCurrent("store.sub.updatedProfiles", {
        count: updated?.count ?? 0,
        name: sub.remarks,
      }),
    );
    pushActivity("cloud_sync", translateCurrent("activity.subUpdated", { name: sub.remarks }));
  };
  let lastTrafficSample: { uploadBytes: number; downloadBytes: number; at: number } | null = null;
  // hydrate() can run more than once (tests, dev StrictMode, a retry after a
  // failed read) — register the background watchers a single time.
  let daemonPushWatchStarted = false;
  let statusWatchStarted = false;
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
    // profile, so its round trip is that profile's current ping. A restored
    // value is promoted only when the frame carries a verdict timestamp newer
    // than the stored measurement; a cached verdict keeps the original age.
    const { activeId, latencyMs, latencyCheckedAtMs } = service;
    const activeTest = activeId ? get().testResults[activeId] : undefined;
    // Before hydration the stored results are not loaded yet: merging one ping
    // into an empty map would overwrite them on disk with that single entry.
    const freshPing =
      get().hydrated && activeId && latencyMs != null
        ? (() => {
            // A run cleared this ping: only a verdict newer than the clear may
            // put a latency back (a cached status frame must not).
            const invalidatedAt = get().pingInvalidatedAt[activeId];
            if (
              invalidatedAt != null &&
              !(latencyCheckedAtMs != null && latencyCheckedAtMs > invalidatedAt)
            ) {
              return {};
            }
            // The verdict time is the measurement time: a status frame is
            // often cached, so stamping the receipt time would make an old
            // check look fresh. Apply any verdict newer than what is stored,
            // even when the latency is unchanged, and promote a restored
            // value the same way.
            const measuredAt = activeTest?.pingMeasuredAt ?? 0;
            if (latencyCheckedAtMs != null) {
              return latencyCheckedAtMs > measuredAt
                ? {
                    testResults: withTest(
                      get(),
                      activeId,
                      { ping: latencyMs },
                      undefined,
                      latencyCheckedAtMs,
                    ),
                  }
                : {};
            }
            // An older daemon sends no verdict time: fall back to the value,
            // never promoting a restored one on a bare cached frame.
            if (activeTest?.pingRestored) return {};
            return activeTest?.ping !== latencyMs
              ? { testResults: withTest(get(), activeId, { ping: latencyMs }) }
              : {};
          })()
        : {};
    const wasPending = get().service.pendingRestart;
    // A status verdict newer than a run's watermark advances it monotonically:
    // never delete it, or a delayed older RPC could revive the old ping. Older
    // or equal verdicts stay rejected; genuinely newer ones apply.
    const previousWatermark = activeId != null ? get().pingInvalidatedAt[activeId] : undefined;
    const acceptedStatusAt =
      activeId != null &&
      latencyMs != null &&
      latencyCheckedAtMs != null &&
      previousWatermark != null &&
      latencyCheckedAtMs > previousWatermark
        ? latencyCheckedAtMs
        : null;
    let pingInvalidatedAt = get().pingInvalidatedAt;
    if (acceptedStatusAt != null && activeId != null) {
      pingInvalidatedAt = {
        ...pingInvalidatedAt,
        [activeId]: Math.max(previousWatermark ?? 0, acceptedStatusAt),
      };
      persistPingInvalidations(pingInvalidatedAt);
    }
    set({
      service: { ...service, pendingRestart },
      uploadRate,
      downloadRate,
      ...freshPing,
      ...(acceptedStatusAt != null ? { pingInvalidatedAt } : {}),
    });
    // The cue also lands as a toast on the flip, so it reaches whichever
    // screen the edit was made from, not only Settings and Overview.
    if (!wasPending && pendingRestart) get().notify(translateCurrent("overview.pendingRestart"));
  };
  // The daemon fetched & applied a subscription headlessly (it owns the restart
  // decision too) — re-read the persisted state so the UI reflects the new
  // profiles. Safe to overwrite in-memory data: every user mutation writes
  // through immediately, so at most an in-flight edit races this. The revision
  // guard in applyState drops a still-pending recovery re-read whose older
  // snapshot would replace this refreshed state.
  const onDaemonSubApplied = async (info: SubAppliedEvent) => {
    try {
      const seq = requestGeneration();
      applyState(await bridge.readState(), seq);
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
      const seq = requestGeneration();
      // Apply the full canonical state, as onDaemonSubApplied does: the write
      // whose reply was lost may have committed group/profile changes that
      // only this read carries, and the discarded recovery snapshot must not
      // be the only source for them. The revision guard in applyState drops
      // this snapshot if a newer mutation landed while the read was pending.
      applyState(await bridge.readState(), seq);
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
  const showStartingState = async (nextActiveId: string | null) => {
    lastTrafficSample = null;
    set((s) => ({
      busy: true,
      uploadRate: 0,
      downloadRate: 0,
      service: {
        ...s.service,
        state: "connecting",
        activeId: nextActiveId,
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

  return {
    profiles: [],
    groups: [],
    subscriptions: [],
    ruleBlocks: [],
    routes: [],
    assetFiles: [],
    settings: EMPTY_SETTINGS,
    activeId: null,
    activeTarget: null,
    proxyGroups: [],
    hydrated: false,
    hydrateError: null,
    busy: false,
    pinging: new Set<string>(),
    updatingSubs: new Set<string>(),
    speedTesting: new Set<string>(),
    testResults: {},
    pingInvalidatedAt: {},
    coreResolutions: {},
    catchAllRules: {},
    redundantCatchAll: {},
    routeAssignments: {},
    readinessReport: null,
    readinessChecking: false,
    readinessFailed: false,
    toasts: [],
    recentActivity: [],
    recentProfileIds: [],
    recentGroupIds: [],
    stateRevision: 0,
    caps: null,
    uploadRate: 0,
    downloadRate: 0,
    service: {
      state: "stopped",
      activeId: null,
      runningId: null,
      uploadBytes: 0,
      downloadBytes: 0,
      uptimeSec: 0,
      core: "",
      engine: null,
      pendingRestart: false,
      latencyMs: null,
      tetherOffloadBypass: false,
    },

    // Re-read the canonical state after a revision conflict, without replaying
    // the failed operation. The revision guard in applyState drops an older read,
    // and a failed read leaves the caller's original error intact.
    async refreshState() {
      try {
        const seq = requestGeneration();
        applyState(await bridge.readState(), seq);
      } catch {
        // The caller keeps and reports its original error.
      }
    },

    async hydrate() {
      set({ hydrateError: null });
      // Process truth does not depend on the saved document, and it is subscribed
      // before the read: a strict read failure must not hide a running core from the
      // load-error screen (Stop stays reachable). Nothing here loads default settings.
      if (!statusWatchStarted) {
        statusWatchStarted = true;
        bridge.onStatus((service) => syncService(service));
      }
      let snapshot: StateSnapshot;
      const hydrateSeq = requestGeneration();
      try {
        snapshot = await bridge.readState();
      } catch (e: unknown) {
        set({ hydrateError: e instanceof Error ? e.message : String(e) });
        await get().refreshStatus();
        return;
      }
      const state = snapshot.state;
      const needsMigration = !state.version;
      // Base group, legacy subscription intervals, default assets and a dangling
      // active_id are normalized by the backend read path; the frontend just renders
      // what it returns.
      const assetFiles0 = state.assetFiles;
      const settings = mergeSettings(state.settings);
      const profileIds = new Set(state.profiles.map((p) => p.meta.id));
      const storedTestResults = readStoredTestResults();
      const storedInvalidations = readStoredPingInvalidations();
      const restoredInvalidations = Object.fromEntries(
        Object.entries(storedInvalidations).filter(([id]) => profileIds.has(id)),
      );
      let restoredEntries = Object.entries(storedTestResults).filter(([id]) => profileIds.has(id));
      if (restoredEntries.length > MAX_PERSISTED_TEST_RESULTS) {
        restoredEntries = restoredEntries
          .sort((a, b) => latestMeasuredAt(b[1]) - latestMeasuredAt(a[1]))
          .slice(0, MAX_PERSISTED_TEST_RESULTS);
      }
      const restoredTestResults = Object.fromEntries(restoredEntries);
      const superseded = appliedRevision !== null && snapshot.revision < appliedRevision;
      const prunedRestored = pruneScopedMeasurements(restoredTestResults, snapshot.revision);
      // Prune storage only for the snapshot actually applied: a superseded
      // hydrate's stale profile set must not delete diagnostics belonging to
      // profiles only the newer generation carries.
      if (!superseded) {
        const keptIds = new Set(restoredEntries.map(([id]) => id));
        const dropIds = new Map(
          Object.entries(storedTestResults).filter(([id]) => !keptIds.has(id)),
        );
        if (dropIds.size || prunedRestored.removals.length) {
          persistTestResultsPrune({ dropIds, metricRemovals: prunedRestored.removals });
        }
      }
      if (
        !superseded &&
        Object.keys(restoredInvalidations).length !== Object.keys(storedInvalidations).length
      ) {
        persistPingInvalidations(restoredInvalidations);
      }
      if (superseded) {
        // A newer generation already landed (a mutation finishing ahead of
        // this delayed read): keep its slice, only mark hydration done and
        // restore stored diagnostics for the profiles it carries.
        const currentIds = new Set(get().profiles.map((p) => p.meta.id));
        // Filter the unfiltered stored map (not restoredTestResults, already
        // pruned to the superseded snapshot's profiles) so diagnostics for
        // profiles only the newer generation carries are restored too.
        let kept = Object.entries(storedTestResults).filter(([id]) => currentIds.has(id));
        if (kept.length > MAX_PERSISTED_TEST_RESULTS) {
          kept = kept
            .sort((a, b) => latestMeasuredAt(b[1]) - latestMeasuredAt(a[1]))
            .slice(0, MAX_PERSISTED_TEST_RESULTS);
        }
        set({
          hydrated: true,
          testResults: pruneScopedMeasurements(
            Object.fromEntries(kept),
            appliedRevision ?? get().stateRevision,
          ).results,
          pingInvalidatedAt: Object.fromEntries(
            Object.entries(storedInvalidations).filter(([id]) => currentIds.has(id)),
          ),
        });
      } else {
        appliedRevision = snapshot.revision;
        // A delayed hydrate is still ordered by when it was requested.
        settleCanonical(hydrateSeq, true);
        set({
          ...state,
          // Omitted on the wire after removal: clear the previous values
          // instead of letting the shallow merge keep them.
          proxyGroups: state.proxyGroups ?? [],
          activeTarget: state.activeTarget ?? null,
          assetFiles: assetFiles0,
          settings,
          version: __MODULE_VERSION__,
          hydrated: true,
          recentProfileIds: state.activeId ? [state.activeId] : [],
          recentGroupIds: state.activeTarget?.kind === "proxyGroup" ? [state.activeTarget.id] : [],
          stateRevision: snapshot.revision,
          testResults: prunedRestored.results,
          pingInvalidatedAt: restoredInvalidations,
        });
        refreshCoreResolutions(state.profiles);
        get().refreshReadiness();
      }
      // Status/caps first — fast and needed for UI responsiveness.
      await get().refreshStatus();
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
        !superseded &&
        appliedRevision === snapshot.revision &&
        (needsMigration ||
          assetFiles.length !== state.assetFiles.length ||
          assetFiles.some((a, i) => a.lastUpdated !== state.assetFiles[i]?.lastUpdated) ||
          settings.routingMode !== state.settings.routingMode)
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
      const targetId = get().activeId;
      const seq = ++readinessSeq;
      set({
        readinessReport: null,
        readinessChecking: true,
        readinessFailed: false,
      });
      bridge
        .checkReadiness(targetId ?? undefined)
        .then((report) => {
          if (
            seq === readinessSeq &&
            get().activeId === targetId &&
            (report.profileId == null || report.profileId === targetId)
          ) {
            set({
              readinessReport: report,
              readinessChecking: false,
              readinessFailed: false,
            });
          }
        })
        .catch((e: unknown) => {
          if (seq === readinessSeq && get().activeId === targetId) {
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

    // Stop without any saved state: the load-error screen offers it when the
    // document cannot be read, since `toggleService` needs an active profile.
    async stopService() {
      set({ busy: true });
      try {
        syncService(await bridge.stop());
      } catch (e: unknown) {
        get().notify(translateCurrent("store.service.error", { error: errorMessage(e) }));
      } finally {
        set({ busy: false });
      }
    },

    async setActive(id) {
      set((s) => ({
        recentProfileIds: [id, ...s.recentProfileIds.filter((x) => x !== id)].slice(0, 5),
      }));
      await mutate({ kind: "setActive", id });
      if (isServiceUp(get().service.state)) {
        try {
          await showStartingState(id);
          syncService(await bridge.start(id));
          const remarks = get().profiles.find((p) => p.meta.id === id)?.meta.remarks ?? id;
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
      }
    },
    async toggleService() {
      const { service, activeId } = get();
      try {
        if (isServiceUp(service.state)) {
          set({ busy: true });
          syncService(await bridge.stop());
          pushActivity("stop_circle", translateCurrent("activity.serviceStopped"), "var(--error)");
          get().notify(translateCurrent("store.service.stopped"));
        } else if (activeId) {
          await showStartingState(activeId);
          syncService(await bridge.start(activeId));
          const remarks =
            get().profiles.find((p) => p.meta.id === activeId)?.meta.remarks ?? activeId;
          pushActivity(
            "play_circle",
            translateCurrent("activity.serviceStarted", { remarks }),
            "var(--running)",
          );
          get().notify(translateCurrent("store.service.started"));
        } else if (get().activeTarget) {
          // A proxy group is the saved root: no profile id to name, the
          // backend starts the target the saved state selects.
          await showStartingState(null);
          syncService(await bridge.start(undefined));
          const at = get().activeTarget;
          const groupId = at?.kind === "proxyGroup" ? at.id : null;
          const remarks = groupId
            ? ((get().proxyGroups ?? []).find((g) => g.id === groupId)?.name ?? groupId)
            : "";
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
      const { activeId } = get();
      try {
        if (activeId) {
          await showStartingState(activeId);
          syncService(await bridge.start(activeId));
        } else {
          await showStartingState(get().service.activeId);
          syncService(await bridge.restart());
        }
        const remarks =
          get().profiles.find((p) => p.meta.id === (activeId ?? get().service.activeId))?.meta
            .remarks ?? "";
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
      if (get().activeId === id)
        await stopServiceIfRunning(translateCurrent("store.service.stoppedProfileRemoved"));
      await mutate({ kind: "removeProfiles", ids: [id] });
    },
    async removeProfiles(ids) {
      const activeId = get().activeId;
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
          testResults: withTest(s, id, speed ? { speed: value } : { ping: value }, kind),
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
        // A 0 ms TCP result is a real sub-millisecond probe; a missing or
        // invalid target arrives as the local-skip sentinel and has no result.
        // Neither is unreachability (-1), so cleanup cannot delete the profile.
        finish(kind === "tcpPing" && v === -3 ? null : v);
      } catch (e) {
        if (kind === "tcpPing") {
          set((s) => ({ pinging: new Set([...s.pinging].filter((x) => x !== id)) }));
          return;
        }
        finish(-2);
        get().notify(translateCurrent("store.ping.testFailed", { error: errorMessage(e) }));
      }
    },

    // The same diagnostic across an explicit set of profiles (proxy-group
    // members, a bulk selection). Batch concurrency + port allocation live
    // inside the bridge (so the on-demand test cores never collide on a SOCKS
    // port — see ws-bridge realPingAll); each result streams back via the
    // callback the moment it resolves, so we update that one profile and clear
    // its spinner progressively instead of waiting for the whole run.
    async testProfiles(ids, kind, scope, onAdmitted) {
      const speed = kind === "speed";
      if ((speed ? get().speedTesting : get().pinging).size) return;
      const unique = [...new Set(ids)];
      if (!unique.length) return;
      // What this run still owns as pending: ids released by a streamed result
      // leave it, so a newer single probe for the same id is never cleared by
      // this run's cleanup.
      const ownedPending = new Set(unique);
      get().notify(translateCurrent(speed ? "store.speed.started" : "store.ping.started"));
      // Pending starts immediately; the stored metrics are cleared only once
      // the batch is admitted (or the first result proves a legacy bridge ran
      // it), so a pre-admission conflict leaves them and their storage intact.
      set((s) =>
        speed
          ? { speedTesting: new Set([...s.speedTesting, ...unique]) }
          : { pinging: new Set([...s.pinging, ...unique]) },
      );
      let admitted = false;
      const admit = () => {
        if (admitted) return;
        admitted = true;
        set((s) => {
          const testResults = { ...s.testResults };
          const pingInvalidatedAt = { ...s.pingInvalidatedAt };
          const clearedAt = Date.now();
          for (const id of unique) {
            const prev = testResults[id];
            if (prev) {
              testResults[id] = speed
                ? {
                    ...prev,
                    speed: null,
                    speedMeasuredAt: null,
                    speedRestored: false,
                    speedScopeRevision: null,
                  }
                : {
                    ...prev,
                    ping: null,
                    pingMeasuredAt: null,
                    pingRestored: false,
                    pingKind: null,
                    pingScopeRevision: null,
                  };
            }
            // Even a never-tested target is invalidated: a cached status frame
            // must not create a ping for a run that skipped it.
            if (!speed) pingInvalidatedAt[id] = clearedAt;
          }
          return { testResults, pingInvalidatedAt };
        });
        // Cleared means cleared on disk too: a reload while the batch runs must
        // not bring the old latency back.
        persistTestResults(get().testResults);
        persistPingInvalidations(get().pingInvalidatedAt);
        // The UI closes only after the internal clear, never before admission.
        onAdmitted?.();
      };
      // Terminal truth per target: a streamed result or the batch's final
      // record. A submitted id in neither is skipped, not tested.
      const outcomes = new Map<string, number>();
      const apply = (id: string, value: number) => {
        if (!unique.includes(id)) return;
        // The result belongs to the snapshot the run was admitted for. A
        // same-id edit that landed meanwhile makes it unattributable: refuse
        // before touching results, outcomes or the watermark.
        if (scope && get().stateRevision !== scope.expectedRevision) {
          throw new CommandFailure(
            "revisionConflict",
            `state changed while testing (expected revision ${scope.expectedRevision}, found ${get().stateRevision})`,
          );
        }
        // A legacy bridge has no admission callback: its first result (or a
        // successful terminal) is the admission proof.
        admit();
        outcomes.set(id, value);
        ownedPending.delete(id);
        set((s) => ({
          testResults: withTest(
            s,
            id,
            speed
              ? { speed: value, speedScopeRevision: scope?.expectedRevision ?? null }
              : { ping: value, pingScopeRevision: scope?.expectedRevision ?? null },
            kind,
          ),
          ...(speed
            ? { speedTesting: new Set([...s.speedTesting].filter((x) => x !== id)) }
            : { pinging: new Set([...s.pinging].filter((x) => x !== id)) }),
        }));
        if (!speed && value != null) {
          // The fresh result becomes the freshness watermark: a status verdict
          // checked before it cannot overwrite it, even if it is newer than the
          // run's start.
          const measuredAt = get().testResults[id]?.pingMeasuredAt ?? 0;
          const watermark = Math.max(get().pingInvalidatedAt[id] ?? 0, measuredAt);
          if (watermark > (get().pingInvalidatedAt[id] ?? 0)) {
            const pingInvalidatedAt = { ...get().pingInvalidatedAt, [id]: watermark };
            set({ pingInvalidatedAt });
            persistPingInvalidations(pingInvalidatedAt);
          }
        }
      };
      let runError: unknown = null;
      try {
        const out =
          kind === "tcpPing"
            ? await bridge.pingAll(unique, apply, scope, admit)
            : kind === "realPing"
              ? await bridge.realPingAll(unique, apply, scope, admit)
              : await bridge.speedTestAll(unique, apply, scope, admit);
        // A successful batch that streamed nothing (all targets skipped) was
        // still admitted; clear before the terminal summary.
        admit();
        // Some transports only fill the final record; count those targets too.
        for (const [id, value] of Object.entries(out)) {
          if (!outcomes.has(id)) apply(id, value);
        }
      } catch (e) {
        // A typed run-level failure (a stale diagnostic scope) is not a target
        // result: keep the outcomes already streamed, then let the caller show
        // the real reason instead of a generic per-target failure.
        runError = e;
      } finally {
        // Clear only what this run still owns: a released id may already
        // belong to a newer probe.
        set((s) =>
          speed
            ? {
                speedTesting: new Set([...s.speedTesting].filter((x) => !ownedPending.has(x))),
              }
            : { pinging: new Set([...s.pinging].filter((x) => !ownedPending.has(x))) },
        );
        // The run is terminal: persist cleared/skipped metrics now so a reload
        // cannot restore a latency this run no longer stands behind. A rejected
        // pre-admission run never cleared anything, so it persists nothing.
        if (admitted) persistTestResults(get().testResults);
      }
      if (runError) {
        if (errorCode(runError) === "revisionConflict") {
          // The named snapshot was rejected: adopt the canonical state (no
          // replay of the failed run) so a retry validates against it. The
          // original error survives a failed read.
          try {
            const seq = requestGeneration();
            applyState(await bridge.readState(), seq);
          } catch {
            // keep runError
          }
        }
        throw runError;
      }
      const tested = outcomes.size;
      const failed = [...outcomes.values()].filter((value) => value < 0).length;
      const skipped = unique.length - tested;
      const counts = translateCurrent("store.test.counts", { tested, failed, skipped });
      get().notify(
        `${translateCurrent(speed ? "store.speed.complete" : "store.ping.complete")} · ${counts}${
          skipped ? ` · ${translateCurrent("store.test.skippedReason")}` : ""
        }`,
      );
      pushActivity(
        "speed",
        translateCurrent(speed ? "activity.speedTestComplete" : "activity.pingComplete", {
          count: tested,
        }),
      );
    },

    // A whole ordinary group (or all profiles).
    async testAll(kind, groupId) {
      const ids = get()
        .profiles.filter((p) => !groupId || groupId === "all" || p.meta.groupId === groupId)
        .map((p) => p.meta.id);
      await get().testProfiles(ids, kind);
    },

    async removeUnreachable(groupId?: string) {
      const { profiles, activeId, testResults } = get();
      const unreachable = unreachableIds(profiles, testResults, groupId);
      if (!unreachable.size) {
        get().notify(translateCurrent("store.ping.noUnreachable"));
        return;
      }
      if (activeId != null && unreachable.has(activeId))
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
        .filter((p) => ping(p.meta.id) != null && (ping(p.meta.id) as number) >= 0)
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
      const { profiles, activeId } = get();
      const before = profiles.length;
      // Dedup runs server-side and always keeps the active profile, so the running
      // data-path is never affected.
      await mutate({ kind: "deduplicateProfiles", activeId, groupId: groupId ?? null });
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

    async addGroup(name, subId) {
      const id = uid();
      await mutate({ kind: "addGroup", id, name, subId: subId ?? null });
      return id;
    },
    async resolveGroup(choice, fallbackName, subId) {
      if ("id" in choice) return choice.id;
      const typed = trimRustWhitespace(choice.newName);
      const fallback = trimRustWhitespace(fallbackName);
      // Emptiness is Rust's: `trimRustWhitespace` already ran, and `String.trim` here
      // would drop a name that is only U+FEFF — which the backend keeps.
      const name = typed || fallback;
      if (!name) return BASE_GROUP_ID;
      const id = uid();
      const next = await mutateState({ kind: "ensureGroup", id, name, subId: subId ?? null });
      const key = name.toLowerCase();
      return (
        next.groups.find((g) => g.id === id)?.id ??
        next.groups.find((g) => trimRustWhitespace(g.name).toLowerCase() === key)?.id ??
        BASE_GROUP_ID
      );
    },
    renameGroup(id, name) {
      return mutate({ kind: "renameGroup", id, name });
    },
    reorderGroups(from, to) {
      return mutate({ kind: "reorderGroups", from, to });
    },
    async removeGroup(id) {
      if (id === "g-main") return;
      const { profiles, activeId } = get();
      const activeProfile = profiles.find((p) => p.meta.id === activeId);
      // The group holding the active profile is protected from deletion.
      if (activeProfile?.meta.groupId === id) {
        get().notify(translateCurrent("profiles.groups.lockedActive"));
        return;
      }
      await mutate({ kind: "removeGroup", id });
    },

    async setActiveTarget(target) {
      if (target.kind === "proxyGroup") {
        set((s) => ({
          recentGroupIds: [target.id, ...s.recentGroupIds.filter((x) => x !== target.id)].slice(
            0,
            5,
          ),
        }));
      }
      await mutate({ kind: "setActiveTarget", target });
      if (isServiceUp(get().service.state)) {
        try {
          await showStartingState(target.kind === "profile" ? target.id : null);
          syncService(await bridge.start(target.kind === "profile" ? target.id : undefined));
          const name =
            target.kind === "proxyGroup"
              ? ((get().proxyGroups ?? []).find((g) => g.id === target.id)?.name ?? target.id)
              : (get().profiles.find((p) => p.meta.id === target.id)?.meta.remarks ?? target.id);
          pushActivity(
            "swap_horiz",
            translateCurrent("activity.profileSwitched", { remarks: name }),
            "var(--primary)",
          );
          get().notify(translateCurrent("store.service.switched"));
        } catch (e: unknown) {
          get().notify(translateCurrent("store.service.restartFailed", { error: errorMessage(e) }));
        } finally {
          set({ busy: false });
          await get().refreshStatus();
        }
      }
    },
    upsertProxyGroup(group) {
      return mutate({ kind: "upsertProxyGroup", group });
    },
    removeProxyGroup(id) {
      return mutate({ kind: "removeProxyGroup", id });
    },
    cloneProxyGroup(id, name) {
      return mutate({ kind: "cloneProxyGroup", id, newId: uid(), name });
    },
    reorderProxyGroups(from, to) {
      return mutate({ kind: "reorderProxyGroups", from, to });
    },
    async switchProxyGroupMember(groupId, memberKey) {
      const myEpoch = ++switchEpoch;
      const superseded = () => myEpoch !== switchEpoch;
      let writeFailed = false;
      try {
        await mutate({ kind: "setProxyGroupMemberSelection", groupId, memberKey });
      } catch {
        // The failed write already re-read canonical state and told the user;
        // the verification read below only settles what the core now proves.
        writeFailed = true;
      }
      if (superseded()) return false;
      // Verify against a fresh status read, never the cached frame: a stale
      // cache could report the previous member after a switch that landed,
      // and a failed read must say verification is unavailable rather than
      // read as a mismatch.
      let fresh: ServiceStatus;
      try {
        fresh = await bridge.status();
      } catch (e: unknown) {
        if (!writeFailed && !superseded()) {
          get().notify(
            translateCurrent("store.proxyGroupMember.unverified", { error: errorMessage(e) }),
          );
        }
        return false;
      }
      if (superseded()) return false;
      syncService(fresh);
      const status = fresh.proxyGroups?.find((g) => g.groupId === groupId);
      if (!status || writeFailed) return false;
      if (
        status.mode === "manual" &&
        status.effectiveKnown &&
        status.desiredMemberKey === memberKey &&
        status.effectiveMemberKey === memberKey
      ) {
        const group = (get().proxyGroups ?? []).find((g) => g.id === groupId);
        get().notify(
          translateCurrent("store.proxyGroupMember.switched", {
            name: group?.name ?? groupId,
          }),
        );
        return true;
      }
      get().notify(
        status.error
          ? translateCurrent("store.proxyGroupMember.failed", { error: status.error })
          : translateCurrent("store.proxyGroupMember.mismatch"),
      );
      return false;
    },
    setRouteFinalTarget(routeId, target) {
      return mutate({ kind: "setRouteFinalTarget", routeId, target });
    },
    setRoutingRuleTarget(blockId, ruleId, target) {
      return mutate({ kind: "setRoutingRuleTarget", blockId, ruleId, target });
    },

    async upsertSub(sub, original) {
      // The daemon's auto-update loop re-reads state every tick, so a new or
      // edited subscription is picked up within a minute — no wakeup needed.
      await mutate({ kind: "upsertSub", subscription: sub, original });
    },
    async saveSubscription(sub, group, original) {
      const beforeActiveId = get().activeId;
      const runningId = get().service.activeId ?? beforeActiveId;
      if ("id" in group) {
        await mutate({ kind: "upsertSub", subscription: { ...sub, groupId: group.id }, original });
      } else {
        const typedName = trimRustWhitespace(group.newName);
        const fallbackName = trimRustWhitespace(sub.remarks);
        const name = typedName || fallbackName;
        if (!name) {
          await mutate({
            kind: "upsertSub",
            subscription: { ...sub, groupId: BASE_GROUP_ID },
            original,
          });
        } else {
          await mutate({
            kind: "upsertSub",
            subscription: { ...sub, groupId: null },
            original,
            createGroup: { id: uid(), name },
          });
        }
      }
      const afterActiveId = get().activeId;
      const runningRemoved =
        runningId != null && !get().profiles.some((p) => p.meta.id === runningId);
      // Only what this save did to the running path asks for a service command: a
      // profile it removed, or a selection it moved to another profile.
      const activeMoved = afterActiveId !== beforeActiveId && afterActiveId !== runningId;
      if (!isServiceUp(get().service.state) || (!runningRemoved && !activeMoved)) return;
      if (afterActiveId && afterActiveId !== runningId) await get().setActive(afterActiveId);
      else await stopServiceIfRunning(translateCurrent("store.service.stoppedProviderConfigs"));
    },
    async removeSub(id, deleteGroup = false) {
      // Nothing is stopped before the removal is written: a write that fails must
      // leave the tunnel exactly as it was.
      const had = new Set(get().profiles.map((p) => p.meta.id));
      await mutate({ kind: "removeSub", id, deleteGroup });
      // Which profile the core dials now, read from the daemon rather than the saved
      // selection: a saved switch names a profile the core may not run yet.
      await get().refreshStatus();
      const after = get();
      if (!isServiceUp(after.service.state)) return;
      const running = after.service.runningId;
      const runningTarget = after.service.runningTarget;
      // A profile the daemon cannot name (a core that outlived the process that
      // started it, with no selection to recover it from) cannot be checked against
      // the list: the removal's own deletions are the only evidence there is, and
      // leaving a deleted profile dialing is worse than stopping a core we can't
      // attribute. A typed running root settles it directly instead: a running
      // proxy group is lost only when the group itself is gone, never merely
      // because its profiles changed under an unrelated removal. The
      // deletion-evidence fallback stays for a genuinely unknown root (an
      // older daemon frame, or a backend that knows no root while up).
      const lost =
        runningTarget?.kind === "proxyGroup"
          ? !(after.proxyGroups ?? []).some((g) => g.id === runningTarget.id)
          : runningTarget?.kind === "profile"
            ? !after.profiles.some((p) => p.meta.id === runningTarget.id)
            : running
              ? !after.profiles.some((p) => p.meta.id === running)
              : [...had].some((id) => !after.profiles.some((p) => p.meta.id === id));
      if (!lost) return;
      try {
        await stopServiceIfRunning(translateCurrent("store.service.stoppedSubRemoved"));
      } catch (e) {
        // The subscription is gone but its core still runs a profile that no longer
        // exists: a removal to act on, not one to report as done.
        get().notify(translateCurrent("store.service.error", { error: errorMessage(e) }));
        throw new ReportedError(e);
      }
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
      const { prevRouteId, prevActiveRoute, assignmentsSettled } = captureRoutingContext();
      const firstIntent: MutationIntent = { kind: "upsertRoutingRule", blockId, rule };
      // The insertion point is an index into the list on screen: resolve it
      // from confirmed state, or a moved catch-all could leave the new rule
      // below it and never matching. The read and dispatch share one tick.
      let isNew = false;
      let catchAllId: string | undefined;
      // The classification probe runs alongside the insert instead of before
      // it: it only guards placement, and a stalled reply must not hold the
      // block lock before any write.
      let probe: { promise: Promise<boolean | undefined> | null } = { promise: null };
      let probeResult: boolean | undefined;
      await withCanonicalState(() => {
        const before = blockOf(blockId)?.rules ?? [];
        isNew = !before.some((r) => r.id === rule.id);
        const caught = get().catchAllRules[blockId] ?? [];
        catchAllId = before.find((r) => caught.includes(r.id))?.id;
        if (isNew && catchAllId !== undefined) {
          // A failed classification is unknown, never "not a catch-all":
          // moving a catch-all above another one would change precedent.
          const started: Promise<boolean | undefined> = bridge.catchAllRules([rule]).then(
            ([itself]) => itself,
            () => undefined,
          );
          probe = { promise: started };
          void started.then((itself) => {
            probeResult = itself;
          });
        }
        return mutate(firstIntent, { notifyRouting: false });
      });
      // Appended below a rule that matches everything, a new rule would never
      // match; it goes just above that rule instead. Both positions are read
      // from the state the backend just returned, by stable rule id, so a
      // catch-all that moved meanwhile is still found.
      let finalIntent: MutationIntent = firstIntent;
      if (isNew && catchAllId !== undefined) {
        // Give a probe that trails the insert a short chance to answer; when it
        // does not, say the placement is unconfirmed instead of skipping it
        // silently.
        let itself = probeResult;
        const pendingProbe = probe.promise;
        if (itself === undefined && pendingProbe) {
          const answered = await boundedWait(pendingProbe, PROBE_TIMEOUT_MS);
          if (answered !== null) itself = answered;
        }
        if (itself === undefined) {
          get().notify(translateCurrent("store.write.placementUnconfirmed"));
        } else if (!itself) {
          try {
            finalIntent = await withCanonicalState(() => {
              const after = blockOf(blockId)?.rules ?? [];
              const catchAll = after.findIndex((r) => r.id === catchAllId);
              const at = after.findIndex((r) => r.id === rule.id);
              if (catchAll < 0 || at <= catchAll) return Promise.resolve(firstIntent);
              const intent: MutationIntent = {
                kind: "reorderRoutingRules",
                blockId,
                from: at,
                to: catchAll,
              };
              return mutate(intent, { notifyRouting: false }).then(() => {
                get().notify(
                  translateCurrent("store.rule.addedAboveCatchAll", {
                    name: after[catchAll].remarks,
                  }),
                );
                return intent;
              });
            });
          } catch (e: unknown) {
            if (!isUnconfirmedState(e)) throw e;
            // The rule itself is saved; only its placement could not be checked.
            // Never replay the insertion.
            get().notify(translateCurrent("store.write.placementUnconfirmed"));
          }
        }
      }
      announceRoutingIfUntouched(finalIntent, prevRouteId, prevActiveRoute, assignmentsSettled);
    },
    updateRoutingRule(blockId, id, rulePatch) {
      // A toggle carries the whole rule: read it from confirmed state so the
      // block's committed order and fields are not replaced by the copy on
      // screen (and a committed deletion is not undone).
      return withCanonicalState(() => {
        const rule = blockOf(blockId)?.rules.find((r) => r.id === id);
        if (!rule) return Promise.resolve();
        return mutate({ kind: "upsertRoutingRule", blockId, rule: { ...rule, ...rulePatch } });
      }).then(() => undefined);
    },
    removeRoutingRule(blockId, id) {
      return mutate({ kind: "removeRoutingRule", blockId, id });
    },
    reorderRoutingRules(blockId, from, to) {
      return mutate({ kind: "reorderRoutingRules", blockId, from, to });
    },
    importRoutingRules(blockId, rules, mode) {
      // Re-id imported rules so they never collide with existing ones.
      const incoming = rules.map((rule) => ({ ...rule, id: uid() }));
      return mutate({ kind: "importRoutingRules", blockId, rules: incoming, mode });
    },

    async addRuleBlock(name, rules = [], place) {
      const id = uid();
      const block = { id, name, rules: rules.map((rule) => ({ ...rule, id: uid() })) };
      const { prevRouteId, prevActiveRoute, assignmentsSettled } = captureRoutingContext();
      const blockIntent: MutationIntent = { kind: "upsertRuleBlock", block };
      await withCanonicalState(() => mutate(blockIntent, { notifyRouting: false }));
      let finalIntent: MutationIntent = blockIntent;
      if (place) {
        try {
          finalIntent = await withCanonicalState(() => {
            const route = get().routes.find((r) => r.id === place.routeId);
            if (!route) return Promise.resolve(blockIntent);
            const refs = [...routeBlocks(route)];
            const after = place.afterId ? refs.findIndex((r) => r.blockId === place.afterId) : -1;
            const before = place.beforeId
              ? refs.findIndex((r) => r.blockId === place.beforeId)
              : -1;
            const at = after >= 0 ? after : before >= 0 ? before + 1 : refs.length;
            refs.splice(at, 0, { blockId: id, enabled: true });
            return mutate(
              { kind: "upsertRoute", route: { ...route, blocks: refs } },
              { notifyRouting: false },
            ).then(() => blockIntent);
          });
        } catch (e: unknown) {
          if (!(e instanceof UnconfirmedState)) throw e;
          // The block exists; only its position could not be confirmed.
          get().notify(translateCurrent("store.write.placementUnconfirmed"));
        }
      }
      announceRoutingIfUntouched(finalIntent, prevRouteId, prevActiveRoute, assignmentsSettled);
      return id;
    },
    renameRuleBlock(id, name) {
      // The displayed block can carry an old rule order: read it confirmed.
      return withCanonicalState(() => {
        const block = blockOf(id);
        if (!block) return Promise.resolve();
        return mutate({ kind: "upsertRuleBlock", block: { ...block, name } });
      }).then(() => undefined);
    },
    removeRuleBlock(id) {
      return mutate({ kind: "removeRuleBlock", id });
    },
    async forkRuleBlock(blockId, routeId) {
      const id = uid();
      let created = false;
      await withCanonicalState(() => {
        const block = blockOf(blockId);
        if (!block) return;
        created = true;
        const copy = {
          id,
          name: translateCurrent("routes.block.copyName", { name: block.name }),
          rules: block.rules.map((rule) => ({ ...rule, id: uid() })),
        };
        return mutate({ kind: "upsertRuleBlock", block: copy });
      });
      if (!created) return blockId;
      try {
        await withCanonicalState(() => {
          const current = get().routes.find((r) => r.id === routeId);
          if (!current) return;
          const blocks = routeBlocks(current).map((ref) =>
            ref.blockId === blockId ? { ...ref, blockId: id } : ref,
          );
          return mutate({ kind: "upsertRoute", route: { ...current, blocks } });
        });
      } catch (e: unknown) {
        if (!(e instanceof UnconfirmedState)) throw e;
        // The copy exists; only its placement in the route is unconfirmed.
        get().notify(translateCurrent("store.write.placementUnconfirmed"));
      }
      return id;
    },
    saveRoute(route) {
      return mutate({ kind: "upsertRoute", route });
    },
    async editRoute(id, edit) {
      // A block switch or block removal that carried the route captured before
      // a lost reply could undo a committed reorder (or recreate a deleted
      // route), so the edit is applied to the canonical route instead.
      await withCanonicalState(() => {
        const route = get().routes.find((r) => r.id === id);
        if (!route) return;
        return mutate({ kind: "upsertRoute", route: edit(route) });
      });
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
      await mutate({ kind: "importRoutePackage", id, package: pkg });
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
      return writeSettings(() => ({ [k]: v }));
    },

    setAppFilterMode(key, mode) {
      // Queue the single key edit, not a captured map: it is applied to the
      // settings the store holds when the batch is sent, so a write that
      // committed meanwhile is not reverted.
      return writeSettings((settings) => {
        const appFilter = { ...settings.appFilter };
        if (mode === null) delete appFilter[key];
        else appFilter[key] = mode;
        return { appFilter };
      });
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
      // Proxy groups were checked loosely: an older backup's membership shape
      // is upgraded by the backend's migration, which owns the real typing.
      const parsedState = {
        ...rest,
        proxyGroups: rest.proxyGroups as AppState_Serialize["proxyGroups"],
      } as Omit<AppState_Serialize, "profiles">;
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
      const importSeq = requestGeneration();
      try {
        restored = await bridge.importBackup(incoming, mode);
      } catch (e: unknown) {
        get().notify(translateCurrent("store.write.failed", { error: errorMessage(e) }));
        await rehydrateAfterFailedWrite();
        throw new ReportedError(e);
      }
      applyState({ revision: restored.revision, state: restored.state }, importSeq);
      pushActivity("backup", translateCurrent("activity.backupRestored"));
      get().notify(
        restored.skippedProfiles > 0
          ? translateCurrent("store.backup.profilesSkipped", { count: restored.skippedProfiles })
          : translateCurrent(mode === "replace" ? "store.backup.restored" : "store.backup.merged"),
      );
    },
  };
});

let routeAssignmentsSeq = 0;
let routeAssignmentsSettledSeq = 0;
let routeAssignmentsPromise: Promise<void> = Promise.resolve();

/** Whether the assignments in the store come from the newest refresh. */
const routeAssignmentsAreSettled = (): boolean =>
  routeAssignmentsSeq === routeAssignmentsSettledSeq;

const refreshRouteAssignments = (): Promise<void> => {
  const seq = ++routeAssignmentsSeq;
  const p = bridge
    .resolveRoutes()
    .then((assignments) => {
      if (seq !== routeAssignmentsSeq) return routeAssignmentsPromise;
      const routeAssignments: Record<string, RouteAssignment> = Object.create(null);
      for (const [id, a] of Object.entries(assignments)) {
        if (a) routeAssignments[id] = a;
      }
      routeAssignmentsSettledSeq = seq;
      useAppStore.setState({ routeAssignments });
    })
    .catch((e: unknown) => {
      logError("route assignments not loaded", {}, errorStack(e));
      if (seq !== routeAssignmentsSeq) return routeAssignmentsPromise;
      routeAssignmentsSettledSeq = seq;
      useAppStore.setState({ routeAssignments: {} });
    });
  routeAssignmentsPromise = p;
  return p;
};

// Every path that replaces the rule blocks (a mutation, hydrate, a subscription
// refresh) re-asks the backend which rules catch everything and whether they are redundant.
useAppStore.subscribe((state, prev) => {
  if (
    state.routes !== prev.routes ||
    state.profiles !== prev.profiles ||
    state.groups !== prev.groups ||
    (state.hydrated && !prev.hydrated)
  ) {
    void refreshRouteAssignments();
  }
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
