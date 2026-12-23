// ============================================================
// src/lib/bridge.ts
// The bridge contract the UI talks to: domain types, the `Bridge`
// interface, and the response parsers shared by implementations.
// Concrete impls live in ws-bridge.ts (device, WebSocket RPC) /
// mock-bridge.ts (dev); bridge-provider.ts picks one. Swapping the
// impl never touches a screen.
// ============================================================
import type {
  ActiveTarget,
  AdvancedSettings_Serialize as AdvancedSettings,
  AssetDraftInput,
  AssetDraftIssue,
  AssetsUpdatedEvent,
  BlockCatchAllReport,
  Capabilities,
  ConnectionProbe,
  CoreResolution,
  DiagnosticScopeInput,
  DiagnosticScopeReply,
  FetchMode,
  HopConflict,
  IdentityInput_Serialize as IdentityInput,
  ImportMode,
  LogTarget,
  PortCollision,
  Profile,
  ProfileFieldIssue,
  Protocol,
  ProxyGroupRuntimeStatus,
  ReadinessReport,
  ResolvedIdentity,
  ResolvedImport_Serialize as ResolvedImport,
  ResolvedProxyGroupMembers_Serialize,
  Route,
  RouteAssignment,
  RoutePackage_Serialize as RoutePackage,
  RouteSharePayload,
  RoutingRule,
  RuleBlock_Serialize as RuleBlock,
  RunState,
  StateReadError,
  SubAppliedEvent,
  SubOwnershipInfo,
  TestKind,
  ServiceStatus as WireServiceStatus,
} from "../generated/bindings";

// Domain and wire-contract types come from the Rust-generated bindings (single
// source of truth shared with the daemon). The `_Serialize` variants are the
// concrete all-fields-present shapes the UI holds in memory.
export type {
  ActiveTarget,
  AdvancedSettings_Serialize as AdvancedSettings,
  AssetFile,
  AssetsUpdatedEvent,
  AuditEntry,
  AuditOutcome,
  Capabilities,
  ChangeAction_Serialize as ChangeAction,
  ConnectionProbe,
  CoreResolution,
  DiagnosticScopeInput,
  DiagnosticScopeReply,
  Group,
  HwidSource,
  IdentityInput_Serialize as IdentityInput,
  LogTarget,
  MutationIntent_Serialize as MutationIntent,
  PendingChange_Serialize as PendingChange,
  PortCollision,
  Profile,
  ProfileFieldIssue,
  ProfileValidationIssue,
  Protocol,
  ProxyGroup_Serialize as ProxyGroup,
  ProxyGroupMember_Serialize as ProxyGroupMember,
  ProxyGroupRuntimeStatus,
  ReadinessIssue,
  ReadinessReport,
  RequestClient,
  RequestIdentityDefaults_Serialize as RequestIdentityDefaults,
  ResolvedIdentity,
  ResolvedImport_Serialize as ResolvedImport,
  Route,
  Route_Serialize,
  RouteAssignment,
  RoutePackage_Serialize as RoutePackage,
  RouteReason,
  RouteSharePayload,
  RouteTarget,
  RoutingImport_Serialize as RoutingImport,
  RoutingRule,
  RuleBlock_Serialize as RuleBlock,
  SubAppliedEvent,
  SubOwnershipInfo,
  SubRequestOverrides_Serialize as SubRequestOverrides,
  Subscription_Serialize as Subscription,
  TestKind,
  TlsCertInfo,
  TunnelSetting,
} from "../generated/bindings";

import type {
  AppState_Serialize,
  MutationIntent_Serialize,
  SubscriptionUrlSecurity,
  TlsCertInfo,
} from "../generated/bindings";
import { PROTOCOL_OPTS } from "../generated/defaults";

// The persisted app state as the UI holds it. `schemaVersion` is an on-disk
// migration detail owned by the Rust read path, so the frontend neither tracks
// nor writes it (the backend stamps it).
export type AppState = Omit<AppState_Serialize, "schemaVersion">;

/** One canonical persisted-state generation as committed by the backend: the
 *  state plus the StateStore revision it was committed at. The revision is
 *  monotonic per store (it survives restarts and backup restores), so the
 *  store can drop a snapshot that completes after a newer generation instead
 *  of letting an older one overwrite it on either transport. */
export interface StateSnapshot {
  revision: number;
  state: AppState;
}

/** A backup restore as a Bridge reports it: the pure restore result beside
 *  the StateStore revision it was committed at, added once by the backend
 *  (or the mock) at its boundary — the pure core/wasm result carries none. */
export interface BackupRestored {
  state: AppState;
  skippedProfiles: number;
  revision: number;
}

/** The five truthful run states the UI renders (see Rust `RunState`):
 *  stopped · connecting · connected · noInternet · failed. */
export type ServiceState = RunState;

/** Whether the data-path is up (a live core / SOCKS exists): any state except the
 *  two terminal ones. Use for "stop if running" / "fetch through the core" guards —
 *  distinct from `=== "connected"`, which is "actually reaching the internet". */
export const isServiceUp = (s: ServiceState): boolean => s !== "stopped" && s !== "failed";

export interface AppEntry {
  pkg: string;
  uid: number;
  system: boolean;
  label?: string;
  iconUrl?: string;
  /** Desktop: the program the launcher runs (the filter matches it by process). */
  exe?: string;
}

/** ServiceStatus as screens consume it — keeps `error`, the reason carried by
 *  `failed` (couldn't start) and `noInternet` (up but no connectivity).
 *  `pendingRestart`, `latencyMs` and `tetherOffloadBypass` are always concrete here
 *  (the parser defaults them), even though older senders may omit them on the wire. */
export interface ServiceStatus extends Omit<WireServiceStatus, "state"> {
  state: ServiceState;
  pendingRestart: boolean;
  latencyMs: number | null;
  tetherOffloadBypass: boolean;
}

export type ResourceUpdateMode = FetchMode;

export type { SubscriptionUrlSecurity } from "../generated/bindings";

export type ProbeTlsCertRequest = {
  host: string;
  port: number;
  sni?: string | null;
  alpn?: string[];
  insecure?: boolean;
  disableSni?: boolean;
};

export type BatchProgress = (profileId: string, value: number) => void;

export interface Bridge {
  // service control. Without a profile id the backend starts the saved active
  // target — a profile, or a proxy group when one is selected.
  start(profileId?: string): Promise<ServiceStatus>;
  stop(): Promise<ServiceStatus>;
  restart(): Promise<ServiceStatus>;
  status(): Promise<ServiceStatus>;
  onStatus(cb: (s: ServiceStatus) => void): () => void; // live stream → unsubscribe
  capabilities(): Promise<Capabilities>;

  // diagnostics. The daemon owns ports AND concurrency: each call just names a
  // profile, the daemon leases its own port and bounds how many probe cores run at
  // once (the pingConcurrency/speedConcurrency setting). A batch is simply many
  // per-profile calls fired together; `*All` is a thin helper that does that and
  // streams each result via `onResult` as it resolves.
  ping(profileId: string): Promise<number>;
  pingAll(
    ids: string[],
    onResult?: BatchProgress,
    scope?: DiagnosticScopeInput,
    onAdmitted?: () => void,
  ): Promise<Record<string, number>>;
  /** Validate a proxy group's members against the persisted state at the
   *  revision the caller resolved them at. A stale revision rejects with a
   *  typed `revisionConflict` before any probe; the reply's ids are the only
   *  targets the following per-profile tests may use. */
  diagnosticScope(groupId: string, expectedRevision: number): Promise<DiagnosticScopeReply>;
  realPing(profileId: string): Promise<number>;
  realPingAll(
    ids: string[],
    onResult?: BatchProgress,
    scope?: DiagnosticScopeInput,
    onAdmitted?: () => void,
  ): Promise<Record<string, number>>;
  // One connectivity check through the running core (not a test core): the live
  // path's round trip and the profile whose core answered — not necessarily the
  // active one while a saved switch is still restarting.
  probeConnection(): Promise<ConnectionProbe>;
  speedTest(profileId: string): Promise<number>; // bytes/sec, -1 = unreachable
  speedTestAll(
    ids: string[],
    onResult?: BatchProgress,
    scope?: DiagnosticScopeInput,
    onAdmitted?: () => void,
  ): Promise<Record<string, number>>;
  log(input?: { target?: LogTarget; lines?: number }): Promise<string>;
  // The retained core log of a profile's last failed real-ping / speed-test, so the
  // UI can open the reason behind an `err`. Empty when the test passed or never ran.
  testLog(profileId: string, kind: TestKind): Promise<string>;
  clearLogs(): Promise<{ ok: boolean; error?: string }>;

  // persistence (source of truth lives in module files, not localStorage)
  readState(): Promise<StateSnapshot>;
  // The single write path: dispatch one domain intent; the backend applies it,
  // enforces invariants, persists, and returns the new canonical state the UI
  // renders. No full-state shipping, no local invariant logic. Bulk replaces
  // (one-time client migration on hydrate, file backup restore) use the
  // `replaceState` / `importBackup` intents — there is no separate writeState.
  mutate(intent: MutationIntent_Serialize): Promise<StateSnapshot>;
  /**
   * A conditional write: apply `intent` only if the persisted state is still at
   * `expectedRevision`. A concurrent commit makes the backend reject with a
   * typed `revisionConflict` instead of re-deriving the intent on newer state;
   * the caller re-reads canonical state and never replays automatically.
   */
  mutateAtRevision(
    expectedRevision: number,
    intent: MutationIntent_Serialize,
  ): Promise<StateSnapshot>;

  // subscriptions
  fetchSubscription(
    url: string,
    opts?: { userAgent?: string; allowInsecure?: boolean; mode?: ResourceUpdateMode },
  ): Promise<Profile[]>;

  // Fetch one subscription and apply it server-side (fetch + map + dedup + apply,
  // restarting the active data-path when affected), returning the new persisted
  // state. Soft failures are recorded as the subscription's `lastError` in the
  // returned state; the UI reloads from it instead of running the apply locally.
  applySubscription(subId: string): Promise<StateSnapshot>;

  // The daemon fetches & applies auto-update subscriptions itself; this stream
  // tells the UI to reload the persisted state. Returns an unsubscribe.
  onSubApplied(cb: (info: SubAppliedEvent) => void): () => void;

  // Open a provider link (support, website, renewal) in the system browser. The
  // backend checks it first; the Android WebUI cannot open one by itself.
  openUrl(url: string): Promise<void>;

  // The request identity a subscription fetch sends (headers in order, HWID and where
  // it comes from). `input` previews unsaved edits; no `subId` = the Settings defaults.
  resolveRequestIdentity(req: { subId?: string; input?: IdentityInput }): Promise<ResolvedIdentity>;

  // Same, for the headless geo-asset refresh: it stamps each asset's `lastUpdated`
  // (and may restart the core), so the UI reloads. Returns an unsubscribe.
  onAssetsUpdated(cb: (info: AssetsUpdatedEvent) => void): () => void;

  // asset files
  downloadAsset(
    filename: string,
    url: string,
    mode?: ResourceUpdateMode,
  ): Promise<{ ok: boolean; error?: string }>;
  listAssets(): Promise<string[]>;
  listApps(): Promise<AppEntry[]>;
  reloadAppFilter(): Promise<{ ok: boolean; error?: string }>;

  // Which core each profile runs on (and its capability force), resolved by the
  // backend's `core::resolve_core` — the UI renders the answer instead of
  // re-implementing the resolution matrix. Batch: one call per profile list.
  resolveCores(profiles: Profile[]): Promise<CoreResolution[]>;

  // Ids of the stored profiles `profile` (possibly an unsaved draft) can dial
  // through, checked by the backend's `chain::chain_candidates` — the same rule
  // the config builders enforce, so the UI never re-implements chain validity.
  chainCandidates(profile: Profile): Promise<string[]>;

  // Startup readiness: checks active/target profile, port collision, core resolution,
  // config generation and missing geo assets in unified Rust backend.
  checkReadiness(profileId?: string): Promise<ReadinessReport>;

  // Of those candidates, the hops whose core requirement conflicts with the
  // profile's chain (`core::chain_conflicts`), each with the conflict.
  chainConflicts(profile: Profile): Promise<HopConflict[]>;

  // The local-port clash these (possibly unsaved) settings would have on this
  // platform, by the backend check a settings write is refused by; `null` when
  // the ports are fine.
  checkLocalPorts(settings: AdvancedSettings): Promise<PortCollision | null>;

  // Which of `rules` match every connection once built, by the backend's rule
  // builder; one flag per rule, in order.
  catchAllRules(rules: RoutingRule[]): Promise<boolean[]>;

  // Active route and assignment reason per profile id, resolved by the backend.
  resolveRoutes(): Promise<Record<string, RouteAssignment>>;

  // Subscription ownership details (empty owned group and provider config count).
  subOwnership(subId: string): Promise<SubOwnershipInfo>;

  // A proxy group's membership as Rust resolves it against `state` (explicit
  // members re-resolved by identity, dynamic sources filtered and capped):
  // the UI renders the answer instead of re-implementing resolution.
  resolveProxyGroupMembers(
    state: AppState,
    groupId: string,
  ): Promise<ResolvedProxyGroupMembers_Serialize>;

  // Every unresolved/invalid proxy-group reference in the state, as the
  // domain words it (missing groups, missing sources, cross-engine members).
  validateProxyGroups(state: AppState): Promise<string[]>;

  // Profile validation and protocol switching
  validateProfile(profile: Profile): Promise<ProfileFieldIssue[]>;
  switchProfileProtocol(profile: Profile, protocol: Protocol): Promise<Profile>;

  // Route sharing and package parsing
  buildRouteShare(
    route: Route,
    blocks: RuleBlock[],
    profileIds: string[],
  ): Promise<RouteSharePayload>;
  parseRoutePackage(text: string): Promise<RoutePackage | null>;

  // Asset draft validation
  validateAssetDraft(draft: AssetDraftInput, takenNames: string[]): Promise<AssetDraftIssue[]>;

  // Routing rule parsing and block analysis
  analyzeRuleBlocks(blocks: RuleBlock[]): Promise<BlockCatchAllReport[]>;
  parseRoutingRules(text: string): Promise<RoutingRule[]>;

  // Probe TLS certificate fingerprint and leaf certificate info
  probeTlsCert(req: ProbeTlsCertRequest): Promise<TlsCertInfo>;

  // Subscription filter regex and URL security policy
  validateFilterRegex(pattern: string): Promise<boolean>;
  checkSubscriptionUrlSecurity(url: string): Promise<SubscriptionUrlSecurity>;

  // import / export / backup
  // What pasted or scanned text holds, sorted by the backend's grammar: subscription
  // URLs (an encrypted `happ://crypt` link stays encrypted), routing profiles from
  // `happ://routing`, links Kasumi can't use, and the rest for `parseShareLinks`.
  resolveImportInput(text: string): Promise<ResolvedImport>;
  // The URL behind an encrypted subscription link, only when the user asks to see it.
  revealSubscriptionUrl(url: string): Promise<string>;
  parseShareLinks(text: string): Promise<Profile[]>; // vless:// vmess:// trojan://
  buildShareLink(p: Profile): Promise<string>;
  exportBackup(): Promise<Blob>;
  // Restore a backup through the backend's migrations. Profiles that still don't
  // fit are left out and counted in `skippedProfiles`.
  importBackup(backup: AppState_Serialize, mode: ImportMode): Promise<BackupRestored>;
  /** Conditional sibling of `importBackup`: only against `expectedRevision`.
   *  A stale import rejects with `revisionConflict` and changes nothing; a
   *  conditional replace stops the service only after its commit lands. */
  importBackupAtRevision(
    expectedRevision: number,
    backup: AppState_Serialize,
    mode: ImportMode,
  ): Promise<BackupRestored>;
}

/** Parse a raw service-status payload into a typed `ServiceStatus`. */
export function parseServiceStatus(value: unknown): ServiceStatus {
  if (!value || typeof value !== "object") throw new Error("Invalid service status payload");
  const s = value as Record<string, unknown>;
  const state = s.state;
  if (
    state !== "stopped" &&
    state !== "connecting" &&
    state !== "connected" &&
    state !== "noInternet" &&
    state !== "failed"
  ) {
    throw new Error("Invalid service state");
  }
  return {
    state,
    error: typeof s.error === "string" ? s.error : undefined,
    // The saved-state failure beside process truth: dropping it here is what made
    // the overview show an unreadable state as "no profile selected".
    stateError: parseStateReadError(s.stateError),
    activeId: typeof s.activeId === "string" ? s.activeId : null,
    runningId: typeof s.runningId === "string" ? s.runningId : null,
    runningTarget: parseRunningTarget(s),
    uploadBytes: typeof s.uploadBytes === "number" ? s.uploadBytes : 0,
    downloadBytes: typeof s.downloadBytes === "number" ? s.downloadBytes : 0,
    uptimeSec: typeof s.uptimeSec === "number" ? s.uptimeSec : 0,
    core: typeof s.core === "string" ? s.core : "",
    engine: s.engine === "xray" || s.engine === "sing-box" ? s.engine : null,
    pendingRestart: s.pendingRestart === true,
    latencyMs: typeof s.latencyMs === "number" ? s.latencyMs : null,
    latencyCheckedAtMs: typeof s.latencyCheckedAtMs === "number" ? s.latencyCheckedAtMs : null,
    tetherOffloadBypass: s.tetherOffloadBypass === true,
    proxyGroups: parseProxyGroupRuntimeStatuses(s.proxyGroups),
  };
}

/** The typed running root off the wire. Absent (an older daemon) stays
 *  `undefined` — unknown, conservatively distinct from an explicit `null`
 *  (nothing runs, or the backend knows the root is unknown). */
function parseRunningTarget(s: Record<string, unknown>): ActiveTarget | null | undefined {
  if (!("runningTarget" in s)) return undefined;
  const v = s.runningTarget;
  if (v === null) return null;
  if (v && typeof v === "object") {
    const t = v as Record<string, unknown>;
    if (t.kind === "profile" && typeof t.id === "string") return { kind: "profile", id: t.id };
    if (t.kind === "proxyGroup" && typeof t.id === "string")
      return { kind: "proxyGroup", id: t.id };
  }
  return undefined;
}

/** Parse the wire's materialized groups: desired beside proven-effective,
 *  with the failure that keeps them apart and each member's core-reported
 *  health. Malformed entries are dropped — a status frame must never fail
 *  to parse over its group detail. */
function parseProxyGroupRuntimeStatuses(value: unknown): ProxyGroupRuntimeStatus[] {
  if (!Array.isArray(value)) return [];
  const out: ProxyGroupRuntimeStatus[] = [];
  for (const item of value) {
    if (!item || typeof item !== "object") continue;
    const g = item as Record<string, unknown>;
    if (typeof g.groupId !== "string") continue;
    out.push({
      groupId: g.groupId,
      mode: g.mode === "autoLatency" ? "autoLatency" : "manual",
      desiredMemberKey: typeof g.desiredMemberKey === "string" ? g.desiredMemberKey : null,
      effectiveMemberKey: typeof g.effectiveMemberKey === "string" ? g.effectiveMemberKey : null,
      effectiveKnown: g.effectiveKnown === true,
      error: typeof g.error === "string" ? g.error : null,
      members: parseProxyGroupMemberHealthStatuses(g.members),
      healthError: typeof g.healthError === "string" ? g.healthError : null,
      stale: g.stale === true,
    });
  }
  return out;
}

function parseProxyGroupMemberHealthStatuses(value: unknown): ProxyGroupRuntimeStatus["members"] {
  if (!Array.isArray(value)) return [];
  const out: NonNullable<ProxyGroupRuntimeStatus["members"]> = [];
  for (const item of value) {
    if (!item || typeof item !== "object") continue;
    const m = item as Record<string, unknown>;
    if (typeof m.memberKey !== "string") continue;
    out.push({
      memberKey: m.memberKey,
      alive: typeof m.alive === "boolean" ? m.alive : null,
      delayMs: typeof m.delayMs === "number" ? m.delayMs : null,
      lastError: typeof m.lastError === "string" ? m.lastError : null,
      stale: m.stale === true,
    });
  }
  return out;
}

/** A `{ code, message }` read failure from the wire, or `null` for a healthy frame. */
function parseStateReadError(value: unknown): StateReadError | null {
  if (!value || typeof value !== "object") return null;
  const { code, message } = value as Record<string, unknown>;
  if (typeof code !== "string" || typeof message !== "string") return null;
  return { code: code as StateReadError["code"], message };
}

/** Parse a raw capabilities payload into a typed `Capabilities`. */
export function parseCapabilities(value: unknown): Capabilities {
  const s = (value && typeof value === "object" ? value : {}) as Record<string, unknown>;
  return {
    bridge: typeof s.bridge === "string" ? s.bridge : "",
    xrayVersion: typeof s.xrayVersion === "string" ? s.xrayVersion : "",
    singboxVersion: typeof s.singboxVersion === "string" ? s.singboxVersion : "",
    tun: s.tun === true || s.tun === 1 || s.tun === "1",
    unavailableProtocols: Array.isArray(s.unavailableProtocols)
      ? PROTOCOL_OPTS.filter((p) => (s.unavailableProtocols as unknown[]).includes(p))
      : [],
  };
}
