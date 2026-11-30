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
  BackupRestored_Serialize as BackupRestored,
  BlockCatchAllReport,
  Capabilities,
  ConnectionProbe,
  CoreEngine,
  CoreResolution,
  FetchMode,
  FetchSubscriptionResult_Serialize as FetchSubscriptionResult,
  GroupRuntime_Serialize as GroupRuntime,
  HopConflict,
  IdentityInput_Serialize as IdentityInput,
  ImportedGroup_Serialize as ImportedGroup,
  ImportMode,
  LogTarget,
  PortCollision,
  Profile,
  ProfileFieldIssue,
  Protocol,
  ProxyGroup,
  ProxyGroupLimits,
  ProxyGroupMemberCompatibility_Serialize as ProxyGroupMemberCompatibility,
  ReadinessReport,
  ResolvedIdentity,
  ResolvedImport_Serialize as ResolvedImport,
  ResolvedProxyGroupMembers_Serialize as ResolvedProxyGroupMembers,
  Route,
  RoutePackage_Serialize as RoutePackage,
  RouteSharePayload,
  RoutingRule_Serialize as RoutingRule,
  RuleBlock_Serialize as RuleBlock,
  RunState,
  SubAppliedEvent,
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
  BackupRestored_Serialize as BackupRestored,
  Capabilities,
  ChangeAction_Serialize as ChangeAction,
  ConnectionProbe,
  CoreResolution,
  FetchSubscriptionResult_Serialize as FetchSubscriptionResult,
  Group,
  GroupMemberHealth_Serialize as GroupMemberHealth,
  GroupRuntime_Serialize as GroupRuntime,
  HwidSource,
  IdentityInput_Serialize as IdentityInput,
  ImportedGroup_Serialize as ImportedGroup,
  ImportedGroupMember_Serialize as ImportedGroupMember,
  LogTarget,
  MutationIntent_Serialize as MutationIntent,
  PendingChange_Serialize as PendingChange,
  PortCollision,
  Profile,
  ProfileFieldIssue,
  ProfileValidationIssue,
  Protocol,
  ProxyGroup_Serialize as ProxyGroup,
  ProxyGroupLimits,
  ProxyGroupMember_Serialize as ProxyGroupMember,
  ProxyGroupMemberCompatibility_Serialize as ProxyGroupMemberCompatibility,
  ProxyGroupMembership_Serialize as ProxyGroupMembership,
  ProxyGroupMode,
  ProxyGroupOrigin,
  ReadinessIssue,
  ReadinessReport,
  RequestClient,
  RequestIdentityDefaults_Serialize as RequestIdentityDefaults,
  ResolvedIdentity,
  ResolvedImport_Serialize as ResolvedImport,
  ResolvedProxyGroupMembers_Serialize as ResolvedProxyGroupMembers,
  Route,
  RoutePackage_Serialize as RoutePackage,
  RouteSharePayload,
  RouteTarget,
  RoutingImport_Serialize as RoutingImport,
  RoutingRule_Serialize as RoutingRule,
  RuleBlock_Serialize as RuleBlock,
  SubAppliedEvent,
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
export interface ServiceStatus
  extends Omit<WireServiceStatus, "state" | "groups" | "activeTarget"> {
  state: ServiceState;
  pendingRestart: boolean;
  latencyMs: number | null;
  tetherOffloadBypass: boolean;
  activeTarget: ActiveTarget | null;
  groups: GroupRuntime[];
}

/** Normalize a string profile ID, ActiveTarget, or nullish value into a typed ActiveTarget. */
export function normalizeActiveTarget(target?: string | ActiveTarget | null): ActiveTarget | null {
  if (!target) return null;
  if (typeof target === "string") return { kind: "profile", id: target };
  return target;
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
  // service control
  start(target?: string | ActiveTarget | null): Promise<ServiceStatus>;
  stop(): Promise<ServiceStatus>;
  restart(target?: string | ActiveTarget | null): Promise<ServiceStatus>;
  status(): Promise<ServiceStatus>;
  onStatus(cb: (s: ServiceStatus) => void): () => void; // live stream → unsubscribe
  capabilities(): Promise<Capabilities>;
  selectGroupMember(groupId: string, memberKey: string | null): Promise<{ ok: boolean }>;
  dumpConfig(target?: string | ActiveTarget | null): Promise<string>;
  resolvedRoute(target: ActiveTarget): Promise<string>;
  routeRootEngines(routeIds?: string[]): Promise<CoreEngine[]>;
  proxyGroupLimits(): Promise<ProxyGroupLimits>;

  // diagnostics. The daemon owns ports AND concurrency: each call just names a
  // profile, the daemon leases its own port and bounds how many probe cores run at
  // once (the pingConcurrency/speedConcurrency setting). A batch is simply many
  // per-profile calls fired together; `*All` is a thin helper that does that and
  // streams each result via `onResult` as it resolves.
  ping(profileId: string): Promise<number>;
  pingAll(ids: string[], onResult?: BatchProgress): Promise<Record<string, number>>;
  realPing(profileId: string): Promise<number>;
  realPingAll(ids: string[], onResult?: BatchProgress): Promise<Record<string, number>>;
  // One connectivity check through the running core (not a test core): the live
  // path's round trip and the profile whose core answered — not necessarily the
  // active one while a saved switch is still restarting.
  probeConnection(): Promise<ConnectionProbe>;
  speedTest(profileId: string): Promise<number>; // bytes/sec, -1 = unreachable
  speedTestAll(ids: string[], onResult?: BatchProgress): Promise<Record<string, number>>;
  log(input?: { target?: LogTarget; lines?: number }): Promise<string>;
  // The retained core log of a profile's last failed real-ping / speed-test, so the
  // UI can open the reason behind an `err`. Empty when the test passed or never ran.
  testLog(profileId: string, kind: TestKind): Promise<string>;
  clearLogs(): Promise<{ ok: boolean; error?: string }>;

  // persistence (source of truth lives in module files, not localStorage)
  readState(): Promise<AppState>;
  // The single write path: dispatch one domain intent; the backend applies it,
  // enforces invariants, persists, and returns the new canonical state the UI
  // renders. No full-state shipping, no local invariant logic. Bulk replaces
  // (one-time client migration on hydrate, file backup restore) use the
  // `replaceState` / `importBackup` intents — there is no separate writeState.
  mutate(intent: MutationIntent_Serialize): Promise<AppState>;

  // subscriptions
  fetchSubscription(
    url: string,
    opts?: { userAgent?: string; allowInsecure?: boolean; mode?: ResourceUpdateMode },
  ): Promise<FetchSubscriptionResult>;

  // Stamp imported proxy groups with subscription context, member keys, and snapshots via backend.
  stampImportedGroups(
    groups: ImportedGroup[],
    profiles: Profile[],
    subId: string,
  ): Promise<ProxyGroup[]>;

  // Validate candidate profiles for membership in a proxy group on the given engine.
  validateProxyGroupMembers(
    engine: CoreEngine,
    profiles: Profile[],
  ): Promise<ProxyGroupMemberCompatibility[]>;
  resolveProxyGroupMembers(group: ProxyGroup): Promise<ResolvedProxyGroupMembers>;

  // Fetch one subscription and apply it server-side (fetch + map + dedup + apply,
  // restarting the active data-path when affected), returning the new persisted
  // state. Soft failures are recorded as the subscription's `lastError` in the
  // returned state; the UI reloads from it instead of running the apply locally.
  applySubscription(subId: string): Promise<AppState>;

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

  // Startup readiness: checks active/target profile or group, port collision, core resolution,
  // config generation and missing geo assets in unified Rust backend.
  checkReadiness(target?: string | ActiveTarget | null): Promise<ReadinessReport>;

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

  // Profile validation and protocol switching
  validateProfile(profile: Profile): Promise<ProfileFieldIssue[]>;
  switchProfileProtocol(profile: Profile, protocol: Protocol): Promise<Profile>;

  // Route sharing and package parsing
  buildRouteShare(route: Route, blocks: RuleBlock[]): Promise<RouteSharePayload>;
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
  let activeTarget: ActiveTarget | null = null;
  if (s.activeTarget && typeof s.activeTarget === "object") {
    const at = s.activeTarget as Record<string, unknown>;
    if (at.kind === "profile" && typeof at.id === "string") {
      activeTarget = { kind: "profile", id: at.id };
    } else if (at.kind === "proxyGroup" && typeof at.id === "string") {
      activeTarget = { kind: "proxyGroup", id: at.id };
    }
  } else if (typeof s.activeId === "string" && s.activeId) {
    activeTarget = { kind: "profile", id: s.activeId };
  }
  const groups: GroupRuntime[] = Array.isArray(s.groups)
    ? (s.groups as GroupRuntime[]).filter(
        (g) => !!g && typeof g === "object" && typeof g.groupId === "string",
      )
    : [];

  return {
    state,
    error: typeof s.error === "string" ? s.error : undefined,
    activeId: typeof s.activeId === "string" ? s.activeId : null,
    activeTarget,
    groups,
    uploadBytes: typeof s.uploadBytes === "number" ? s.uploadBytes : 0,
    downloadBytes: typeof s.downloadBytes === "number" ? s.downloadBytes : 0,
    uptimeSec: typeof s.uptimeSec === "number" ? s.uptimeSec : 0,
    core: typeof s.core === "string" ? s.core : "",
    engine: s.engine === "xray" || s.engine === "sing-box" ? s.engine : null,
    pendingRestart: s.pendingRestart === true,
    latencyMs: typeof s.latencyMs === "number" ? s.latencyMs : null,
    tetherOffloadBypass: s.tetherOffloadBypass === true,
  };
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
