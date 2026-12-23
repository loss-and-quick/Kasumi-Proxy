import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type {
  AppState_Serialize,
  AssetFile,
  Profile,
  ProxyGroup_Serialize,
  Response_Serialize,
  RoutingRule,
} from "../generated/bindings";
import type {
  AdvancedSettings,
  AppState,
  AssetsUpdatedEvent,
  Bridge,
  ConnectionProbe,
  LogTarget,
  ServiceStatus,
  StateSnapshot,
  SubAppliedEvent,
  Subscription,
} from "../lib/bridge";
import { createBridge, type Dispatch } from "../lib/dispatch-bridge";
import { emptyProfile } from "../lib/profile-utils";

type Vless = Extract<Profile, { protocol: "vless" }>;
type UseAppStoreModule = typeof import("./useAppStore");
type BridgeMock = {
  [K in keyof Bridge]: ReturnType<typeof vi.fn<Bridge[K]>>;
};

import { SCHEMA_VERSION } from "../generated/defaults";
import {
  applyMutation,
  buildRouteShare,
  parseRoutePackage,
  resolveRouteAssignments,
  routingPackage,
  subOwnership,
} from "../lib/kasumi-wasm";
import { DEFAULT_ROUTE_ID, newRoute } from "../lib/routes";
import { uid } from "../lib/utils";
import { EMPTY_SETTINGS } from "./defaults";

const SCANNED = {
  name: "Scanned",
  directSites: ["geosite:ru"],
  directIp: [],
  proxySites: [],
  proxyIp: [],
  blockSites: ["geosite:ads"],
  blockIp: [],
  globalProxy: false,
  ignoredFields: [],
};

const DEFAULT_SETTINGS: AdvancedSettings = {
  ...EMPTY_SETTINGS,
  autoStart: false,
};

const DEFAULT_STATUS: ServiceStatus = {
  state: "stopped",
  activeId: null,
  uploadBytes: 0,
  downloadBytes: 0,
  uptimeSec: 0,
  core: "Xray",
  engine: null,
  pendingRestart: false,
  latencyMs: null,
  tetherOffloadBypass: false,
};

/** The daemon's status frame: a core dialing `runningId`, the saved choice `activeId`. */
const runningStatus = (
  runningId: string | null,
  activeId: string | null = runningId,
): ServiceStatus => ({
  ...DEFAULT_STATUS,
  state: runningId ? "connected" : "stopped",
  activeId,
  runningId,
});

// Nested-model builder: Vless is `meta`/`endpoint`/`transport`/`tls`/ root
// fields. Built from `emptyProfile("vless")` so every serde default is present;
// overrides accept any of those groups plus root credentials. `meta` is
// `Partial<Meta>` so a test can stub just `id`.
type VlessOverrides = Omit<Partial<Vless>, "meta" | "endpoint" | "transport" | "tls"> & {
  meta?: Partial<Vless["meta"]>;
  endpoint?: Partial<Vless["endpoint"]>;
  transport?: Vless["transport"];
  tls?: Partial<NonNullable<Vless["tls"]>>;
};
function makeVless(overrides: VlessOverrides = {}): Vless {
  const base = emptyProfile("vless") as Vless;
  return {
    ...base,
    ...overrides,
    meta: {
      ...base.meta,
      ...(overrides.meta ?? {}),
      id: overrides.meta?.id ?? uid(),
      remarks: overrides.meta?.remarks ?? "Node",
      groupId: overrides.meta?.groupId ?? "g-main",
      subId: overrides.meta?.subId ?? null,
    },
    endpoint: { ...base.endpoint, ...overrides.endpoint },
    transport: overrides.transport ?? base.transport,
    tls: overrides.tls ? { ...base.tls, ...overrides.tls } : base.tls,
  };
}

function makeSub(overrides: Partial<Subscription> = {}): Subscription {
  return {
    id: overrides.id ?? "s1",
    remarks: overrides.remarks ?? "Sub",
    url: overrides.url ?? "https://example.com/sub",
    enabled: overrides.enabled ?? true,
    groupId: overrides.groupId === undefined ? "g-main" : overrides.groupId,
    autoUpdate: overrides.autoUpdate ?? false,
    interval: overrides.interval ?? 6,
    allowInsecure: overrides.allowInsecure ?? false,
    userAgent: overrides.userAgent ?? "",
    filter: overrides.filter ?? "",
    updateMode: overrides.updateMode ?? "auto",
    lastUpdated: overrides.lastUpdated ?? "",
    count: overrides.count ?? 0,
    lastError: overrides.lastError ?? null,
    prevProfile: overrides.prevProfile ?? null,
    nextProfile: overrides.nextProfile ?? null,
    manualTitle: overrides.manualTitle ?? false,
    intervalOverride: overrides.intervalOverride ?? false,
    bodyEncrypted: overrides.bodyEncrypted ?? false,
    insecureByProvider: overrides.insecureByProvider ?? false,
    allowProviderConfigs: overrides.allowProviderConfigs ?? false,
    pendingChanges: overrides.pendingChanges,
  };
}

function makeAsset(overrides: Partial<AssetFile> = {}): AssetFile {
  return {
    id: overrides.id ?? uid(),
    remarks: overrides.remarks ?? "geoip.dat",
    url: overrides.url ?? "https://example.com/geoip.dat",
    lastUpdated: overrides.lastUpdated ?? Date.now(),
    locked: overrides.locked ?? false,
  };
}

function makeState(overrides: Partial<AppState> = {}): AppState {
  return {
    profiles: overrides.profiles ?? [],
    groups: overrides.groups ?? [
      { id: "g-main", name: "Main" },
      { id: "g-alt", name: "Alt" },
    ],
    subscriptions: overrides.subscriptions ?? [],
    ruleBlocks: overrides.ruleBlocks ?? [],
    routes: overrides.routes ?? [newRoute(DEFAULT_ROUTE_ID, "Default")],
    assetFiles: overrides.assetFiles ?? [],
    settings: overrides.settings ?? DEFAULT_SETTINGS,
    activeId: overrides.activeId ?? null,
    activeTarget: overrides.activeTarget ?? null,
    proxyGroups: overrides.proxyGroups ?? [],
    version: overrides.version,
  };
}

/** The emulated backend's committed generation, advanced by every emulated write. */
let mockRevision = 0;

/** A canonical snapshot at `revision` (the emulated backend's generation). */
const snap = (state: AppState, revision: number = mockRevision): StateSnapshot => ({
  state,
  revision,
});

function createBridgeMock(): BridgeMock {
  return {
    start: vi.fn(async (profileId?: string) => ({
      ...DEFAULT_STATUS,
      state: "connected",
      activeId: profileId ?? DEFAULT_STATUS.activeId,
    })),
    stop: vi.fn(async () => DEFAULT_STATUS),
    restart: vi.fn(async () => ({ ...DEFAULT_STATUS, state: "connected" })),
    status: vi.fn(async () => DEFAULT_STATUS),
    onStatus: vi.fn((_cb: (s: ServiceStatus) => void) => () => {}),
    ping: vi.fn(async (_profileId: string) => 0),
    pingAll: vi.fn(async () => ({})),
    diagnosticScope: vi.fn(async () => ({
      groupId: "pg1",
      revision: 0,
      memberProfileIds: [],
      unavailableMembers: 0,
    })),
    log: vi.fn(async (_input?: { target?: LogTarget; lines?: number }) => ""),
    testLog: vi.fn(async () => ""),
    clearLogs: vi.fn(async () => ({ ok: true })),
    realPing: vi.fn(async () => 0),
    realPingAll: vi.fn(async () => ({})),
    probeConnection: vi.fn(
      async (): Promise<ConnectionProbe> => ({ profileId: null, latencyMs: null }),
    ),
    speedTest: vi.fn(async () => 0),
    speedTestAll: vi.fn(async () => ({})),
    capabilities: vi.fn(async () => ({
      bridge: "mock",
      xrayVersion: "",
      singboxVersion: "",
      tun: false,
    })),
    listApps: vi.fn(async () => []),
    reloadAppFilter: vi.fn(async () => ({ ok: true })),
    readState: vi.fn(async () => snap(makeState(), mockRevision)),
    // Wired in beforeEach to run the real applyMutation against the live store
    // state (so tests validate the canonical mutation logic too).
    mutate: vi.fn(async (_intent) => snap(makeState(), ++mockRevision)),
    mutateAtRevision: vi.fn<Bridge["mutateAtRevision"]>(),
    fetchSubscription: vi.fn(
      async (_url: string, _opts?: { userAgent?: string; allowInsecure?: boolean }) => [],
    ),
    applySubscription: vi.fn(async (_subId: string) => snap(makeState(), ++mockRevision)),
    openUrl: vi.fn(async (_url: string) => {}),
    resolveRequestIdentity: vi.fn(async (): Promise<never> => {
      throw new Error("not used by the store");
    }),
    onSubApplied: vi.fn((_cb: (info: SubAppliedEvent) => void) => () => {}),
    onAssetsUpdated: vi.fn((_cb: (info: AssetsUpdatedEvent) => void) => () => {}),
    downloadAsset: vi.fn(
      async (_filename: string, _url: string, _mode?: "auto" | "proxy" | "direct") => ({
        ok: true,
      }),
    ),
    listAssets: vi.fn(async () => []),
    resolveCores: vi.fn(async (profiles: Profile[]) =>
      profiles.map(() => ({ resolved: "xray" as const, forced: null })),
    ),
    chainCandidates: vi.fn(async (_profile: Profile) => []),
    chainConflicts: vi.fn(async (_profile: Profile) => []),
    checkReadiness: vi.fn<Bridge["checkReadiness"]>(async (profileId) => ({
      profileId: profileId ?? null,
      engine: null,
      ok: true,
      issues: [],
    })),
    checkLocalPorts: vi.fn(async () => null),
    // Stands in for the backend's rule builder: the tests' only catch-all is a
    // full port range.
    catchAllRules: vi.fn(async (rules: RoutingRule[]) =>
      rules.map((r) => r.enabled && r.port === "1-65535"),
    ),
    resolveRoutes: vi.fn<Bridge["resolveRoutes"]>(async () => ({})),
    subOwnership: vi.fn<Bridge["subOwnership"]>(async () => ({
      emptyOwnedGroup: null,
      providerConfigCount: 0,
    })),
    resolveProxyGroupMembers: vi.fn<Bridge["resolveProxyGroupMembers"]>(async () => ({
      members: [],
      excluded: [],
      unavailable: [],
      truncated: false,
    })),
    validateProxyGroups: vi.fn<Bridge["validateProxyGroups"]>(async () => []),
    validateAssetDraft: vi.fn<Bridge["validateAssetDraft"]>(async () => []),
    analyzeRuleBlocks: vi.fn<Bridge["analyzeRuleBlocks"]>(async (blocks) =>
      blocks.map((b) => ({
        blockId: b.id,
        catchAllRuleIds: b.rules.filter((r) => r.enabled && r.port === "1-65535").map((r) => r.id),
        redundant: false,
      })),
    ),
    parseRoutingRules: vi.fn<Bridge["parseRoutingRules"]>(async () => []),
    validateFilterRegex: vi.fn<Bridge["validateFilterRegex"]>(async () => true),
    checkSubscriptionUrlSecurity: vi.fn<Bridge["checkSubscriptionUrlSecurity"]>(async () => ({
      isInsecureHttp: false,
      isLocalOrPrivate: false,
      suggestAllowInsecure: false,
    })),
    validateProfile: vi.fn<Bridge["validateProfile"]>(async () => []),
    switchProfileProtocol: vi.fn<Bridge["switchProfileProtocol"]>(async (profile) => profile),
    buildRouteShare: vi.fn<Bridge["buildRouteShare"]>(async (route, blocks, profileIds) => ({
      exportJson: JSON.stringify({ route, blocks, profileIds }),
      flatJson: "[]",
      namesProfiles: false,
    })),
    parseRoutePackage: vi.fn<Bridge["parseRoutePackage"]>(async () => null),
    probeTlsCert: vi.fn<Bridge["probeTlsCert"]>(async (req) => ({
      sha256Hex: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      sha256Base64: "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
      subject: `CN=${req.sni || req.host}`,
      issuer: `CN=${req.sni || req.host}`,
      validUntil: "2030-01-01T00:00:00Z",
    })),
    parseShareLinks: vi.fn(async (_text: string) => []),
    resolveImportInput: vi.fn(async (_text: string) => ({
      subscriptions: [],
      routing: [],
      unsupported: [],
      shareText: "",
    })),
    revealSubscriptionUrl: vi.fn(async (_url: string) => ""),
    buildShareLink: vi.fn(async (_profile: Profile) => ""),
    exportBackup: vi.fn(async () => new Blob()),
    // Wired in beforeEach like `mutate`.
    importBackup: vi.fn(async (backup: AppState_Serialize, _mode: "merge" | "replace") => ({
      state: backup,
      skippedProfiles: 0,
      revision: ++mockRevision,
    })),
    importBackupAtRevision: vi.fn(
      async (
        _expectedRevision: number,
        backup: AppState_Serialize,
        _mode: "merge" | "replace",
      ) => ({
        state: backup,
        skippedProfiles: 0,
        revision: ++mockRevision,
      }),
    ),
  };
}

let bridge: BridgeMock;
let useAppStore: UseAppStoreModule["useAppStore"];

beforeEach(async () => {
  vi.resetModules();
  vi.clearAllMocks();
  mockRevision = 0;

  bridge = createBridgeMock();
  vi.doMock("../lib/bridge-provider", () => ({ bridge }));
  vi.doMock("../generated/schemas", async () => ({
    ...(await vi.importActual<typeof import("../generated/schemas")>("../generated/schemas")),
    AppStateSchema: {
      safeParse: (value: unknown) => ({ success: true, data: value }),
    },
  }));
  vi.doMock("../lib/backup-schema", () => ({
    BackupSchema: {
      safeParse: (value: unknown) => ({ success: true, data: value }),
    },
  }));

  ({ useAppStore } = await import("./useAppStore"));

  // The backend's Mutate is faithfully emulated: apply the intent to the store's
  // current persisted slice with the same logic the Rust backend runs, return the
  // canonical state. Mirrors the round-trip the real bridge performs.
  const emulate = async (intent: Parameters<Bridge["mutate"]>[0]) => {
    const s = useAppStore.getState();
    const prev: AppState = {
      profiles: s.profiles,
      groups: s.groups,
      subscriptions: s.subscriptions,
      ruleBlocks: s.ruleBlocks,
      routes: s.routes,
      assetFiles: s.assetFiles,
      settings: s.settings,
      activeId: s.activeId,
      activeTarget: s.activeTarget ?? null,
      proxyGroups: s.proxyGroups ?? [],
      version: s.version,
    };
    return snap(await applyMutation(prev, intent), ++mockRevision);
  };
  bridge.mutate.mockImplementation(emulate);
  bridge.resolveRoutes.mockImplementation(async () => {
    const s = useAppStore.getState();
    return resolveRouteAssignments(s.profiles, s.routes);
  });
  bridge.subOwnership.mockImplementation(async (subId) => {
    const s = useAppStore.getState();
    return subOwnership(s.groups, s.profiles, s.subscriptions, subId);
  });
  // The restore command applies the same intent and reports nothing left out.
  bridge.importBackup.mockImplementation(async (incoming, mode) => {
    const applied = await emulate({ kind: "importBackup", incoming, mode });
    return {
      state: { ...applied.state, schemaVersion: SCHEMA_VERSION },
      skippedProfiles: 0,
      revision: applied.revision,
    };
  });
  // The conditional restore routes through the same emulation; tests that
  // reject it use mockRejectedValueOnce on this method directly.
  bridge.importBackupAtRevision.mockImplementation(async (_rev, incoming, mode) =>
    bridge.importBackup(incoming, mode),
  );
});

describe("useAppStore", () => {
  it("hydrate merges default settings with persisted state", async () => {
    const profile = makeVless({ meta: { id: "p1" } });
    bridge.readState.mockResolvedValue(
      snap(
        makeState({
          profiles: [profile],
          activeId: profile.meta.id,
          settings: {
            ...DEFAULT_SETTINGS,
            muxXudpConcurrency: undefined,
            muxXudp443: undefined,
          },
        }),
      ),
    );
    bridge.status.mockResolvedValue({ ...DEFAULT_STATUS, core: "Xray 25.5.16" });

    await useAppStore.getState().hydrate();

    const state = useAppStore.getState();
    expect(state.hydrated).toBe(true);
    expect(state.profiles[0].meta.id).toBe("p1");
    expect(state.settings.muxXudpConcurrency).toBe(8);
    expect(state.settings.muxXudp443).toBe("reject");
    expect(bridge.onStatus).toHaveBeenCalledTimes(1);
  });

  it("registers the status listener once across a retry", async () => {
    bridge.readState.mockRejectedValueOnce(new Error("app-state.json: newer schema"));
    await useAppStore.getState().hydrate();
    bridge.readState.mockResolvedValue(snap(makeState()));
    await useAppStore.getState().hydrate();

    // A second listener would make every push run syncService twice, and the
    // second run compares identical byte totals and zeroes the traffic rates.
    expect(bridge.onStatus).toHaveBeenCalledTimes(1);
  });

  it("hydrate keeps process status when the saved state cannot be read", async () => {
    // A strict read failure must not hide a running core: the load-error screen
    // offers Stop from process truth alone.
    bridge.readState.mockRejectedValueOnce(new Error("app-state.json: newer schema"));
    bridge.status.mockResolvedValue({ ...DEFAULT_STATUS, state: "connected", runningId: "p1" });

    await useAppStore.getState().hydrate();

    const state = useAppStore.getState();
    expect(state.hydrated).toBe(false);
    expect(state.hydrateError).toBe("app-state.json: newer schema");
    expect(bridge.onStatus).toHaveBeenCalledTimes(1);
    expect(bridge.status).toHaveBeenCalled();
    expect(state.service.state).toBe("connected");
    expect(state.service.runningId).toBe("p1");
    // Nothing was invented from a document that could not be read.
    expect(state.profiles).toEqual([]);
  });

  it("computes upload and download rates from successive service samples", async () => {
    let statusListener: ((status: ServiceStatus) => void) | undefined;
    bridge.onStatus.mockImplementation((cb: (status: ServiceStatus) => void) => {
      statusListener = cb;
      return () => {};
    });
    bridge.status.mockResolvedValue({
      ...DEFAULT_STATUS,
      state: "connected",
      activeId: "p1",
      uploadBytes: 2048,
      downloadBytes: 4096,
    });

    const nowSpy = vi.spyOn(Date, "now");
    nowSpy.mockReturnValueOnce(1_000).mockReturnValueOnce(2_000);

    try {
      await useAppStore.getState().hydrate();
      statusListener?.({
        ...DEFAULT_STATUS,
        state: "connected",
        activeId: "p1",
        uploadBytes: 4096,
        downloadBytes: 8192,
      });
    } finally {
      nowSpy.mockRestore();
    }

    const state = useAppStore.getState();
    expect(state.uploadRate).toBe(2048);
    expect(state.downloadRate).toBe(4096);
  });

  it("hydrate migrates the legacy bypass-lan mode to global", async () => {
    bridge.readState.mockResolvedValue(
      snap(
        makeState({
          settings: { ...DEFAULT_SETTINGS, routingMode: "bypass-lan" as never },
          assetFiles: [],
        }),
      ),
    );

    await useAppStore.getState().hydrate();

    expect(useAppStore.getState().settings.routingMode).toBe("global");
    expect(bridge.mutate).toHaveBeenCalledWith(
      expect.objectContaining({
        kind: "replaceState",
        state: expect.objectContaining({
          settings: expect.objectContaining({ routingMode: "global" }),
        }),
      }),
    );
  });

  it("hydrate does not touch subscription intervals of an unversioned state", async () => {
    // The backend read path owns the hours → minutes step; whatever it returns is final.
    bridge.readState.mockResolvedValue(
      snap(
        makeState({ subscriptions: [makeSub({ id: "s1", interval: 6 })] }), // no version
      ),
    );

    await useAppStore.getState().hydrate();

    expect(useAppStore.getState().subscriptions[0].interval).toBe(6);
    const replaces = bridge.mutate.mock.calls
      .map((c) => c[0])
      .filter((i): i is Extract<typeof i, { kind: "replaceState" }> => i.kind === "replaceState");
    const replace = replaces[replaces.length - 1];
    expect(replace?.state.subscriptions[0].interval).toBe(6);
    expect(replace?.state.version).toBeTruthy();
  });

  it("hydrate leaves versioned state intact (no re-migration)", async () => {
    bridge.readState.mockResolvedValue(
      snap(makeState({ subscriptions: [makeSub({ id: "s1", interval: 360 })], version: "v0.3.2" })),
    );

    await useAppStore.getState().hydrate();

    expect(useAppStore.getState().subscriptions[0].interval).toBe(360);
  });

  it("setActive flushes and restarts when service is running", async () => {
    const p1 = makeVless({ meta: { id: "p1", remarks: "One" } });
    const p2 = makeVless({
      meta: { id: "p2", remarks: "Two" },
      uuid: "22222222-2222-2222-2222-222222222222",
    });
    useAppStore.setState({
      profiles: [p1, p2],
      groups: [{ id: "g-main", name: "Main" }],
      subscriptions: [],
      settings: DEFAULT_SETTINGS,
      activeId: p1.meta.id,
      service: { ...DEFAULT_STATUS, state: "connected", activeId: p1.meta.id },
    });

    await useAppStore.getState().setActive("p2");

    expect(useAppStore.getState().activeId).toBe("p2");
    expect(bridge.mutate).toHaveBeenCalledWith(expect.objectContaining({ kind: "setActive" }));
    expect(bridge.start).toHaveBeenCalledWith("p2");
  });

  it("setActive keeps the restart cue down while its own restart runs", async () => {
    let statusListener: ((status: ServiceStatus) => void) | undefined;
    bridge.onStatus.mockImplementation((cb: (status: ServiceStatus) => void) => {
      statusListener = cb;
      return () => {};
    });
    const p1 = makeVless({ meta: { id: "p1", remarks: "One" } });
    const p2 = makeVless({ meta: { id: "p2", remarks: "Two" } });
    const running = { ...DEFAULT_STATUS, state: "connected" as const, activeId: "p1" };
    bridge.readState.mockResolvedValue(snap(makeState({ profiles: [p1, p2], activeId: "p1" })));
    bridge.status.mockResolvedValue(running);
    await useAppStore.getState().hydrate();

    // The saved switch is stale against what runs until the start lands; the
    // backend pushes that frame (and keeps ticking it) before the start begins.
    const stale = { ...running, pendingRestart: true };
    bridge.mutate.mockImplementationOnce(async (intent) => {
      statusListener?.(stale);
      return snap(
        await applyMutation(makeState({ profiles: [p1, p2], activeId: "p1" }), intent),
        ++mockRevision,
      );
    });
    let resolveStart: ((value: ServiceStatus) => void) | undefined;
    bridge.start.mockImplementationOnce(
      () =>
        new Promise<ServiceStatus>((resolve) => {
          resolveStart = resolve;
        }),
    );

    const switching = useAppStore.getState().setActive("p2");
    await vi.waitFor(() => expect(resolveStart).toBeDefined());
    statusListener?.(stale);
    expect(useAppStore.getState().service.pendingRestart).toBe(false);

    bridge.status.mockResolvedValue({ ...running, activeId: "p2" });
    resolveStart?.({ ...running, activeId: "p2" });
    await switching;
    expect(useAppStore.getState().service.pendingRestart).toBe(false);

    // Outside a start/stop the cue is reported as the backend has it.
    statusListener?.(stale);
    expect(useAppStore.getState().service.pendingRestart).toBe(true);
  });

  it("toggleService exposes connecting state before start resolves", async () => {
    const profile = makeVless({ meta: { id: "p1", remarks: "One" } });
    let resolveStart: ((value: ServiceStatus) => void) | null = null;
    bridge.start.mockImplementation(
      () =>
        new Promise<ServiceStatus>((resolve) => {
          resolveStart = resolve;
        }),
    );
    useAppStore.setState({
      profiles: [profile],
      groups: [{ id: "g-main", name: "Main" }],
      subscriptions: [],
      settings: DEFAULT_SETTINGS,
      activeId: profile.meta.id,
      service: DEFAULT_STATUS,
    });

    const pending = useAppStore.getState().toggleService();
    await new Promise((resolve) => setTimeout(resolve, 0));
    await new Promise((resolve) => setTimeout(resolve, 0));

    expect(useAppStore.getState().busy).toBe(true);
    expect(useAppStore.getState().service.state).toBe("connecting");
    expect(useAppStore.getState().service.activeId).toBe(profile.meta.id);

    (resolveStart as unknown as (value: ServiceStatus) => void)({
      ...DEFAULT_STATUS,
      state: "connected",
      activeId: profile.meta.id,
    });
    await pending;
  });

  it("upsertProfile inserts then updates by id", async () => {
    const p1 = makeVless({ meta: { id: "p1", remarks: "One" } });
    const p2 = makeVless({
      meta: { id: "p2", remarks: "Two" },
      uuid: "22222222-2222-2222-2222-222222222222",
    });
    useAppStore.setState({
      profiles: [p1],
      groups: [],
      subscriptions: [],
      settings: DEFAULT_SETTINGS,
      activeId: null,
    });

    await useAppStore.getState().upsertProfile(p2);
    expect(useAppStore.getState().profiles.map((p) => p.meta.id)).toEqual(["p2", "p1"]);

    await useAppStore
      .getState()
      .upsertProfile({ ...p2, meta: { ...p2.meta, remarks: "Two updated" } });
    expect(useAppStore.getState().profiles).toHaveLength(2);
    expect(useAppStore.getState().profiles[0].meta.remarks).toBe("Two updated");
  });

  it("saveSubscription makes the new group on save and reuses one by name", async () => {
    useAppStore.setState({
      profiles: [],
      groups: [{ id: "g-main", name: "Main" }],
      subscriptions: [],
      settings: DEFAULT_SETTINGS,
      activeId: null,
    });
    const { saveSubscription } = useAppStore.getState();
    // An empty name stands for the subscription's own, dispatched in one atomic upsertSub.
    await saveSubscription(makeSub({ id: "s1", remarks: "Provider" }), { newName: "" });
    expect(bridge.mutate).toHaveBeenCalledTimes(1);
    expect(bridge.mutate.mock.calls[0][0]).toMatchObject({
      kind: "upsertSub",
      subscription: { id: "s1", groupId: null },
      createGroup: { name: "Provider" },
    });
    let { groups, subscriptions } = useAppStore.getState();
    const made = groups.find((g) => g.name === "Provider");
    expect(made?.subId).toBe("s1");
    expect(subscriptions[0].groupId).toBe(made?.id);

    // The same name, in another case, lands in that group instead of a twin.
    await saveSubscription(makeSub({ id: "s2", remarks: "Other" }), { newName: "provider" });
    expect(bridge.mutate).toHaveBeenCalledTimes(2);
    ({ groups, subscriptions } = useAppStore.getState());
    expect(groups).toHaveLength(2);
    expect(subscriptions[1].groupId).toBe(made?.id);

    // When both newName and remarks are empty, falls back to g-main without createGroup.
    await saveSubscription(makeSub({ id: "s3", remarks: "   " }), { newName: "  " });
    expect(bridge.mutate).toHaveBeenCalledTimes(3);
    expect(bridge.mutate.mock.calls[2][0]).toMatchObject({
      kind: "upsertSub",
      subscription: { id: "s3", groupId: "g-main" },
    });
    expect(bridge.mutate.mock.calls[2][0]).not.toHaveProperty("createGroup");
    expect(useAppStore.getState().subscriptions[2].groupId).toBe("g-main");

    // A U+FEFF-only newName is a real name to the backend, so it is used as typed.
    await saveSubscription(makeSub({ id: "s4", remarks: "BomFallback" }), { newName: "\uFEFF" });
    expect(bridge.mutate).toHaveBeenCalledTimes(4);
    expect(bridge.mutate.mock.calls[3][0]).toMatchObject({
      kind: "upsertSub",
      subscription: { id: "s4", groupId: null },
      createGroup: { name: "\uFEFF" },
    });
    // Real white space (including NBSP) is blank, so neither name nor remarks survive.
    await saveSubscription(makeSub({ id: "s5", remarks: "   " }), { newName: " \u00A0\t" });
    expect(bridge.mutate).toHaveBeenCalledTimes(5);
    expect(bridge.mutate.mock.calls[4][0]).toMatchObject({
      kind: "upsertSub",
      subscription: { id: "s5", groupId: "g-main" },
    });
    expect(bridge.mutate.mock.calls[4][0]).not.toHaveProperty("createGroup");
  });

  it("saveSubscription takes every profile along when the subscription had no group", async () => {
    // A subscription saved before groups existed has none of its own: `null`, not the
    // base group. Its first real group takes all of its profiles, wherever they sit —
    // Rust's `UpsertSub` pulls them all on a `None` to `Some` assignment, and only the
    // ones still in the old group on a real move. A fixture that defaulted the null to
    // the base group would silently test the second case instead.
    const inMain = makeVless({ meta: { id: "p1", groupId: "g-main", subId: "s1" } });
    const elsewhere = makeVless({ meta: { id: "p2", groupId: "g-alt", subId: "s1" } });
    useAppStore.setState({
      profiles: [inMain, elsewhere],
      groups: [
        { id: "g-main", name: "Main" },
        { id: "g-alt", name: "Alt" },
        { id: "g-prov", name: "Provider" },
      ],
      subscriptions: [makeSub({ id: "s1", remarks: "Provider", groupId: null })],
      settings: DEFAULT_SETTINGS,
      activeId: null,
    });

    await useAppStore
      .getState()
      .saveSubscription(makeSub({ id: "s1", remarks: "Provider", groupId: null }), {
        id: "g-prov",
      });

    const s = useAppStore.getState();
    expect(s.profiles.map((p) => [p.meta.id, p.meta.groupId])).toEqual([
      ["p1", "g-prov"],
      ["p2", "g-prov"],
    ]);
    expect(s.subscriptions[0].groupId).toBe("g-prov");
  });

  it("removeSub takes the group made for it only when asked and left empty", async () => {
    useAppStore.setState({
      profiles: [makeVless({ meta: { id: "p1", groupId: "gs", subId: "s1" } })],
      groups: [
        { id: "g-main", name: "Main" },
        { id: "gs", name: "Sub", subId: "s1" },
      ],
      subscriptions: [makeSub({ id: "s1", groupId: "gs" })],
      settings: DEFAULT_SETTINGS,
      activeId: null,
    });
    await useAppStore.getState().removeSub("s1", true);
    const s = useAppStore.getState();
    expect(s.groups.map((g) => g.id)).toEqual(["g-main"]);
    expect(s.profiles).toHaveLength(0);
  });

  describe("withdrawing provider configs", () => {
    const config = (id: string): Profile => {
      const p = emptyProfile("custom", "gs");
      return { ...p, origin: "provider", meta: { ...p.meta, id, subId: "s1" } } as Profile;
    };
    const setUp = (activeId: string) =>
      useAppStore.setState({
        profiles: [config("c1"), makeVless({ meta: { id: "v1", groupId: "gs", subId: "s1" } })],
        groups: [
          { id: "g-main", name: "Main" },
          { id: "gs", name: "Sub", subId: "s1" },
        ],
        subscriptions: [makeSub({ id: "s1", groupId: "gs", allowProviderConfigs: true })],
        settings: DEFAULT_SETTINGS,
        activeId,
        service: { ...DEFAULT_STATUS, state: "connected", activeId },
      });
    const save = (allowProviderConfigs: boolean) =>
      useAppStore
        .getState()
        .saveSubscription(makeSub({ id: "s1", groupId: "gs", allowProviderConfigs }), {
          id: "gs",
        });
    const kinds = () => bridge.mutate.mock.calls.map(([intent]) => intent.kind);

    it("removes them on save and stops the core that ran one", async () => {
      setUp("c1");
      await save(false);
      expect(kinds()).toEqual(["upsertSub"]);
      const s = useAppStore.getState();
      expect(s.profiles.map((p) => p.meta.id)).toEqual(["v1"]);
      expect(s.subscriptions[0].allowProviderConfigs).toBe(false);
      expect(s.activeId).toBeNull();
      expect(bridge.stop).toHaveBeenCalled();
    });

    it("leaves allowProviderConfigs and provider configs intact when upsertSub fails so Save can be retried", async () => {
      setUp("c1");
      // The canonical backend state after the failed write is the pre-write state.
      bridge.readState.mockResolvedValue(
        snap(
          makeState({
            profiles: useAppStore.getState().profiles,
            groups: useAppStore.getState().groups,
            subscriptions: useAppStore.getState().subscriptions,
            settings: DEFAULT_SETTINGS,
            activeId: "c1",
          }),
        ),
      );
      bridge.mutate.mockRejectedValueOnce(new Error("disk full"));
      await expect(save(false)).rejects.toThrow();
      let s = useAppStore.getState();
      expect(s.subscriptions[0].allowProviderConfigs).toBe(true);
      expect(s.profiles.map((p) => p.meta.id)).toEqual(["c1", "v1"]);
      expect(s.activeId).toBe("c1");
      expect(bridge.stop).not.toHaveBeenCalled();

      await save(false);
      s = useAppStore.getState();
      expect(s.subscriptions[0].allowProviderConfigs).toBe(false);
      expect(s.profiles.map((p) => p.meta.id)).toEqual(["v1"]);
      expect(s.activeId).toBeNull();
      expect(bridge.stop).toHaveBeenCalledTimes(1);
    });

    it("leaves the running core alone when the active profile stays", async () => {
      setUp("v1");
      await save(false);
      expect(kinds()).toEqual(["upsertSub"]);
      expect(useAppStore.getState().profiles.map((p) => p.meta.id)).toEqual(["v1"]);
      expect(useAppStore.getState().activeId).toBe("v1");
      expect(bridge.stop).not.toHaveBeenCalled();
      expect(bridge.start).not.toHaveBeenCalled();
    });

    it("keeps them when the permission stays", async () => {
      setUp("c1");
      await save(true);
      expect(kinds()).toEqual(["upsertSub"]);
      expect(useAppStore.getState().profiles).toHaveLength(2);
    });
  });

  it("removeGroup moves the subscriptions fetching into it to Main", async () => {
    useAppStore.setState({
      profiles: [],
      groups: [
        { id: "g-main", name: "Main" },
        { id: "g2", name: "Two" },
      ],
      subscriptions: [makeSub({ id: "s1", groupId: "g2" })],
      settings: DEFAULT_SETTINGS,
      activeId: null,
    });
    await useAppStore.getState().removeGroup("g2");
    expect(useAppStore.getState().subscriptions[0].groupId).toBe("g-main");
  });

  it("setSetting keeps both of two edits made back to back", async () => {
    useAppStore.setState({
      hydrated: true,
      settings: { ...DEFAULT_SETTINGS, socksUsername: "u", socksPassword: "p" },
    });
    const emulate = bridge.mutate.getMockImplementation();
    if (!emulate) throw new Error("missing mutation emulator");
    bridge.mutateAtRevision.mockImplementation((_revision, intent) => emulate(intent));
    const { setSetting } = useAppStore.getState();
    // Turning SOCKS auth off clears both fields in one tick.
    void setSetting("socksUsername", undefined);
    void setSetting("socksPassword", undefined);
    await setSetting("tunMtu", 1400);
    const s = useAppStore.getState().settings;
    expect(s.socksUsername ?? null).toBeNull();
    expect(s.socksPassword ?? null).toBeNull();
    expect(s.tunMtu).toBe(1400);
  });

  it("a rejected write is reported to the user once", async () => {
    useAppStore.setState({ settings: DEFAULT_SETTINGS, toasts: [], hydrated: true });
    bridge.mutateAtRevision.mockRejectedValueOnce(new Error("disk full"));
    await expect(useAppStore.getState().setSetting("tunMtu", 1400)).rejects.toThrow("disk full");
    const toasts = useAppStore.getState().toasts;
    expect(toasts).toHaveLength(1);
    expect(toasts[0].msg).toContain("could not be confirmed");
  });

  describe("conditional settings batches", () => {
    const deferred = <T>() => {
      let resolve!: (value: T) => void;
      let reject!: (error: unknown) => void;
      const promise = new Promise<T>((accept, fail) => {
        resolve = accept;
        reject = fail;
      });
      return { promise, resolve, reject };
    };
    const settingsAt = (index: number): AdvancedSettings => {
      const intent = bridge.mutateAtRevision.mock.calls[index]?.[1];
      if (intent?.kind !== "setSettings") throw new Error("expected a settings batch");
      return intent.settings;
    };
    const settle = async () => {
      for (let i = 0; i < 12; i += 1) await Promise.resolve();
    };
    beforeEach(() => {
      useAppStore.setState({ hydrated: true, stateRevision: 7, settings: DEFAULT_SETTINGS });
      mockRevision = 7;
    });

    it("coalesces one tick, binds the exact snapshot revision and gives each caller a promise", async () => {
      const reply = deferred<StateSnapshot>();
      bridge.mutateAtRevision.mockReturnValue(reply.promise);
      const { setSetting } = useAppStore.getState();
      const first = setSetting("tunMtu", 1300);
      const second = setSetting("tunMtu", 1400);
      const third = setSetting("socksUsername", undefined);
      expect(first).not.toBe(second);
      expect(second).not.toBe(third);
      await settle();
      expect(bridge.mutateAtRevision).toHaveBeenCalledExactlyOnceWith(7, {
        kind: "setSettings",
        settings: { ...DEFAULT_SETTINGS, tunMtu: 1400, socksUsername: undefined },
      });
      expect(bridge.mutate).not.toHaveBeenCalled();
      reply.resolve(snap(makeState({ settings: settingsAt(0) }), 8));
      await Promise.all([first, second, third]);
      expect(useAppStore.getState().settings.tunMtu).toBe(1400);
    });

    it("keeps in-flight edits and queued per-app sets/removals in independent batches", async () => {
      const firstReply = deferred<StateSnapshot>();
      const secondReply = deferred<StateSnapshot>();
      bridge.mutateAtRevision
        .mockReturnValueOnce(firstReply.promise)
        .mockReturnValueOnce(secondReply.promise);
      useAppStore.setState({
        settings: { ...DEFAULT_SETTINGS, appFilter: { "exe:remove": "bypass" } },
      });
      const { setAppFilterMode } = useAppStore.getState();
      const first = setAppFilterMode("exe:same", "bypass");
      const retained = setAppFilterMode("exe:retained", "force-proxy");
      await settle();
      const second = setAppFilterMode("exe:same", "force-proxy");
      const third = setAppFilterMode("exe:other", "bypass");
      const removal = setAppFilterMode("exe:remove", null);
      const undone = setAppFilterMode("exe:temporary", "bypass");
      const undo = setAppFilterMode("exe:temporary", null);
      let queuedSettled = false;
      void second.then(() => {
        queuedSettled = true;
      });
      expect(bridge.mutateAtRevision).toHaveBeenCalledTimes(1);
      firstReply.resolve(snap(makeState({ settings: settingsAt(0) }), 8));
      await first;
      await settle();
      expect(queuedSettled).toBe(false);
      expect(bridge.mutateAtRevision.mock.calls[1][0]).toBe(8);
      expect(settingsAt(1).appFilter).toEqual({
        "exe:same": "force-proxy",
        "exe:retained": "force-proxy",
        "exe:other": "bypass",
      });
      secondReply.resolve(snap(makeState({ settings: settingsAt(1) }), 9));
      await Promise.all([retained, second, third, removal, undone, undo]);
      expect(queuedSettled).toBe(true);
      expect(bridge.mutateAtRevision).toHaveBeenCalledTimes(2);
    });

    it("builds queued nested edits on a newer external snapshot, never a late old success", async () => {
      const firstReply = deferred<StateSnapshot>();
      const secondReply = deferred<StateSnapshot>();
      bridge.mutateAtRevision
        .mockReturnValueOnce(firstReply.promise)
        .mockReturnValueOnce(secondReply.promise);
      const { setCoreFor, setTunFor, patchRequestIdentity, setAppFilterMode } =
        useAppStore.getState();
      const first = setCoreFor("vless", "sing-box");
      await settle();
      const queued = [
        setCoreFor("trojan", "sing-box"),
        setTunFor("xray", "hev"),
        patchRequestIdentity({ sendHwid: false }),
        setAppFilterMode("exe:remove", null),
        setAppFilterMode("exe:queued", "force-proxy"),
      ];
      const external = {
        ...DEFAULT_SETTINGS,
        coreByProtocol: { vless: "xray", vmess: "sing-box" },
        tunByCore: { "sing-box": "singbox-tun" },
        requestIdentity: { ...DEFAULT_SETTINGS.requestIdentity, userAgent: "ExampleClient/1" },
        appFilter: { "exe:external": "bypass", "exe:remove": "force-proxy" },
      } satisfies AdvancedSettings;
      bridge.readState.mockResolvedValueOnce(snap(makeState({ settings: external }), 10));
      await useAppStore.getState().refreshState();
      firstReply.resolve(snap(makeState({ settings: settingsAt(0) }), 8));
      await first;
      await settle();
      expect(bridge.mutateAtRevision.mock.calls[1][0]).toBe(10);
      expect(settingsAt(1).coreByProtocol).toEqual({
        vless: "xray",
        vmess: "sing-box",
        trojan: "sing-box",
      });
      expect(settingsAt(1).tunByCore).toEqual({ "sing-box": "singbox-tun", xray: "hev" });
      expect(settingsAt(1).appFilter).toEqual({
        "exe:external": "bypass",
        "exe:queued": "force-proxy",
      });
      expect(settingsAt(1).requestIdentity).toMatchObject({
        userAgent: "ExampleClient/1",
        sendHwid: false,
      });
      secondReply.resolve(snap(makeState({ settings: settingsAt(1) }), 11));
      await Promise.all(queued);
    });

    it.each([
      "conflict",
      "lost reply",
    ])("never replays a %s batch and dispatches queued operations only after canonical recovery", async (kind) => {
      const { CommandFailure } = await import("./errors");
      const original =
        kind === "conflict"
          ? new CommandFailure("revisionConflict", "concurrent write")
          : new Error("reply lost");
      const firstReply = deferred<StateSnapshot>();
      const recovery = deferred<StateSnapshot>();
      const secondReply = deferred<StateSnapshot>();
      bridge.mutateAtRevision
        .mockReturnValueOnce(firstReply.promise)
        .mockReturnValueOnce(secondReply.promise);
      bridge.readState.mockReturnValueOnce(recovery.promise);
      const first = useAppStore.getState().setAppFilterMode("exe:failed", "bypass");
      const failure = first.catch((error: unknown) => error);
      await settle();
      const queued = useAppStore.getState().setAppFilterMode("exe:remove", null);
      const added = useAppStore.getState().setAppFilterMode("exe:queued", "force-proxy");
      firstReply.reject(original);
      await settle();
      expect(bridge.mutateAtRevision).toHaveBeenCalledTimes(1);
      recovery.resolve(
        snap(
          makeState({
            settings: {
              ...DEFAULT_SETTINGS,
              appFilter: {
                "exe:external": "bypass",
                "exe:remove": "force-proxy",
                ...(kind === "lost reply" ? { "exe:failed": "bypass" as const } : {}),
              },
            },
          }),
          9,
        ),
      );
      expect(await failure).toMatchObject({ cause: original });
      await settle();
      expect(bridge.mutateAtRevision.mock.calls[1][0]).toBe(9);
      expect(settingsAt(1).appFilter).toEqual({
        "exe:external": "bypass",
        "exe:queued": "force-proxy",
        ...(kind === "lost reply" ? { "exe:failed": "bypass" } : {}),
      });
      const { translateCurrent } = await import("../i18n");
      expect(useAppStore.getState().toasts.map((toast) => toast.msg)).toEqual([
        translateCurrent(
          kind === "conflict" ? "store.settings.revisionConflict" : "store.settings.unconfirmed",
        ),
      ]);
      secondReply.resolve(snap(makeState({ settings: settingsAt(1) }), 10));
      await Promise.all([queued, added]);
      expect(bridge.mutateAtRevision).toHaveBeenCalledTimes(2);
      expect(bridge.mutate).not.toHaveBeenCalled();
    });

    it("rejects every promise in a failed batch without poisoning the next batch result", async () => {
      const original = new Error("reply lost");
      bridge.mutateAtRevision.mockRejectedValueOnce(original);
      bridge.readState.mockResolvedValueOnce(snap(makeState(), 8));
      const { setSetting } = useAppStore.getState();
      const first = setSetting("tunMtu", 1300);
      const second = setSetting("mux", true);
      const outcomes = await Promise.allSettled([first, second]);
      expect(outcomes).toEqual([
        { status: "rejected", reason: expect.objectContaining({ cause: original }) },
        { status: "rejected", reason: expect.objectContaining({ cause: original }) },
      ]);
      expect(bridge.mutateAtRevision).toHaveBeenCalledTimes(1);
      bridge.mutateAtRevision.mockResolvedValueOnce(snap(makeState(), 9));
      await setSetting("tunMtu", 1500);
      expect(bridge.mutateAtRevision.mock.calls[1][0]).toBe(8);
    });

    it("conflicts with an unseen backend write after the last read instead of pairing stale settings with its revision", async () => {
      const { CommandFailure } = await import("./errors");
      bridge.mutateAtRevision.mockImplementation(async (expectedRevision) => {
        expect(expectedRevision).toBe(7);
        throw new CommandFailure("revisionConflict", "backend is at revision 8");
      });
      const external = {
        ...DEFAULT_SETTINGS,
        tunMtu: 1450,
        appFilter: { "exe:external": "bypass" as const },
      };
      bridge.readState.mockResolvedValueOnce(snap(makeState({ settings: external }), 8));
      const error = await useAppStore
        .getState()
        .setSetting("tunMtu", 1300)
        .catch((error: unknown) => error);
      expect(error).toMatchObject({ cause: { code: "revisionConflict" } });
      expect(useAppStore.getState().settings).toMatchObject(external);
      expect(bridge.mutateAtRevision).toHaveBeenCalledTimes(1);
      expect(bridge.readState).toHaveBeenCalledTimes(1);
    });

    it("fails queued and subsequent edits closed after failed recovery, preserving the original error", async () => {
      const reply = deferred<StateSnapshot>();
      const original = new Error("original lost reply");
      bridge.mutateAtRevision.mockReturnValueOnce(reply.promise);
      bridge.readState.mockRejectedValueOnce(new Error("read unavailable"));
      const first = useAppStore.getState().setSetting("tunMtu", 1300);
      const failure = first.catch((error: unknown) => error);
      await settle();
      const queued = useAppStore.getState().setAppFilterMode("queued", "bypass");
      reply.reject(original);
      expect(await failure).toMatchObject({ cause: original, message: original.message });
      await expect(queued).rejects.toThrow("fresh canonical state");
      await expect(useAppStore.getState().setSetting("tunMtu", 1400)).rejects.toThrow(
        "fresh canonical state",
      );
      expect(bridge.mutateAtRevision).toHaveBeenCalledTimes(1);
      bridge.readState.mockResolvedValueOnce(snap(makeState(), 8));
      await useAppStore.getState().refreshState();
      bridge.mutateAtRevision.mockResolvedValueOnce(
        snap(makeState({ settings: { ...DEFAULT_SETTINGS, tunMtu: 1450 } }), 9),
      );
      await useAppStore.getState().setSetting("tunMtu", 1450);
      expect(bridge.mutateAtRevision).toHaveBeenCalledTimes(2);
    });

    it("does not let a read started before the failure unblock edits after recovery fails", async () => {
      const oldRead = deferred<StateSnapshot>();
      const recovery = deferred<StateSnapshot>();
      const original = new Error("reply lost after commit");
      bridge.readState.mockReturnValueOnce(oldRead.promise).mockReturnValueOnce(recovery.promise);
      const refresh = useAppStore.getState().refreshState();
      bridge.mutateAtRevision.mockRejectedValueOnce(original);
      const first = useAppStore.getState().setSetting("tunMtu", 1300);
      const failure = first.catch((error: unknown) => error);
      await settle();
      const queued = useAppStore.getState().setSetting("tunMtu", 1400);
      oldRead.resolve(snap(makeState(), 7));
      await refresh;
      recovery.reject(new Error("recovery unavailable"));
      expect(await failure).toMatchObject({ cause: original });
      await expect(queued).rejects.toThrow("fresh canonical state");
      expect(bridge.mutateAtRevision).toHaveBeenCalledTimes(1);
      const messages = useAppStore.getState().toasts.map((toast) => toast.msg);
      expect(messages[0]).toContain("settings save could not be confirmed");
      expect(messages[1]).toContain("Settings were not sent");
    });

    it("bounds recovery, rejects waiting edits, and only admits new edits after the late read applies", async () => {
      vi.useFakeTimers();
      try {
        const recovery = deferred<StateSnapshot>();
        const original = new Error("reply lost");
        bridge.mutateAtRevision.mockRejectedValueOnce(original);
        bridge.readState.mockReturnValueOnce(recovery.promise);
        const first = useAppStore.getState().setSetting("tunMtu", 1300);
        const failure = first.catch((error: unknown) => error);
        await settle();
        const queued = useAppStore.getState().setSetting("tunMtu", 1400);
        await vi.advanceTimersByTimeAsync(5_000);
        expect(await failure).toMatchObject({ cause: original });
        await expect(queued).rejects.toThrow("fresh canonical state");
        expect(bridge.mutateAtRevision).toHaveBeenCalledTimes(1);
        recovery.resolve(snap(makeState({ settings: { ...DEFAULT_SETTINGS, tunMtu: 1500 } }), 8));
        await settle();
        expect(useAppStore.getState().settings.tunMtu).toBe(1500);
        bridge.mutateAtRevision.mockResolvedValueOnce(snap(makeState(), 9));
        await useAppStore.getState().setAppFilterMode("new", "bypass");
        expect(bridge.mutateAtRevision.mock.calls[1][0]).toBe(8);
        expect(settingsAt(1).tunMtu).toBe(1500);
      } finally {
        vi.useRealTimers();
      }
    });

    it("does not use an older recovery snapshot after a newer read has applied", async () => {
      const recovery = deferred<StateSnapshot>();
      bridge.mutateAtRevision.mockRejectedValueOnce(new Error("lost reply"));
      bridge.readState.mockReturnValueOnce(recovery.promise);
      const failed = useAppStore
        .getState()
        .setSetting("tunMtu", 1300)
        .catch((error: unknown) => error);
      await settle();
      const queued = useAppStore.getState().setAppFilterMode("new", "bypass");
      bridge.readState.mockResolvedValueOnce(
        snap(makeState({ settings: { ...DEFAULT_SETTINGS, tunMtu: 1550 } }), 12),
      );
      await useAppStore.getState().refreshState();
      recovery.resolve(snap(makeState({ settings: { ...DEFAULT_SETTINGS, tunMtu: 1400 } }), 8));
      bridge.mutateAtRevision.mockResolvedValueOnce(snap(makeState(), 13));
      await failed;
      await queued;
      expect(bridge.mutateAtRevision.mock.calls[1][0]).toBe(12);
      expect(settingsAt(1).tunMtu).toBe(1550);
    });

    it("does not dispatch before the startup read applies or after a failed hydration", async () => {
      useAppStore.setState({ hydrated: false });
      const startup = deferred<StateSnapshot>();
      bridge.readState.mockReturnValueOnce(startup.promise);
      const hydration = useAppStore.getState().hydrate();
      await expect(useAppStore.getState().setSetting("tunMtu", 1300)).rejects.toThrow(
        "fresh canonical state",
      );
      expect(bridge.mutateAtRevision).not.toHaveBeenCalled();
      const startupNotice = useAppStore.getState().toasts.at(-1)?.msg;
      expect(startupNotice).toContain("Settings were not sent");
      expect(startupNotice).not.toContain("confirmed");
      startup.resolve(
        snap(makeState({ version: "test", settings: { ...DEFAULT_SETTINGS, tunMtu: 1450 } }), 20),
      );
      await hydration;
      bridge.mutateAtRevision.mockResolvedValueOnce(snap(makeState(), 21));
      await useAppStore.getState().setAppFilterMode("app", "bypass");
      expect(bridge.mutateAtRevision.mock.calls[0][0]).toBe(20);
      expect(settingsAt(0).tunMtu).toBe(1450);
      useAppStore.setState({ hydrateError: "unreadable" });
      await expect(useAppStore.getState().setSetting("tunMtu", 1300)).rejects.toThrow(
        "fresh canonical state",
      );
      expect(bridge.mutateAtRevision).toHaveBeenCalledTimes(1);
    });
  });

  describe("mutation outcomes", () => {
    const group = (id: string) => ({ id, name: id });
    const threeGroups = () => [group("a"), group("b"), group("c")];

    it("a lost Mutate reply re-reads canonical state, keeps the rejection and never re-dispatches", async () => {
      useAppStore.setState({ groups: threeGroups(), profiles: [], settings: DEFAULT_SETTINGS });
      // The backend committed the reorder; only the reply was lost.
      bridge.readState.mockResolvedValue(
        snap(makeState({ groups: [group("b"), group("c"), group("a")] })),
      );
      bridge.mutate.mockRejectedValueOnce(new Error("connection lost"));

      await expect(useAppStore.getState().reorderGroups(0, 2)).rejects.toThrow("connection lost");

      expect(bridge.mutate).toHaveBeenCalledTimes(1);
      expect(bridge.readState).toHaveBeenCalledTimes(1);
      expect(useAppStore.getState().groups.map((g) => g.id)).toEqual(["b", "c", "a"]);
    });

    it("a failed canonical re-read does not mask the original write error and does not replay", async () => {
      useAppStore.setState({ groups: threeGroups(), profiles: [], settings: DEFAULT_SETTINGS });
      bridge.readState.mockRejectedValueOnce(new Error("state unreadable"));
      bridge.mutate.mockRejectedValueOnce(new Error("write lost"));

      await expect(useAppStore.getState().reorderGroups(0, 2)).rejects.toThrow("write lost");

      expect(bridge.mutate).toHaveBeenCalledTimes(1);
      expect(useAppStore.getState().groups.map((g) => g.id)).toEqual(["a", "b", "c"]);
    });

    it("a reload only hydrates and never replays a mutation or a backup import", async () => {
      bridge.readState.mockResolvedValue(snap(makeState({ groups: threeGroups(), version: "1" })));
      await useAppStore.getState().hydrate();
      expect(bridge.mutate).not.toHaveBeenCalled();
      expect(bridge.importBackup).not.toHaveBeenCalled();
      expect(bridge.importBackupAtRevision).not.toHaveBeenCalled();
      expect(useAppStore.getState().groups.map((g) => g.id)).toEqual(["a", "b", "c"]);
    });

    it("an explicit second reorder is a new dispatch, applied to the canonical state", async () => {
      useAppStore.setState({ groups: threeGroups(), profiles: [], settings: DEFAULT_SETTINGS });
      bridge.readState.mockResolvedValue(
        snap(makeState({ groups: [group("b"), group("c"), group("a")] })),
      );
      bridge.mutate.mockRejectedValueOnce(new Error("connection lost"));
      await expect(useAppStore.getState().reorderGroups(0, 2)).rejects.toThrow("connection lost");

      await useAppStore.getState().reorderGroups(0, 2);

      expect(bridge.mutate).toHaveBeenCalledTimes(2);
      expect(bridge.mutate.mock.calls.map(([intent]) => intent.kind)).toEqual([
        "reorderGroups",
        "reorderGroups",
      ]);
      // The backend mutation also ensures the base group, hence "g-main" first.
      expect(useAppStore.getState().groups.map((g) => g.id)).toEqual(["g-main", "c", "a", "b"]);
    });

    it("clone generates a fresh entity id only on a new explicit dispatch", async () => {
      const src = makeVless({ meta: { id: "p1" } });
      useAppStore.setState({
        profiles: [src],
        groups: [],
        subscriptions: [],
        settings: DEFAULT_SETTINGS,
        activeId: null,
      });
      bridge.readState.mockResolvedValue(snap(makeState({ profiles: [src] })));
      bridge.mutate.mockRejectedValueOnce(new Error("connection lost"));
      await expect(useAppStore.getState().cloneProfile("p1")).rejects.toThrow("connection lost");

      await useAppStore.getState().cloneProfile("p1");

      const cloneIds = bridge.mutate.mock.calls
        .map(([intent]) => intent)
        .filter((intent) => intent.kind === "cloneProfile")
        .map((intent) => intent.newId);
      expect(cloneIds).toHaveLength(2);
      expect(cloneIds[1]).not.toBe(cloneIds[0]);
    });

    it("an ambiguous backup Replace re-reads canonical state and never stops the service from the client", async () => {
      const p1 = makeVless({ meta: { id: "p1" } });
      useAppStore.setState({
        ...makeState({ profiles: [p1], activeId: "p1" }),
        service: { ...DEFAULT_STATUS, state: "connected", activeId: "p1" },
      });
      bridge.readState.mockResolvedValue(snap(makeState({ groups: [group("imported")] })));
      bridge.importBackup.mockRejectedValueOnce(new Error("response lost"));

      await expect(
        useAppStore.getState().importBackup(JSON.stringify(makeState()), "replace"),
      ).rejects.toThrow("response lost");

      expect(bridge.importBackupAtRevision).toHaveBeenCalledTimes(1);
      // The conditional replace stops the service only after its commit
      // lands (backend side); an ambiguous outcome stops nothing here.
      expect(bridge.stop).not.toHaveBeenCalled();
      expect(bridge.start).not.toHaveBeenCalled();
      expect(useAppStore.getState().service.state).toBe("connected");
      expect(useAppStore.getState().groups.map((g) => g.id)).toEqual(["imported"]);
    });

    it("an ambiguous backup Merge re-reads canonical state and never re-dispatches the import", async () => {
      useAppStore.setState({ ...makeState(), toasts: [] });
      bridge.readState.mockResolvedValue(snap(makeState({ groups: [group("merged")] })));
      bridge.importBackup.mockRejectedValueOnce(new Error("response lost"));

      await expect(
        useAppStore.getState().importBackup(JSON.stringify(makeState()), "merge"),
      ).rejects.toThrow("response lost");

      expect(bridge.importBackup).toHaveBeenCalledTimes(1);
      expect(bridge.start).not.toHaveBeenCalled();
      expect(useAppStore.getState().groups.map((g) => g.id)).toEqual(["merged"]);
    });

    it("a stale conditional backup import conflicts without stopping the service or falling back", async () => {
      const { CommandFailure } = await import("./errors");
      useAppStore.setState({
        ...makeState({ profiles: [makeVless({ meta: { id: "p1" } })], activeId: "p1" }),
        stateRevision: 7,
        service: { ...DEFAULT_STATUS, state: "connected", activeId: "p1" },
        toasts: [],
      });
      bridge.readState.mockResolvedValue(snap(makeState({ groups: [group("current")] }), 9));
      bridge.importBackupAtRevision.mockRejectedValueOnce(
        new CommandFailure("revisionConflict", "state changed concurrently"),
      );

      await expect(
        useAppStore.getState().importBackup(JSON.stringify(makeState()), "replace"),
      ).rejects.toThrow("state changed concurrently");

      expect(bridge.importBackupAtRevision).toHaveBeenCalledTimes(1);
      expect(bridge.importBackupAtRevision.mock.calls[0][0]).toBe(7);
      expect(bridge.importBackup).not.toHaveBeenCalled();
      expect(bridge.stop).not.toHaveBeenCalled();
      expect(bridge.start).not.toHaveBeenCalled();
      expect(useAppStore.getState().toasts.map((x) => x.msg)).toEqual([
        expect.stringContaining("State changed before"),
      ]);
      expect(useAppStore.getState().groups.map((g) => g.id)).toEqual(["current"]);
    });

    it("a delayed re-read from a failed write does not overwrite a newer successful write", async () => {
      useAppStore.setState({ groups: threeGroups(), profiles: [], settings: DEFAULT_SETTINGS });
      let resolveStaleRead!: (state: StateSnapshot) => void;
      const staleRead = new Promise<StateSnapshot>((resolve) => {
        resolveStaleRead = resolve;
      });
      bridge.readState.mockImplementationOnce(() => staleRead);
      bridge.mutate.mockRejectedValueOnce(new Error("lost A"));

      const a = useAppStore.getState().reorderGroups(0, 2);
      const aFailure = expect(a).rejects.toThrow("lost A");
      await vi.waitFor(() => expect(bridge.readState).toHaveBeenCalledTimes(1));

      await useAppStore.getState().reorderGroups(0, 2);
      const afterB = useAppStore.getState().groups.map((g) => g.id);

      resolveStaleRead(snap(makeState({ groups: [group("b"), group("c"), group("a")] }), 0));
      await aFailure;

      expect(useAppStore.getState().groups.map((g) => g.id)).toEqual(afterB);
      expect(afterB).not.toEqual(["b", "c", "a"]);
    });

    it("when the newer write also fails, only its own re-read applies, not the older delayed one", async () => {
      useAppStore.setState({ groups: threeGroups(), profiles: [], settings: DEFAULT_SETTINGS });
      let resolveStaleRead!: (state: StateSnapshot) => void;
      const staleRead = new Promise<StateSnapshot>((resolve) => {
        resolveStaleRead = resolve;
      });
      bridge.readState.mockImplementationOnce(() => staleRead);
      bridge.readState.mockResolvedValueOnce(
        snap(makeState({ groups: [group("c"), group("a"), group("b")] }), 2),
      );
      bridge.mutate.mockRejectedValueOnce(new Error("lost A"));
      bridge.mutate.mockRejectedValueOnce(new Error("lost B"));

      const a = useAppStore.getState().reorderGroups(0, 2);
      const aFailure = expect(a).rejects.toThrow("lost A");
      await vi.waitFor(() => expect(bridge.readState).toHaveBeenCalledTimes(1));

      await expect(useAppStore.getState().reorderGroups(0, 2)).rejects.toThrow("lost B");
      expect(useAppStore.getState().groups.map((g) => g.id)).toEqual(["c", "a", "b"]);

      resolveStaleRead(snap(makeState({ groups: [group("b"), group("c"), group("a")] }), 1));
      await aFailure;

      expect(useAppStore.getState().groups.map((g) => g.id)).toEqual(["c", "a", "b"]);
    });

    it("a daemon subApplied refresh invalidates a pending failed-write re-read", async () => {
      let push: ((info: SubAppliedEvent) => void) | null = null;
      bridge.onSubApplied.mockImplementation((cb) => {
        push = cb;
        return () => {};
      });
      await useAppStore.getState().hydrate();
      expect(push).not.toBeNull();

      useAppStore.setState({ groups: threeGroups(), profiles: [], settings: DEFAULT_SETTINGS });
      let resolveStaleRead!: (state: StateSnapshot) => void;
      const staleRead = new Promise<StateSnapshot>((resolve) => {
        resolveStaleRead = resolve;
      });
      bridge.readState.mockImplementationOnce(() => staleRead);
      bridge.mutate.mockRejectedValueOnce(new Error("lost A"));

      const readsBefore = bridge.readState.mock.calls.length;
      const a = useAppStore.getState().reorderGroups(0, 2);
      const aFailure = expect(a).rejects.toThrow("lost A");
      await vi.waitFor(() => expect(bridge.readState.mock.calls.length).toBe(readsBefore + 1));

      // The daemon applies a subscription headlessly and pushes the refresh
      // while the failed write's recovery re-read is still in flight.
      const fresh = makeVless({ meta: { id: "fresh", subId: "s1" } });
      const sub = makeSub({ id: "s1", count: 1 });
      bridge.readState.mockResolvedValueOnce(
        snap(makeState({ profiles: [fresh], subscriptions: [sub], groups: [group("g-main")] }), 1),
      );
      (push as unknown as (info: SubAppliedEvent) => void)({
        subId: "s1",
        remarks: "Sub",
        count: 1,
      });
      await vi.waitFor(() => {
        expect(useAppStore.getState().profiles.map((p) => p.meta.id)).toEqual(["fresh"]);
      });

      // The delayed recovery snapshot must not replace the refreshed state,
      // and the original write failure still surfaces to its caller.
      resolveStaleRead(snap(makeState({ groups: [group("b"), group("c"), group("a")] }), 0));
      await aFailure;

      expect(useAppStore.getState().profiles.map((p) => p.meta.id)).toEqual(["fresh"]);
      expect(useAppStore.getState().groups.map((g) => g.id)).toEqual(["g-main"]);
    });

    it("a daemon assetsUpdated refresh applies the full state and invalidates a pending recovery", async () => {
      let push: ((info: AssetsUpdatedEvent) => void) | null = null;
      bridge.onAssetsUpdated.mockImplementation((cb) => {
        push = cb;
        return () => {};
      });
      await useAppStore.getState().hydrate();
      expect(push).not.toBeNull();

      // A write whose reply was lost may have committed; its recovery re-read
      // captures the pre-write groups pending while the assets push lands.
      useAppStore.setState({ groups: threeGroups(), profiles: [], settings: DEFAULT_SETTINGS });
      let resolveStaleRead!: (state: StateSnapshot) => void;
      const staleRead = new Promise<StateSnapshot>((resolve) => {
        resolveStaleRead = resolve;
      });
      bridge.readState.mockImplementationOnce(() => staleRead);
      bridge.mutate.mockRejectedValueOnce(new Error("lost A"));
      const readsBefore = bridge.readState.mock.calls.length;
      const a = useAppStore.getState().reorderGroups(0, 2);
      const aFailure = expect(a).rejects.toThrow("lost A");
      await vi.waitFor(() => expect(bridge.readState.mock.calls.length).toBe(readsBefore + 1));

      // The assets push re-reads canonical state — including the committed
      // reorder — and must apply all of it, not only assets/settings.
      bridge.readState.mockResolvedValueOnce(
        snap(makeState({ groups: [group("c"), group("a"), group("b")] }), 1),
      );
      (push as unknown as (info: AssetsUpdatedEvent) => void)({
        remarks: ["geoip.dat"],
        restartPending: false,
      });
      await vi.waitFor(() => {
        expect(useAppStore.getState().groups.map((g) => g.id)).toEqual(["c", "a", "b"]);
      });

      resolveStaleRead(snap(makeState({ groups: [group("b"), group("c"), group("a")] }), 0));
      await aFailure;
      expect(useAppStore.getState().groups.map((g) => g.id)).toEqual(["c", "a", "b"]);
    });

    it("a delayed assets read does not overwrite a mutation that landed while it was pending", async () => {
      let push: ((info: AssetsUpdatedEvent) => void) | null = null;
      bridge.onAssetsUpdated.mockImplementation((cb) => {
        push = cb;
        return () => {};
      });
      await useAppStore.getState().hydrate();
      expect(push).not.toBeNull();

      useAppStore.setState({ groups: threeGroups(), profiles: [], settings: DEFAULT_SETTINGS });
      let resolveRead!: (snapshot: StateSnapshot) => void;
      const pendingRead = new Promise<StateSnapshot>((resolve) => {
        resolveRead = resolve;
      });
      bridge.readState.mockImplementationOnce(() => pendingRead);
      const readsBefore = bridge.readState.mock.calls.length;
      (push as unknown as (info: AssetsUpdatedEvent) => void)({
        remarks: ["geoip.dat"],
        restartPending: false,
      });
      await vi.waitFor(() => expect(bridge.readState.mock.calls.length).toBe(readsBefore + 1));

      // A later mutation succeeds and lands on screen while the assets read
      // is still in flight.
      await useAppStore.getState().reorderGroups(0, 2);
      const afterMutation = useAppStore.getState().groups.map((g) => g.id);

      // The stale assets snapshot (pre-mutation groups) must not restore them.
      resolveRead(snap(makeState({ groups: threeGroups() }), 0));
      await vi.waitFor(() => {
        expect(
          useAppStore.getState().recentActivity.some((e) => e.text.includes("geoip.dat")),
        ).toBe(true);
      });
      expect(useAppStore.getState().groups.map((g) => g.id)).toEqual(afterMutation);
    });
  });

  describe("snapshot ordering", () => {
    const group = (id: string) => ({ id, name: id });
    const deferred = <T>() => {
      let resolve!: (value: T) => void;
      const promise = new Promise<T>((res) => {
        resolve = res;
      });
      return { promise, resolve };
    };
    const stateA = () =>
      makeState({ groups: [group("a-renamed"), group("b"), group("c")], version: "1" });
    const stateB = () =>
      makeState({ groups: [group("a-renamed"), group("b-renamed"), group("c")], version: "1" });
    const groupIds = () => useAppStore.getState().groups.map((g) => g.id);

    it("two successful mutations completing in reverse order keep the newer snapshot", async () => {
      useAppStore.setState({ ...makeState({ version: "1" }) });
      const dA = deferred<StateSnapshot>();
      const dB = deferred<StateSnapshot>();
      bridge.mutate.mockImplementation((intent) =>
        intent.kind === "renameGroup" && intent.id === "a" ? dA.promise : dB.promise,
      );

      const a = useAppStore.getState().renameGroup("a", "Alpha");
      const b = useAppStore.getState().renameGroup("b", "Beta");

      // B committed second on the backend but its reply lands first here.
      dB.resolve(snap(stateB(), 2));
      await b;
      expect(groupIds()).toEqual(["a-renamed", "b-renamed", "c"]);

      dA.resolve(snap(stateA(), 1));
      await a;
      expect(groupIds()).toEqual(["a-renamed", "b-renamed", "c"]);
      expect(bridge.mutate).toHaveBeenCalledTimes(2);
    });

    it("two successful mutations completing in order apply each snapshot", async () => {
      useAppStore.setState({ ...makeState({ version: "1" }) });
      const dA = deferred<StateSnapshot>();
      const dB = deferred<StateSnapshot>();
      bridge.mutate.mockImplementation((intent) =>
        intent.kind === "renameGroup" && intent.id === "a" ? dA.promise : dB.promise,
      );

      const a = useAppStore.getState().renameGroup("a", "Alpha");
      const b = useAppStore.getState().renameGroup("b", "Beta");

      dA.resolve(snap(stateA(), 1));
      await a;
      expect(groupIds()).toEqual(["a-renamed", "b", "c"]);

      dB.resolve(snap(stateB(), 2));
      await b;
      expect(groupIds()).toEqual(["a-renamed", "b-renamed", "c"]);
    });

    it("a delayed hydrate read cannot overwrite a newer mutation snapshot", async () => {
      useAppStore.setState({ ...makeState({ version: "1" }) });
      const dHydrate = deferred<StateSnapshot>();
      bridge.readState.mockImplementationOnce(() => dHydrate.promise);
      const hydrating = useAppStore.getState().hydrate();

      bridge.mutate.mockResolvedValueOnce(snap(stateB(), 2));
      await useAppStore.getState().renameGroup("b", "Beta");
      expect(groupIds()).toEqual(["a-renamed", "b-renamed", "c"]);

      dHydrate.resolve(snap(makeState({ groups: [group("hydrated")], version: "1" }), 1));
      await hydrating;

      expect(useAppStore.getState().hydrated).toBe(true);
      expect(groupIds()).toEqual(["a-renamed", "b-renamed", "c"]);
      // The stale hydrate snapshot must not drive a wholesale migration write.
      expect(bridge.mutate).toHaveBeenCalledTimes(1);
    });

    it("a delayed daemon-push read cannot overwrite a newer mutation snapshot", async () => {
      let push: ((info: SubAppliedEvent) => void) | null = null;
      bridge.onSubApplied.mockImplementation((cb) => {
        push = cb;
        return () => {};
      });
      bridge.readState.mockResolvedValueOnce(snap(makeState({ version: "1" }), 0));
      await useAppStore.getState().hydrate();
      expect(push).not.toBeNull();

      const dPush = deferred<StateSnapshot>();
      bridge.readState.mockImplementationOnce(() => dPush.promise);
      (push as unknown as (info: SubAppliedEvent) => void)({
        subId: "s1",
        remarks: "Sub",
        count: 1,
      });
      await vi.waitFor(() => expect(bridge.readState).toHaveBeenCalledTimes(2));

      bridge.mutate.mockResolvedValueOnce(snap(stateB(), 2));
      await useAppStore.getState().renameGroup("b", "Beta");

      dPush.resolve(snap(stateA(), 1));
      await new Promise((resolve) => setTimeout(resolve, 0));
      await new Promise((resolve) => setTimeout(resolve, 0));

      expect(groupIds()).toEqual(["a-renamed", "b-renamed", "c"]);
    });

    it("a backup import completing after a newer mutation does not overwrite it", async () => {
      useAppStore.setState({ ...makeState({ version: "1" }), toasts: [] });
      const dImport = deferred<Awaited<ReturnType<Bridge["importBackup"]>>>();
      bridge.importBackup.mockImplementationOnce(() => dImport.promise);
      const importing = useAppStore.getState().importBackup(JSON.stringify(makeState()), "merge");

      bridge.mutate.mockResolvedValueOnce(snap(stateB(), 3));
      await useAppStore.getState().renameGroup("b", "Beta");

      dImport.resolve({
        state: stateA(),
        skippedProfiles: 0,
        revision: 2,
      });
      await importing;

      expect(groupIds()).toEqual(["a-renamed", "b-renamed", "c"]);
      expect(bridge.importBackup).toHaveBeenCalledTimes(1);
    });

    it("a backup import completing last with the newest revision applies", async () => {
      useAppStore.setState({ ...makeState({ version: "1" }), toasts: [] });
      const dImport = deferred<Awaited<ReturnType<Bridge["importBackup"]>>>();
      bridge.importBackup.mockImplementationOnce(() => dImport.promise);
      const importing = useAppStore.getState().importBackup(JSON.stringify(makeState()), "merge");

      bridge.mutate.mockResolvedValueOnce(snap(stateA(), 2));
      await useAppStore.getState().renameGroup("a", "Alpha");
      expect(groupIds()).toEqual(["a-renamed", "b", "c"]);

      dImport.resolve({
        state: stateB(),
        skippedProfiles: 0,
        revision: 3,
      });
      await importing;

      expect(groupIds()).toEqual(["a-renamed", "b-renamed", "c"]);
      expect(bridge.importBackup).toHaveBeenCalledTimes(1);
    });

    it("failed-write re-read, successful write and hydrate racing keep the newest generation only", async () => {
      useAppStore.setState({ ...makeState({ version: "1" }), toasts: [] });
      const dReRead = deferred<StateSnapshot>();
      const dHydrate = deferred<StateSnapshot>();
      bridge.readState.mockImplementationOnce(() => dReRead.promise);
      bridge.readState.mockImplementationOnce(() => dHydrate.promise);
      bridge.mutate.mockRejectedValueOnce(new Error("lost A"));

      const a = useAppStore.getState().renameGroup("a", "Alpha");
      const aFailure = expect(a).rejects.toThrow("lost A");
      await vi.waitFor(() => expect(bridge.readState).toHaveBeenCalledTimes(1));

      const hydrating = useAppStore.getState().hydrate();
      await vi.waitFor(() => expect(bridge.readState).toHaveBeenCalledTimes(2));

      bridge.mutate.mockResolvedValueOnce(snap(stateB(), 2));
      await useAppStore.getState().renameGroup("b", "Beta");
      expect(groupIds()).toEqual(["a-renamed", "b-renamed", "c"]);

      dReRead.resolve(snap(stateA(), 1));
      await aFailure;
      dHydrate.resolve(snap(makeState({ groups: [group("hydrated")], version: "1" }), 1));
      await hydrating;

      expect(useAppStore.getState().hydrated).toBe(true);
      expect(groupIds()).toEqual(["a-renamed", "b-renamed", "c"]);
      // A (failed), B (successful): no replay, no hydrate migration write.
      expect(bridge.mutate).toHaveBeenCalledTimes(2);
    });

    it("a dropped stale mutate result does not drive resolveGroup's answer", async () => {
      useAppStore.setState({ ...makeState({ version: "1" }) });
      const dA = deferred<StateSnapshot>();
      const dB = deferred<StateSnapshot>();
      bridge.mutate
        .mockImplementationOnce(() => dA.promise)
        .mockImplementationOnce(() => dB.promise);

      const a = useAppStore.getState().resolveGroup({ newName: "Alpha" }, "Alpha");
      const b = useAppStore.getState().resolveGroup({ newName: "Beta" }, "Beta");

      dB.resolve(snap(makeState({ groups: [{ id: "g-b", name: "Beta" }], version: "1" }), 2));
      await b;
      dA.resolve(snap(makeState({ groups: [{ id: "g-a", name: "Alpha" }], version: "1" }), 1));

      // The stale snapshot was dropped, so the answer comes from the slice the
      // store actually holds (Beta's generation), which has no Alpha group.
      expect(await a).toBe("g-main");
      expect(groupIds()).toEqual(["g-b"]);
    });

    it("a stale subscription-apply snapshot does not drive the update toast", async () => {
      const sub = makeSub({ id: "s1", remarks: "Sub", count: 1 });
      useAppStore.setState({
        ...makeState({ subscriptions: [sub], version: "1" }),
        toasts: [],
      });
      const dApply = deferred<StateSnapshot>();
      bridge.applySubscription.mockImplementationOnce(() => dApply.promise);
      const updating = useAppStore.getState().updateSub("s1");
      await vi.waitFor(() => expect(bridge.applySubscription).toHaveBeenCalledTimes(1));

      // A newer mutation (count 7) lands while the fetch-bound apply is out.
      bridge.mutate.mockResolvedValueOnce(
        snap(makeState({ subscriptions: [{ ...sub, count: 7 }], version: "1" }), 2),
      );
      await useAppStore.getState().renameGroup("a", "Alpha");

      dApply.resolve(snap(makeState({ subscriptions: [{ ...sub, count: 99 }], version: "1" }), 1));
      await updating;

      expect(useAppStore.getState().subscriptions[0].count).toBe(7);
      const toasts = useAppStore.getState().toasts.map((t) => t.msg);
      expect(toasts).toContain("Sub: 7 profiles");
      expect(toasts).not.toContain("Sub: 99 profiles");
    });

    it("a superseded hydrate does not prune stored diagnostics of newer profiles", async () => {
      const storageKey = "kasumi-proxy.test-results.v2";
      const invalidationKey = "kasumi-proxy.ping-invalidations.v1";
      const store = new Map<string, string>();
      Object.defineProperty(globalThis, "localStorage", {
        value: {
          getItem: (k: string) => store.get(k) ?? null,
          setItem: (k: string, v: string) => store.set(k, String(v)),
          removeItem: (k: string) => store.delete(k),
          clear: () => store.clear(),
          key: (i: number) => [...store.keys()][i] ?? null,
          get length() {
            return store.size;
          },
        } as Storage,
        configurable: true,
        writable: true,
      });
      const measurement = { ping: 42, speed: null, pingMeasuredAt: 1000, speedMeasuredAt: null };
      localStorage.setItem(
        storageKey,
        JSON.stringify({ v: 2, results: { new1: measurement, old1: measurement } }),
      );
      localStorage.setItem(invalidationKey, JSON.stringify({ v: 1, at: { new1: 111, old1: 111 } }));
      try {
        useAppStore.setState({ ...makeState({ version: "1" }) });
        const dHydrate = deferred<StateSnapshot>();
        bridge.readState.mockImplementationOnce(() => dHydrate.promise);
        const hydrating = useAppStore.getState().hydrate();

        const newProfile = makeVless({ meta: { id: "new1" } });
        bridge.mutate.mockResolvedValueOnce(
          snap(makeState({ profiles: [newProfile], version: "1" }), 2),
        );
        await useAppStore.getState().renameGroup("a", "Alpha");

        const oldProfile = makeVless({ meta: { id: "old1" } });
        dHydrate.resolve(snap(makeState({ profiles: [oldProfile], version: "1" }), 1));
        await hydrating;

        expect(useAppStore.getState().profiles.map((p) => p.meta.id)).toEqual(["new1"]);
        expect(useAppStore.getState().testResults.new1?.ping).toBe(42);
        const stored = JSON.parse(localStorage.getItem(storageKey) ?? "{}") as {
          results: Record<string, unknown>;
        };
        expect(Object.keys(stored.results).sort()).toEqual(["new1", "old1"]);
        // The delayed old snapshot must not prune the newer profile's tombstone
        // from storage either.
        const storedInvalidations = JSON.parse(localStorage.getItem(invalidationKey) ?? "{}") as {
          at: Record<string, number>;
        };
        expect(storedInvalidations.at.new1).toBe(111);
      } finally {
        localStorage.removeItem(storageKey);
        localStorage.removeItem(invalidationKey);
        delete (globalThis as { localStorage?: Storage }).localStorage;
      }
    });
  });

  /** One block "b1" with `rules`, run by the default route. */
  function withBlock(rules: RoutingRule[]) {
    return makeState({
      ruleBlocks: [{ id: "b1", name: "Mine", rules }],
      routes: [
        { ...newRoute(DEFAULT_ROUTE_ID, "Default"), blocks: [{ blockId: "b1", enabled: true }] },
      ],
    });
  }
  const ruleIds = () => useAppStore.getState().ruleBlocks[0].rules.map((r) => r.id);

  it("restoring an older backup without rules keeps the current rules", async () => {
    const rule = { id: "r1", remarks: "Ads", enabled: true, outboundTag: "block" };
    useAppStore.setState({ ...withBlock([rule]) });
    // A backup from before rules were exported: no rules or routes at all.
    // (`profiles: []` is what the real schema defaults it to; the mock doesn't.)
    const legacy = JSON.stringify({
      profiles: [],
      groups: [{ id: "g-main", name: "Main" }],
      subscriptions: [],
      settings: DEFAULT_SETTINGS,
      activeId: null,
    });
    await useAppStore.getState().importBackup(legacy, "replace");
    expect(ruleIds()).toEqual(["r1"]);
  });

  it("a backup from a newer schema is refused before the service stops", async () => {
    useAppStore.setState({
      ...makeState(),
      service: { ...DEFAULT_STATUS, state: "connected" },
      toasts: [],
    });
    const newer = JSON.stringify({ ...makeState(), schemaVersion: SCHEMA_VERSION + 1 });
    await useAppStore.getState().importBackup(newer, "replace");
    expect(bridge.stop).not.toHaveBeenCalled();
    expect(bridge.mutate).not.toHaveBeenCalled();
    expect(bridge.importBackup).not.toHaveBeenCalled();
    expect(bridge.importBackupAtRevision).not.toHaveBeenCalled();
    expect(useAppStore.getState().toasts.map((x) => x.msg)).toEqual([
      "This backup is from a newer app version. Update the app to restore it",
    ]);
  });

  it("restoring says how many profiles the backend left out", async () => {
    useAppStore.setState({ ...makeState(), toasts: [] });
    bridge.importBackup.mockResolvedValueOnce({
      state: makeState(),
      skippedProfiles: 2,
      revision: 1,
    });
    await useAppStore.getState().importBackup(JSON.stringify(makeState()), "merge");
    expect(useAppStore.getState().toasts.map((x) => x.msg)).toEqual(["Skipped 2 invalid profiles"]);
  });

  it("a backup from before routes brings its flat rules in as a block", async () => {
    useAppStore.setState({ ...withBlock([]) });
    const old = JSON.stringify({
      profiles: [],
      groups: [{ id: "g-main", name: "Main" }],
      subscriptions: [],
      routingRules: [{ id: "old", remarks: "Old", enabled: true, outboundTag: "direct" }],
      settings: DEFAULT_SETTINGS,
      activeId: null,
    });
    await useAppStore.getState().importBackup(old, "merge");
    const { ruleBlocks, routes } = useAppStore.getState();
    const added = ruleBlocks.find((b) => b.rules.some((r) => r.id === "old"));
    expect(added).toBeDefined();
    expect(routes[0].blocks?.map((b) => b.blockId)).toEqual(["b1", added?.id]);
  });

  it("keeps the backend's catch-all answer per block", async () => {
    // A commented-out domain list is no condition once built; only the backend
    // knows that, so its answer is what the store keeps.
    const ads = { id: "r1", remarks: "Ads", enabled: true, outboundTag: "block", domain: ["x"] };
    const commented = { ...ads, id: "r2", domain: ["# x"], port: "0-65535" };
    bridge.analyzeRuleBlocks.mockResolvedValueOnce([
      { blockId: "b1", catchAllRuleIds: ["r2"], redundant: true },
    ]);
    useAppStore.setState({ ...withBlock([ads, commented]), catchAllRules: {} });
    await vi.waitFor(() => expect(useAppStore.getState().catchAllRules).toEqual({ b1: ["r2"] }));
    expect(useAppStore.getState().redundantCatchAll).toEqual({ b1: true });
    expect(bridge.analyzeRuleBlocks).toHaveBeenLastCalledWith([
      expect.objectContaining({ id: "b1" }),
    ]);
  });

  it("a new rule goes above a rule that catches everything", async () => {
    const ads = { id: "r1", remarks: "Ads", enabled: true, outboundTag: "block", domain: ["x"] };
    const all = {
      id: "r2",
      remarks: "Rest",
      enabled: true,
      outboundTag: "direct",
      port: "1-65535",
    };
    useAppStore.setState({ ...withBlock([ads, all]), catchAllRules: { b1: ["r2"] }, toasts: [] });
    await useAppStore.getState().addRoutingRule("b1", {
      id: "r3",
      remarks: "QUIC",
      enabled: true,
      outboundTag: "block",
      port: "443",
    });
    expect(ruleIds()).toEqual(["r1", "r3", "r2"]);
    expect(useAppStore.getState().toasts.map((x) => x.msg)).toEqual([
      "Added above “Rest”, which catches all traffic",
    ]);
  });

  it("a new rule is appended when nothing catches everything, or when it does itself", async () => {
    const ads = { id: "r1", remarks: "Ads", enabled: true, outboundTag: "block", domain: ["x"] };
    useAppStore.setState({ ...withBlock([ads]), toasts: [] });
    const all = {
      id: "r2",
      remarks: "Rest",
      enabled: true,
      outboundTag: "direct",
      port: "1-65535",
    };
    await useAppStore.getState().addRoutingRule("b1", all);
    const second = { ...all, id: "r3", remarks: "Rest 2" };
    await useAppStore.getState().addRoutingRule("b1", second);
    expect(ruleIds()).toEqual(["r1", "r2", "r3"]);
    expect(useAppStore.getState().toasts).toEqual([]);
  });

  it("a forked block is the route's own; the other routes keep the original", async () => {
    const rule = { id: "r1", remarks: "Ads", enabled: true, outboundTag: "block" };
    useAppStore.setState({ ...withBlock([rule]) });
    const work = await useAppStore.getState().addRoute("Work", {
      blocks: [{ blockId: "b1", enabled: true }],
    });
    const copy = await useAppStore.getState().forkRuleBlock("b1", work);
    const { routes, ruleBlocks } = useAppStore.getState();
    expect(copy).not.toBe("b1");
    expect(routes.find((r) => r.id === work)?.blocks?.map((b) => b.blockId)).toEqual([copy]);
    expect(routes[0].blocks?.map((b) => b.blockId)).toEqual(["b1"]);
    expect(ruleBlocks.find((b) => b.id === copy)?.rules.map((r) => r.remarks)).toEqual(["Ads"]);
  });

  it("picking a route for a profile takes it off the route it was on", async () => {
    const p = makeVless({ meta: { id: "p1" } });
    useAppStore.setState({ ...makeState({ profiles: [p] }) });
    const a = await useAppStore.getState().addRoute("A", { profiles: ["p1"] });
    const b = await useAppStore.getState().addRoute("B");
    await useAppStore.getState().setProfileRoute("p1", b);
    const listing = useAppStore
      .getState()
      .routes.filter((r) => r.profiles?.includes("p1"))
      .map((r) => r.id);
    expect(listing).toEqual([b]);
    expect(listing).not.toContain(a);
  });

  it("an imported route reuses a block that is already here", async () => {
    const rule = { id: "r1", remarks: "Ads", enabled: true, outboundTag: "block" };
    useAppStore.setState({ ...withBlock([rule]) });
    const share = await buildRouteShare(
      { ...newRoute("x", "Shared"), blocks: [{ blockId: "b1", enabled: true }] },
      useAppStore.getState().ruleBlocks,
      [],
    );
    const pkg = await parseRoutePackage(share.exportJson);
    expect(pkg).not.toBeNull();
    if (!pkg) return;
    const id = await useAppStore.getState().importRoutePackage(pkg);
    const { routes, ruleBlocks } = useAppStore.getState();
    expect(ruleBlocks).toHaveLength(1);
    expect(routes.find((r) => r.id === id)?.blocks?.map((b) => b.blockId)).toEqual(["b1"]);
  });

  it("updateSub ignores a second tap while the first fetch runs", async () => {
    useAppStore.setState({ ...makeState({ subscriptions: [makeSub({ id: "s1" })] }) });
    const { updateSub } = useAppStore.getState();
    const first = updateSub("s1");
    expect(useAppStore.getState().updatingSubs.has("s1")).toBe(true);
    await updateSub("s1");
    await first;
    expect(bridge.applySubscription).toHaveBeenCalledTimes(1);
    expect(useAppStore.getState().updatingSubs.size).toBe(0);
  });

  it("updateAllSubs says so when no subscription is enabled", async () => {
    useAppStore.setState({
      ...makeState({ subscriptions: [makeSub({ id: "s1", enabled: false })] }),
      toasts: [],
    });
    await useAppStore.getState().updateAllSubs();
    expect(bridge.applySubscription).not.toHaveBeenCalled();
    expect(useAppStore.getState().toasts).toHaveLength(1);
  });

  it("cloneProfile detaches the subscription link and leaves the copy untested", async () => {
    const src = makeVless({ meta: { id: "p1", remarks: "Node", subId: "s1" } });
    useAppStore.setState({
      profiles: [src],
      groups: [],
      subscriptions: [],
      settings: DEFAULT_SETTINGS,
      activeId: null,
      testResults: {
        p1: {
          ping: 123,
          speed: 9_000,
          pingMeasuredAt: 1,
          speedMeasuredAt: 1,
          pingRestored: false,
          speedRestored: false,
        },
      },
    });

    await useAppStore.getState().cloneProfile("p1");

    const copy = useAppStore.getState().profiles.find((p) => p.meta.id !== "p1");
    expect(copy).toBeDefined();
    expect(copy?.meta.remarks).toBe("Node (copy)");
    expect(copy?.meta.subId).toBeNull();
    // ephemeral test results don't carry to the fresh copy id
    expect(useAppStore.getState().testResults[copy?.meta.id ?? ""]).toBeUndefined();
  });

  it("ping/realPing/speed results land in the ephemeral testResults map, not the profile", async () => {
    const p = makeVless({ meta: { id: "p1" } });
    useAppStore.setState({
      profiles: [p],
      groups: [],
      subscriptions: [],
      settings: DEFAULT_SETTINGS,
      activeId: null,
      testResults: {},
    });

    bridge.ping.mockResolvedValueOnce(88);
    await useAppStore.getState().testProfile("p1", "tcpPing");
    expect(useAppStore.getState().testResults.p1.ping).toBe(88);
    // the persisted profile is never touched by a test
    const meta = useAppStore.getState().profiles[0].meta as Record<string, unknown>;
    expect(meta.ping).toBeUndefined();

    bridge.realPing.mockResolvedValueOnce(150);
    await useAppStore.getState().testProfile("p1", "realPing");
    expect(useAppStore.getState().testResults.p1.ping).toBe(150);

    bridge.speedTest.mockResolvedValueOnce(1_500_000);
    await useAppStore.getState().testProfile("p1", "speed");
    expect(useAppStore.getState().testResults.p1.speed).toBe(1_500_000);
  });

  it("the connectivity check's latency becomes the running profile's ping", async () => {
    let statusListener: ((status: ServiceStatus) => void) | undefined;
    bridge.onStatus.mockImplementation((cb: (status: ServiceStatus) => void) => {
      statusListener = cb;
      return () => {};
    });
    const p1 = makeVless({ meta: { id: "p1" } });
    const running = { ...DEFAULT_STATUS, state: "connected" as const, activeId: "p1" };
    bridge.readState.mockResolvedValue(snap(makeState({ profiles: [p1], activeId: "p1" })));
    bridge.status.mockResolvedValue(running);
    await useAppStore.getState().hydrate();
    expect(useAppStore.getState().testResults.p1?.ping ?? null).toBeNull();

    statusListener?.({ ...running, latencyMs: 73 });
    expect(useAppStore.getState().testResults.p1.ping).toBe(73);
    expect(useAppStore.getState().testResults.p1.pingKind).toBeNull();
    // A frame without a verdict (check off, or not landed yet) keeps the last value.
    statusListener?.(running);
    expect(useAppStore.getState().testResults.p1.ping).toBe(73);
  });

  it("keeps a restored ping when the status frame repeats a cached verdict", async () => {
    vi.useFakeTimers();
    try {
      const base = 1_700_000_100_000;
      vi.setSystemTime(base);
      let statusListener: ((status: ServiceStatus) => void) | undefined;
      bridge.onStatus.mockImplementation((cb: (status: ServiceStatus) => void) => {
        statusListener = cb;
        return () => {};
      });
      const p1 = makeVless({ meta: { id: "p1" } });
      const running = { ...DEFAULT_STATUS, state: "connected" as const, activeId: "p1" };
      bridge.readState.mockResolvedValue(snap(makeState({ profiles: [p1], activeId: "p1" })));
      bridge.status.mockResolvedValue(running);
      await useAppStore.getState().hydrate();
      useAppStore.setState({
        testResults: {
          p1: {
            ping: 120,
            speed: null,
            pingMeasuredAt: base - 60_000,
            speedMeasuredAt: null,
            pingRestored: true,
            speedRestored: false,
          },
        },
      });

      // Cached verdict: no check time (older daemon) or same/older check time.
      statusListener?.({ ...running, latencyMs: 120 });
      statusListener?.({ ...running, latencyMs: 120, latencyCheckedAtMs: base - 60_000 });
      const restored = useAppStore.getState().testResults.p1;
      expect(restored?.ping).toBe(120);
      expect(restored?.pingRestored).toBe(true);
      expect(restored?.pingMeasuredAt).toBe(base - 60_000);
    } finally {
      vi.useRealTimers();
    }
  });

  it("a cached status frame cannot restore a ping a run cleared", async () => {
    let statusListener: ((status: ServiceStatus) => void) | undefined;
    bridge.onStatus.mockImplementation((cb: (status: ServiceStatus) => void) => {
      statusListener = cb;
      return () => {};
    });
    const p1 = makeVless({ meta: { id: "p1" } });
    const running = { ...DEFAULT_STATUS, state: "connected" as const, activeId: "p1" };
    bridge.readState.mockResolvedValue(snap(makeState({ profiles: [p1], activeId: "p1" })));
    bridge.status.mockResolvedValue(running);
    await useAppStore.getState().hydrate();
    const base = 1_700_000_100_000;
    useAppStore.setState({
      testResults: {
        p1: {
          ping: null,
          speed: null,
          pingMeasuredAt: null,
          speedMeasuredAt: null,
          pingRestored: false,
          speedRestored: false,
        },
      },
      pingInvalidatedAt: { p1: base },
    });

    statusListener?.({ ...running, latencyMs: 77, latencyCheckedAtMs: base - 1 });
    expect(useAppStore.getState().testResults.p1?.ping).toBeNull();
    statusListener?.({ ...running, latencyMs: 88, latencyCheckedAtMs: base + 1 });
    expect(useAppStore.getState().testResults.p1?.ping).toBe(88);
  });

  it("invalidates a never-tested ping target so a cached frame cannot create it", async () => {
    let statusListener: ((status: ServiceStatus) => void) | undefined;
    bridge.onStatus.mockImplementation((cb: (status: ServiceStatus) => void) => {
      statusListener = cb;
      return () => {};
    });
    const p1 = makeVless({ meta: { id: "p1" } });
    const running = { ...DEFAULT_STATUS, state: "connected" as const, activeId: "p1" };
    bridge.readState.mockResolvedValue(snap(makeState({ profiles: [p1], activeId: "p1" })));
    bridge.status.mockResolvedValue(running);
    await useAppStore.getState().hydrate();
    useAppStore.setState({ testResults: {}, pingInvalidatedAt: {} });
    // The transport returns nothing for the submitted target.
    bridge.pingAll = vi.fn(async () => ({}));

    await useAppStore.getState().testProfiles(["p1"], "tcpPing");

    const invalidatedAt = useAppStore.getState().pingInvalidatedAt.p1;
    expect(typeof invalidatedAt).toBe("number");
    statusListener?.({ ...running, latencyMs: 55, latencyCheckedAtMs: invalidatedAt - 1 });
    expect(useAppStore.getState().testResults.p1?.ping ?? null).toBeNull();
  });

  it("promotes a restored ping when the status frame carries a newer probe verdict", async () => {
    vi.useFakeTimers();
    try {
      const base = 1_700_000_100_000;
      vi.setSystemTime(base);
      let statusListener: ((status: ServiceStatus) => void) | undefined;
      bridge.onStatus.mockImplementation((cb: (status: ServiceStatus) => void) => {
        statusListener = cb;
        return () => {};
      });
      const p1 = makeVless({ meta: { id: "p1" } });
      const running = { ...DEFAULT_STATUS, state: "connected" as const, activeId: "p1" };
      bridge.readState.mockResolvedValue(snap(makeState({ profiles: [p1], activeId: "p1" })));
      bridge.status.mockResolvedValue(running);
      await useAppStore.getState().hydrate();
      useAppStore.setState({
        testResults: {
          p1: {
            ping: 120,
            speed: null,
            pingMeasuredAt: base - 60_000,
            speedMeasuredAt: null,
            pingRestored: true,
            speedRestored: false,
          },
        },
      });

      statusListener?.({ ...running, latencyMs: 120, latencyCheckedAtMs: base - 1_000 });
      const firstLive = useAppStore.getState().testResults.p1;
      expect(firstLive?.ping).toBe(120);
      expect(firstLive?.pingRestored).toBe(false);
      // The verdict time, not the receipt time, is the measurement time.
      expect(firstLive?.pingMeasuredAt).toBe(base - 1_000);

      vi.setSystemTime(base + 5_000);
      statusListener?.({ ...running, latencyMs: 120, latencyCheckedAtMs: base - 1_000 });
      const secondTick = useAppStore.getState().testResults.p1;
      expect(secondTick?.pingRestored).toBe(false);
      expect(secondTick?.pingMeasuredAt).toBe(base - 1_000);
    } finally {
      vi.useRealTimers();
    }
  });

  it("re-stamps an unchanged latency with the verdict time of each check", async () => {
    vi.useFakeTimers();
    try {
      const base = 1_700_000_100_000;
      vi.setSystemTime(base);
      let statusListener: ((status: ServiceStatus) => void) | undefined;
      bridge.onStatus.mockImplementation((cb: (status: ServiceStatus) => void) => {
        statusListener = cb;
        return () => {};
      });
      const p1 = makeVless({ meta: { id: "p1" } });
      const running = { ...DEFAULT_STATUS, state: "connected" as const, activeId: "p1" };
      bridge.readState.mockResolvedValue(snap(makeState({ profiles: [p1], activeId: "p1" })));
      bridge.status.mockResolvedValue(running);
      await useAppStore.getState().hydrate();
      useAppStore.setState({
        testResults: {
          p1: {
            ping: 120,
            speed: null,
            pingMeasuredAt: base - 10 * 60_000,
            speedMeasuredAt: null,
            pingRestored: false,
            speedRestored: false,
          },
        },
      });

      // Same latency, newer verdict: the age must follow the check, not the frame.
      statusListener?.({ ...running, latencyMs: 120, latencyCheckedAtMs: base - 1_000 });
      expect(useAppStore.getState().testResults.p1?.ping).toBe(120);
      expect(useAppStore.getState().testResults.p1?.pingMeasuredAt).toBe(base - 1_000);

      // A cached replay of that verdict does not re-stamp it.
      statusListener?.({ ...running, latencyMs: 120, latencyCheckedAtMs: base - 1_000 });
      expect(useAppStore.getState().testResults.p1?.pingMeasuredAt).toBe(base - 1_000);
    } finally {
      vi.useRealTimers();
    }
  });

  it("probeActive re-measures the running profile through the live core", async () => {
    useAppStore.setState({
      service: { ...DEFAULT_STATUS, state: "connected", activeId: "p1" },
      testResults: {},
    });
    bridge.probeConnection.mockResolvedValueOnce({ profileId: "p1", latencyMs: 64 });
    const probing = useAppStore.getState().probeActive();
    expect(useAppStore.getState().pinging.has("p1")).toBe(true);
    await probing;
    expect(useAppStore.getState().pinging.has("p1")).toBe(false);
    expect(useAppStore.getState().testResults.p1.ping).toBe(64);
  });

  it("probeActive files the answer under the profile whose core measured it", async () => {
    // p2 is saved active, but p1's core still runs until the switch restarts.
    useAppStore.setState({
      service: { ...DEFAULT_STATUS, state: "connected", activeId: "p2" },
      testResults: {},
    });
    bridge.probeConnection.mockResolvedValueOnce({ profileId: "p1", latencyMs: 64 });
    await useAppStore.getState().probeActive();
    expect(useAppStore.getState().testResults.p1.ping).toBe(64);
    expect(useAppStore.getState().testResults.p2).toBeUndefined();
    expect(useAppStore.getState().pinging.has("p2")).toBe(false);
  });

  it("removeProfile stops service and clears active id when removing active profile", async () => {
    const active = makeVless({ meta: { id: "p1", subId: null } });
    const other = makeVless({
      meta: { id: "p2" },
      uuid: "22222222-2222-2222-2222-222222222222",
    });
    useAppStore.setState({
      profiles: [active, other],
      groups: [{ id: "g-main", name: "Main" }],
      subscriptions: [],
      settings: DEFAULT_SETTINGS,
      activeId: active.meta.id,
      service: { ...DEFAULT_STATUS, state: "connected", activeId: active.meta.id },
    });

    await useAppStore.getState().removeProfile(active.meta.id);

    expect(bridge.stop).toHaveBeenCalled();
    expect(useAppStore.getState().activeId).toBeNull();
    expect(useAppStore.getState().profiles.map((p) => p.meta.id)).toEqual(["p2"]);
  });

  it("removeAssetFile removes the asset without touching routing settings", async () => {
    const geoip = makeAsset({ id: "asset-geoip" });
    useAppStore.setState({
      profiles: [],
      groups: [{ id: "g-main", name: "Main" }],
      subscriptions: [],
      assetFiles: [geoip],
      settings: { ...DEFAULT_SETTINGS, routingMode: "rules" },
      activeId: null,
    });

    await useAppStore.getState().removeAssetFile(geoip.id);

    expect(useAppStore.getState().assetFiles).toEqual([]);
    expect(useAppStore.getState().settings.routingMode).toBe("rules");
  });

  it("updateSub surfaces a soft error recorded by the backend", async () => {
    const sub = makeSub({ id: "s1", remarks: "Broken", filter: "[" });
    useAppStore.setState({
      profiles: [],
      groups: [{ id: "g-main", name: "Main" }],
      subscriptions: [sub],
      settings: DEFAULT_SETTINGS,
      activeId: null,
    });
    bridge.applySubscription.mockResolvedValue(
      snap(makeState({ subscriptions: [{ ...sub, lastError: "invalid profile filter" }] })),
    );

    await useAppStore.getState().updateSub("s1");

    expect(bridge.applySubscription).toHaveBeenCalledWith("s1");
    expect(useAppStore.getState().subscriptions[0].lastError).toBe("invalid profile filter");
  });

  it("updateSub reflects the state the backend applied", async () => {
    const sub = makeSub({ id: "s1", remarks: "Main sub", groupId: "g-alt" });
    const newActive = makeVless({
      meta: { id: "new-active", remarks: "Node A", subId: "s1", groupId: "g-alt" },
    });
    const newB = makeVless({
      meta: { id: "new-b", remarks: "Node B", subId: "s1", groupId: "g-alt" },
    });

    useAppStore.setState({
      profiles: [makeVless({ meta: { id: "old-active", subId: "s1" } })],
      groups: [
        { id: "g-main", name: "Main" },
        { id: "g-alt", name: "Alt" },
      ],
      subscriptions: [sub],
      settings: DEFAULT_SETTINGS,
      activeId: "old-active",
      service: DEFAULT_STATUS,
    });
    // The backend returns the post-apply state (it ran fetch + map + dedup + apply
    // and already restarted the active data-path if needed).
    bridge.applySubscription.mockResolvedValue(
      snap(
        makeState({
          profiles: [newActive, newB],
          subscriptions: [{ ...sub, count: 2, lastError: null }],
          activeId: "new-active",
        }),
      ),
    );

    await useAppStore.getState().updateSub("s1");

    const state = useAppStore.getState();
    expect(state.activeId).toBe("new-active");
    expect(state.profiles.map((p) => p.meta.id)).toEqual(["new-active", "new-b"]);
    expect(state.subscriptions[0].count).toBe(2);
    expect(state.subscriptions[0].lastError).toBeNull();
    // The backend owns the restart; the store never starts the core itself.
    expect(bridge.start).not.toHaveBeenCalled();
  });

  it("daemon subApplied push reloads the persisted state", async () => {
    let push: ((info: SubAppliedEvent) => void) | null = null;
    bridge.onSubApplied.mockImplementation((cb) => {
      push = cb;
      return () => {};
    });
    await useAppStore.getState().hydrate();
    expect(push).not.toBeNull();

    // The daemon applied a subscription headlessly and rewrote the state files.
    const sub = makeSub({ id: "s1", remarks: "Cached sub", count: 1 });
    const fresh = makeVless({ meta: { id: "fresh", remarks: "Fresh", subId: "s1" } });
    bridge.readState.mockResolvedValue(
      snap(makeState({ profiles: [fresh], subscriptions: [sub], activeId: "fresh" })),
    );

    (push as unknown as (info: SubAppliedEvent) => void)({
      subId: "s1",
      remarks: "Cached sub",
      count: 1,
    });
    await vi.waitFor(() => {
      expect(useAppStore.getState().profiles.map((p) => p.meta.id)).toEqual(["fresh"]);
    });

    const state = useAppStore.getState();
    expect(state.activeId).toBe("fresh");
    expect(state.subscriptions[0].count).toBe(1);
    expect(state.recentActivity[0]?.icon).toBe("cloud_sync");
  });

  it("daemon assetsUpdated push reloads assets and reports the pending restart", async () => {
    let push: ((info: AssetsUpdatedEvent) => void) | null = null;
    bridge.onAssetsUpdated.mockImplementation((cb) => {
      push = cb;
      return () => {};
    });
    await useAppStore.getState().hydrate();
    expect(push).not.toBeNull();

    // The daemon refreshed the geo assets headlessly and stamped lastUpdated.
    const asset = makeAsset({ id: "a1", remarks: "geoip.dat", lastUpdated: 1234 });
    bridge.readState.mockResolvedValue(snap(makeState({ assetFiles: [asset] })));

    (push as unknown as (info: AssetsUpdatedEvent) => void)({
      remarks: ["geoip.dat"],
      restartPending: true,
    });
    await vi.waitFor(() => {
      expect(useAppStore.getState().assetFiles[0]?.lastUpdated).toBe(1234);
    });

    // Newest first: the pending restart, then the asset that needs it.
    const feed = useAppStore.getState().recentActivity;
    expect(feed[0].icon).toBe("restart_alt");
    expect(feed[1].text).toContain("geoip.dat");
  });

  describe("recentActivity", () => {
    it("starts empty", async () => {
      await useAppStore.getState().hydrate();
      expect(useAppStore.getState().recentActivity).toHaveLength(0);
    });

    it("toggleService start pushes serviceStarted activity", async () => {
      const profile = makeVless({ meta: { id: "p1", remarks: "MyNode" } });
      bridge.readState.mockResolvedValue(
        snap(makeState({ profiles: [profile], activeId: profile.meta.id })),
      );
      await useAppStore.getState().hydrate();

      await useAppStore.getState().toggleService();

      const feed = useAppStore.getState().recentActivity;
      expect(feed).toHaveLength(1);
      expect(feed[0].icon).toBe("play_circle");
      expect(feed[0].text).toContain("MyNode");
      expect(feed[0].color).toBe("var(--running)");
      expect(feed[0].at).toBeGreaterThan(0);
    });

    it("toggleService stop pushes serviceStopped activity", async () => {
      const profile = makeVless({ meta: { id: "p1", remarks: "MyNode" } });
      bridge.readState.mockResolvedValue(
        snap(makeState({ profiles: [profile], activeId: profile.meta.id })),
      );
      bridge.status.mockResolvedValue({
        ...DEFAULT_STATUS,
        state: "connected",
        activeId: profile.meta.id,
      });
      await useAppStore.getState().hydrate();

      await useAppStore.getState().toggleService();

      const feed = useAppStore.getState().recentActivity;
      expect(feed[0].icon).toBe("stop_circle");
      expect(feed[0].color).toBe("var(--error)");
    });

    it("addProfiles pushes profileImported activity", async () => {
      await useAppStore.getState().hydrate();
      const profiles = [makeVless({ meta: { id: "p1" } }), makeVless({ meta: { id: "p2" } })];
      await useAppStore.getState().addProfiles(profiles);

      const feed = useAppStore.getState().recentActivity;
      expect(feed).toHaveLength(1);
      expect(feed[0].icon).toBe("download");
      expect(feed[0].text).toMatch(/2/);
    });

    it("updateSub pushes subUpdated activity on success", async () => {
      const sub = makeSub({ id: "s1", remarks: "MySub" });
      bridge.readState.mockResolvedValue(snap(makeState({ subscriptions: [sub] })));
      bridge.applySubscription.mockResolvedValue(
        snap(
          makeState({
            profiles: [makeVless({ meta: { id: "p1", subId: "s1" } })],
            subscriptions: [{ ...sub, count: 1 }],
          }),
        ),
      );
      await useAppStore.getState().hydrate();

      await useAppStore.getState().updateSub("s1");

      const feed = useAppStore.getState().recentActivity;
      expect(feed[0].icon).toBe("cloud_sync");
      expect(feed[0].text).toContain("MySub");
    });

    it("selectBest pushes bestSelected activity", async () => {
      const best = makeVless({ meta: { id: "p1", remarks: "FastNode" } });
      const slow = makeVless({ meta: { id: "p2", remarks: "SlowNode" } });
      bridge.readState.mockResolvedValue(
        snap(makeState({ profiles: [best, slow], activeId: best.meta.id })),
      );
      await useAppStore.getState().hydrate();
      useAppStore.setState({
        testResults: {
          p1: {
            ping: 10,
            speed: null,
            pingMeasuredAt: 1,
            speedMeasuredAt: null,
            pingRestored: false,
            speedRestored: false,
          },
          p2: {
            ping: 200,
            speed: null,
            pingMeasuredAt: 1,
            speedMeasuredAt: null,
            pingRestored: false,
            speedRestored: false,
          },
        },
      });

      useAppStore.getState().selectBest();

      const feed = useAppStore.getState().recentActivity;
      expect(feed[0].icon).toBe("stars");
      expect(feed[0].text).toContain("FastNode");
    });

    it("newer events appear before older ones", async () => {
      await useAppStore.getState().hydrate();
      await useAppStore.getState().addProfiles([makeVless({ meta: { id: "p1" } })]);
      await useAppStore.getState().addProfiles([makeVless({ meta: { id: "p2" } })]);

      const feed = useAppStore.getState().recentActivity;
      expect(feed[0].at).toBeGreaterThanOrEqual(feed[1].at);
    });

    it("speedTestAll pushes speedTestComplete activity", async () => {
      const profile = makeVless({ meta: { id: "p1" } });
      bridge.readState.mockResolvedValue(snap(makeState({ profiles: [profile] })));
      bridge.speedTestAll = vi.fn(async () => ({ [profile.meta.id]: 5_000_000 }));
      await useAppStore.getState().hydrate();

      await useAppStore.getState().testAll("speed");

      const feed = useAppStore.getState().recentActivity;
      expect(feed[0].icon).toBe("speed");
      expect(feed[0].text).toMatch(/1/);
    });

    it("speedTestAll toasts about speed, not ping", async () => {
      const profile = makeVless({ meta: { id: "p1" } });
      bridge.readState.mockResolvedValue(snap(makeState({ profiles: [profile] })));
      bridge.speedTestAll = vi.fn(async () => ({ [profile.meta.id]: 5_000_000 }));
      await useAppStore.getState().hydrate();
      useAppStore.setState({ toasts: [] });

      await useAppStore.getState().testAll("speed");

      const toasts = useAppStore.getState().toasts.map((x) => x.msg);
      expect(toasts).toEqual([
        "Testing speed…",
        "Speed test complete · 1 tested · 0 failed · 0 skipped",
      ]);
    });

    it("removeUnreachable pushes unreachableRemoved activity", async () => {
      const dead = makeVless({ meta: { id: "p1" } });
      const alive = makeVless({ meta: { id: "p2" } });
      bridge.readState.mockResolvedValue(snap(makeState({ profiles: [dead, alive] })));
      await useAppStore.getState().hydrate();
      useAppStore.setState({
        testResults: {
          p1: {
            ping: -1,
            speed: null,
            pingMeasuredAt: 1,
            speedMeasuredAt: null,
            pingRestored: false,
            speedRestored: false,
          },
        },
      });

      await useAppStore.getState().removeUnreachable();

      const feed = useAppStore.getState().recentActivity;
      expect(feed[0].icon).toBe("delete_sweep");
      expect(feed[0].color).toBe("var(--error)");
      expect(feed[0].text).toMatch(/1/);
    });

    it("removeUnreachable deletes the -1 ids and keeps survivors' test results", async () => {
      const dead = makeVless({ meta: { id: "p1" } });
      const alive = makeVless({ meta: { id: "p2" } });
      bridge.readState.mockResolvedValue(snap(makeState({ profiles: [dead, alive] })));
      await useAppStore.getState().hydrate();
      useAppStore.setState({
        testResults: {
          p1: {
            ping: -1,
            speed: null,
            pingMeasuredAt: 1,
            speedMeasuredAt: null,
            pingRestored: false,
            speedRestored: false,
          },
          p2: {
            ping: 20,
            speed: null,
            pingMeasuredAt: 1,
            speedMeasuredAt: null,
            pingRestored: false,
            speedRestored: false,
          },
        },
      });
      // The unreachable set is resolved from testResults (the backend never sees it),
      // so the store removes by id; the canonical echo only prunes the dropped id.
      bridge.mutate.mockImplementationOnce(async (intent) => {
        expect(intent).toEqual({ kind: "removeProfiles", ids: ["p1"] });
        return snap(makeState({ profiles: [makeVless({ meta: { id: "p2" } })] }), ++mockRevision);
      });

      await useAppStore.getState().removeUnreachable();

      const state = useAppStore.getState();
      expect(state.profiles.map((p) => p.meta.id)).toEqual(["p2"]);
      expect(state.testResults.p2.ping).toBe(20);
      expect(state.testResults.p1).toBeUndefined();
    });

    it("removeDuplicates pushes duplicatesRemoved activity", async () => {
      const a = makeVless({
        meta: { id: "p1", remarks: "Node" },
        endpoint: { address: "1.2.3.4", port: 443 },
      });
      const b = makeVless({
        meta: { id: "p2", remarks: "Node" },
        endpoint: { address: "1.2.3.4", port: 443 },
      });
      bridge.readState.mockResolvedValue(snap(makeState({ profiles: [a, b] })));
      await useAppStore.getState().hydrate();

      await useAppStore.getState().removeDuplicates();

      const feed = useAppStore.getState().recentActivity;
      expect(feed[0].icon).toBe("content_cut");
      expect(feed[0].text).toMatch(/1/);
    });

    it("downloadAsset pushes assetDownloaded activity on success", async () => {
      const asset = makeAsset({ id: "a1", remarks: "geoip.dat" });
      bridge.readState.mockResolvedValue(snap(makeState({ assetFiles: [asset] })));
      bridge.downloadAsset.mockResolvedValue({ ok: true });
      await useAppStore.getState().hydrate();

      await useAppStore.getState().downloadAsset("a1");

      const feed = useAppStore.getState().recentActivity;
      expect(feed[0].icon).toBe("file_download_done");
      expect(feed[0].text).toContain("geoip.dat");
    });

    it("upsertProfile pushes profileSaved activity", async () => {
      await useAppStore.getState().hydrate();
      const profile = makeVless({ meta: { id: "p1", remarks: "MyNode" } });

      await useAppStore.getState().upsertProfile(profile);

      const feed = useAppStore.getState().recentActivity;
      expect(feed[0].icon).toBe("edit_note");
      expect(feed[0].text).toContain("MyNode");
    });
  });

  it("resolveSubChange sends the intent and applies the accepted change", async () => {
    const pending = {
      key: "mux-enable",
      value: "true",
      previous: "false",
      risk: "tunnelBehaviour" as const,
      action: { kind: "tunnelSetting" as const, setting: { kind: "mux" as const, on: true } },
      digest: "d1",
      seenAt: "2026-10-13T00:00:00Z",
    };
    bridge.readState.mockResolvedValue(
      snap(makeState({ subscriptions: [makeSub({ id: "s1", pendingChanges: [pending] })] })),
    );
    await useAppStore.getState().hydrate();

    await useAppStore.getState().resolveSubChange("s1", ["d1"], true);

    expect(bridge.mutate).toHaveBeenCalledWith(
      expect.objectContaining({
        kind: "resolveSubChange",
        subId: "s1",
        digests: ["d1"],
        accept: true,
      }),
    );
    const s = useAppStore.getState();
    expect(s.settings.mux).toBe(true);
    expect(s.subscriptions[0].pendingChanges ?? []).toEqual([]);
    expect(s.subscriptions[0].decisions?.[0]).toMatchObject({ digest: "d1", accepted: true });
  });

  it("importRoutingLink sends the intent and adds the group route", async () => {
    bridge.readState.mockResolvedValue(snap(makeState()));
    await useAppStore.getState().hydrate();
    const routing = {
      name: "Pasted",
      directSites: ["geosite:ru"],
      directIp: [],
      proxySites: [],
      proxyIp: [],
      blockSites: [],
      blockIp: [],
      ignoredFields: [],
    };

    await useAppStore.getState().importRoutingLink(routing, "g-main", true);

    expect(bridge.mutate).toHaveBeenCalledWith({
      kind: "importRoutingLink",
      routing,
      groupId: "g-main",
      activate: true,
    });
    const route = useAppStore.getState().routes.find((r) => r.id === "link-route-g-main");
    expect(route).toMatchObject({ name: "Pasted", groups: ["g-main"], enabled: true });
  });

  it("a Happ routing profile comes in as a route package and reuses an identical block", async () => {
    bridge.readState.mockResolvedValue(snap(makeState()));
    await useAppStore.getState().hydrate();
    const pkg = await routingPackage(SCANNED);

    const first = await useAppStore.getState().importRoutePackage(pkg);
    const second = await useAppStore.getState().importRoutePackage(pkg);

    const { routes, ruleBlocks } = useAppStore.getState();
    const made = ruleBlocks.filter((b) => b.name === "Scanned");
    expect(made).toHaveLength(1);
    expect(made[0].rules).toMatchObject([
      { outboundTag: "block", domain: ["geosite:ads"] },
      { outboundTag: "direct", domain: ["geosite:ru"] },
    ]);
    for (const id of [first, second])
      expect(routes.find((r) => r.id === id)).toMatchObject({
        name: "Scanned",
        enabled: true,
        groups: [],
        profiles: [],
        blocks: [{ blockId: made[0].id, enabled: true }],
        finalOutbound: "direct",
      });
  });

  it("a route package never shares a provider's block", async () => {
    const pkg = await routingPackage(SCANNED);
    const provider = {
      id: "sub-block-s1",
      name: "Scanned",
      rules: pkg.blocks[0].rules.map((r, i) => ({ ...r, id: `p${i}` })),
      sourceSubId: "s1",
    };
    bridge.readState.mockResolvedValue(snap(makeState({ ruleBlocks: [provider] })));
    await useAppStore.getState().hydrate();

    const id = await useAppStore.getState().importRoutePackage(pkg);

    const blockId = useAppStore.getState().routes.find((r) => r.id === id)?.blocks?.[0].blockId;
    expect(blockId).toBeDefined();
    expect(blockId).not.toBe("sub-block-s1");
    expect(useAppStore.getState().ruleBlocks).toHaveLength(2);
  });

  it("a rejected request for full Xray configs fetches nothing", async () => {
    const ask = {
      key: "provider-configs",
      value: "Xray JSON",
      risk: "trustBoundary" as const,
      action: { kind: "allowProviderConfigs" as const },
      digest: "d-configs",
      seenAt: "2026-10-13T00:00:00Z",
    };
    bridge.readState.mockResolvedValue(
      snap(makeState({ subscriptions: [makeSub({ id: "s1", pendingChanges: [ask] })] })),
    );
    await useAppStore.getState().hydrate();

    await useAppStore.getState().resolveSubChange("s1", ["d-configs"], false);
    expect(bridge.applySubscription).not.toHaveBeenCalled();
    expect(useAppStore.getState().subscriptions[0].allowProviderConfigs).toBeFalsy();
  });

  it("allowing the full Xray configs sets the flag and fetches", async () => {
    const ask = {
      key: "provider-configs",
      value: "Xray JSON",
      risk: "trustBoundary" as const,
      action: { kind: "allowProviderConfigs" as const },
      digest: "d-configs",
      seenAt: "2026-10-13T00:00:00Z",
    };
    bridge.readState.mockResolvedValue(
      snap(makeState({ subscriptions: [makeSub({ id: "s1", pendingChanges: [ask] })] })),
    );
    await useAppStore.getState().hydrate();

    await useAppStore.getState().resolveSubChange("s1", ["d-configs"], true);
    const i = bridge.mutate.mock.calls.findIndex(([x]) => x.kind === "resolveSubChange");
    const written = await bridge.mutate.mock.results[i].value;
    expect(written.state.subscriptions[0].allowProviderConfigs).toBe(true);
    await vi.waitFor(() => expect(bridge.applySubscription).toHaveBeenCalledWith("s1"));
  });

  it("an edit saves only what the user changed since the sheet opened", async () => {
    const opened = makeSub({ id: "s1", remarks: "Old Title", autoUpdate: false });
    const fetched = { ...opened, remarks: "New Title", autoUpdate: true };
    bridge.readState.mockResolvedValue(snap(makeState({ subscriptions: [fetched] })));
    await useAppStore.getState().hydrate();

    await useAppStore
      .getState()
      .saveSubscription({ ...opened, filter: "DE" }, { id: "g-main" }, opened);

    expect(useAppStore.getState().subscriptions[0]).toMatchObject({
      remarks: "New Title",
      autoUpdate: true,
      filter: "DE",
    });
  });

  it("saving a copy from before a fetch keeps what the fetch wrote", async () => {
    const before = makeSub({ id: "s1" });
    const ask = {
      key: "provider-configs",
      value: "Xray JSON",
      risk: "trustBoundary" as const,
      action: { kind: "allowProviderConfigs" as const },
      digest: "d-configs",
      seenAt: "2026-10-13T00:00:00Z",
    };
    const fetched = {
      ...before,
      lastUpdated: "2026-10-13T10:00:00Z",
      count: 7,
      warnings: [{ kind: "legacyParser" as const }],
      pendingChanges: [ask],
    };
    bridge.readState.mockResolvedValue(snap(makeState({ subscriptions: [fetched] })));
    await useAppStore.getState().hydrate();

    await useAppStore.getState().upsertSub({ ...before, filter: "DE" });

    expect(useAppStore.getState().subscriptions[0]).toMatchObject({
      filter: "DE",
      lastUpdated: "2026-10-13T10:00:00Z",
      count: 7,
      warnings: [{ kind: "legacyParser" }],
      pendingChanges: [ask],
    });
  });

  it("updateSub shows a failure the backend never saw as the subscription's error", async () => {
    const sub = {
      ...makeSub({ id: "s1", lastError: "HTTP 404" }),
      lastErrorKind: { kind: "http" as const, status: 404 },
    };
    bridge.readState.mockResolvedValue(snap(makeState({ subscriptions: [sub] })));
    await useAppStore.getState().hydrate();
    bridge.applySubscription.mockRejectedValue(new Error("socket closed"));

    await useAppStore.getState().updateSub("s1");

    expect(bridge.mutate).toHaveBeenCalledWith({
      kind: "setSubError",
      id: "s1",
      message: "socket closed",
    });
    expect(useAppStore.getState().subscriptions[0].lastError).toBe("socket closed");
    expect(useAppStore.getState().subscriptions[0].lastErrorKind ?? null).toBeNull();
  });

  it.each([
    ["superseded", "source changed while updating"],
    ["errorSaveFailed", "could not save the subscription error"],
  ] as const)("updateSub does not record a %s failure against the subscription", async (code, message) => {
    const sub = makeSub({ id: "s1", remarks: "QuietSub", lastError: "HTTP 404" });
    bridge.readState.mockResolvedValue(snap(makeState({ subscriptions: [sub] })));
    await useAppStore.getState().hydrate();
    useAppStore.setState({ toasts: [], recentActivity: [] });
    bridge.mutate.mockClear();
    // The store module is re-imported per test, so its CommandFailure class is
    // too; take the class from the same fresh registry the store loaded.
    const { CommandFailure } = await import("./errors");
    bridge.applySubscription.mockRejectedValue(new CommandFailure(code, message));

    await useAppStore.getState().updateSub("s1");

    // Neither outcome may be written back by id: it could land on a
    // replacement subscription that now reuses this id.
    expect(bridge.mutate).not.toHaveBeenCalledWith(
      expect.objectContaining({ kind: "setSubError" }),
    );
    expect(useAppStore.getState().subscriptions[0].lastError).toBe("HTTP 404");
    // The failure is still shown, no success activity is recorded, and the
    // in-flight marker clears.
    expect(useAppStore.getState().toasts.map((x) => x.msg)).toContain("Update failed: QuietSub");
    expect(useAppStore.getState().recentActivity).toEqual([]);
    expect(useAppStore.getState().updatingSubs.has("s1")).toBe(false);
  });

  it("updateSub adopts the committed snapshot when the restart failed, without setSubError", async () => {
    const sub = makeSub({ id: "s1", remarks: "QuietSub", lastError: "HTTP 404", count: 1 });
    bridge.readState.mockResolvedValue(snap(makeState({ subscriptions: [sub] })));
    await useAppStore.getState().hydrate();
    useAppStore.setState({ toasts: [], recentActivity: [] });
    bridge.mutate.mockClear();
    // The backend returns the committed snapshot alongside the restart
    // failure (reported via status), never a fetch-style error.
    bridge.applySubscription.mockResolvedValue(
      snap(makeState({ subscriptions: [{ ...sub, count: 7, lastError: null }] })),
    );

    await useAppStore.getState().updateSub("s1");

    expect(bridge.mutate).not.toHaveBeenCalledWith(
      expect.objectContaining({ kind: "setSubError" }),
    );
    expect(useAppStore.getState().subscriptions[0].count).toBe(7);
    expect(useAppStore.getState().subscriptions[0].lastError ?? null).toBeNull();
    expect(useAppStore.getState().updatingSubs.has("s1")).toBe(false);
  });

  it("resolveGroup dispatches ensureGroup and resolves canonical group id", async () => {
    bridge.readState.mockResolvedValue(
      snap(
        makeState({
          groups: [
            { id: "g-main", name: "Main" },
            { id: "g-prov", name: "Provider" },
          ],
          subscriptions: [makeSub({ id: "s1" })],
        }),
      ),
    );
    await useAppStore.getState().hydrate();

    const reusedId = await useAppStore.getState().resolveGroup({ newName: "  provider  " }, "");
    expect(reusedId).toBe("g-prov");
    expect(bridge.mutate).toHaveBeenCalledWith(
      expect.objectContaining({ kind: "ensureGroup", name: "provider" }),
    );

    const createdId = await useAppStore.getState().resolveGroup({ newName: "Work" }, "", "s1");
    expect(createdId).not.toBe("g-main");
    expect(useAppStore.getState().groups.find((g) => g.id === createdId)).toMatchObject({
      name: "Work",
      subId: "s1",
    });

    const orphanId = await useAppStore
      .getState()
      .resolveGroup({ newName: "Orphan" }, "", "missing-sub");
    expect(useAppStore.getState().groups.find((g) => g.id === orphanId)).toEqual({
      id: orphanId,
      name: "Orphan",
    });

    const fallbackId = await useAppStore.getState().resolveGroup({ newName: "   " }, "");
    expect(fallbackId).toBe("g-main");

    // U+FEFF is not Rust White_Space, so "\uFEFFProvider" creates a distinct group.
    const bomId = await useAppStore.getState().resolveGroup({ newName: "\uFEFFProvider" }, "");
    expect(bomId).not.toBe("g-prov");
    expect(useAppStore.getState().groups.find((g) => g.id === bomId)?.name).toBe("\uFEFFProvider");

    // U+FEFF alone is a name the backend keeps (it is not Rust White_Space), so the
    // fallback must not replace it — otherwise the picker's "will create" hint and the
    // group that actually appears would disagree.
    const bomOnlyId = await useAppStore
      .getState()
      .resolveGroup({ newName: "\uFEFF" }, "Fallback", "s1");
    expect(useAppStore.getState().groups.find((g) => g.id === bomOnlyId)?.name).toBe("\uFEFF");
    const bomOnlyAgainId = await useAppStore
      .getState()
      .resolveGroup({ newName: " \uFEFF " }, "Fallback");
    expect(bomOnlyAgainId).toBe(bomOnlyId);

    // Real white space is still blank, so the fallback name wins there.
    const spacedId = await useAppStore
      .getState()
      .resolveGroup({ newName: " \u00A0\t" }, "Fallback");
    expect(useAppStore.getState().groups.find((g) => g.id === spacedId)?.name).toBe("Fallback");
  });

  it("refreshes routeAssignments and uses them for routingEditTouchesRunningPath", async () => {
    const p1 = makeVless({ meta: { id: "p1", groupId: "g-main" } });
    const bUsed = { id: "b-used", name: "Used", rules: [] };
    const bOther = { id: "b-other", name: "Other", rules: [] };
    const rDefault = {
      ...newRoute(DEFAULT_ROUTE_ID, "Default"),
      blocks: [{ blockId: "b-used", enabled: true }],
    };
    const rWork = {
      ...newRoute("r-work", "Work"),
      blocks: [{ blockId: "b-other", enabled: true }],
    };
    bridge.readState.mockResolvedValue(
      snap(
        makeState({
          profiles: [p1],
          activeId: "p1",
          ruleBlocks: [bUsed, bOther],
          routes: [rDefault, rWork],
        }),
      ),
    );
    bridge.status.mockResolvedValue({ ...DEFAULT_STATUS, state: "connected", activeId: "p1" });
    await useAppStore.getState().hydrate();
    await vi.waitFor(() =>
      expect(useAppStore.getState().routeAssignments.p1).toEqual({
        routeId: DEFAULT_ROUTE_ID,
        reason: "default",
      }),
    );
    // Hydrate's post-read migration can start another assignment refresh;
    // let it settle so the edit's notice judges a settled assignment.
    await new Promise((resolve) => setTimeout(resolve, 0));

    // The notice is detached from the write, so wait for it rather than
    // assuming it ran by the time the save resolves.
    const settleNotice = () => new Promise((resolve) => setTimeout(resolve, 0));

    useAppStore.setState({ toasts: [] });
    await useAppStore.getState().renameRuleBlock("b-other", "Other Renamed");
    await vi.waitFor(() =>
      expect(useAppStore.getState().toasts.map((x) => x.msg)).toEqual([
        "The running profile's route is untouched — no restart needed",
      ]),
    );

    useAppStore.setState({ toasts: [] });
    await useAppStore.getState().renameRuleBlock("b-used", "Used Renamed");
    await settleNotice();
    expect(useAppStore.getState().toasts).toEqual([]);

    // Switching the active profile's route touches the running path (no "untouched" toast).
    await useAppStore.getState().setProfileRoute("p1", "r-work");
    await vi.waitFor(() =>
      expect(useAppStore.getState().routeAssignments.p1).toEqual({
        routeId: "r-work",
        reason: "profile",
      }),
    );
    await settleNotice();
    expect(useAppStore.getState().toasts).toEqual([]);

    // Even when prevActiveRoute exists (default route), if resolveRoutes fails or omits activeId
    // after saving an unrelated route edit, do not fall back to prevActiveRoute and emit a false
    // "no restart needed" toast.
    await useAppStore.getState().setProfileRoute("p1", null);
    await vi.waitFor(() =>
      expect(useAppStore.getState().routeAssignments.p1).toEqual({
        routeId: DEFAULT_ROUTE_ID,
        reason: "default",
      }),
    );
    useAppStore.setState({ toasts: [] });
    bridge.resolveRoutes.mockRejectedValueOnce(new Error("read failed"));
    await useAppStore.getState().saveRoute({ ...rWork, name: "Work Updated" });
    await settleNotice();
    expect(useAppStore.getState().toasts).toEqual([]);

    await useAppStore.getState().setProfileRoute("p1", null);
    await vi.waitFor(() =>
      expect(useAppStore.getState().routeAssignments.p1).toEqual({
        routeId: DEFAULT_ROUTE_ID,
        reason: "default",
      }),
    );
    useAppStore.setState({ toasts: [] });
    bridge.resolveRoutes.mockResolvedValueOnce({});
    await useAppStore.getState().saveRoute({ ...rWork, name: "Work Updated 2" });
    await settleNotice();
    expect(useAppStore.getState().toasts).toEqual([]);

    // When routeAssignments is unavailable for an active profile, assume rule-block edits touch the running path.
    useAppStore.setState({ routeAssignments: {}, toasts: [] });
    bridge.resolveRoutes.mockResolvedValueOnce({});
    await useAppStore.getState().renameRuleBlock("b-other", "Other Renamed Again");
    await settleNotice();
    expect(useAppStore.getState().toasts).toEqual([]);

    // When no profile is active, unknown routes do not touch a running path.
    useAppStore.setState({
      activeId: null,
      activeTarget: null,
      routeAssignments: {},
      toasts: [],
    });
    await useAppStore.getState().renameRuleBlock("b-other", "Other Renamed Idle");
    await vi.waitFor(() =>
      expect(useAppStore.getState().toasts.map((x) => x.msg)).toEqual([
        "The running profile's route is untouched — no restart needed",
      ]),
    );
  });

  it("removeSub deletes empty owned group only when deleteGroup is true", async () => {
    const sub = makeSub({ id: "s1", remarks: "Sub", groupId: "gs" });
    const ownedGroup = { id: "gs", name: "Sub", subId: "s1" };
    const p1 = makeVless({ meta: { id: "p1", groupId: "gs", subId: "s1" } });
    bridge.readState.mockResolvedValue(
      snap(
        makeState({
          groups: [{ id: "g-main", name: "Main" }, ownedGroup],
          subscriptions: [sub],
          profiles: [p1],
        }),
      ),
    );
    await useAppStore.getState().hydrate();
    expect(await bridge.subOwnership("s1")).toEqual({
      emptyOwnedGroup: ownedGroup,
      providerConfigCount: 0,
    });

    await useAppStore.getState().removeSub("s1", false);
    expect(useAppStore.getState().groups.map((g) => g.id)).toEqual(["g-main", "gs"]);
    expect(useAppStore.getState().groups[1].subId).toBeUndefined();

    // Re-hydrate and delete with deleteGroup: true.
    bridge.readState.mockResolvedValue(
      snap(
        makeState({
          groups: [{ id: "g-main", name: "Main" }, ownedGroup],
          subscriptions: [sub],
          profiles: [p1],
        }),
      ),
    );
    await useAppStore.getState().hydrate();
    await useAppStore.getState().removeSub("s1", true);
    expect(useAppStore.getState().groups.map((g) => g.id)).toEqual(["g-main"]);
  });

  it("saveSubscription withdraws provider configs when allowProviderConfigs is turned off", async () => {
    const sub = makeSub({ id: "s1", groupId: "gs", allowProviderConfigs: true });
    const prov = {
      ...emptyProfile("custom", "gs"),
      origin: "provider" as const,
      raw: '{"outbounds":[]}',
      meta: { id: "c1", remarks: "Prov", groupId: "gs", subId: "s1", coreType: null, via: null },
    };
    bridge.readState.mockResolvedValue(
      snap(
        makeState({
          groups: [
            { id: "g-main", name: "Main" },
            { id: "gs", name: "Sub", subId: "s1" },
          ],
          subscriptions: [sub],
          profiles: [prov],
        }),
      ),
    );
    await useAppStore.getState().hydrate();
    expect(await bridge.subOwnership("s1")).toMatchObject({ providerConfigCount: 1 });
    bridge.mutate.mockClear();

    await useAppStore
      .getState()
      .saveSubscription({ ...sub, allowProviderConfigs: false }, { id: "gs" }, sub);

    expect(bridge.mutate).toHaveBeenCalledTimes(1);
    expect(bridge.mutate).toHaveBeenCalledWith({
      kind: "upsertSub",
      subscription: { ...sub, allowProviderConfigs: false, groupId: "gs" },
      original: sub,
    });
    expect(useAppStore.getState().profiles).toEqual([]);
    expect(useAppStore.getState().subscriptions[0].allowProviderConfigs).toBe(false);
  });

  it("suppresses no-restart toast when previous route assignment or route is unknown", async () => {
    const p1 = makeVless({ meta: { id: "p1", groupId: "g-main" } });
    const bOther = { id: "b-other", name: "Other", rules: [] };
    const rDefault = {
      id: DEFAULT_ROUTE_ID,
      name: "Default",
      enabled: true,
      profiles: [],
      groups: [],
      blocks: [],
      finalOutbound: "proxy",
      sourceSubId: null,
    };
    const rOther = {
      id: "r-other",
      name: "Other",
      enabled: true,
      profiles: [],
      groups: [],
      blocks: [{ blockId: "b-other", enabled: true }],
      finalOutbound: "proxy",
      sourceSubId: null,
    };

    bridge.readState.mockResolvedValue(
      snap(
        makeState({
          profiles: [p1],
          ruleBlocks: [bOther],
          routes: [rDefault, rOther],
          activeId: "p1",
        }),
      ),
    );
    bridge.status.mockResolvedValue({
      ...DEFAULT_STATUS,
      state: "connected",
      activeId: "p1",
    });
    await useAppStore.getState().hydrate();
    await vi.waitFor(() =>
      expect(useAppStore.getState().routeAssignments.p1).toEqual({
        routeId: DEFAULT_ROUTE_ID,
        reason: "default",
      }),
    );

    // Simulate an earlier resolveRoutes failure leaving routeAssignments empty:
    // even when resolveRoutes succeeds on the edit, prevRouteId was unknown so no false
    // "no restart needed" toast is emitted.
    useAppStore.setState({ routeAssignments: {}, toasts: [] });
    bridge.resolveRoutes.mockResolvedValueOnce({
      p1: { routeId: DEFAULT_ROUTE_ID, reason: "default" },
    });
    await useAppStore.getState().saveRoute({ ...rOther, name: "Other Updated" });
    // The notice is detached from the write: let it run before asserting.
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(useAppStore.getState().toasts).toEqual([]);

    // Also when prevRouteId points to a route missing from state (prevActiveRoute undefined),
    // no false "no restart needed" toast is emitted.
    useAppStore.setState({
      routeAssignments: { p1: { routeId: "r-missing", reason: "profile" } },
      toasts: [],
    });
    bridge.resolveRoutes.mockResolvedValueOnce({
      p1: { routeId: DEFAULT_ROUTE_ID, reason: "default" },
    });
    await useAppStore.getState().saveRoute({ ...rOther, name: "Other Updated 2" });
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(useAppStore.getState().toasts).toEqual([]);
  });

  it("waits for the latest overlapping resolveRoutes refresh before evaluating routingEditTouchesRunningPath", async () => {
    const p1 = makeVless({ meta: { id: "p1", groupId: "g-main" } });
    const bOther = { id: "b-other", name: "Other", rules: [] };
    const bWork = {
      id: "b-work",
      name: "Work",
      rules: [
        {
          id: "r1",
          remarks: "R1",
          enabled: true,
          outboundTag: "direct",
          domain: ["example.com"],
        },
      ],
    };
    const rDefault = {
      id: DEFAULT_ROUTE_ID,
      name: "Default",
      enabled: true,
      profiles: [],
      groups: [],
      blocks: [],
      finalOutbound: "proxy",
      sourceSubId: null,
    };
    const rOther = {
      id: "r-other",
      name: "Other",
      enabled: true,
      profiles: ["p1"],
      groups: [],
      blocks: [{ blockId: "b-other", enabled: true }],
      finalOutbound: "proxy",
      sourceSubId: null,
    };
    const rWork = {
      id: "r-work",
      name: "Work",
      enabled: true,
      profiles: [],
      groups: [],
      blocks: [{ blockId: "b-work", enabled: true }],
      finalOutbound: "proxy",
      sourceSubId: null,
    };

    bridge.readState.mockResolvedValue(
      snap(
        makeState({
          profiles: [p1],
          ruleBlocks: [bOther, bWork],
          routes: [rDefault, rOther, rWork],
          activeId: "p1",
        }),
      ),
    );
    bridge.status.mockResolvedValue({
      ...DEFAULT_STATUS,
      state: "connected",
      activeId: "p1",
    });
    bridge.resolveRoutes.mockResolvedValueOnce({
      p1: { routeId: "r-other", reason: "profile" },
    });
    await useAppStore.getState().hydrate();
    await vi.waitFor(() =>
      expect(useAppStore.getState().routeAssignments.p1).toEqual({
        routeId: "r-other",
        reason: "profile",
      }),
    );

    const deferred = <T>() => {
      let resolve!: (v: T) => void;
      let reject!: (e: unknown) => void;
      const promise = new Promise<T>((res, rej) => {
        resolve = res;
        reject = rej;
      });
      return { promise, resolve, reject };
    };

    // Stale-success case: edit starts refreshEdit, then a newer refresh starts before
    // refreshEdit settles. Settling refreshEdit with stale r-other must keep the edit
    // pending across a full task turn until refreshNewer resolves with r-work.
    const editRefreshStarted = deferred<void>();
    const refreshEdit =
      deferred<Record<string, { routeId: string; reason: "default" | "profile" }>>();
    const refreshNewer =
      deferred<Record<string, { routeId: string; reason: "default" | "profile" }>>();
    bridge.resolveRoutes
      .mockImplementationOnce(() => {
        editRefreshStarted.resolve();
        return refreshEdit.promise;
      })
      .mockReturnValueOnce(refreshNewer.promise);

    useAppStore.setState({ toasts: [] });
    const editPromise = useAppStore.getState().saveRoute({ ...rWork, name: "Work 2" });

    await editRefreshStarted.promise;
    useAppStore.setState({ groups: [...useAppStore.getState().groups] });

    // The write admits as soon as its snapshot is applied: the notice it
    // spawns never holds the caller's lock while assignments resolve.
    await editPromise;

    refreshEdit.resolve({ p1: { routeId: "r-other", reason: "profile" } });
    await new Promise((r) => setTimeout(r, 0));
    expect(useAppStore.getState().toasts).toEqual([]);

    refreshNewer.resolve({ p1: { routeId: "r-work", reason: "profile" } });
    await vi.waitFor(() =>
      expect(useAppStore.getState().routeAssignments.p1).toEqual({
        routeId: "r-work",
        reason: "profile",
      }),
    );
    await new Promise((r) => setTimeout(r, 0));
    expect(useAppStore.getState().toasts).toEqual([]);

    // Stale-failure case: reset initial assignment to r-other, start edit refresh,
    // supersede it, reject the stale refresh, and verify the edit stays pending across
    // a full task turn without clearing routeAssignments or emitting a false toast.
    const resetDone = deferred<void>();
    bridge.resolveRoutes.mockImplementationOnce(() => {
      resetDone.resolve();
      return Promise.resolve({ p1: { routeId: "r-other", reason: "profile" } });
    });
    useAppStore.setState({ groups: [...useAppStore.getState().groups], toasts: [] });
    await resetDone.promise;
    await vi.waitFor(() =>
      expect(useAppStore.getState().routeAssignments.p1).toEqual({
        routeId: "r-other",
        reason: "profile",
      }),
    );

    const failRefreshStarted = deferred<void>();
    const failEdit = deferred<Record<string, { routeId: string; reason: "default" | "profile" }>>();
    const okNewer = deferred<Record<string, { routeId: string; reason: "default" | "profile" }>>();
    bridge.resolveRoutes
      .mockImplementationOnce(() => {
        failRefreshStarted.resolve();
        return failEdit.promise;
      })
      .mockReturnValueOnce(okNewer.promise);

    const edit2Promise = useAppStore.getState().saveRoute({ ...rWork, name: "Work 3" });

    await failRefreshStarted.promise;
    useAppStore.setState({ groups: [...useAppStore.getState().groups] });

    failEdit.reject(new Error("stale failure"));
    await new Promise((r) => setTimeout(r, 0));
    expect(useAppStore.getState().routeAssignments.p1).toEqual({
      routeId: "r-other",
      reason: "profile",
    });
    expect(useAppStore.getState().toasts).toEqual([]);

    okNewer.resolve({ p1: { routeId: "r-work", reason: "profile" } });
    await edit2Promise;
    await vi.waitFor(() =>
      expect(useAppStore.getState().routeAssignments.p1).toEqual({
        routeId: "r-work",
        reason: "profile",
      }),
    );
    await new Promise((r) => setTimeout(r, 0));
    expect(useAppStore.getState().toasts).toEqual([]);
  });

  it("admits a route edit without waiting for a stalled route-assignment refresh", async () => {
    const p1 = makeVless({ meta: { id: "p1", groupId: "g-main" } });
    const rDefault = {
      id: DEFAULT_ROUTE_ID,
      name: "Default",
      enabled: true,
      profiles: [],
      groups: [],
      blocks: [],
      finalOutbound: "proxy",
      sourceSubId: null,
    };
    const rWork = {
      id: "r-work",
      name: "Work",
      enabled: true,
      profiles: [],
      groups: [],
      blocks: [],
      finalOutbound: "proxy",
      sourceSubId: null,
    };
    bridge.readState.mockResolvedValue(
      snap(makeState({ profiles: [p1], routes: [rDefault, rWork], activeId: "p1" })),
    );
    bridge.status.mockResolvedValue({ ...DEFAULT_STATUS, state: "connected", activeId: "p1" });
    bridge.resolveRoutes.mockResolvedValueOnce({
      p1: { routeId: DEFAULT_ROUTE_ID, reason: "default" },
    });
    await useAppStore.getState().hydrate();
    await vi.waitFor(() =>
      expect(useAppStore.getState().routeAssignments.p1).toEqual({
        routeId: DEFAULT_ROUTE_ID,
        reason: "default",
      }),
    );

    // The refresh the edit triggers never settles (a live socket that keeps
    // delivering unrelated frames): the write itself must still be admitted,
    // or the route's edit, graph and share actions stay locked forever.
    let releaseRoutes!: (v: Record<string, { routeId: string; reason: "profile" }>) => void;
    bridge.resolveRoutes.mockReturnValueOnce(
      new Promise((resolve) => {
        releaseRoutes = resolve;
      }),
    );
    useAppStore.setState({ toasts: [] });

    await expect(
      useAppStore.getState().saveRoute({ ...rWork, name: "Work Pending" }),
    ).resolves.toBeUndefined();
    expect(useAppStore.getState().toasts).toEqual([]);

    // Once the stalled refresh answers, the detached notice evaluates it.
    releaseRoutes({ p1: { routeId: "r-work", reason: "profile" } });
    await vi.waitFor(() =>
      expect(useAppStore.getState().routeAssignments.p1).toEqual({
        routeId: "r-work",
        reason: "profile",
      }),
    );
  });

  it("keeps the untouched-route notice quiet when the service stops while assignments resolve", async () => {
    const p1 = makeVless({ meta: { id: "p1", groupId: "g-main" } });
    const rDefault = newRoute(DEFAULT_ROUTE_ID, "Default");
    const rWork = newRoute("r-work", "Work");
    bridge.readState.mockResolvedValue(
      snap(makeState({ profiles: [p1], routes: [rDefault, rWork], activeId: "p1" })),
    );
    bridge.status.mockResolvedValue({ ...DEFAULT_STATUS, state: "connected", activeId: "p1" });
    bridge.resolveRoutes.mockResolvedValueOnce({
      p1: { routeId: DEFAULT_ROUTE_ID, reason: "default" },
    });
    await useAppStore.getState().hydrate();
    await vi.waitFor(() =>
      expect(useAppStore.getState().routeAssignments.p1).toEqual({
        routeId: DEFAULT_ROUTE_ID,
        reason: "default",
      }),
    );
    await new Promise((resolve) => setTimeout(resolve, 0));

    let releaseRoutes!: (v: Record<string, { routeId: string; reason: "default" }>) => void;
    let refreshStarted!: () => void;
    const started = new Promise<void>((resolve) => {
      refreshStarted = resolve;
    });
    bridge.resolveRoutes.mockImplementationOnce(() => {
      refreshStarted();
      return new Promise((resolve) => {
        releaseRoutes = resolve;
      });
    });
    useAppStore.setState({ toasts: [] });

    // The edit's snapshot starts a refresh; the service stops while it is in flight.
    await useAppStore.getState().saveRoute({ ...rWork, name: "Work 2" });
    await started;
    useAppStore.setState((s) => ({ service: { ...s.service, state: "stopped" } }));

    releaseRoutes({ p1: { routeId: DEFAULT_ROUTE_ID, reason: "default" } });
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(useAppStore.getState().toasts).toEqual([]);
  });

  it("saveSubscription stops or switches when the running service profile is removed even if activeId stayed unchanged", async () => {
    const config = (id: string): Profile => {
      const p = emptyProfile("custom", "gs");
      return { ...p, origin: "provider", meta: { ...p.meta, id, subId: "s1" } } as Profile;
    };
    // Simulate service running c1 while store activeId was already switched to v1 (or null).
    useAppStore.setState({
      profiles: [config("c1"), makeVless({ meta: { id: "v1", groupId: "gs", subId: "s1" } })],
      groups: [
        { id: "g-main", name: "Main" },
        { id: "gs", name: "Sub", subId: "s1" },
      ],
      subscriptions: [makeSub({ id: "s1", groupId: "gs", allowProviderConfigs: true })],
      settings: DEFAULT_SETTINGS,
      activeId: "v1",
      service: { ...DEFAULT_STATUS, state: "connected", activeId: "c1" },
    });

    await useAppStore
      .getState()
      .saveSubscription(makeSub({ id: "s1", groupId: "gs", allowProviderConfigs: false }), {
        id: "gs",
      });

    expect(bridge.start).toHaveBeenCalledWith("v1");
  });

  it("saveSubscription leaves the service alone when the save changes nothing it runs", async () => {
    const p1 = makeVless({ meta: { id: "p1", groupId: "g-main", subId: "s1" } });
    useAppStore.setState({
      profiles: [p1],
      groups: [{ id: "g-main", name: "Main" }],
      subscriptions: [makeSub({ id: "s1" }), makeSub({ id: "s2", remarks: "Other" })],
      settings: DEFAULT_SETTINGS,
      activeId: null,
      service: { ...DEFAULT_STATUS, state: "connected", activeId: "p1" },
    });
    // The save returns the state it produced: p1 is still there, still running.
    bridge.mutate.mockResolvedValue(snap(makeState({ profiles: [p1], activeId: null })));
    bridge.start.mockClear();
    bridge.stop.mockClear();

    await useAppStore
      .getState()
      .saveSubscription(makeSub({ id: "s2", remarks: "Renamed" }), { id: "g-main" });

    expect(bridge.start).not.toHaveBeenCalled();
    expect(bridge.stop).not.toHaveBeenCalled();
  });

  it("addRoutingRule lands above a catch-all in one write while resolveRoutes is pending", async () => {
    const p1 = makeVless({ meta: { id: "p1", groupId: "g-main" } });
    const catchAllRule = {
      id: "r-all",
      remarks: "All",
      enabled: true,
      outboundTag: "direct",
      port: "0-65535",
    };
    const bWork = { id: "b-work", name: "Work", rules: [catchAllRule] };
    const rDefault = {
      id: DEFAULT_ROUTE_ID,
      name: "Default",
      enabled: true,
      profiles: [],
      groups: [],
      blocks: [{ blockId: "b-work", enabled: true }],
      finalOutbound: "proxy",
      sourceSubId: null,
    };

    bridge.readState.mockResolvedValue(
      snap(
        makeState({
          profiles: [p1],
          ruleBlocks: [bWork],
          routes: [rDefault],
          activeId: "p1",
        }),
      ),
    );
    bridge.status.mockResolvedValue({
      ...DEFAULT_STATUS,
      state: "connected",
      activeId: "p1",
    });
    await useAppStore.getState().hydrate();
    await vi.waitFor(() =>
      expect(useAppStore.getState().routeAssignments.p1).toEqual({
        routeId: DEFAULT_ROUTE_ID,
        reason: "default",
      }),
    );

    let releaseRoutes!: (v: Record<string, { routeId: string; reason: "default" }>) => void;
    const pendingRoutes = new Promise<Record<string, { routeId: string; reason: "default" }>>(
      (r) => {
        releaseRoutes = r;
      },
    );
    bridge.resolveRoutes.mockReturnValueOnce(pendingRoutes);
    useAppStore.setState({
      catchAllRules: { "b-work": ["r-all"] },
      toasts: [],
    });
    bridge.mutate.mockClear();

    const addPromise = useAppStore.getState().addRoutingRule("b-work", {
      id: "r-new",
      remarks: "New",
      enabled: true,
      outboundTag: "block",
      domain: ["ads.example"],
    });

    // The write admits without waiting for the notice: addRoutingRule resolves
    // even while the refresh stays pending, so a list-edit lock cannot be held
    // by route resolution.
    await addPromise;
    expect(bridge.mutate.mock.calls.map(([intent]) => intent.kind)).toEqual(["createRoutingRule"]);
    expect(useAppStore.getState().ruleBlocks[0].rules.map((r) => r.id)).toEqual(["r-new", "r-all"]);

    releaseRoutes({ p1: { routeId: DEFAULT_ROUTE_ID, reason: "default" } });
    await vi.waitFor(() =>
      expect(useAppStore.getState().routeAssignments.p1).toEqual({
        routeId: DEFAULT_ROUTE_ID,
        reason: "default",
      }),
    );
  });

  describe("conditional folder moves", () => {
    const groups = (ids: string[]) => ids.map((id) => ({ id, name: id }));

    it.each([
      { kind: "before", id: "a" } as const,
      { kind: "after", id: "b" } as const,
      { kind: "append" } as const,
    ])("sends stable placement $kind against the displayed revision", async (placement) => {
      useAppStore.setState({ groups: groups(["g-main", "a", "b", "c"]), stateRevision: 7 });
      bridge.mutateAtRevision.mockResolvedValue(
        snap(makeState({ groups: groups(["g-main", "c", "a", "b"]) }), 8),
      );

      await useAppStore.getState().moveGroup("c", placement, 7);

      expect(bridge.mutateAtRevision).toHaveBeenCalledExactlyOnceWith(7, {
        kind: "moveGroup",
        id: "c",
        placement,
      });
      expect(bridge.mutate).not.toHaveBeenCalled();
      expect(useAppStore.getState().stateRevision).toBe(8);
    });

    it("keeps two same-base writes conditional and never replays the conflict", async () => {
      const { CommandFailure, ReportedError } = await import("./errors");
      const conflict = new CommandFailure("revisionConflict", "state changed concurrently");
      const canonical = snap(makeState({ groups: groups(["g-main", "b", "c", "a"]) }), 8);
      useAppStore.setState({ groups: groups(["g-main", "a", "b", "c"]), stateRevision: 7 });
      bridge.mutateAtRevision.mockResolvedValueOnce(canonical).mockRejectedValueOnce(conflict);
      bridge.readState.mockResolvedValue(canonical);

      const [first, second] = await Promise.allSettled([
        useAppStore.getState().moveGroup("a", { kind: "append" }, 7),
        useAppStore.getState().moveGroup("b", { kind: "append" }, 7),
      ]);

      expect(first.status).toBe("fulfilled");
      expect(second.status).toBe("rejected");
      if (second.status !== "rejected" || !(second.reason instanceof ReportedError)) {
        throw new Error("expected reported conflict");
      }
      expect(second.reason.cause).toBe(conflict);
      expect(bridge.mutateAtRevision.mock.calls).toEqual([
        [7, { kind: "moveGroup", id: "a", placement: { kind: "append" } }],
        [7, { kind: "moveGroup", id: "b", placement: { kind: "append" } }],
      ]);
      expect(bridge.mutate).not.toHaveBeenCalled();
      expect(bridge.readState).toHaveBeenCalledTimes(1);
      expect(useAppStore.getState().groups.map((group) => group.id)).toEqual([
        "g-main",
        "b",
        "c",
        "a",
      ]);
      expect(useAppStore.getState().stateRevision).toBe(8);
    });

    it("recovers a lost reply without replay or legacy fallback and keeps the original error", async () => {
      const { ReportedError } = await import("./errors");
      const lost = new Error("channel closed");
      useAppStore.setState({ groups: groups(["g-main", "a", "b"]), stateRevision: 7 });
      bridge.mutateAtRevision.mockRejectedValue(lost);
      bridge.readState.mockResolvedValue(
        snap(makeState({ groups: groups(["g-main", "b", "a"]) }), 8),
      );

      const error = await useAppStore
        .getState()
        .moveGroup("a", { kind: "append" }, 7)
        .catch((e: unknown) => e);

      expect(error).toBeInstanceOf(ReportedError);
      if (!(error instanceof ReportedError)) throw new Error("expected ReportedError");
      expect(error.cause).toBe(lost);
      expect(error.message).toBe("channel closed");
      expect(bridge.mutateAtRevision).toHaveBeenCalledTimes(1);
      expect(bridge.mutate).not.toHaveBeenCalled();
      expect(bridge.readState).toHaveBeenCalledTimes(1);
      expect(useAppStore.getState().groups.map((group) => group.id)).toEqual(["g-main", "b", "a"]);
      expect(useAppStore.getState().stateRevision).toBe(8);
    });
  });

  it("moveRoutingRule sends a conditional write at the captured revision and never falls back to the legacy mutate", async () => {
    useAppStore.setState({
      ruleBlocks: [
        {
          id: "b1",
          name: "B",
          rules: [
            { id: "r1", remarks: "r1", enabled: true, outboundTag: "proxy" },
            { id: "r2", remarks: "r2", enabled: true, outboundTag: "proxy" },
          ],
        },
      ],
      stateRevision: 7,
      toasts: [],
    });
    bridge.mutateAtRevision.mockResolvedValue(
      snap(
        makeState({
          ruleBlocks: [
            {
              id: "b1",
              name: "B",
              rules: [
                { id: "r2", remarks: "r2", enabled: true, outboundTag: "proxy" },
                { id: "r1", remarks: "r1", enabled: true, outboundTag: "proxy" },
              ],
            },
          ],
        }),
        8,
      ),
    );

    await useAppStore.getState().moveRoutingRule("b1", "r2", { kind: "before", id: "r1" }, 7);

    expect(bridge.mutateAtRevision).toHaveBeenCalledWith(7, {
      kind: "moveRoutingRule",
      blockId: "b1",
      id: "r2",
      placement: { kind: "before", id: "r1" },
    });
    expect(bridge.mutate).not.toHaveBeenCalled();
    expect(useAppStore.getState().stateRevision).toBe(8);
  });

  it("a conditional conflict reports a non-commit and keeps the typed cause", async () => {
    const { CommandFailure, ReportedError } = await import("./errors");
    const conflict = new CommandFailure("revisionConflict", "state changed concurrently");
    useAppStore.setState({ ruleBlocks: [], stateRevision: 5, toasts: [] });
    bridge.mutateAtRevision.mockRejectedValue(conflict);
    bridge.readState.mockResolvedValue(snap(makeState({}), 9));

    const error = await useAppStore
      .getState()
      .moveRoutingRule("b1", "r1", { kind: "append" }, 5)
      .then(
        () => null,
        (e: unknown) => e,
      );

    expect(error).toBeInstanceOf(ReportedError);
    if (!(error instanceof ReportedError)) throw new Error("expected ReportedError");
    // The original failure survives as both message and typed cause.
    expect(error.message).toBe("state changed concurrently");
    expect(error.cause).toBe(conflict);
    expect((error.cause as InstanceType<typeof CommandFailure>).code).toBe("revisionConflict");
    const notice = useAppStore.getState().toasts.at(-1)?.msg ?? "";
    expect(notice).toContain("not applied");
    expect(notice).not.toContain("Couldn't save");
    expect(bridge.readState).toHaveBeenCalledTimes(1);
    expect(useAppStore.getState().stateRevision).toBe(9);
  });

  it("a lost conditional reply shows a neutral notice, recovers canonical order and never falls back", async () => {
    const { ReportedError } = await import("./errors");
    const lost = new Error("channel closed");
    const block = (ids: string[]) => ({
      id: "b1",
      name: "B",
      rules: ids.map((id) => ({ id, remarks: id, enabled: true, outboundTag: "proxy" })),
    });
    useAppStore.setState({
      ruleBlocks: [block(["r1", "r2"])],
      stateRevision: 5,
      toasts: [],
    });
    bridge.mutateAtRevision.mockRejectedValue(lost);
    bridge.readState.mockResolvedValue(snap(makeState({ ruleBlocks: [block(["r2", "r1"])] }), 6));

    const error = await useAppStore
      .getState()
      .moveRoutingRule("b1", "r2", { kind: "before", id: "r1" }, 5)
      .then(
        () => null,
        (e: unknown) => e,
      );

    expect(error).toBeInstanceOf(ReportedError);
    if (!(error instanceof ReportedError)) throw new Error("expected ReportedError");
    expect(error.message).toBe("channel closed");
    expect(error.cause).toBe(lost);
    const notice = useAppStore.getState().toasts.at(-1)?.msg ?? "";
    // Atomic on the backend does not mean the client knows the outcome.
    expect(notice).toContain("could not be confirmed");
    expect(notice).not.toContain("Couldn't save");
    // The canonical re-read is rendered and nothing was replayed.
    expect(useAppStore.getState().ruleBlocks[0].rules.map((r) => r.id)).toEqual(["r2", "r1"]);
    expect(bridge.mutateAtRevision).toHaveBeenCalledTimes(1);
    expect(bridge.readState).toHaveBeenCalledTimes(1);
    expect(bridge.mutate).not.toHaveBeenCalled();
  });

  it("a definitive conditional rejection keeps the save-failed notice", async () => {
    const { CommandFailure } = await import("./errors");
    const rejected = new CommandFailure("stateUnreadable", "cannot read state");
    useAppStore.setState({ ruleBlocks: [], stateRevision: 5, toasts: [] });
    bridge.mutateAtRevision.mockRejectedValue(rejected);
    bridge.readState.mockResolvedValue(snap(makeState({}), 5));

    await expect(
      useAppStore.getState().moveRoutingRule("b1", "r1", { kind: "append" }, 5),
    ).rejects.toThrow("cannot read state");

    const notice = useAppStore.getState().toasts.at(-1)?.msg ?? "";
    expect(notice).toContain("Couldn't save");
    expect(notice).toContain("cannot read state");
  });

  it("addRoutingRule appends a rule that itself matches everything", async () => {
    useAppStore.setState({
      ruleBlocks: [
        {
          id: "b1",
          name: "B",
          rules: [
            { id: "all", remarks: "All", enabled: true, outboundTag: "proxy", port: "0-65535" },
          ],
        },
      ],
      catchAllRules: { b1: ["all"] },
      toasts: [],
    });
    await useAppStore.getState().addRoutingRule("b1", {
      id: "new",
      remarks: "New",
      enabled: true,
      outboundTag: "block",
      port: "0-65535",
    });
    expect(useAppStore.getState().ruleBlocks[0].rules.map((r) => r.id)).toEqual(["all", "new"]);
  });

  it("updateRoutingRule edits in place and never moves the rule", async () => {
    useAppStore.setState({
      ruleBlocks: [
        {
          id: "b1",
          name: "B",
          rules: [
            { id: "r1", remarks: "one", enabled: true, outboundTag: "proxy" },
            { id: "all", remarks: "All", enabled: true, outboundTag: "proxy", port: "0-65535" },
          ],
        },
      ],
      toasts: [],
    });
    bridge.mutate.mockClear();
    await useAppStore.getState().updateRoutingRule("b1", "r1", { remarks: "edited" });
    expect(bridge.mutate.mock.calls.map(([intent]) => intent.kind)).toEqual(["editRoutingRule"]);
    const rules = useAppStore.getState().ruleBlocks[0].rules;
    expect(rules.map((r) => r.id)).toEqual(["r1", "all"]);
    expect(rules[0].remarks).toBe("edited");
  });

  it("placeRouteBlock sends one conditional write at the rendered revision", async () => {
    const route = {
      id: DEFAULT_ROUTE_ID,
      name: "Default",
      enabled: true,
      profiles: [],
      groups: [],
      blocks: [{ blockId: "b1", enabled: true }],
      finalOutbound: "proxy",
      sourceSubId: null,
    };
    useAppStore.setState({
      routes: [route],
      ruleBlocks: [
        { id: "b1", name: "B", rules: [] },
        { id: "b2", name: "C", rules: [] },
      ],
      stateRevision: 11,
      toasts: [],
    });
    bridge.mutateAtRevision.mockResolvedValue(
      snap(
        makeState({
          routes: [{ ...route, blocks: [{ blockId: "b2", enabled: true }, ...route.blocks] }],
        }),
        12,
      ),
    );
    await useAppStore
      .getState()
      .placeRouteBlock(DEFAULT_ROUTE_ID, "b2", { kind: "before", id: "b1" }, 11);
    expect(bridge.mutateAtRevision).toHaveBeenCalledWith(11, {
      kind: "placeRouteBlock",
      routeId: DEFAULT_ROUTE_ID,
      blockId: "b2",
      placement: { kind: "before", id: "b1" },
    });
    expect(bridge.mutate).not.toHaveBeenCalled();
    expect(useAppStore.getState().stateRevision).toBe(12);
  });

  it("a conditional route-block conflict re-reads canonical state and never replays", async () => {
    const { CommandFailure } = await import("./errors");
    const conflict = new CommandFailure("revisionConflict", "state changed concurrently");
    useAppStore.setState({ routes: [], ruleBlocks: [], stateRevision: 5, toasts: [] });
    bridge.mutateAtRevision.mockRejectedValue(conflict);
    bridge.readState.mockResolvedValue(snap(makeState({}), 9));

    await expect(
      useAppStore.getState().removeRouteBlock(DEFAULT_ROUTE_ID, "b1", 5),
    ).rejects.toThrow("state changed concurrently");

    expect(bridge.mutateAtRevision).toHaveBeenCalledTimes(1);
    expect(bridge.mutate).not.toHaveBeenCalled();
    expect(useAppStore.getState().stateRevision).toBe(9);
  });

  it("addRuleBlock places a new block in one write and leaves no orphan when the anchor is gone", async () => {
    const route = {
      id: DEFAULT_ROUTE_ID,
      name: "Default",
      enabled: true,
      profiles: [],
      groups: [],
      blocks: [{ blockId: "b1", enabled: true }],
      finalOutbound: "proxy",
      sourceSubId: null,
    };
    useAppStore.setState({
      routes: [route],
      ruleBlocks: [{ id: "b1", name: "B", rules: [] }],
      stateRevision: 3,
      toasts: [],
    });
    bridge.mutate.mockClear();
    bridge.mutateAtRevision.mockClear();
    // The emulated backend applies the intent; the revision check is the store's.
    bridge.mutateAtRevision.mockImplementation(async (_revision, intent) => bridge.mutate(intent));
    bridge.readState.mockResolvedValue(
      snap(makeState({ routes: [route], ruleBlocks: [{ id: "b1", name: "B", rules: [] }] }), 3),
    );

    await useAppStore.getState().addRuleBlock("Placed", [], {
      routeId: DEFAULT_ROUTE_ID,
      placement: { kind: "after", id: "b1" },
      expectedRevision: 3,
    });
    expect(bridge.mutateAtRevision).toHaveBeenCalledTimes(1);
    expect(useAppStore.getState().routes[0].blocks).toHaveLength(2);
    expect(useAppStore.getState().routes[0].blocks[1].blockId).not.toBe("b1");

    // A stale index is an anchor that no longer exists: the write is rejected
    // whole, so no block appears in the state.
    bridge.mutateAtRevision.mockClear();
    await expect(
      useAppStore.getState().addRuleBlock("Orphan", [], {
        routeId: DEFAULT_ROUTE_ID,
        placement: { kind: "before", id: "gone" },
        expectedRevision: 3,
      }),
    ).rejects.toBeTruthy();
    expect(bridge.mutateAtRevision).toHaveBeenCalledTimes(1);
    // The rejected intent left nothing behind: the canonical re-read shows no
    // block for the failed create.
    expect(useAppStore.getState().ruleBlocks.map((b) => b.name)).toEqual(["B"]);
  });

  it("forkRuleBlock swaps the route reference in one write and keeps its enabled flag", async () => {
    const route = {
      id: DEFAULT_ROUTE_ID,
      name: "Default",
      enabled: true,
      profiles: [],
      groups: [],
      blocks: [{ blockId: "b1", enabled: false }],
      finalOutbound: "proxy",
      sourceSubId: null,
    };
    useAppStore.setState({
      routes: [route],
      ruleBlocks: [
        {
          id: "b1",
          name: "B",
          rules: [{ id: "r1", remarks: "r1", enabled: true, outboundTag: "proxy" }],
        },
      ],
      toasts: [],
    });
    bridge.mutate.mockClear();
    const id = await useAppStore.getState().forkRuleBlock("b1", DEFAULT_ROUTE_ID);
    expect(bridge.mutate.mock.calls.map(([intent]) => intent.kind)).toEqual([
      "forkRuleBlockInRoute",
    ]);
    expect(useAppStore.getState().routes[0].blocks).toEqual([{ blockId: id, enabled: false }]);
    // The shared source stays for the other routes; only the copy is new.
    const blocks = useAppStore.getState().ruleBlocks;
    expect(blocks.find((b) => b.id === "b1")?.rules.map((r) => r.id)).toEqual(["r1"]);
    expect(blocks.find((b) => b.id === id)?.rules[0].id).not.toBe("r1");
  });

  it("a stale rule editor and route form dispatch once at their opening revision", async () => {
    const { CommandFailure } = await import("./errors");
    const conflict = new CommandFailure("revisionConflict", "state changed concurrently");
    const rule = { id: "gone", remarks: "draft", enabled: true, outboundTag: "proxy" };
    useAppStore.setState({ ruleBlocks: [], stateRevision: 9, toasts: [] });
    bridge.mutateAtRevision.mockRejectedValue(conflict);
    bridge.readState.mockResolvedValue(snap(makeState(), 9));
    await expect(useAppStore.getState().updateRoutingRule("b1", "gone", rule, 3)).rejects.toThrow();
    expect(bridge.mutateAtRevision).toHaveBeenCalledWith(3, {
      kind: "editRoutingRule",
      blockId: "b1",
      id: "gone",
      rule,
    });
    const route = newRoute("gone", "Draft");
    await expect(useAppStore.getState().saveRoute(route, 3)).rejects.toThrow();
    expect(bridge.mutateAtRevision).toHaveBeenCalledWith(3, { kind: "upsertRoute", route });
    expect(bridge.mutateAtRevision).toHaveBeenCalledTimes(2);
    expect(bridge.mutate).not.toHaveBeenCalled();
  });

  it("removes selected graph blocks in a single guarded batch", async () => {
    useAppStore.setState({ stateRevision: 7, toasts: [] });
    bridge.mutateAtRevision.mockResolvedValue(snap(makeState(), 8));
    await useAppStore.getState().removeRouteBlocks("route", ["a", "b"], 7);
    expect(bridge.mutateAtRevision).toHaveBeenCalledWith(7, {
      kind: "removeRouteBlocks",
      routeId: "route",
      blockIds: ["a", "b"],
    });
    expect(bridge.mutateAtRevision).toHaveBeenCalledTimes(1);
    expect(bridge.mutate).not.toHaveBeenCalled();
  });

  it("a legacy failed write keeps the existing save-failed notice", async () => {
    useAppStore.setState({ ruleBlocks: [], toasts: [] });
    bridge.mutate.mockRejectedValue(new Error("write failed"));
    bridge.readState.mockResolvedValue(snap(makeState({}), 1));

    await expect(useAppStore.getState().reorderRoutingRules("b1", 0, 1)).rejects.toThrow(
      "write failed",
    );

    const notice = useAppStore.getState().toasts.at(-1)?.msg ?? "";
    expect(notice).toContain("Couldn't save");
    expect(notice).toContain("write failed");
  });

  it("bounds the recovery read of a failed conditional write and drops a late old snapshot", async () => {
    vi.useFakeTimers();
    try {
      const { CommandFailure } = await import("./errors");
      useAppStore.setState({ ruleBlocks: [], stateRevision: 5, toasts: [] });
      bridge.mutateAtRevision.mockRejectedValue(
        new CommandFailure("revisionConflict", "state changed concurrently"),
      );
      let release!: (snapshot: StateSnapshot) => void;
      bridge.readState
        .mockReturnValueOnce(
          new Promise<StateSnapshot>((resolve) => {
            release = resolve;
          }),
        )
        .mockResolvedValueOnce(snap(makeState({}), 12));

      const write = useAppStore.getState().moveRoutingRule("b1", "r1", { kind: "append" }, 5);
      const failure = expect(write).rejects.toThrow("state changed concurrently");
      // One deadline ends the caller's wait; the read itself is not retried.
      await vi.advanceTimersByTimeAsync(5_000);
      await failure;
      expect(bridge.readState).toHaveBeenCalledTimes(1);

      // A newer generation lands while the old recovery read is still pending.
      await useAppStore.getState().refreshState();
      expect(useAppStore.getState().stateRevision).toBe(12);

      // The late, older snapshot is applied through the revision guard, which
      // drops it rather than letting it regress the store.
      release(snap(makeState({}), 9));
      await vi.advanceTimersByTimeAsync(0);
      expect(useAppStore.getState().stateRevision).toBe(12);
    } finally {
      vi.useRealTimers();
    }
  });

  it("moveProfiles detaches subId unless moving into the subscription's effective group", async () => {
    const p1 = makeVless({ meta: { id: "p1", groupId: "gs1", subId: "s1" } });
    const p2 = makeVless({ meta: { id: "p2", groupId: "gs1", subId: "s1" } });
    const p3 = makeVless({ meta: { id: "p3", groupId: "gs1", subId: "s1" } });
    const p4 = makeVless({ meta: { id: "p4", groupId: "g2", subId: "s1" } });
    const p5 = makeVless({ meta: { id: "p5", groupId: "g2", subId: "s-none" } });
    const p6 = makeVless({ meta: { id: "p6", groupId: "g-main", subId: "s-none" } });
    const p7 = makeVless({ meta: { id: "p7", groupId: "g-main", subId: "s-manual" } });
    const p8 = makeVless({ meta: { id: "p8", groupId: "g-main", subId: "s-missing" } });
    const p9 = makeVless({ meta: { id: "p9", groupId: "g-main", subId: null } });
    bridge.readState.mockResolvedValue(
      snap(
        makeState({
          profiles: [p1, p2, p3, p4, p5, p6, p7, p8, p9],
          groups: [
            { id: "g-main", name: "Main" },
            { id: "g2", name: "Manual" },
            { id: "gs1", name: "Sub 1", subId: "s1" },
            { id: "gs1-alt", name: "Sub 1 Alt", subId: "s1" },
            { id: "gs2", name: "Sub 2", subId: "s2" },
          ],
          subscriptions: [
            makeSub({ id: "s1", groupId: "gs1" }),
            makeSub({ id: "s2", groupId: "gs2" }),
            makeSub({ id: "s-none", groupId: null }),
            makeSub({ id: "s-manual", groupId: "g2" }),
          ],
        }),
      ),
    );
    await useAppStore.getState().hydrate();

    await useAppStore.getState().moveProfiles(["p1"], "g-main");
    await useAppStore.getState().moveProfiles(["p2"], "gs2");
    await useAppStore.getState().moveProfiles(["p3"], "gs1-alt");
    await useAppStore.getState().moveProfiles(["p4"], "gs1");
    await useAppStore.getState().moveProfiles(["p5"], "g-main");
    await useAppStore.getState().moveProfiles(["p6"], "g2");
    await useAppStore.getState().moveProfiles(["p7"], "g2");
    await useAppStore.getState().moveProfiles(["p8"], "g-main");
    await useAppStore.getState().moveProfiles(["p9"], "gs1");

    const metaOf = (id: string) =>
      useAppStore.getState().profiles.find((p) => p.meta.id === id)?.meta;
    expect(metaOf("p1")).toMatchObject({ groupId: "g-main", subId: null });
    expect(metaOf("p2")).toMatchObject({ groupId: "gs2", subId: null });
    expect(metaOf("p3")).toMatchObject({ groupId: "gs1-alt", subId: null });
    expect(metaOf("p4")).toMatchObject({ groupId: "gs1", subId: "s1" });
    expect(metaOf("p5")).toMatchObject({ groupId: "g-main", subId: "s-none" });
    expect(metaOf("p6")).toMatchObject({ groupId: "g2", subId: null });
    expect(metaOf("p7")).toMatchObject({ groupId: "g2", subId: "s-manual" });
    expect(metaOf("p8")).toMatchObject({ groupId: "g-main", subId: null });
    expect(metaOf("p9")).toMatchObject({ groupId: "gs1", subId: null });
  });

  it("removeSub does not stop the service when the active profile has a stale subId in another group", async () => {
    const staleMoved = makeVless({ meta: { id: "p1", groupId: "g-main", subId: "s1" } });
    const owned = makeVless({ meta: { id: "p2", groupId: "gs1", subId: "s1" } });
    useAppStore.setState({
      profiles: [staleMoved, owned],
      groups: [
        { id: "g-main", name: "Main" },
        { id: "gs1", name: "Sub 1", subId: "s1" },
      ],
      subscriptions: [makeSub({ id: "s1", groupId: "gs1" })],
      settings: DEFAULT_SETTINGS,
      activeId: "p1",
      service: runningStatus("p1"),
    });
    bridge.status.mockResolvedValue(runningStatus("p1"));

    await useAppStore.getState().removeSub("s1");

    expect(bridge.stop).not.toHaveBeenCalled();
    expect(useAppStore.getState().activeId).toBe("p1");
    expect(useAppStore.getState().profiles.map((p) => p.meta.id)).toEqual(["p1"]);
  });

  it("removeSub stops the service when the active profile is owned by the subscription", async () => {
    const ownedInMain = makeVless({ meta: { id: "p1", groupId: "g-main", subId: "s1" } });
    useAppStore.setState({
      profiles: [ownedInMain],
      groups: [{ id: "g-main", name: "Main" }],
      subscriptions: [makeSub({ id: "s1", groupId: null })],
      settings: DEFAULT_SETTINGS,
      activeId: "p1",
      service: runningStatus("p1"),
    });
    bridge.status.mockResolvedValue(runningStatus("p1"));

    await useAppStore.getState().removeSub("s1");

    expect(bridge.stop).toHaveBeenCalled();
    expect(useAppStore.getState().activeId).toBeNull();
    expect(useAppStore.getState().profiles).toEqual([]);
  });

  it("removeSub stops the core dialing a deleted profile when the saved selection points elsewhere", async () => {
    const runningOwned = makeVless({ meta: { id: "p1", groupId: "gs1", subId: "s1" } });
    const selectedOther = makeVless({ meta: { id: "p2", groupId: "g-main", subId: null } });
    useAppStore.setState({
      profiles: [runningOwned, selectedOther],
      groups: [
        { id: "g-main", name: "Main" },
        { id: "gs1", name: "Sub 1", subId: "s1" },
      ],
      subscriptions: [makeSub({ id: "s1", groupId: "gs1" })],
      settings: DEFAULT_SETTINGS,
      activeId: "p2",
      service: runningStatus("p1", "p2"),
    });
    bridge.status.mockResolvedValue(runningStatus("p1", "p2"));

    await useAppStore.getState().removeSub("s1");

    expect(bridge.stop).toHaveBeenCalledTimes(1);
    expect(useAppStore.getState().activeId).toBe("p2");
    expect(useAppStore.getState().profiles.map((p) => p.meta.id)).toEqual(["p2"]);
  });

  it("removeSub leaves the core dialing a profile the removal did not take", async () => {
    const deletedOwned = makeVless({ meta: { id: "p1", groupId: "gs1", subId: "s1" } });
    const runningOther = makeVless({ meta: { id: "p3", groupId: "g-main", subId: null } });
    useAppStore.setState({
      profiles: [deletedOwned, runningOther],
      groups: [
        { id: "g-main", name: "Main" },
        { id: "gs1", name: "Sub 1", subId: "s1" },
      ],
      subscriptions: [makeSub({ id: "s1", groupId: "gs1" })],
      settings: DEFAULT_SETTINGS,
      // The saved selection is the profile the removal takes; the core dials p3.
      activeId: "p1",
      service: runningStatus("p3", "p1"),
    });
    bridge.status.mockResolvedValue(runningStatus("p3", "p1"));

    await useAppStore.getState().removeSub("s1");

    expect(bridge.stop).not.toHaveBeenCalled();
    expect(useAppStore.getState().profiles.map((p) => p.meta.id)).toEqual(["p3"]);
    expect(useAppStore.getState().service.runningId).toBe("p3");
  });

  it("removeSub stops a core whose running profile the daemon cannot name", async () => {
    // A core that outlived the process which started it, with no selection to recover
    // its profile from: the frame names no running profile, so the removal's own
    // deletion is the only evidence of what is no longer there.
    const owned = makeVless({ meta: { id: "p1", groupId: "gs1", subId: "s1" } });
    useAppStore.setState({
      profiles: [owned],
      groups: [
        { id: "g-main", name: "Main" },
        { id: "gs1", name: "Sub 1", subId: "s1" },
      ],
      subscriptions: [makeSub({ id: "s1", groupId: "gs1" })],
      settings: DEFAULT_SETTINGS,
      activeId: null,
      service: { ...DEFAULT_STATUS, state: "connected", activeId: null, runningId: null },
    });
    bridge.status.mockResolvedValue({
      ...DEFAULT_STATUS,
      state: "connected",
      activeId: null,
      runningId: null,
    });

    await useAppStore.getState().removeSub("s1");

    expect(bridge.stop).toHaveBeenCalledTimes(1);
    expect(useAppStore.getState().profiles).toEqual([]);
  });

  it("removeSub leaves a core the daemon cannot name alone when nothing was removed", async () => {
    const untouched = makeVless({ meta: { id: "p2", groupId: "g-main", subId: null } });
    useAppStore.setState({
      profiles: [untouched],
      groups: [{ id: "g-main", name: "Main" }],
      subscriptions: [makeSub({ id: "s1", groupId: "g-main" })],
      settings: DEFAULT_SETTINGS,
      activeId: null,
      service: { ...DEFAULT_STATUS, state: "connected", activeId: null, runningId: null },
    });
    bridge.status.mockResolvedValue({
      ...DEFAULT_STATUS,
      state: "connected",
      activeId: null,
      runningId: null,
    });

    await useAppStore.getState().removeSub("s1");

    expect(bridge.stop).not.toHaveBeenCalled();
    expect(useAppStore.getState().profiles.map((p) => p.meta.id)).toEqual(["p2"]);
  });

  it("removeSub stops the core whose start push never reached the client", async () => {
    // The start completed but its push frame never arrived, so anything reading a push
    // cache would still name the profile that ran before. `removeSub` now asks the
    // daemon, which answers with the profile it dials.
    const owned = makeVless({ meta: { id: "p1", groupId: "gs1", subId: "s1" } });
    const survivor = makeVless({ meta: { id: "p2", groupId: "g-main", subId: null } });
    useAppStore.setState({
      profiles: [owned, survivor],
      groups: [
        { id: "g-main", name: "Main" },
        { id: "gs1", name: "Sub 1", subId: "s1" },
      ],
      subscriptions: [makeSub({ id: "s1", groupId: "gs1" })],
      settings: DEFAULT_SETTINGS,
      activeId: "p1",
      service: runningStatus("p1"),
    });
    let deliverPush: ((raw: unknown) => void) | undefined;
    const real = createBridge(
      (async (cmd) =>
        cmd.cmd === "status"
          ? ({
              kind: "status",
              value: { ...runningStatus("p1"), runningId: "p1", activeId: "p1" },
            } as Response_Serialize)
          : ({ kind: "ok" } as Response_Serialize)) as Dispatch,
      {
        subscribeStatus: (cb) => {
          deliverPush = cb;
          return () => {};
        },
        subscribeSubApplied: () => () => {},
        subscribeAssetsUpdated: () => () => {},
      },
    );
    // The client listens to pushes, and its last frame predates the start of p1: it
    // still names `p2`, which survives the removal.
    real.onStatus(() => {});
    bridge.status.mockImplementation(() => {
      deliverPush?.(runningStatus("p2"));
      return real.status();
    });

    await useAppStore.getState().removeSub("s1");

    expect(bridge.stop).toHaveBeenCalledTimes(1);
    expect(useAppStore.getState().profiles.map((p) => p.meta.id)).toEqual(["p2"]);
  });

  it("removeSub does not stop a profile started while the removal was in flight", async () => {
    const removedOwned = makeVless({ meta: { id: "p1", groupId: "gs1", subId: "s1" } });
    const started = makeVless({ meta: { id: "p2", groupId: "g-main", subId: null } });
    useAppStore.setState({
      profiles: [removedOwned, started],
      groups: [
        { id: "g-main", name: "Main" },
        { id: "gs1", name: "Sub 1", subId: "s1" },
      ],
      subscriptions: [makeSub({ id: "s1", groupId: "gs1" })],
      settings: DEFAULT_SETTINGS,
      activeId: "p1",
      service: runningStatus("p1"),
    });
    // The user starts another profile while the removal is being written: from then
    // on the daemon reports p2 as the one dialing.
    const emulate = bridge.mutate.getMockImplementation();
    if (!emulate) throw new Error("mutate is not wired to applyMutation");
    bridge.mutate.mockImplementationOnce(async (intent) => {
      const next = await emulate(intent);
      bridge.status.mockResolvedValue(runningStatus("p2"));
      return next;
    });

    await useAppStore.getState().removeSub("s1");

    expect(bridge.stop).not.toHaveBeenCalled();
    expect(useAppStore.getState().service.activeId).toBe("p2");
    expect(useAppStore.getState().profiles.map((p) => p.meta.id)).toEqual(["p2"]);
  });

  it("removeSub stops a core that took a deleted profile while the removal was in flight", async () => {
    const first = makeVless({ meta: { id: "p1", groupId: "gs1", subId: "s1" } });
    const second = makeVless({ meta: { id: "p2", groupId: "gs1", subId: "s1" } });
    useAppStore.setState({
      profiles: [first, second],
      groups: [
        { id: "g-main", name: "Main" },
        { id: "gs1", name: "Sub 1", subId: "s1" },
      ],
      subscriptions: [makeSub({ id: "s1", groupId: "gs1" })],
      settings: DEFAULT_SETTINGS,
      activeId: "p1",
      service: runningStatus("p1"),
    });
    // The core moves to p2 while the removal is being written, and the same removal
    // deletes p2: nothing is left for it to run.
    const emulate = bridge.mutate.getMockImplementation();
    if (!emulate) throw new Error("mutate is not wired to applyMutation");
    bridge.mutate.mockImplementationOnce(async (intent) => {
      const next = await emulate(intent);
      bridge.status.mockResolvedValue(runningStatus("p2"));
      return next;
    });

    await useAppStore.getState().removeSub("s1");

    expect(bridge.stop).toHaveBeenCalledTimes(1);
    expect(useAppStore.getState().profiles).toEqual([]);
  });

  it("removeSub reports a failed stop instead of a finished removal", async () => {
    const runningOwned = makeVless({ meta: { id: "p1", groupId: "gs1", subId: "s1" } });
    useAppStore.setState({
      profiles: [runningOwned],
      groups: [
        { id: "g-main", name: "Main" },
        { id: "gs1", name: "Sub 1", subId: "s1" },
      ],
      subscriptions: [makeSub({ id: "s1", groupId: "gs1" })],
      settings: DEFAULT_SETTINGS,
      activeId: "p1",
      service: runningStatus("p1"),
    });
    bridge.status.mockResolvedValue(runningStatus("p1"));
    bridge.stop.mockRejectedValueOnce(new Error("stop failed"));

    await expect(useAppStore.getState().removeSub("s1")).rejects.toThrow("stop failed");

    expect(useAppStore.getState().toasts.map((t) => t.msg)).toContainEqual(
      expect.stringContaining("stop failed"),
    );
    expect(useAppStore.getState().profiles).toEqual([]);
  });

  it("removeSub leaves the tunnel running when the removal fails", async () => {
    const runningOwned = makeVless({ meta: { id: "p1", groupId: "gs1", subId: "s1" } });
    useAppStore.setState({
      profiles: [runningOwned],
      groups: [
        { id: "g-main", name: "Main" },
        { id: "gs1", name: "Sub 1", subId: "s1" },
      ],
      subscriptions: [makeSub({ id: "s1", groupId: "gs1" })],
      settings: DEFAULT_SETTINGS,
      activeId: "p1",
      service: runningStatus("p1"),
    });
    bridge.status.mockResolvedValue(runningStatus("p1"));
    // The canonical backend state after the failed write is the pre-write state.
    bridge.readState.mockResolvedValue(
      snap(
        makeState({
          profiles: [runningOwned],
          groups: [
            { id: "g-main", name: "Main" },
            { id: "gs1", name: "Sub 1", subId: "s1" },
          ],
          subscriptions: [makeSub({ id: "s1", groupId: "gs1" })],
          settings: DEFAULT_SETTINGS,
          activeId: "p1",
        }),
      ),
    );
    bridge.mutate.mockRejectedValueOnce(new Error("write failed"));

    await expect(useAppStore.getState().removeSub("s1")).rejects.toThrow("write failed");

    expect(bridge.stop).not.toHaveBeenCalled();
    expect(useAppStore.getState().service.state).toBe("connected");
    expect(useAppStore.getState().subscriptions.map((s) => s.id)).toEqual(["s1"]);
    expect(useAppStore.getState().profiles.map((p) => p.meta.id)).toEqual(["p1"]);
  });

  it("removeSub keeps running a profile that outlives the removal", async () => {
    // Moved out of the subscription's group earlier: the backend leaves it alone,
    // so the core still runs a profile that is still in the store.
    const movedOut = makeVless({ meta: { id: "p1", groupId: "g-alt", subId: "s1" } });
    useAppStore.setState({
      profiles: [movedOut],
      groups: [
        { id: "g-main", name: "Main" },
        { id: "g-alt", name: "Alt" },
        { id: "gs1", name: "Sub 1", subId: "s1" },
      ],
      subscriptions: [makeSub({ id: "s1", groupId: "gs1" })],
      settings: DEFAULT_SETTINGS,
      activeId: "p1",
      service: runningStatus("p1"),
    });
    bridge.status.mockResolvedValue(runningStatus("p1"));

    await useAppStore.getState().removeSub("s1");

    expect(bridge.stop).not.toHaveBeenCalled();
    expect(useAppStore.getState().profiles.map((p) => p.meta.id)).toEqual(["p1"]);
    expect(useAppStore.getState().service.runningId).toBe("p1");
  });

  it("removeSub stops the service after mutate when stale store sub.groupId hid ownership of the running profile", async () => {
    const runningOwned = makeVless({ meta: { id: "p1", groupId: "gs1", subId: "s1" } });
    useAppStore.setState({
      profiles: [runningOwned],
      groups: [
        { id: "g-main", name: "Main" },
        { id: "gs1", name: "Sub 1", subId: "s1" },
      ],
      subscriptions: [makeSub({ id: "s1", groupId: "g-main" })],
      settings: DEFAULT_SETTINGS,
      activeId: "p1",
      service: runningStatus("p1"),
    });
    bridge.status.mockResolvedValue(runningStatus("p1"));
    bridge.mutate.mockResolvedValueOnce(
      snap(
        makeState({
          profiles: [],
          groups: [
            { id: "g-main", name: "Main" },
            { id: "gs1", name: "Sub 1" },
          ],
          subscriptions: [],
          activeId: null,
        }),
      ),
    );

    await useAppStore.getState().removeSub("s1");

    expect(bridge.stop).toHaveBeenCalledTimes(1);
    expect(useAppStore.getState().profiles).toEqual([]);
  });

  describe("persisted test results", () => {
    const STORAGE_KEY = "kasumi-proxy.test-results.v2";
    const INVALIDATIONS_KEY = "kasumi-proxy.ping-invalidations.v1";
    const originalLocalStorage = globalThis.localStorage;

    beforeEach(() => {
      const store = new Map<string, string>();
      const storage = {
        getItem: (k: string) => store.get(k) ?? null,
        setItem: (k: string, v: string) => {
          store.set(k, String(v));
        },
        removeItem: (k: string) => {
          store.delete(k);
        },
        clear: () => {
          store.clear();
        },
        key: (i: number) => [...store.keys()][i] ?? null,
        get length() {
          return store.size;
        },
      } as Storage;
      Object.defineProperty(globalThis, "localStorage", {
        value: storage,
        configurable: true,
        writable: true,
      });
      localStorage.removeItem(STORAGE_KEY);
    });

    afterEach(() => {
      Object.defineProperty(globalThis, "localStorage", {
        value: originalLocalStorage,
        configurable: true,
        writable: true,
      });
    });

    it("rehydrate restores results", async () => {
      const p1 = makeVless({ meta: { id: "p1" } });
      localStorage.setItem(
        STORAGE_KEY,
        JSON.stringify({
          v: 2,
          results: {
            p1: {
              ping: 123,
              speed: 4567,
              pingMeasuredAt: 1_700_000_000_000,
              speedMeasuredAt: 1_700_000_000_000,
            },
          },
        }),
      );
      bridge.readState.mockResolvedValue(snap(makeState({ profiles: [p1] })));

      await useAppStore.getState().hydrate();

      expect(useAppStore.getState().testResults.p1).toEqual({
        ping: 123,
        speed: 4567,
        pingMeasuredAt: 1_700_000_000_000,
        speedMeasuredAt: 1_700_000_000_000,
        pingRestored: true,
        speedRestored: true,
      });
    });

    it("a profile id that disappeared is dropped", async () => {
      const p1 = makeVless({ meta: { id: "p1" } });
      localStorage.setItem(
        STORAGE_KEY,
        JSON.stringify({
          v: 2,
          results: {
            p1: {
              ping: 123,
              speed: null,
              pingMeasuredAt: 1_700_000_000_000,
              speedMeasuredAt: null,
            },
            gone: {
              ping: 42,
              speed: null,
              pingMeasuredAt: 1_700_000_000_001,
              speedMeasuredAt: null,
            },
          },
        }),
      );
      bridge.readState.mockResolvedValue(snap(makeState({ profiles: [p1] })));

      await useAppStore.getState().hydrate();

      expect(useAppStore.getState().testResults.gone).toBeUndefined();
      expect(useAppStore.getState().testResults.p1?.pingRestored).toBe(true);
      const stored = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? "{}");
      expect(stored.results?.gone).toBeUndefined();
      expect(stored.results?.p1).toBeDefined();
    });

    it("a corrupt value restores nothing and does not throw", async () => {
      const p1 = makeVless({ meta: { id: "p1" } });
      localStorage.setItem(STORAGE_KEY, "{not json");
      bridge.readState.mockResolvedValue(snap(makeState({ profiles: [p1] })));

      await expect(useAppStore.getState().hydrate()).resolves.toBeUndefined();

      expect(useAppStore.getState().testResults).toEqual({});
    });

    it("a partial parse restores nothing rather than half a set", async () => {
      const p1 = makeVless({ meta: { id: "p1" } });
      localStorage.setItem(
        STORAGE_KEY,
        JSON.stringify({
          v: 2,
          results: {
            p1: {
              ping: 123,
              speed: null,
              pingMeasuredAt: 1_700_000_000_000,
              speedMeasuredAt: null,
            },
            broken: {
              ping: "nope",
              speed: null,
              pingMeasuredAt: 1_700_000_000_001,
              speedMeasuredAt: null,
            },
          },
        }),
      );
      bridge.readState.mockResolvedValue(snap(makeState({ profiles: [p1] })));

      await useAppStore.getState().hydrate();

      expect(useAppStore.getState().testResults).toEqual({});
    });

    it("does not persist a status ping before the stored results are restored", async () => {
      let statusListener: ((status: ServiceStatus) => void) | undefined;
      bridge.onStatus.mockImplementation((cb: (status: ServiceStatus) => void) => {
        statusListener = cb;
        return () => {};
      });
      const p1 = makeVless({ meta: { id: "p1" } });
      const p2 = makeVless({ meta: { id: "p2" } });
      localStorage.setItem(
        STORAGE_KEY,
        JSON.stringify({
          v: 2,
          results: { p2: { ping: 90, speed: null, pingMeasuredAt: 1, speedMeasuredAt: null } },
        }),
      );
      let release: (() => void) | undefined;
      bridge.readState.mockImplementation(
        () =>
          new Promise((resolve) => {
            release = () => resolve(snap(makeState({ profiles: [p1, p2], activeId: "p1" })));
          }),
      );

      const hydrating = useAppStore.getState().hydrate();
      // The daemon's first push arrives while the document is still loading: merging
      // it into the not-yet-restored map would overwrite p2's stored result.
      statusListener?.({ ...DEFAULT_STATUS, state: "connected", activeId: "p1", latencyMs: 42 });
      release?.();
      await hydrating;

      expect(useAppStore.getState().testResults.p2?.ping).toBe(90);
      const stored = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? "{}");
      expect(stored.results?.p2?.ping).toBe(90);
    });

    it("storage failure keeps the in-session results working", async () => {
      const p1 = makeVless({ meta: { id: "p1" } });
      bridge.readState.mockResolvedValue(snap(makeState({ profiles: [p1] })));
      const originalSetItem = localStorage.setItem;
      localStorage.setItem = () => {
        throw new Error("quota exceeded");
      };

      try {
        await useAppStore.getState().hydrate();
        bridge.ping.mockResolvedValueOnce(77);
        await useAppStore.getState().testProfile("p1", "tcpPing");

        expect(useAppStore.getState().testResults.p1?.ping).toBe(77);
        expect(useAppStore.getState().testResults.p1?.pingRestored).toBe(false);
      } finally {
        localStorage.setItem = originalSetItem;
      }
    });

    it("speed-only test keeps restored ping freshness and reload keeps ping timestamp", async () => {
      const p1 = makeVless({ meta: { id: "p1" } });
      const pingMeasuredAt = 1_700_000_000_000;
      localStorage.setItem(
        STORAGE_KEY,
        JSON.stringify({
          v: 2,
          results: {
            p1: { ping: 123, speed: null, pingMeasuredAt, speedMeasuredAt: null },
          },
        }),
      );
      bridge.readState.mockResolvedValue(snap(makeState({ profiles: [p1] })));
      await useAppStore.getState().hydrate();

      bridge.speedTest.mockResolvedValueOnce(5_000_000);
      await useAppStore.getState().testProfile("p1", "speed");

      const afterSpeed = useAppStore.getState().testResults.p1;
      expect(afterSpeed?.speed).toBe(5_000_000);
      expect(afterSpeed?.ping).toBe(123);
      expect(afterSpeed?.pingMeasuredAt).toBe(pingMeasuredAt);
      expect(afterSpeed?.pingRestored).toBe(true);
      expect(afterSpeed?.speedRestored).toBe(false);
      expect(afterSpeed?.speedMeasuredAt).toEqual(expect.any(Number));

      bridge.readState.mockResolvedValue(snap(makeState({ profiles: [p1] })));
      await useAppStore.getState().hydrate();
      const reloaded = useAppStore.getState().testResults.p1;
      expect(reloaded?.pingMeasuredAt).toBe(pingMeasuredAt);
      expect(reloaded?.ping).toBe(123);
      expect(reloaded?.pingRestored).toBe(true);
      expect(reloaded?.speedMeasuredAt).toEqual(afterSpeed?.speedMeasuredAt);
    });

    it("a skipped batch target is persisted cleared, so reload cannot restore its latency", async () => {
      const p1 = makeVless({ meta: { id: "p1" } });
      const measuredAt = 1_700_000_000_000;
      localStorage.setItem(
        STORAGE_KEY,
        JSON.stringify({
          v: 2,
          results: {
            p1: { ping: 123, speed: null, pingMeasuredAt: measuredAt, speedMeasuredAt: null },
          },
        }),
      );
      useAppStore.setState({
        profiles: [p1],
        pinging: new Set(),
        speedTesting: new Set(),
        testResults: {
          p1: {
            ping: 123,
            speed: null,
            pingMeasuredAt: measuredAt,
            speedMeasuredAt: null,
            pingRestored: true,
            speedRestored: false,
          },
        },
        toasts: [],
      });
      // The transport returns nothing for the submitted target. Nothing is
      // cleared before admission, so the old latency is still on disk here.
      bridge.pingAll = vi.fn(async () => {
        const stored = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? "{}") as {
          results?: Record<string, { ping: number }>;
        };
        expect(stored.results?.p1?.ping).toBe(123);
        return {};
      });

      await useAppStore.getState().testProfiles(["p1"], "tcpPing");

      // The successful terminal admission cleared the skipped target.
      const cleared = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? "{}") as {
        results?: Record<string, unknown>;
      };
      expect(cleared.results?.p1).toBeUndefined();

      const tombstones = JSON.parse(localStorage.getItem(INVALIDATIONS_KEY) ?? "{}") as {
        at?: Record<string, number>;
      };
      expect(tombstones.at?.p1).toEqual(expect.any(Number));

      bridge.readState.mockResolvedValue(snap(makeState({ profiles: [p1] })));
      await useAppStore.getState().hydrate();
      expect(useAppStore.getState().testResults.p1?.ping ?? null).not.toBe(123);
      // The tombstone survives the reload too, so a cached status frame still
      // cannot bring the skipped latency back.
      expect(useAppStore.getState().pingInvalidatedAt.p1).toEqual(expect.any(Number));
    });

    it("a completed batch keeps the tombstone; a newer status verdict clears it", async () => {
      const p1 = makeVless({ meta: { id: "p1" } });
      let statusListener: ((status: ServiceStatus) => void) | undefined;
      bridge.onStatus.mockImplementation((cb: (status: ServiceStatus) => void) => {
        statusListener = cb;
        return () => {};
      });
      const running = { ...DEFAULT_STATUS, state: "connected" as const, activeId: "p1" };
      bridge.readState.mockResolvedValue(snap(makeState({ profiles: [p1], activeId: "p1" })));
      bridge.status.mockResolvedValue(running);
      await useAppStore.getState().hydrate();
      const invalidatedAt = 1_700_000_000_000;
      useAppStore.setState({
        testResults: {},
        pingInvalidatedAt: { p1: invalidatedAt },
        toasts: [],
      });
      localStorage.setItem(INVALIDATIONS_KEY, JSON.stringify({ v: 1, at: { p1: invalidatedAt } }));
      bridge.pingAll = vi.fn(async (ids: string[], apply?: (id: string, value: number) => void) => {
        apply?.(ids[0], 50);
        return { [ids[0]]: 50 };
      });

      await useAppStore.getState().testProfiles(["p1"], "tcpPing");

      // A finished batch is not proof that a cached frame is current; it
      // refreshes the watermark to its own start instead of clearing it.
      const batchInvalidatedAt = useAppStore.getState().pingInvalidatedAt.p1;
      expect(typeof batchInvalidatedAt).toBe("number");
      expect(batchInvalidatedAt).toBeGreaterThanOrEqual(invalidatedAt);
      let stored = JSON.parse(localStorage.getItem(INVALIDATIONS_KEY) ?? "null") as {
        at?: Record<string, number>;
      } | null;
      expect(stored?.at?.p1).toBe(batchInvalidatedAt);

      statusListener?.({ ...running, latencyMs: 77, latencyCheckedAtMs: batchInvalidatedAt - 1 });
      expect(useAppStore.getState().pingInvalidatedAt.p1).toBe(batchInvalidatedAt);

      statusListener?.({ ...running, latencyMs: 88, latencyCheckedAtMs: batchInvalidatedAt + 1 });
      // The watermark advances to the accepted verdict instead of vanishing.
      expect(useAppStore.getState().pingInvalidatedAt.p1).toBe(batchInvalidatedAt + 1);
      stored = JSON.parse(localStorage.getItem(INVALIDATIONS_KEY) ?? "null") as {
        at?: Record<string, number>;
      } | null;
      expect(stored?.at?.p1).toBe(batchInvalidatedAt + 1);
    });

    it("persists a tombstone for a never-tested skipped target too", async () => {
      const p1 = makeVless({ meta: { id: "p1" } });
      useAppStore.setState({
        profiles: [p1],
        pinging: new Set(),
        speedTesting: new Set(),
        testResults: {},
        pingInvalidatedAt: {},
        toasts: [],
      });
      bridge.pingAll = vi.fn(async () => ({}));

      await useAppStore.getState().testProfiles(["p1"], "tcpPing");

      const stored = JSON.parse(localStorage.getItem(INVALIDATIONS_KEY) ?? "{}") as {
        at?: Record<string, number>;
      };
      expect(stored.at?.p1).toEqual(expect.any(Number));
      bridge.readState.mockResolvedValue(snap(makeState({ profiles: [p1] })));
      await useAppStore.getState().hydrate();
      expect(useAppStore.getState().pingInvalidatedAt.p1).toEqual(expect.any(Number));
    });

    it("an admission conflict preserves metrics and storage", async () => {
      const { CommandFailure } = await import("./errors");
      const p1 = makeVless({ meta: { id: "p1" } });
      const old = {
        ping: 99,
        speed: null,
        pingMeasuredAt: 1,
        speedMeasuredAt: null,
        pingRestored: false,
        speedRestored: false,
      };
      localStorage.setItem(
        STORAGE_KEY,
        JSON.stringify({
          v: 2,
          results: { p1: { ping: 99, speed: null, pingMeasuredAt: 1, speedMeasuredAt: null } },
        }),
      );
      localStorage.setItem(INVALIDATIONS_KEY, JSON.stringify({ v: 1, at: { p1: 1000 } }));
      useAppStore.setState({
        profiles: [p1],
        pinging: new Set(),
        speedTesting: new Set(),
        testResults: { p1: old },
        pingInvalidatedAt: { p1: 1000 },
        toasts: [],
      });
      bridge.pingAll = vi.fn(async () => {
        throw new CommandFailure("revisionConflict", "stale scope");
      });
      bridge.readState.mockResolvedValue(snap(makeState({ profiles: [p1] }), 5));

      await expect(
        useAppStore.getState().testProfiles(["p1"], "tcpPing", {
          groupId: "pg1",
          expectedRevision: 4,
        }),
      ).rejects.toMatchObject({ code: "revisionConflict" });

      expect(useAppStore.getState().testResults.p1?.ping).toBe(99);
      expect(useAppStore.getState().pingInvalidatedAt.p1).toBe(1000);
      const stored = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? "{}") as {
        results: Record<string, { ping: number }>;
      };
      expect(stored.results.p1.ping).toBe(99);
      const storedInvalidations = JSON.parse(localStorage.getItem(INVALIDATIONS_KEY) ?? "{}") as {
        at: Record<string, number>;
      };
      expect(storedInvalidations.at.p1).toBe(1000);
    });

    it("clears metrics only after admission, before probes", async () => {
      const p1 = makeVless({ meta: { id: "p1" } });
      const old = {
        ping: 99,
        speed: null,
        pingMeasuredAt: 1,
        speedMeasuredAt: null,
        pingRestored: false,
        speedRestored: false,
      };
      useAppStore.setState({
        profiles: [p1],
        pinging: new Set(),
        speedTesting: new Set(),
        testResults: { p1: old },
        pingInvalidatedAt: {},
        toasts: [],
      });
      let sawCleared = false;
      bridge.pingAll = vi.fn(
        async (_ids: string[], _apply?: unknown, _scope?: unknown, onAdmitted?: () => void) => {
          onAdmitted?.();
          sawCleared = useAppStore.getState().testResults.p1?.ping === null;
          return {};
        },
      );

      await useAppStore.getState().testProfiles(["p1"], "tcpPing", {
        groupId: "pg1",
        expectedRevision: 4,
      });

      expect(sawCleared).toBe(true);
      expect(useAppStore.getState().testResults.p1?.ping).toBeNull();
    });

    it("a scoped result is pruned on a newer revision and never restored", async () => {
      const p1 = makeVless({ meta: { id: "p1" } });
      const scoped = {
        ping: 123,
        speed: null,
        pingMeasuredAt: 10,
        speedMeasuredAt: null,
        pingRestored: false,
        speedRestored: false,
        pingKind: "tcpPing" as const,
        pingScopeRevision: 3,
        speedScopeRevision: null,
      };
      localStorage.setItem(
        STORAGE_KEY,
        JSON.stringify({
          v: 2,
          results: {
            p1: {
              ping: 123,
              speed: null,
              pingMeasuredAt: 10,
              speedMeasuredAt: null,
              pingKind: "tcpPing",
              pingScopeRevision: 3,
              speedScopeRevision: null,
            },
          },
        }),
      );
      useAppStore.setState({
        profiles: [p1],
        testResults: { p1: scoped },
        stateRevision: 3,
        toasts: [],
      });

      // The same id was edited: the old snapshot's result is not its result.
      bridge.readState.mockResolvedValue(snap(makeState({ profiles: [p1] }), 4));
      await useAppStore.getState().refreshState();

      expect(useAppStore.getState().testResults.p1?.ping).toBeNull();
      // The stale ping's log attribution goes with it.
      expect(useAppStore.getState().testResults.p1?.pingKind ?? null).toBeNull();
      const stored = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? "{}") as {
        results?: Record<string, { ping: number | null; pingKind?: string | null }>;
      };
      expect(stored.results?.p1?.ping ?? null).toBeNull();
      expect(stored.results?.p1?.pingKind ?? null).toBeNull();

      // A reload cannot bring it back either.
      bridge.readState.mockResolvedValue(snap(makeState({ profiles: [p1] }), 4));
      await useAppStore.getState().hydrate();
      expect(useAppStore.getState().testResults.p1?.ping ?? null).not.toBe(123);

      // With no stale measurement left, cleanup cannot delete the profile.
      bridge.mutate.mockClear();
      await useAppStore.getState().removeUnreachable();
      expect(bridge.mutate).not.toHaveBeenCalled();
    });

    it("migrates v1 stored results to v2 and keeps restored age", async () => {
      const p1 = makeVless({ meta: { id: "p1" } });
      const measuredAt = 1_700_000_000_000;
      localStorage.setItem(
        "kasumi-proxy.test-results.v1",
        JSON.stringify({
          v: 1,
          results: {
            p1: { ping: 123, speed: 4567, measuredAt },
          },
        }),
      );
      bridge.readState.mockResolvedValue(snap(makeState({ profiles: [p1] })));

      await useAppStore.getState().hydrate();

      expect(useAppStore.getState().testResults.p1).toEqual({
        ping: 123,
        speed: 4567,
        pingMeasuredAt: measuredAt,
        speedMeasuredAt: measuredAt,
        pingRestored: true,
        speedRestored: true,
      });
      expect(localStorage.getItem("kasumi-proxy.test-results.v1")).toBeNull();
      const migrated = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? "null") as {
        v: number;
        results: Record<string, unknown>;
      } | null;
      expect(migrated?.v).toBe(2);
      expect(migrated?.results.p1).toEqual({
        ping: 123,
        speed: 4567,
        pingMeasuredAt: measuredAt,
        speedMeasuredAt: measuredAt,
      });
    });

    it("keeps v1 when v2 migration write fails and retries on next hydrate", async () => {
      const p1 = makeVless({ meta: { id: "p1" } });
      const measuredAt = 1_700_000_000_000;
      const v1Key = "kasumi-proxy.test-results.v1";
      const v1Payload = JSON.stringify({
        v: 1,
        results: {
          p1: { ping: 123, speed: 4567, measuredAt },
        },
      });
      localStorage.setItem(v1Key, v1Payload);
      bridge.readState.mockResolvedValue(snap(makeState({ profiles: [p1] })));

      const originalSetItem = localStorage.setItem;
      localStorage.setItem = (key: string, value: string) => {
        if (key === STORAGE_KEY) throw new Error("quota exceeded");
        return originalSetItem.call(localStorage, key, value);
      };

      try {
        await useAppStore.getState().hydrate();

        expect(useAppStore.getState().testResults.p1).toEqual({
          ping: 123,
          speed: 4567,
          pingMeasuredAt: measuredAt,
          speedMeasuredAt: measuredAt,
          pingRestored: true,
          speedRestored: true,
        });
        expect(localStorage.getItem(v1Key)).toBe(v1Payload);
        expect(localStorage.getItem(STORAGE_KEY)).toBeNull();
      } finally {
        localStorage.setItem = originalSetItem;
      }

      bridge.readState.mockResolvedValue(snap(makeState({ profiles: [p1] })));
      await useAppStore.getState().hydrate();

      expect(localStorage.getItem(v1Key)).toBeNull();
      const migrated = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? "null") as {
        v: number;
        results: Record<string, unknown>;
      } | null;
      expect(migrated?.v).toBe(2);
      expect(migrated?.results.p1).toEqual({
        ping: 123,
        speed: 4567,
        pingMeasuredAt: measuredAt,
        speedMeasuredAt: measuredAt,
      });
    });

    it("a zero tcp ping persists as a real result without corrupting other profiles", async () => {
      const p1 = makeVless({ meta: { id: "p1" } });
      const p2 = makeVless({ meta: { id: "p2" } });
      const measuredAt = 1_700_000_000_000;
      localStorage.setItem(
        STORAGE_KEY,
        JSON.stringify({
          v: 2,
          results: {
            p1: { ping: 123, speed: null, pingMeasuredAt: measuredAt, speedMeasuredAt: null },
            p2: { ping: 200, speed: null, pingMeasuredAt: measuredAt, speedMeasuredAt: null },
          },
        }),
      );
      bridge.readState.mockResolvedValue(snap(makeState({ profiles: [p1, p2] })));
      await useAppStore.getState().hydrate();

      bridge.ping.mockResolvedValueOnce(0);
      await useAppStore.getState().testProfile("p1", "tcpPing");

      bridge.readState.mockResolvedValue(snap(makeState({ profiles: [p1, p2] })));
      await useAppStore.getState().hydrate();

      expect(useAppStore.getState().testResults.p2).toEqual({
        ping: 200,
        speed: null,
        pingMeasuredAt: measuredAt,
        speedMeasuredAt: null,
        pingRestored: true,
        speedRestored: false,
      });
      const p1Result = useAppStore.getState().testResults.p1;
      expect(p1Result?.ping).toBe(0);
      expect(p1Result?.pingMeasuredAt).toEqual(expect.any(Number));
      // A 0 ms TCP result is still a measurement.
      expect(p1Result?.pingKind).toBe("tcpPing");
      const stored = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? "{}") as {
        results?: Record<string, { pingKind?: string | null }>;
      };
      expect(stored.results?.p1?.pingKind).toBe("tcpPing");
    });

    it("attributes each ping to the check that produced it, across reload", async () => {
      const p1 = makeVless({ meta: { id: "p1" } });
      bridge.readState.mockResolvedValue(snap(makeState({ profiles: [p1] })));
      await useAppStore.getState().hydrate();

      bridge.ping.mockResolvedValueOnce(-1);
      await useAppStore.getState().testProfile("p1", "tcpPing");
      expect(useAppStore.getState().testResults.p1?.pingKind).toBe("tcpPing");

      bridge.realPing.mockResolvedValueOnce(-2);
      await useAppStore.getState().testProfile("p1", "realPing");
      expect(useAppStore.getState().testResults.p1?.pingKind).toBe("realPing");

      bridge.readState.mockResolvedValue(snap(makeState({ profiles: [p1] })));
      await useAppStore.getState().hydrate();
      expect(useAppStore.getState().testResults.p1?.pingKind).toBe("realPing");
    });

    it("restores a legacy ping with no kind as unknown instead of guessing one", async () => {
      const p1 = makeVless({ meta: { id: "p1" } });
      localStorage.setItem(
        STORAGE_KEY,
        JSON.stringify({
          v: 2,
          results: {
            p1: {
              ping: 123,
              speed: null,
              pingMeasuredAt: 1_700_000_000_000,
              speedMeasuredAt: null,
            },
          },
        }),
      );
      bridge.readState.mockResolvedValue(snap(makeState({ profiles: [p1] })));

      await useAppStore.getState().hydrate();

      expect(useAppStore.getState().testResults.p1?.ping).toBe(123);
      expect(useAppStore.getState().testResults.p1?.pingKind ?? null).toBeNull();
    });

    it("clearing a ping also clears its log kind from memory and storage", async () => {
      const p1 = makeVless({ meta: { id: "p1" } });
      useAppStore.setState({
        profiles: [p1],
        pinging: new Set(),
        speedTesting: new Set(),
        testResults: {
          p1: {
            ping: 99,
            speed: null,
            pingMeasuredAt: 1,
            speedMeasuredAt: null,
            pingRestored: false,
            speedRestored: false,
            pingKind: "tcpPing",
          },
        },
        pingInvalidatedAt: {},
        toasts: [],
      });
      bridge.realPingAll = vi.fn(
        async (_ids: string[], _apply?: unknown, _scope?: unknown, onAdmitted?: () => void) => {
          onAdmitted?.();
          return {};
        },
      );

      await useAppStore.getState().testProfiles(["p1"], "realPing", {
        groupId: "pg1",
        expectedRevision: 1,
      });

      expect(useAppStore.getState().testResults.p1?.ping).toBeNull();
      expect(useAppStore.getState().testResults.p1?.pingKind ?? null).toBeNull();
      const stored = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? "{}") as {
        results?: Record<string, unknown>;
      };
      expect(stored.results?.p1).toBeUndefined();
    });

    it("prunes removed profiles from persisted results after headless sub apply", async () => {
      let push: ((info: SubAppliedEvent) => void) | null = null;
      bridge.onSubApplied.mockImplementation((cb) => {
        push = cb;
        return () => {};
      });

      const q = makeVless({ meta: { id: "q" } });
      const n = makeVless({ meta: { id: "n" } });
      const removed = Array.from({ length: 499 }, (_, i) => makeVless({ meta: { id: `r${i}` } }));
      const allProfiles = [q, ...removed];

      const results: Record<
        string,
        { ping: number; speed: null; pingMeasuredAt: number; speedMeasuredAt: null }
      > = {
        q: { ping: 10, speed: null, pingMeasuredAt: 1_000, speedMeasuredAt: null },
      };
      for (let i = 0; i < removed.length; i++) {
        results[`r${i}`] = {
          ping: 20 + i,
          speed: null,
          pingMeasuredAt: 2_000 + i,
          speedMeasuredAt: null,
        };
      }
      localStorage.setItem(STORAGE_KEY, JSON.stringify({ v: 2, results }));
      bridge.readState.mockResolvedValue(snap(makeState({ profiles: allProfiles })));
      await useAppStore.getState().hydrate();
      expect(useAppStore.getState().testResults.q?.ping).toBe(10);

      bridge.readState.mockResolvedValue(snap(makeState({ profiles: [q, n] })));
      (push as unknown as (info: SubAppliedEvent) => void)({
        subId: "s1",
        remarks: "Sub",
        count: 2,
      });
      await vi.waitFor(() => {
        expect(useAppStore.getState().profiles.map((p) => p.meta.id)).toEqual(["q", "n"]);
      });

      const afterApply = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? "null") as {
        results: Record<string, unknown>;
      } | null;
      expect(Object.keys(afterApply?.results ?? {}).sort()).toEqual(["q"]);

      bridge.ping.mockResolvedValueOnce(77);
      await useAppStore.getState().testProfile("n", "tcpPing");

      const afterFresh = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? "null") as {
        results: Record<string, unknown>;
      } | null;
      expect(Object.keys(afterFresh?.results ?? {}).sort()).toEqual(["n", "q"]);
      expect(useAppStore.getState().testResults.q?.ping).toBe(10);
    });
  });
});

describe("proxy groups", () => {
  const makeGroup = (patch: Partial<ProxyGroup_Serialize> = {}): ProxyGroup_Serialize => ({
    id: "pg1",
    name: "Group",
    engine: "xray",
    origin: { kind: "user" },
    mode: "manual",
    membership: { kind: "explicit" },
    members: [
      {
        key: "k-a",
        profileId: "p1",
        identity: { protocol: "vless", address: "a.example", port: 443, remarks: "One" },
        sourceTag: null,
      },
      {
        key: "k-b",
        profileId: "p2",
        identity: { protocol: "vless", address: "b.example", port: 443, remarks: "Two" },
        sourceTag: null,
      },
    ],
    selectedMemberKey: "k-a",
    probeUrl: null,
    probeIntervalSecs: null,
    ...patch,
  });

  const seedGroup = () => {
    const p1 = makeVless({ meta: { id: "p1", remarks: "One", groupId: "g-main" } });
    const p2 = makeVless({
      meta: { id: "p2", remarks: "Two", groupId: "g-main" },
      uuid: "22222222-2222-2222-2222-222222222222",
    });
    useAppStore.setState({
      profiles: [p1, p2],
      groups: [{ id: "g-main", name: "Main" }],
      subscriptions: [],
      ruleBlocks: [
        {
          id: "b1",
          name: "Block",
          sourceSubId: null,
          rules: [{ id: "r1", remarks: "", enabled: true, outboundTag: "proxy" }],
        },
      ],
      routes: [newRoute("route-1", "Route")],
      settings: DEFAULT_SETTINGS,
      activeId: "p1",
      activeTarget: { kind: "profile", id: "p1" },
      proxyGroups: [makeGroup()],
      toasts: [],
    });
    return { p1, p2 };
  };

  it("setActiveTarget on a group restarts a running core with no profile id", async () => {
    seedGroup();
    useAppStore.setState({
      service: { ...DEFAULT_STATUS, state: "connected", activeId: "p1" },
    });

    await useAppStore.getState().setActiveTarget({ kind: "proxyGroup", id: "pg1" });

    expect(bridge.mutate).toHaveBeenCalledWith({
      kind: "setActiveTarget",
      target: { kind: "proxyGroup", id: "pg1" },
    });
    expect(bridge.start).toHaveBeenCalledWith(undefined);
    expect(useAppStore.getState().recentGroupIds).toEqual(["pg1"]);
    expect(useAppStore.getState().activeId).toBeNull();
  });

  it("dispatches group CRUD and typed target intents", async () => {
    seedGroup();
    const store = useAppStore.getState();

    await store.upsertProxyGroup(makeGroup({ name: "Renamed" }));
    expect((useAppStore.getState().proxyGroups ?? [])[0]?.name).toBe("Renamed");

    await store.cloneProxyGroup("pg1", "Copy");
    expect((useAppStore.getState().proxyGroups ?? []).map((g) => g.name)).toContain("Copy");

    await store.reorderProxyGroups(1, 0);
    expect(bridge.mutate).toHaveBeenCalledWith({ kind: "reorderProxyGroups", from: 1, to: 0 });

    await store.setRouteFinalTarget("route-1", { kind: "proxyGroup", id: "pg1" });
    expect(bridge.mutate).toHaveBeenCalledWith({
      kind: "setRouteFinalTarget",
      routeId: "route-1",
      target: { kind: "proxyGroup", id: "pg1" },
    });

    await store.setRoutingRuleTarget("b1", "r1", { kind: "direct" });
    expect(bridge.mutate).toHaveBeenCalledWith({
      kind: "setRoutingRuleTarget",
      blockId: "b1",
      ruleId: "r1",
      target: { kind: "direct" },
    });

    await store.removeProxyGroup("pg1");
    expect((useAppStore.getState().proxyGroups ?? []).map((g) => g.id)).not.toContain("pg1");
  });

  it("switchProxyGroupMember confirms only the verified effective member", async () => {
    seedGroup();
    bridge.status.mockResolvedValue({
      ...DEFAULT_STATUS,
      state: "connected",
      proxyGroups: [
        {
          groupId: "pg1",
          mode: "manual",
          desiredMemberKey: "k-b",
          effectiveMemberKey: "k-b",
          effectiveKnown: true,
          error: null,
          members: [],
          healthError: null,
          stale: false,
        },
      ],
    });

    const landed = await useAppStore.getState().switchProxyGroupMember("pg1", "k-b");

    expect(landed).toBe(true);
    expect(bridge.mutate).toHaveBeenCalledWith({
      kind: "setProxyGroupMemberSelection",
      groupId: "pg1",
      memberKey: "k-b",
    });
    const msgs = useAppStore.getState().toasts.map((x) => x.msg);
    expect(msgs.some((m) => m.includes("Switched member in Group"))).toBe(true);
    expect(useAppStore.getState().service.pendingRestart).toBe(false);
  });

  it("switchProxyGroupMember reports a desired/effective mismatch, never success", async () => {
    seedGroup();
    bridge.status.mockResolvedValue({
      ...DEFAULT_STATUS,
      state: "connected",
      proxyGroups: [
        {
          groupId: "pg1",
          mode: "manual",
          desiredMemberKey: "k-b",
          effectiveMemberKey: "k-a",
          effectiveKnown: true,
          error: "member unavailable",
          members: [],
          healthError: null,
          stale: false,
        },
      ],
    });

    const landed = await useAppStore.getState().switchProxyGroupMember("pg1", "k-b");

    expect(landed).toBe(false);
    const msgs = useAppStore.getState().toasts.map((x) => x.msg);
    expect(msgs.some((m) => m.includes("Member switch failed: member unavailable"))).toBe(true);
    expect(msgs.some((m) => m.includes("Switched member"))).toBe(false);
    expect(useAppStore.getState().service.pendingRestart).toBe(false);
  });

  it("switchProxyGroupMember reports unverified when the status read fails", async () => {
    seedGroup();
    bridge.status.mockRejectedValueOnce(new Error("read down"));

    const landed = await useAppStore.getState().switchProxyGroupMember("pg1", "k-b");

    expect(landed).toBe(false);
    const msgs = useAppStore.getState().toasts.map((x) => x.msg);
    expect(
      msgs.some((m) => m.includes("Could not verify the switch with the running core: read down")),
    ).toBe(true);
    expect(msgs.some((m) => m.includes("Switched member"))).toBe(false);
  });

  it("switchProxyGroupMember resolves false when the group is not materialized", async () => {
    seedGroup();
    bridge.status.mockResolvedValue({ ...DEFAULT_STATUS, state: "connected", proxyGroups: [] });

    const landed = await useAppStore.getState().switchProxyGroupMember("pg1", "k-b");

    expect(landed).toBe(false);
    const msgs = useAppStore.getState().toasts.map((x) => x.msg);
    expect(msgs.some((m) => m.includes("Switched member"))).toBe(false);
  });

  it("a superseded switch publishes no frame and no toast", async () => {
    seedGroup();
    useAppStore.setState({
      service: { ...DEFAULT_STATUS, state: "connected", activeId: "p1" },
    });
    const runtime = (effective: string) => ({
      ...DEFAULT_STATUS,
      state: "connected" as const,
      proxyGroups: [
        {
          groupId: "pg1",
          mode: "manual" as const,
          desiredMemberKey: effective,
          effectiveMemberKey: effective,
          effectiveKnown: true,
          error: null,
          members: [],
          healthError: null,
          stale: false,
        },
      ],
    });
    // B's mutate hangs; C (started later) completes through the emulated
    // backend and verifies against its own fresh read.
    let resolveB: ((v: StateSnapshot) => void) | undefined;
    bridge.mutate.mockImplementationOnce(
      () =>
        new Promise<StateSnapshot>((resolve) => {
          resolveB = resolve;
        }),
    );
    bridge.status.mockResolvedValue(runtime("k-a"));

    const switchB = useAppStore.getState().switchProxyGroupMember("pg1", "k-b");
    const landedC = await useAppStore.getState().switchProxyGroupMember("pg1", "k-a");
    expect(landedC).toBe(true);

    // B now completes and would read back a frame naming k-b. As a stale
    // epoch it must neither sync that frame nor toast.
    bridge.status.mockResolvedValue(runtime("k-b"));
    resolveB?.(
      snap(
        await applyMutation(
          makeState({
            profiles: useAppStore.getState().profiles,
            proxyGroups: [makeGroup({ selectedMemberKey: "k-b" })],
            activeId: "p1",
          }),
          { kind: "setProxyGroupMemberSelection", groupId: "pg1", memberKey: "k-b" },
        ),
        mockRevision,
      ),
    );
    expect(await switchB).toBe(false);
    expect(useAppStore.getState().service.proxyGroups?.[0]?.effectiveMemberKey).toBe("k-a");
    const msgs = useAppStore.getState().toasts.map((x) => x.msg);
    expect(msgs.filter((m) => m.includes("Switched member"))).toHaveLength(1);
  });

  it("removeSub does not stop a running proxy group when an unrelated subscription goes", async () => {
    const sub = makeSub({ id: "s1", remarks: "Sub", groupId: "gs" });
    const p1 = makeVless({ meta: { id: "p1", groupId: "gs", subId: "s1" } });
    const p2 = makeVless({
      meta: { id: "p2", groupId: "g-main" },
      uuid: "22222222-2222-2222-2222-222222222222",
    });
    useAppStore.setState({
      profiles: [p1, p2],
      groups: [{ id: "g-main", name: "Main" }],
      subscriptions: [sub],
      settings: DEFAULT_SETTINGS,
      activeId: null,
      activeTarget: { kind: "proxyGroup", id: "pg1" },
      proxyGroups: [makeGroup()],
      service: { ...DEFAULT_STATUS, state: "connected" },
    });
    bridge.status.mockResolvedValue({
      ...DEFAULT_STATUS,
      state: "connected",
      runningId: null,
      runningTarget: { kind: "proxyGroup", id: "pg1" },
      proxyGroups: [],
    });

    await useAppStore.getState().removeSub("s1");

    expect(useAppStore.getState().profiles.map((p) => p.meta.id)).toEqual(["p2"]);
    expect(bridge.stop).not.toHaveBeenCalled();
  });

  it("removeSub keeps the conservative stop when the running root is genuinely unknown", async () => {
    const sub = makeSub({ id: "s1", remarks: "Sub", groupId: "gs" });
    const p1 = makeVless({ meta: { id: "p1", groupId: "gs", subId: "s1" } });
    useAppStore.setState({
      profiles: [p1],
      groups: [{ id: "g-main", name: "Main" }],
      subscriptions: [sub],
      settings: DEFAULT_SETTINGS,
      activeId: "p1",
      activeTarget: { kind: "profile", id: "p1" },
      proxyGroups: [],
      service: { ...DEFAULT_STATUS, state: "connected", activeId: "p1" },
    });
    // No runningTarget on the frame (older daemon): the removal deleted the
    // only profile that was there, so the conservative fallback stops the core.
    bridge.status.mockResolvedValue({
      ...DEFAULT_STATUS,
      state: "connected",
      runningId: null,
    });

    await useAppStore.getState().removeSub("s1");

    expect(bridge.stop).toHaveBeenCalledTimes(1);
  });

  it("testProfiles pings each unique member id once, never the remembered ordinary group", async () => {
    const inGroup = makeVless({ meta: { id: "p1", groupId: "g-main" } });
    const elsewhere = makeVless({
      meta: { id: "p2", groupId: "g-other" },
      uuid: "22222222-2222-2222-2222-222222222222",
    });
    useAppStore.setState({
      profiles: [inGroup, elsewhere],
      groups: [{ id: "g-main", name: "Main" }],
      pinging: new Set(),
      speedTesting: new Set(),
      testResults: {},
      toasts: [],
    });
    const pingAll = vi.fn(async (ids: string[], apply?: (id: string, value: number) => void) => {
      for (const id of ids) apply?.(id, 12);
      return {};
    });
    bridge.pingAll = pingAll;

    await useAppStore.getState().testProfiles(["p2", "p2", "p1"], "tcpPing");

    expect(pingAll).toHaveBeenCalledTimes(1);
    expect(pingAll.mock.calls[0]?.[0]).toEqual(["p2", "p1"]);
  });

  it("testAll still pings only the profiles of the chosen ordinary group", async () => {
    const inGroup = makeVless({ meta: { id: "p1", groupId: "g-main" } });
    const elsewhere = makeVless({
      meta: { id: "p2", groupId: "g-other" },
      uuid: "22222222-2222-2222-2222-222222222222",
    });
    useAppStore.setState({
      profiles: [inGroup, elsewhere],
      pinging: new Set(),
      speedTesting: new Set(),
      toasts: [],
    });
    const pingAll = vi.fn(async (_ids: string[]) => ({}));
    bridge.pingAll = pingAll;

    await useAppStore.getState().testAll("tcpPing", "g-main");

    expect(pingAll.mock.calls[0]?.[0]).toEqual(["p1"]);
  });

  it("accounts tested and skipped targets and keeps pending honest", async () => {
    const p1 = makeVless({ meta: { id: "p1" } });
    const p2 = makeVless({
      meta: { id: "p2" },
      uuid: "22222222-2222-2222-2222-222222222222",
    });
    useAppStore.setState({
      profiles: [p1, p2],
      pinging: new Set(),
      speedTesting: new Set(),
      testResults: {
        p2: {
          ping: 99,
          speed: null,
          pingMeasuredAt: 1,
          speedMeasuredAt: null,
          pingRestored: false,
          speedRestored: false,
        },
      },
      toasts: [],
    });
    let pendingAtStart: string[] = [];
    let pendingAfterFirst: string[] = [];
    let oldResultAtStart: number | null | undefined;
    bridge.pingAll = vi.fn(async (ids: string[], apply?: (id: string, value: number) => void) => {
      pendingAtStart = [...useAppStore.getState().pinging];
      oldResultAtStart = useAppStore.getState().testResults.p2?.ping;
      apply?.(ids[0], 10);
      pendingAfterFirst = [...useAppStore.getState().pinging];
      // Only the first of the two submitted targets comes back.
      return { [ids[0]]: 10 };
    });

    await useAppStore.getState().testProfiles(["p1", "p2"], "tcpPing");

    expect([...pendingAtStart].sort()).toEqual(["p1", "p2"]);
    expect(pendingAfterFirst).toEqual(["p2"]);
    expect(oldResultAtStart).toBe(99);
    expect(useAppStore.getState().pinging.size).toBe(0);
    expect(useAppStore.getState().testResults.p1?.ping).toBe(10);
    // No result for p2 this run: its old 99 is gone, never shown as current.
    expect(useAppStore.getState().testResults.p2?.ping).toBeNull();
    const summary = useAppStore.getState().toasts.at(-1)?.msg ?? "";
    expect(summary).toContain("1 tested");
    expect(summary).toContain("1 skipped");
  });

  it("marks a target the transport never returned as skipped with a reason", async () => {
    const p1 = makeVless({ meta: { id: "p1" } });
    useAppStore.setState({
      profiles: [p1],
      pinging: new Set(),
      speedTesting: new Set(),
      testResults: {
        p1: {
          ping: 99,
          speed: null,
          pingMeasuredAt: 1,
          speedMeasuredAt: null,
          pingRestored: false,
          speedRestored: false,
        },
      },
      toasts: [],
    });
    bridge.pingAll = vi.fn(async () => ({}));

    await useAppStore.getState().testProfiles(["p1"], "tcpPing");

    expect(useAppStore.getState().testResults.p1?.ping).toBeNull();
    const summary = useAppStore.getState().toasts.at(-1)?.msg ?? "";
    expect(summary).toContain("0 tested");
    expect(summary).toContain("1 skipped");
    expect(summary).toContain("no result");
  });

  it("counts a returned negative result as failed, not skipped", async () => {
    const p1 = makeVless({ meta: { id: "p1" } });
    useAppStore.setState({
      profiles: [p1],
      pinging: new Set(),
      speedTesting: new Set(),
      toasts: [],
    });
    bridge.realPingAll = vi.fn(
      async (ids: string[], apply?: (id: string, value: number) => void) => {
        apply?.(ids[0], -2);
        return { [ids[0]]: -2 };
      },
    );

    await useAppStore.getState().testProfiles(["p1"], "realPing");

    const summary = useAppStore.getState().toasts.at(-1)?.msg ?? "";
    expect(summary).toContain("1 tested");
    expect(summary).toContain("1 failed");
    expect(summary).toContain("0 skipped");
  });

  it("keeps a TCP 0 as a tested sub-millisecond result", async () => {
    const p1 = makeVless({ meta: { id: "p1" } });
    useAppStore.setState({
      profiles: [p1],
      pinging: new Set(),
      speedTesting: new Set(),
      testResults: {},
      toasts: [],
    });
    bridge.pingAll = vi.fn(async (ids: string[], apply?: (id: string, value: number) => void) => {
      apply?.(ids[0], 0);
      return { [ids[0]]: 0 };
    });

    await useAppStore.getState().testProfiles(["p1"], "tcpPing");

    expect(useAppStore.getState().testResults.p1?.ping).toBe(0);
    const summary = useAppStore.getState().toasts.at(-1)?.msg ?? "";
    expect(summary).toContain("1 tested");
    expect(summary).toContain("0 failed");
    expect(summary).toContain("0 skipped");
  });

  it("remembers the scope of a scoped run and forwards it to every probe", async () => {
    const p1 = makeVless({ meta: { id: "p1" } });
    useAppStore.setState({
      profiles: [p1],
      pinging: new Set(),
      speedTesting: new Set(),
      toasts: [],
    });
    let seenScope: unknown;
    const realPingAll = vi.fn(async (_ids: string[], _apply?: unknown, scope?: unknown) => {
      seenScope = scope;
      return {};
    });
    bridge.realPingAll = realPingAll;

    await useAppStore.getState().testProfiles(["p1"], "realPing", {
      groupId: "pg1",
      expectedRevision: 4,
    });

    expect(seenScope).toEqual({ groupId: "pg1", expectedRevision: 4 });
  });

  it("propagates a run-level revision conflict and keeps streamed outcomes", async () => {
    const { CommandFailure } = await import("./errors");
    const p1 = makeVless({ meta: { id: "p1" } });
    const p2 = makeVless({
      meta: { id: "p2" },
      uuid: "22222222-2222-2222-2222-222222222222",
    });
    useAppStore.setState({
      profiles: [p1, p2],
      pinging: new Set(),
      speedTesting: new Set(),
      testResults: {},
      stateRevision: 4,
      toasts: [],
    });
    bridge.realPingAll = vi.fn(
      async (ids: string[], apply?: (id: string, value: number) => void) => {
        apply?.(ids[0], 12);
        throw new CommandFailure("revisionConflict", "state changed concurrently");
      },
    );
    bridge.readState.mockResolvedValue(snap(makeState({ profiles: [p1, p2] }), 9));

    await expect(
      useAppStore.getState().testProfiles(["p1", "p2"], "realPing", {
        groupId: "pg1",
        expectedRevision: 4,
      }),
    ).rejects.toMatchObject({ code: "revisionConflict" });

    // The streamed value belonged to revision 4; the canonical read is 9, so it
    // is not attributed to the current profile.
    expect(useAppStore.getState().testResults.p1?.ping ?? null).toBeNull();
    expect(useAppStore.getState().pinging.size).toBe(0);
    // The canonical state was adopted, so a retry validates against revision 9.
    expect(useAppStore.getState().stateRevision).toBe(9);
  });

  it("keeps the original conflict when the canonical re-read fails", async () => {
    const { CommandFailure } = await import("./errors");
    const p1 = makeVless({ meta: { id: "p1" } });
    useAppStore.setState({ profiles: [p1], pinging: new Set(), speedTesting: new Set() });
    bridge.realPingAll = vi.fn(async () => {
      throw new CommandFailure("revisionConflict", "state changed concurrently");
    });
    bridge.readState.mockRejectedValue(new Error("read down"));

    await expect(
      useAppStore.getState().testProfiles(["p1"], "realPing", {
        groupId: "pg1",
        expectedRevision: 4,
      }),
    ).rejects.toMatchObject({ code: "revisionConflict", message: "state changed concurrently" });
  });

  it("admits the batch after the entry checks and before probes", async () => {
    const p1 = makeVless({ meta: { id: "p1" } });
    useAppStore.setState({
      profiles: [p1],
      pinging: new Set(),
      speedTesting: new Set(),
      stateRevision: 1,
    });
    const order: string[] = [];
    bridge.pingAll = vi.fn(
      async (
        ids: string[],
        apply?: (id: string, value: number) => void,
        _scope?: unknown,
        onAdmitted?: () => void,
      ) => {
        order.push("entry");
        onAdmitted?.();
        order.push("probe");
        apply?.(ids[0], 10);
        return { [ids[0]]: 10 };
      },
    );

    await useAppStore
      .getState()
      .testProfiles(["p1"], "tcpPing", { groupId: "pg1", expectedRevision: 1 }, () =>
        order.push("admitted"),
      );

    expect(order).toEqual(["entry", "admitted", "probe"]);
  });

  it("batch cleanup leaves another profile's pending probe alone", async () => {
    const p1 = makeVless({ meta: { id: "p1" } });
    useAppStore.setState({
      profiles: [p1],
      pinging: new Set(),
      speedTesting: new Set(),
      testResults: {},
      toasts: [],
    });
    let releaseBatch: (() => void) | undefined;
    bridge.pingAll = vi.fn(async (ids: string[], apply?: (id: string, value: number) => void) => {
      await new Promise<void>((resolve) => {
        releaseBatch = resolve;
      });
      apply?.(ids[0], 10);
      return { [ids[0]]: 10 };
    });
    let releaseOther: ((value: number) => void) | undefined;
    bridge.ping = vi.fn(
      () =>
        new Promise<number>((resolve) => {
          releaseOther = resolve;
        }),
    );

    const batch = useAppStore.getState().testProfiles(["p1"], "tcpPing");
    await Promise.resolve();
    const other = useAppStore.getState().testProfile("other", "tcpPing");
    await Promise.resolve();
    expect(useAppStore.getState().pinging.has("other")).toBe(true);

    releaseBatch?.();
    await batch;
    // The batch's cleanup removed only its own ids.
    expect(useAppStore.getState().pinging.has("other")).toBe(true);

    releaseOther?.(20);
    await other;
    expect(useAppStore.getState().pinging.size).toBe(0);
  });
});

describe("diagnostic run ownership", () => {
  it("batch cleanup does not clear a newer same-id probe", async () => {
    const p1 = makeVless({ meta: { id: "p1" } });
    useAppStore.setState({
      profiles: [p1],
      pinging: new Set(),
      speedTesting: new Set(),
      testResults: {},
      toasts: [],
    });
    let releaseBatch: (() => void) | undefined;
    bridge.pingAll = vi.fn(async (ids: string[], apply?: (id: string, value: number) => void) => {
      apply?.(ids[0], 10);
      await new Promise<void>((resolve) => {
        releaseBatch = resolve;
      });
      return { [ids[0]]: 10 };
    });
    let releaseSingle: ((value: number) => void) | undefined;
    bridge.ping = vi.fn(
      () =>
        new Promise<number>((resolve) => {
          releaseSingle = resolve;
        }),
    );

    const batch = useAppStore.getState().testProfiles(["p1"], "tcpPing");
    await new Promise((resolve) => setTimeout(resolve, 0));
    // The batch released p1 with its streamed result.
    expect(useAppStore.getState().pinging.has("p1")).toBe(false);

    const single = useAppStore.getState().testProfile("p1", "tcpPing");
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(useAppStore.getState().pinging.has("p1")).toBe(true);

    releaseBatch?.();
    await batch;
    // The finished batch no longer owns p1.
    expect(useAppStore.getState().pinging.has("p1")).toBe(true);

    releaseSingle?.(20);
    await single;
    expect(useAppStore.getState().pinging.size).toBe(0);
  });

  it("keeps a single TCP 0 as a real result", async () => {
    const p1 = makeVless({ meta: { id: "p1" } });
    useAppStore.setState({ profiles: [p1], pinging: new Set(), testResults: {} });
    bridge.ping.mockResolvedValueOnce(0);

    await useAppStore.getState().testProfile("p1", "tcpPing");

    expect(useAppStore.getState().testResults.p1?.ping).toBe(0);
  });

  it("refreshState adopts a newer revision and keeps the old one on failure", async () => {
    bridge.readState.mockResolvedValue(snap(makeState({ version: "2" }), 9));

    await useAppStore.getState().refreshState();
    expect(useAppStore.getState().stateRevision).toBe(9);

    bridge.readState.mockRejectedValue(new Error("read down"));
    await expect(useAppStore.getState().refreshState()).resolves.toBeUndefined();
    expect(useAppStore.getState().stateRevision).toBe(9);
  });
});

describe("ping freshness watermark", () => {
  it("a fresh batch result outranks an older status verdict", async () => {
    let statusListener: ((status: ServiceStatus) => void) | undefined;
    bridge.onStatus.mockImplementation((cb: (status: ServiceStatus) => void) => {
      statusListener = cb;
      return () => {};
    });
    const p1 = makeVless({ meta: { id: "p1" } });
    const running = { ...DEFAULT_STATUS, state: "connected" as const, activeId: "p1" };
    bridge.readState.mockResolvedValue(snap(makeState({ profiles: [p1], activeId: "p1" })));
    bridge.status.mockResolvedValue(running);
    await useAppStore.getState().hydrate();

    vi.useFakeTimers();
    try {
      vi.setSystemTime(1000);
      useAppStore.setState({
        testResults: {
          p1: {
            ping: null,
            speed: null,
            pingMeasuredAt: null,
            speedMeasuredAt: null,
            pingRestored: false,
            speedRestored: false,
          },
        },
        pingInvalidatedAt: { p1: 1000 },
      });
      bridge.pingAll = vi.fn(async (ids: string[], apply?: (id: string, value: number) => void) => {
        // A status verdict newer than the clear lands while the probe runs.
        vi.setSystemTime(1500);
        statusListener?.({ ...running, latencyMs: 150, latencyCheckedAtMs: 1500 });
        // Then the probe's own result lands.
        vi.setSystemTime(2000);
        apply?.(ids[0], 200);
        return { [ids[0]]: 200 };
      });

      await useAppStore.getState().testProfiles(["p1"], "tcpPing");

      expect(useAppStore.getState().testResults.p1?.ping).toBe(200);
      expect(useAppStore.getState().pingInvalidatedAt.p1).toBe(2000);

      // The cached 1500 verdict cannot overwrite the 2000 result.
      statusListener?.({ ...running, latencyMs: 150, latencyCheckedAtMs: 1500 });
      expect(useAppStore.getState().testResults.p1?.ping).toBe(200);
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("monotonic ping watermark", () => {
  it("accepts newer status verdicts and rejects delayed older RPCs", async () => {
    let statusListener: ((status: ServiceStatus) => void) | undefined;
    bridge.onStatus.mockImplementation((cb: (status: ServiceStatus) => void) => {
      statusListener = cb;
      return () => {};
    });
    const p1 = makeVless({ meta: { id: "p1" } });
    const running = { ...DEFAULT_STATUS, state: "connected" as const, activeId: "p1" };
    bridge.readState.mockResolvedValue(snap(makeState({ profiles: [p1], activeId: "p1" })));
    bridge.status.mockResolvedValue(running);
    await useAppStore.getState().hydrate();
    // A skipped run left its watermark at 2000.
    useAppStore.setState({
      testResults: {
        p1: {
          ping: null,
          speed: null,
          pingMeasuredAt: null,
          speedMeasuredAt: null,
          pingRestored: false,
          speedRestored: false,
        },
      },
      pingInvalidatedAt: { p1: 2000 },
    });

    // A pushed verdict at 2500 is accepted and advances the watermark.
    statusListener?.({ ...running, latencyMs: 250, latencyCheckedAtMs: 2500 });
    expect(useAppStore.getState().testResults.p1?.ping).toBe(250);
    expect(useAppStore.getState().pingInvalidatedAt.p1).toBe(2500);

    // A delayed RPC from before it is rejected.
    statusListener?.({ ...running, latencyMs: 150, latencyCheckedAtMs: 1500 });
    expect(useAppStore.getState().testResults.p1?.ping).toBe(250);
    expect(useAppStore.getState().pingInvalidatedAt.p1).toBe(2500);

    // A genuinely newer verdict is accepted.
    statusListener?.({ ...running, latencyMs: 260, latencyCheckedAtMs: 2600 });
    expect(useAppStore.getState().testResults.p1?.ping).toBe(260);
    expect(useAppStore.getState().pingInvalidatedAt.p1).toBe(2600);
  });
});

describe("single ping sentinels and best selection", () => {
  const result = (ping: number) => ({
    ping,
    speed: null,
    pingMeasuredAt: 1,
    speedMeasuredAt: null,
    pingRestored: false,
    speedRestored: false,
  });

  it("keeps a Custom profile out of unreachable cleanup", async () => {
    const custom = emptyProfile("custom");
    custom.meta = { ...custom.meta, id: "c1", groupId: "g-main" };
    useAppStore.setState({
      profiles: [custom],
      pinging: new Set(),
      testResults: {},
      toasts: [],
    });
    // The transport could not name a dialable endpoint: a local skip, not -1.
    bridge.ping.mockResolvedValueOnce(-3);

    await useAppStore.getState().testProfile("c1", "tcpPing");

    expect(useAppStore.getState().testResults.c1?.ping).toBeNull();
    // A local skip has no result, so it carries no log kind either.
    expect(useAppStore.getState().testResults.c1?.pingKind ?? null).toBeNull();
    bridge.mutate.mockClear();
    await useAppStore.getState().removeUnreachable();
    expect(bridge.mutate).not.toHaveBeenCalled();
    expect(useAppStore.getState().toasts.map((x) => x.msg)).toContain(
      "No unreachable profiles found",
    );
  });

  it("selects a 0 ms profile over a slower one", async () => {
    const p0 = makeVless({ meta: { id: "p0", groupId: "g-main" } });
    const p10 = makeVless({
      meta: { id: "p10", groupId: "g-main" },
      uuid: "22222222-2222-2222-2222-222222222222",
    });
    useAppStore.setState({
      profiles: [p10, p0],
      groups: [{ id: "g-main", name: "Main" }],
      testResults: { p0: result(0), p10: result(10) },
      pinging: new Set(),
      speedTesting: new Set(),
    });

    useAppStore.getState().selectBest("g-main");

    expect(useAppStore.getState().recentProfileIds[0]).toBe("p0");
  });

  it("selects the only 0 ms profile", async () => {
    const p0 = makeVless({ meta: { id: "p0", groupId: "g-main" } });
    useAppStore.setState({
      profiles: [p0],
      groups: [{ id: "g-main", name: "Main" }],
      testResults: { p0: result(0) },
      pinging: new Set(),
      speedTesting: new Set(),
    });

    useAppStore.getState().selectBest("g-main");

    expect(useAppStore.getState().recentProfileIds[0]).toBe("p0");
  });

  it("preserves old metrics when a batch fails before any result", async () => {
    const p1 = makeVless({ meta: { id: "p1" } });
    useAppStore.setState({
      profiles: [p1],
      pinging: new Set(),
      speedTesting: new Set(),
      testResults: { p1: result(99) },
      toasts: [],
    });
    bridge.pingAll = vi.fn(async () => {
      throw new Error("transport down");
    });

    await expect(useAppStore.getState().testProfiles(["p1"], "tcpPing")).rejects.toThrow(
      "transport down",
    );

    expect(useAppStore.getState().testResults.p1?.ping).toBe(99);
  });
});

describe("scoped measurement attribution", () => {
  it("refuses a deferred scoped result after the state revision advanced", async () => {
    const p1 = makeVless({ meta: { id: "p1" } });
    const old = {
      ping: 55,
      speed: null,
      pingMeasuredAt: 1,
      speedMeasuredAt: null,
      pingRestored: false,
      speedRestored: false,
    };
    useAppStore.setState({
      profiles: [p1],
      pinging: new Set(),
      speedTesting: new Set(),
      testResults: { p1: old },
      pingInvalidatedAt: { p1: 1000 },
      stateRevision: 3,
      toasts: [],
    });
    bridge.realPingAll = vi.fn(
      async (ids: string[], apply?: (id: string, value: number) => void) => {
        // A same-id edit committed before the deferred probe result arrives.
        useAppStore.setState({ stateRevision: 4 });
        apply?.(ids[0], 123);
        return {};
      },
    );
    bridge.readState.mockResolvedValue(snap(makeState({ profiles: [p1] }), 4));

    await expect(
      useAppStore.getState().testProfiles(["p1"], "realPing", {
        groupId: "pg1",
        expectedRevision: 3,
      }),
    ).rejects.toMatchObject({ code: "revisionConflict" });

    // Nothing was published and the watermark did not move.
    expect(useAppStore.getState().testResults.p1?.ping).toBe(55);
    expect(useAppStore.getState().pingInvalidatedAt.p1).toBe(1000);
  });
});

describe("cross-instance scoped prune", () => {
  it("keeps a fresher external result while removing only the local stale one", async () => {
    const storageKey = "kasumi-proxy.test-results.v2";
    const store = new Map<string, string>();
    Object.defineProperty(globalThis, "localStorage", {
      value: {
        getItem: (k: string) => store.get(k) ?? null,
        setItem: (k: string, v: string) => {
          store.set(k, String(v));
        },
        removeItem: (k: string) => store.delete(k),
        clear: () => store.clear(),
        key: (i: number) => [...store.keys()][i] ?? null,
        get length() {
          return store.size;
        },
      } as Storage,
      configurable: true,
      writable: true,
    });
    const p1 = makeVless({ meta: { id: "p1" } });
    const p2 = makeVless({ meta: { id: "p2" } });
    const p3 = makeVless({ meta: { id: "p3" } });
    const metric = (
      ping: number,
      measuredAt: number,
      scopeRevision: number | null,
      pingKind: "tcpPing" | "realPing" | null = null,
    ) => ({
      ping,
      speed: null,
      pingMeasuredAt: measuredAt,
      speedMeasuredAt: null,
      pingKind,
      pingScopeRevision: scopeRevision,
      speedScopeRevision: null,
    });
    // Another instance committed a fresh p1 at revision 5, plus unrelated data.
    localStorage.setItem(
      storageKey,
      JSON.stringify({
        v: 2,
        results: {
          p1: metric(500, 5000, 5, "realPing"),
          p2: { ping: 42, speed: null, pingMeasuredAt: 4000, speedMeasuredAt: null },
          p3: metric(100, 1000, 3, "tcpPing"),
          // Same value, age and scope as the local p4, but a different log
          // attribution: another instance's newer result, not ours to delete.
          p4: metric(100, 1000, 3, "realPing"),
        },
      }),
    );
    const p4 = makeVless({ meta: { id: "p4" } });
    useAppStore.setState({
      profiles: [p1, p2, p3, p4],
      testResults: {
        p1: { ...metric(100, 1000, 3), pingRestored: false, speedRestored: false },
        p3: { ...metric(100, 1000, 3, "tcpPing"), pingRestored: false, speedRestored: false },
        p4: { ...metric(100, 1000, 3, "tcpPing"), pingRestored: false, speedRestored: false },
      },
      stateRevision: 3,
      toasts: [],
    });
    try {
      bridge.readState.mockResolvedValue(snap(makeState({ profiles: [p1, p2, p3, p4] }), 5));
      await useAppStore.getState().refreshState();

      const stored = JSON.parse(localStorage.getItem(storageKey) ?? "{}") as {
        results: Record<string, { ping: number | null; pingKind?: string | null }>;
      };
      // The fresher external measurement and the unrelated id survive.
      expect(stored.results.p1.ping).toBe(500);
      expect(stored.results.p2.ping).toBe(42);
      // The locally owned stale metric is the only one removed.
      expect(stored.results.p3?.ping ?? null).toBeNull();
      // A differing log attribution means it is not the local entry either.
      expect(stored.results.p4?.ping).toBe(100);
      expect(stored.results.p4?.pingKind).toBe("realPing");

      bridge.readState.mockResolvedValue(snap(makeState({ profiles: [p1, p2, p3, p4] }), 5));
      await useAppStore.getState().hydrate();
      expect(useAppStore.getState().testResults.p1?.ping).toBe(500);
    } finally {
      localStorage.removeItem(storageKey);
      delete (globalThis as { localStorage?: Storage }).localStorage;
    }
  });
});
