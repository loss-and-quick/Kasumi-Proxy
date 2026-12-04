import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type {
  AppState_Serialize,
  AssetFile,
  Profile,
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
import { PendingWritesUnreadableError } from "./errors";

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
    version: overrides.version,
  };
}

function createBridgeMock(): BridgeMock {
  return {
    start: vi.fn(async (profileId: string) => ({
      ...DEFAULT_STATUS,
      state: "connected",
      activeId: profileId,
    })),
    stop: vi.fn(async () => DEFAULT_STATUS),
    restart: vi.fn(async () => ({ ...DEFAULT_STATUS, state: "connected" })),
    status: vi.fn(async () => DEFAULT_STATUS),
    onStatus: vi.fn((_cb: (s: ServiceStatus) => void) => () => {}),
    ping: vi.fn(async (_profileId: string) => 0),
    pingAll: vi.fn(async () => ({})),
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
    readState: vi.fn(async () => makeState()),
    // Wired in beforeEach to run the real applyMutation against the live store
    // state (so tests validate the canonical mutation logic too).
    mutate: vi.fn(async (_intent, _requestId?: string) => makeState()),
    fetchSubscription: vi.fn(
      async (_url: string, _opts?: { userAgent?: string; allowInsecure?: boolean }) => [],
    ),
    applySubscription: vi.fn(async (_subId: string) => makeState()),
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
    buildRouteShare: vi.fn<Bridge["buildRouteShare"]>(async (route, blocks) => ({
      exportJson: JSON.stringify({ route, blocks }),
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
    importBackup: vi.fn(
      async (backup: AppState_Serialize, _mode: "merge" | "replace", _requestId?: string) => ({
        state: backup,
        skippedProfiles: 0,
      }),
    ),
  };
}

let bridge: BridgeMock;
let useAppStore: UseAppStoreModule["useAppStore"];

beforeEach(async () => {
  vi.resetModules();
  vi.clearAllMocks();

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
      version: s.version,
    };
    return applyMutation(prev, intent);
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
  bridge.importBackup.mockImplementation(async (incoming, mode) => ({
    state: {
      ...(await emulate({ kind: "importBackup", incoming, mode })),
      schemaVersion: SCHEMA_VERSION,
    },
    skippedProfiles: 0,
  }));
});

describe("useAppStore", () => {
  it("hydrate merges default settings with persisted state", async () => {
    const profile = makeVless({ meta: { id: "p1" } });
    bridge.readState.mockResolvedValue(
      makeState({
        profiles: [profile],
        activeId: profile.meta.id,
        settings: {
          ...DEFAULT_SETTINGS,
          muxXudpConcurrency: undefined,
          muxXudp443: undefined,
        },
      }),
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
    let now = 1_000;
    nowSpy.mockImplementation(() => now);

    try {
      await useAppStore.getState().hydrate();
      now = 2_000;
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
      makeState({
        settings: { ...DEFAULT_SETTINGS, routingMode: "bypass-lan" as never },
        assetFiles: [],
      }),
    );

    await useAppStore.getState().hydrate();

    expect(useAppStore.getState().settings.routingMode).toBe("global");
    expect(bridge.mutate).toHaveBeenCalledWith(
      expect.objectContaining({
        kind: "migrateState",
        routingMode: "global",
        version: expect.any(String),
      }),
      expect.any(String),
    );
    const migrate = bridge.mutate.mock.calls
      .map((c) => c[0])
      .find((i) => i.kind === "migrateState");
    expect(migrate).not.toHaveProperty("state");
  });

  it("hydrate does not touch subscription intervals of an unversioned state", async () => {
    // The backend read path owns the hours → minutes step; whatever it returns is final.
    bridge.readState.mockResolvedValue(
      makeState({ subscriptions: [makeSub({ id: "s1", interval: 6 })] }), // no version
    );

    await useAppStore.getState().hydrate();

    expect(useAppStore.getState().subscriptions[0].interval).toBe(6);
    const migration = bridge.mutate.mock.calls
      .map((c) => c[0])
      .find((i) => i.kind === "migrateState");
    expect(migration).toMatchObject({ kind: "migrateState", version: expect.any(String) });
    // The migration must not replay the whole state snapshot.
    expect(migration).not.toHaveProperty("state");
  });

  it("hydrate migration patches current state fields without replaying a stale snapshot", async () => {
    bridge.readState.mockResolvedValue(
      makeState({
        version: undefined, // needsMigration
        groups: [
          { id: "g-main", name: "Default", subId: null },
          { id: "g1", name: "Renamed elsewhere", subId: null },
        ],
      }),
    );

    await useAppStore.getState().hydrate();

    const migration = bridge.mutate.mock.calls
      .map((c) => c[0])
      .find((i) => i.kind === "migrateState");
    expect(migration).toMatchObject({
      kind: "migrateState",
      assetFiles: expect.any(Array),
      routingMode: expect.any(String),
      version: expect.any(String),
    });
    // Only the fields the migration re-shapes travel with it: a whole settings
    // payload would replay values a concurrent save changed.
    expect(migration).not.toHaveProperty("settings");
    // A whole-state replacement would overwrite concurrent writes (e.g. a rename).
    expect(migration).not.toHaveProperty("state");
    expect(migration).not.toHaveProperty("profiles");
    expect(migration).not.toHaveProperty("groups");
  });

  it("hydrate leaves versioned state intact (no re-migration)", async () => {
    bridge.readState.mockResolvedValue(
      makeState({ subscriptions: [makeSub({ id: "s1", interval: 360 })], version: "v0.3.2" }),
    );

    await useAppStore.getState().hydrate();

    expect(useAppStore.getState().subscriptions[0].interval).toBe(360);
  });

  it("registers daemon push handlers and still migrates when storage writes are blocked", async () => {
    bridge.readState.mockResolvedValue(makeState()); // no version => needsMigration
    bridge.status.mockResolvedValue({ ...DEFAULT_STATUS });
    bridge.mutate.mockResolvedValue(makeState({ version: "1.0.0" }));
    const original = globalThis.localStorage;
    const data = new Map<string, string>();
    const storage = {
      getItem: (k: string) => data.get(k) ?? null,
      setItem: (_k: string, _v: string) => {
        throw new Error("quota");
      },
      removeItem: (k: string) => {
        data.delete(k);
      },
      clear: () => {
        data.clear();
      },
      key: (i: number) => [...data.keys()][i] ?? null,
      get length() {
        return data.size;
      },
    } as Storage;
    Object.defineProperty(globalThis, "localStorage", {
      value: storage,
      configurable: true,
      writable: true,
    });
    try {
      await expect(useAppStore.getState().hydrate()).resolves.toBeUndefined();
    } finally {
      if (original === undefined) {
        Reflect.deleteProperty(globalThis, "localStorage");
      } else {
        Object.defineProperty(globalThis, "localStorage", {
          value: original,
          configurable: true,
          writable: true,
        });
      }
    }
    expect(bridge.onSubApplied).toHaveBeenCalledTimes(1);
    expect(bridge.onAssetsUpdated).toHaveBeenCalledTimes(1);
    expect(bridge.mutate).toHaveBeenCalledWith(
      expect.objectContaining({ kind: "migrateState" }),
      expect.any(String),
    );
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
    expect(bridge.mutate).toHaveBeenCalledWith(
      expect.objectContaining({ kind: "setActive" }),
      expect.any(String),
    );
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
    bridge.readState.mockResolvedValue(makeState({ profiles: [p1, p2], activeId: "p1" }));
    bridge.status.mockResolvedValue(running);
    await useAppStore.getState().hydrate();

    // The saved switch is stale against what runs until the start lands; the
    // backend pushes that frame (and keeps ticking it) before the start begins.
    const stale = { ...running, pendingRestart: true };
    bridge.mutate.mockImplementationOnce(async (intent) => {
      statusListener?.(stale);
      return applyMutation(makeState({ profiles: [p1, p2], activeId: "p1" }), intent);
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

  it("toggleService stops a core that is still up after a failed start", async () => {
    const profile = makeVless({ meta: { id: "p1", remarks: "One" } });
    bridge.status.mockResolvedValue({
      ...DEFAULT_STATUS,
      state: "failed",
      engine: "xray",
      activeId: profile.meta.id,
    });
    await useAppStore.getState().hydrate();
    expect(useAppStore.getState().service.state).toBe("failed");

    await useAppStore.getState().toggleService();

    expect(bridge.stop).toHaveBeenCalledTimes(1);
    expect(bridge.start).not.toHaveBeenCalled();
  });

  it("toggleService starts a stopped service that has no engine", async () => {
    const profile = makeVless({ meta: { id: "p1", remarks: "One" } });
    bridge.readState.mockResolvedValue(
      makeState({ profiles: [profile], activeId: profile.meta.id }),
    );
    bridge.status.mockResolvedValue({ ...DEFAULT_STATUS, state: "stopped", engine: null });
    await useAppStore.getState().hydrate();

    await useAppStore.getState().toggleService();

    expect(bridge.start).toHaveBeenCalledWith(profile.meta.id);
    expect(bridge.stop).not.toHaveBeenCalled();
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

    it("retries a failed write under its own request id and a new edit under a new one", async () => {
      setUp("c1");
      bridge.mutate.mockRejectedValueOnce(new Error("disk full"));
      await expect(useAppStore.getState().setActive("c2")).rejects.toThrow();
      const calls = bridge.mutate.mock.calls;
      const failedId = calls[calls.length - 1]?.[1];

      // The retry of the same edit repeats its id, so the backend finds its record.
      const beforeRetry = bridge.mutate.mock.calls.length;
      await useAppStore.getState().setActive("c2");
      expect(bridge.mutate.mock.calls).toHaveLength(beforeRetry + 1);
      expect(bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[1]).toBe(failedId);

      // A write that succeeded has nothing to retry: the next edit gets a new id.
      await useAppStore.getState().setActive("c1");
      expect(bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[1]).not.toBe(failedId);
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
      settings: { ...DEFAULT_SETTINGS, socksUsername: "u", socksPassword: "p" },
    });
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
    useAppStore.setState({ settings: DEFAULT_SETTINGS, toasts: [] });
    bridge.mutate.mockRejectedValueOnce(new Error("disk full"));
    await expect(useAppStore.getState().setSetting("tunMtu", 1400)).rejects.toThrow("disk full");
    const toasts = useAppStore.getState().toasts.map((x) => x.msg);
    expect(toasts.filter((x) => x.includes("disk full"))).toHaveLength(1);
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
    expect(useAppStore.getState().toasts.map((x) => x.msg)).toEqual([
      "This backup is from a newer app version. Update the app to restore it",
    ]);
  });

  it("restoring says how many profiles the backend left out", async () => {
    useAppStore.setState({ ...makeState(), toasts: [] });
    bridge.importBackup.mockResolvedValueOnce({
      state: { ...makeState(), schemaVersion: SCHEMA_VERSION },
      skippedProfiles: 2,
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

  it("retries a failed clone as the same edit, with the same new id and request id", async () => {
    useAppStore.setState({
      profiles: [makeVless({ meta: { id: "p1", remarks: "Node" } })],
      groups: [],
      subscriptions: [],
      settings: DEFAULT_SETTINGS,
      activeId: null,
    });

    bridge.mutate.mockRejectedValueOnce(new Error("disk full"));
    await expect(useAppStore.getState().cloneProfile("p1")).rejects.toThrow();
    const calls = bridge.mutate.mock.calls;
    const failed = calls[calls.length - 1];

    // The retry is the same clone: a fresh profile id would create a second copy of a
    // clone the failed attempt may already have committed.
    const beforeRetry = bridge.mutate.mock.calls.length;
    await useAppStore.getState().cloneProfile("p1");
    expect(bridge.mutate.mock.calls).toHaveLength(beforeRetry + 1);
    const retried = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1];
    expect(retried?.[0]).toEqual(failed?.[0]);
    expect(retried?.[1]).toBe(failed?.[1]);

    // A clone made after the successful one is a new edit again.
    await useAppStore.getState().cloneProfile("p1");
    const after = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1];
    expect(after?.[0]).not.toEqual(failed?.[0]);
    expect(after?.[1]).not.toBe(failed?.[1]);
  });

  it("keeps a failed clone's ids apart from another failed clone's", async () => {
    useAppStore.setState({
      profiles: [
        makeVless({ meta: { id: "p1", remarks: "One" } }),
        makeVless({ meta: { id: "p2", remarks: "Two" } }),
      ],
      groups: [],
      subscriptions: [],
      settings: DEFAULT_SETTINGS,
      activeId: null,
    });

    bridge.mutate.mockRejectedValueOnce(new Error("disk full"));
    bridge.mutate.mockRejectedValueOnce(new Error("disk full"));
    await expect(useAppStore.getState().cloneProfile("p1")).rejects.toThrow();
    const calls = bridge.mutate.mock.calls;
    const firstA = calls[calls.length - 1];
    await expect(useAppStore.getState().cloneProfile("p2")).rejects.toThrow();
    const firstB = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1];

    // Each retry is its own clone: its own new profile id and its own request id.
    await useAppStore.getState().cloneProfile("p1");
    const retriedA = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1];
    expect(retriedA?.[0]).toEqual(firstA?.[0]);
    expect(retriedA?.[1]).toBe(firstA?.[1]);

    await useAppStore.getState().cloneProfile("p2");
    const retriedB = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1];
    expect(retriedB?.[0]).toEqual(firstB?.[0]);
    expect(retriedB?.[1]).toBe(firstB?.[1]);
  });

  it("keeps every failed edit's request id, not just the last one", async () => {
    useAppStore.setState({
      profiles: [makeVless({ meta: { id: "p1" } })],
      groups: [
        { id: "g-main", name: "Main" },
        { id: "g-a", name: "A" },
        { id: "g-b", name: "B" },
      ],
      subscriptions: [],
      settings: DEFAULT_SETTINGS,
      activeId: null,
    });

    bridge.mutate.mockRejectedValueOnce(new Error("disk full"));
    bridge.mutate.mockRejectedValueOnce(new Error("disk full"));
    await expect(useAppStore.getState().renameGroup("g-a", "A2")).rejects.toThrow();
    await expect(useAppStore.getState().renameGroup("g-b", "B2")).rejects.toThrow();
    const calls = bridge.mutate.mock.calls;
    const firstFailed = calls[calls.length - 2]?.[1];
    const secondFailed = calls[calls.length - 1]?.[1];
    expect(firstFailed).toBeTruthy();
    expect(firstFailed).not.toBe(secondFailed);

    // Each retry still finds its own record, though the other edit failed too.
    await useAppStore.getState().renameGroup("g-a", "A2");
    expect(bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[1]).toBe(firstFailed);
    await useAppStore.getState().renameGroup("g-b", "B2");
    expect(bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[1]).toBe(secondFailed);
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
    bridge.readState.mockResolvedValue(makeState({ profiles: [p1], activeId: "p1" }));
    bridge.status.mockResolvedValue(running);
    await useAppStore.getState().hydrate();
    expect(useAppStore.getState().testResults.p1?.ping ?? null).toBeNull();

    statusListener?.({ ...running, latencyMs: 73 });
    expect(useAppStore.getState().testResults.p1.ping).toBe(73);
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
      bridge.readState.mockResolvedValue(makeState({ profiles: [p1], activeId: "p1" }));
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
      bridge.readState.mockResolvedValue(makeState({ profiles: [p1], activeId: "p1" }));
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
      expect(firstLive?.pingMeasuredAt).toBe(base);

      vi.setSystemTime(base + 5_000);
      statusListener?.({ ...running, latencyMs: 120, latencyCheckedAtMs: base - 1_000 });
      const secondTick = useAppStore.getState().testResults.p1;
      expect(secondTick?.pingRestored).toBe(false);
      expect(secondTick?.pingMeasuredAt).toBe(base);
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
      makeState({ subscriptions: [{ ...sub, lastError: "invalid profile filter" }] }),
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
      makeState({
        profiles: [newActive, newB],
        subscriptions: [{ ...sub, count: 2, lastError: null }],
        activeId: "new-active",
      }),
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
      makeState({ profiles: [fresh], subscriptions: [sub], activeId: "fresh" }),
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
    bridge.readState.mockResolvedValue(makeState({ assetFiles: [asset] }));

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
        makeState({ profiles: [profile], activeId: profile.meta.id }),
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
        makeState({ profiles: [profile], activeId: profile.meta.id }),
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
      bridge.readState.mockResolvedValue(makeState({ subscriptions: [sub] }));
      bridge.applySubscription.mockResolvedValue(
        makeState({
          profiles: [makeVless({ meta: { id: "p1", subId: "s1" } })],
          subscriptions: [{ ...sub, count: 1 }],
        }),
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
        makeState({ profiles: [best, slow], activeId: best.meta.id }),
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
      bridge.readState.mockResolvedValue(makeState({ profiles: [profile] }));
      bridge.speedTestAll = vi.fn(async () => ({ [profile.meta.id]: 5_000_000 }));
      await useAppStore.getState().hydrate();

      await useAppStore.getState().testAll("speed");

      const feed = useAppStore.getState().recentActivity;
      expect(feed[0].icon).toBe("speed");
      expect(feed[0].text).toMatch(/1/);
    });

    it("speedTestAll toasts about speed, not ping", async () => {
      const profile = makeVless({ meta: { id: "p1" } });
      bridge.readState.mockResolvedValue(makeState({ profiles: [profile] }));
      bridge.speedTestAll = vi.fn(async () => ({ [profile.meta.id]: 5_000_000 }));
      await useAppStore.getState().hydrate();
      useAppStore.setState({ toasts: [] });

      await useAppStore.getState().testAll("speed");

      const toasts = useAppStore.getState().toasts.map((x) => x.msg);
      expect(toasts).toEqual(["Testing speed…", "Speed test complete"]);
    });

    it("removeUnreachable pushes unreachableRemoved activity", async () => {
      const dead = makeVless({ meta: { id: "p1" } });
      const alive = makeVless({ meta: { id: "p2" } });
      bridge.readState.mockResolvedValue(makeState({ profiles: [dead, alive] }));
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
      bridge.readState.mockResolvedValue(makeState({ profiles: [dead, alive] }));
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
        return makeState({ profiles: [makeVless({ meta: { id: "p2" } })] });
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
      bridge.readState.mockResolvedValue(makeState({ profiles: [a, b] }));
      await useAppStore.getState().hydrate();

      await useAppStore.getState().removeDuplicates();

      const feed = useAppStore.getState().recentActivity;
      expect(feed[0].icon).toBe("content_cut");
      expect(feed[0].text).toMatch(/1/);
    });

    it("downloadAsset pushes assetDownloaded activity on success", async () => {
      const asset = makeAsset({ id: "a1", remarks: "geoip.dat" });
      bridge.readState.mockResolvedValue(makeState({ assetFiles: [asset] }));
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
      makeState({ subscriptions: [makeSub({ id: "s1", pendingChanges: [pending] })] }),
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

      expect.any(String),
    );
    const s = useAppStore.getState();
    expect(s.settings.mux).toBe(true);
    expect(s.subscriptions[0].pendingChanges ?? []).toEqual([]);
    expect(s.subscriptions[0].decisions?.[0]).toMatchObject({ digest: "d1", accepted: true });
  });

  it("importRoutingLink sends the intent and adds the group route", async () => {
    bridge.readState.mockResolvedValue(makeState());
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

    expect(bridge.mutate).toHaveBeenCalledWith(
      {
        kind: "importRoutingLink",
        routing,
        groupId: "g-main",
        activate: true,
      },
      expect.any(String),
    );
    const route = useAppStore.getState().routes.find((r) => r.id === "link-route-g-main");
    expect(route).toMatchObject({ name: "Pasted", groups: ["g-main"], enabled: true });
  });

  it("a Happ routing profile comes in as a route package and reuses an identical block", async () => {
    bridge.readState.mockResolvedValue(makeState());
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
    bridge.readState.mockResolvedValue(makeState({ ruleBlocks: [provider] }));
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
      makeState({ subscriptions: [makeSub({ id: "s1", pendingChanges: [ask] })] }),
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
      makeState({ subscriptions: [makeSub({ id: "s1", pendingChanges: [ask] })] }),
    );
    await useAppStore.getState().hydrate();

    await useAppStore.getState().resolveSubChange("s1", ["d-configs"], true);
    const i = bridge.mutate.mock.calls.findIndex(([x]) => x.kind === "resolveSubChange");
    const written = await bridge.mutate.mock.results[i].value;
    expect(written.subscriptions[0].allowProviderConfigs).toBe(true);
    await vi.waitFor(() => expect(bridge.applySubscription).toHaveBeenCalledWith("s1"));
  });

  it("an edit saves only what the user changed since the sheet opened", async () => {
    const opened = makeSub({ id: "s1", remarks: "Old Title", autoUpdate: false });
    const fetched = { ...opened, remarks: "New Title", autoUpdate: true };
    bridge.readState.mockResolvedValue(makeState({ subscriptions: [fetched] }));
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
    bridge.readState.mockResolvedValue(makeState({ subscriptions: [fetched] }));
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
    bridge.readState.mockResolvedValue(makeState({ subscriptions: [sub] }));
    await useAppStore.getState().hydrate();
    bridge.applySubscription.mockRejectedValue(new Error("socket closed"));

    await useAppStore.getState().updateSub("s1");

    expect(bridge.mutate).toHaveBeenCalledWith(
      {
        kind: "setSubError",
        id: "s1",
        message: "socket closed",
      },
      expect.any(String),
    );
    expect(useAppStore.getState().subscriptions[0].lastError).toBe("socket closed");
    expect(useAppStore.getState().subscriptions[0].lastErrorKind ?? null).toBeNull();
  });

  it("resolveGroup dispatches ensureGroup and resolves canonical group id", async () => {
    bridge.readState.mockResolvedValue(
      makeState({
        groups: [
          { id: "g-main", name: "Main" },
          { id: "g-prov", name: "Provider" },
        ],
        subscriptions: [makeSub({ id: "s1" })],
      }),
    );
    await useAppStore.getState().hydrate();

    const reusedId = await useAppStore.getState().resolveGroup({ newName: "  provider  " }, "");
    expect(reusedId).toBe("g-prov");
    expect(bridge.mutate).toHaveBeenCalledWith(
      expect.objectContaining({ kind: "ensureGroup", name: "provider" }),

      expect.any(String),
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
      makeState({
        profiles: [p1],
        activeId: "p1",
        ruleBlocks: [bUsed, bOther],
        routes: [rDefault, rWork],
      }),
    );
    bridge.status.mockResolvedValue({ ...DEFAULT_STATUS, state: "connected", activeId: "p1" });
    await useAppStore.getState().hydrate();
    await vi.waitFor(() =>
      expect(useAppStore.getState().routeAssignments.p1).toEqual({
        routeId: DEFAULT_ROUTE_ID,
        reason: "default",
      }),
    );
    await new Promise((r) => setTimeout(r, 50));

    useAppStore.setState({ toasts: [] });
    await useAppStore.getState().renameRuleBlock("b-other", "Other Renamed");
    expect(useAppStore.getState().toasts.map((x) => x.msg)).toEqual([
      "The running profile's route is untouched — no restart needed",
    ]);

    useAppStore.setState({ toasts: [] });
    await useAppStore.getState().renameRuleBlock("b-used", "Used Renamed");
    expect(useAppStore.getState().toasts).toEqual([]);

    // Switching the active profile's route touches the running path (no "untouched" toast).
    await useAppStore.getState().setProfileRoute("p1", "r-work");
    expect(useAppStore.getState().routeAssignments.p1).toEqual({
      routeId: "r-work",
      reason: "profile",
    });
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
    expect(useAppStore.getState().toasts).toEqual([]);

    // When routeAssignments is unavailable for an active profile, assume rule-block edits touch the running path.
    useAppStore.setState({ routeAssignments: {}, toasts: [] });
    bridge.resolveRoutes.mockResolvedValueOnce({});
    await useAppStore.getState().renameRuleBlock("b-other", "Other Renamed Again");
    expect(useAppStore.getState().toasts).toEqual([]);

    // When no profile is active, unknown routes do not touch a running path.
    useAppStore.setState({ activeId: null, routeAssignments: {}, toasts: [] });
    await useAppStore.getState().renameRuleBlock("b-other", "Other Renamed Idle");
    expect(useAppStore.getState().toasts.map((x) => x.msg)).toEqual([
      "The running profile's route is untouched — no restart needed",
    ]);
  });

  it("removeSub deletes empty owned group only when deleteGroup is true", async () => {
    const sub = makeSub({ id: "s1", remarks: "Sub", groupId: "gs" });
    const ownedGroup = { id: "gs", name: "Sub", subId: "s1" };
    const p1 = makeVless({ meta: { id: "p1", groupId: "gs", subId: "s1" } });
    bridge.readState.mockResolvedValue(
      makeState({
        groups: [{ id: "g-main", name: "Main" }, ownedGroup],
        subscriptions: [sub],
        profiles: [p1],
      }),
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
      makeState({
        groups: [{ id: "g-main", name: "Main" }, ownedGroup],
        subscriptions: [sub],
        profiles: [p1],
      }),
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
      makeState({
        groups: [
          { id: "g-main", name: "Main" },
          { id: "gs", name: "Sub", subId: "s1" },
        ],
        subscriptions: [sub],
        profiles: [prov],
      }),
    );
    await useAppStore.getState().hydrate();
    expect(await bridge.subOwnership("s1")).toMatchObject({ providerConfigCount: 1 });
    bridge.mutate.mockClear();

    await useAppStore
      .getState()
      .saveSubscription({ ...sub, allowProviderConfigs: false }, { id: "gs" }, sub);

    expect(bridge.mutate).toHaveBeenCalledTimes(1);
    expect(bridge.mutate).toHaveBeenCalledWith(
      {
        kind: "upsertSub",
        subscription: { ...sub, allowProviderConfigs: false, groupId: "gs" },
        original: sub,
      },
      expect.any(String),
    );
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
      makeState({
        profiles: [p1],
        ruleBlocks: [bOther],
        routes: [rDefault, rOther],
        activeId: "p1",
      }),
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
      makeState({
        profiles: [p1],
        ruleBlocks: [bOther, bWork],
        routes: [rDefault, rOther, rWork],
        activeId: "p1",
      }),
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
    let editSettled = false;
    const editPromise = useAppStore
      .getState()
      .saveRoute({ ...rWork, name: "Work 2" })
      .then(() => {
        editSettled = true;
      });

    await editRefreshStarted.promise;
    useAppStore.setState({ groups: [...useAppStore.getState().groups] });

    refreshEdit.resolve({ p1: { routeId: "r-other", reason: "profile" } });
    await new Promise((r) => setTimeout(r, 0));
    expect(editSettled).toBe(false);
    expect(useAppStore.getState().toasts).toEqual([]);

    refreshNewer.resolve({ p1: { routeId: "r-work", reason: "profile" } });
    await editPromise;
    expect(editSettled).toBe(true);
    expect(useAppStore.getState().routeAssignments.p1).toEqual({
      routeId: "r-work",
      reason: "profile",
    });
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

    let edit2Settled = false;
    const edit2Promise = useAppStore
      .getState()
      .saveRoute({ ...rWork, name: "Work 3" })
      .then(() => {
        edit2Settled = true;
      });

    await failRefreshStarted.promise;
    useAppStore.setState({ groups: [...useAppStore.getState().groups] });

    failEdit.reject(new Error("stale failure"));
    await new Promise((r) => setTimeout(r, 0));
    expect(edit2Settled).toBe(false);
    expect(useAppStore.getState().routeAssignments.p1).toEqual({
      routeId: "r-other",
      reason: "profile",
    });
    expect(useAppStore.getState().toasts).toEqual([]);

    okNewer.resolve({ p1: { routeId: "r-work", reason: "profile" } });
    await edit2Promise;
    expect(edit2Settled).toBe(true);
    expect(useAppStore.getState().routeAssignments.p1).toEqual({
      routeId: "r-work",
      reason: "profile",
    });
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
    bridge.mutate.mockResolvedValue(makeState({ profiles: [p1], activeId: null }));
    bridge.start.mockClear();
    bridge.stop.mockClear();

    await useAppStore
      .getState()
      .saveSubscription(makeSub({ id: "s2", remarks: "Renamed" }), { id: "g-main" });

    expect(bridge.start).not.toHaveBeenCalled();
    expect(bridge.stop).not.toHaveBeenCalled();
  });

  it("addRoutingRule issues reorderRoutingRules immediately after upsertRoutingRule while resolveRoutes is pending", async () => {
    const p1 = makeVless({ meta: { id: "p1", groupId: "g-main" } });
    const catchAllRule = {
      id: "r-all",
      remarks: "All",
      enabled: true,
      outboundTag: "direct",
      domain: ["example.com"],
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
      makeState({
        profiles: [p1],
        ruleBlocks: [bWork],
        routes: [rDefault],
        activeId: "p1",
      }),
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
    bridge.catchAllRules.mockResolvedValueOnce([false]);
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

    // Even while the refresh the first mutation reply started is still pending, both
    // upsertRoutingRule and reorderRoutingRules must be dispatched without blocking on
    // routeAssignmentsPromise.
    await vi.waitFor(() =>
      expect(bridge.mutate.mock.calls.map(([intent]) => intent.kind)).toEqual([
        "upsertRoutingRule",
        "reorderRoutingRules",
      ]),
    );

    releaseRoutes({ p1: { routeId: DEFAULT_ROUTE_ID, reason: "default" } });
    await addPromise;
    expect(useAppStore.getState().ruleBlocks[0].rules.map((r) => r.id)).toEqual(["r-new", "r-all"]);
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
      makeState({
        profiles: [],
        groups: [
          { id: "g-main", name: "Main" },
          { id: "gs1", name: "Sub 1" },
        ],
        subscriptions: [],
        activeId: null,
      }),
    );

    await useAppStore.getState().removeSub("s1");

    expect(bridge.stop).toHaveBeenCalledTimes(1);
    expect(useAppStore.getState().profiles).toEqual([]);
  });

  describe("persisted test results", () => {
    const STORAGE_KEY = "kasumi-proxy.test-results.v2";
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
      bridge.readState.mockResolvedValue(makeState({ profiles: [p1] }));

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
      bridge.readState.mockResolvedValue(makeState({ profiles: [p1] }));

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
      bridge.readState.mockResolvedValue(makeState({ profiles: [p1] }));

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
      bridge.readState.mockResolvedValue(makeState({ profiles: [p1] }));

      await useAppStore.getState().hydrate();

      expect(useAppStore.getState().testResults).toEqual({});
    });

    it("storage failure keeps the in-session results working", async () => {
      const p1 = makeVless({ meta: { id: "p1" } });
      bridge.readState.mockResolvedValue(makeState({ profiles: [p1] }));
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
      bridge.readState.mockResolvedValue(makeState({ profiles: [p1] }));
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

      bridge.readState.mockResolvedValue(makeState({ profiles: [p1] }));
      await useAppStore.getState().hydrate();
      const reloaded = useAppStore.getState().testResults.p1;
      expect(reloaded?.pingMeasuredAt).toBe(pingMeasuredAt);
      expect(reloaded?.ping).toBe(123);
      expect(reloaded?.pingRestored).toBe(true);
      expect(reloaded?.speedMeasuredAt).toEqual(afterSpeed?.speedMeasuredAt);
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
      bridge.readState.mockResolvedValue(makeState({ profiles: [p1] }));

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
      bridge.readState.mockResolvedValue(makeState({ profiles: [p1] }));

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

      bridge.readState.mockResolvedValue(makeState({ profiles: [p1] }));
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

    it("null tcp ping does not corrupt persisted results for other profiles on reload", async () => {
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
      bridge.readState.mockResolvedValue(makeState({ profiles: [p1, p2] }));
      await useAppStore.getState().hydrate();

      bridge.ping.mockResolvedValueOnce(0);
      await useAppStore.getState().testProfile("p1", "tcpPing");

      bridge.readState.mockResolvedValue(makeState({ profiles: [p1, p2] }));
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
      expect(p1Result?.ping ?? null).toBeNull();
      expect(p1Result?.pingMeasuredAt ?? null).toBeNull();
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
      bridge.readState.mockResolvedValue(makeState({ profiles: allProfiles }));
      await useAppStore.getState().hydrate();
      expect(useAppStore.getState().testResults.q?.ping).toBe(10);

      bridge.readState.mockResolvedValue(makeState({ profiles: [q, n] }));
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

// The ids of writes still waiting for a retry are persisted, so a page reload does not
// turn a retry into a new edit the backend cannot match against its interrupted commit.
// These tests run with a stand-in `localStorage` (the node test environment has none).
describe("pending write ids across a reload", () => {
  const STORAGE_KEY = "kasumi-proxy.pending-writes";
  let store: Storage;

  const installStorage = () => {
    store = new MapStorage();
    Object.defineProperty(globalThis, "localStorage", {
      value: store,
      configurable: true,
      writable: true,
    });
  };
  const uninstallStorage = () => {
    Reflect.deleteProperty(globalThis, "localStorage");
  };
  const reload = async (): Promise<UseAppStoreModule["useAppStore"]> => {
    vi.resetModules();
    const fresh = await import("./useAppStore");
    return fresh.useAppStore;
  };

  beforeEach(() => {
    installStorage();
  });
  afterEach(() => {
    uninstallStorage();
  });

  it("remembers the request id of a failed edit", async () => {
    bridge.mutate.mockRejectedValueOnce(new Error("disk full"));
    await expect(useAppStore.getState().setActive("p1")).rejects.toThrow();
    const requestId = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[1];
    expect(requestId).toBeTruthy();

    const stored = JSON.parse(store.getItem(STORAGE_KEY) ?? "{}");
    expect(stored.edits).toEqual({
      '{"kind":"setActive","id":"p1"}': { requestId, at: expect.any(Number) },
    });
  });

  it("reuses the same request id after the store is reloaded", async () => {
    bridge.mutate.mockRejectedValueOnce(new Error("disk full"));
    await expect(useAppStore.getState().setActive("p1")).rejects.toThrow();
    const failed = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[1];

    // A reload: new module instance, same storage — the retry is the same edit.
    const callsBefore = bridge.mutate.mock.calls.length;
    const reloaded = await reload();
    await reloaded.getState().setActive("p1");
    expect(bridge.mutate.mock.calls.length).toBe(callsBefore + 1);
    expect(bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[1]).toBe(failed);
  });

  it("drops its own record on success and leaves the other edits' alone", async () => {
    bridge.mutate.mockRejectedValueOnce(new Error("disk full"));
    await expect(useAppStore.getState().setActive("p1")).rejects.toThrow();
    const first = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[1];
    bridge.mutate.mockRejectedValueOnce(new Error("disk full"));
    await expect(useAppStore.getState().setActive("p2")).rejects.toThrow();
    const second = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[1];

    await useAppStore.getState().setActive("p1");
    const stored = JSON.parse(store.getItem(STORAGE_KEY) ?? "{}");
    expect(Object.values(stored.edits ?? {})).toEqual([
      { requestId: second, at: expect.any(Number) },
    ]);
    expect(first).not.toBe(second);

    // The loaned record still retries as itself.
    await useAppStore.getState().setActive("p2");
    expect(bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[1]).toBe(second);
    expect(store.getItem(STORAGE_KEY)).toBeNull();
  });

  it("keeps another page's record visible when its own write is refused", async () => {
    const STORAGE = "kasumi-proxy.pending-writes";
    // Two pages: separate module instances, one storage — and each with its own clean
    // in-memory view, so this test reads what the code does rather than what an earlier
    // test left behind.
    const pageA = await reload();
    const pageB = await reload();

    // The key an edit is recorded under, taken from a real call: the other page's record
    // lands under the same scheme, and this page must be able to see it.
    bridge.mutate.mockRejectedValue(new Error("disk full"));
    await expect(pageB.getState().setActive("p2")).rejects.toThrow();
    const [otherIntent] = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1] ?? [];
    const otherKey = JSON.stringify(otherIntent);
    const otherId = "other-page-request";
    store.removeItem(STORAGE);

    // Two edits of this page are waiting for their retries.
    await expect(pageA.getState().setActive("p1")).rejects.toThrow();
    const [, ownId] = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1] ?? [];
    expect(ownId).toBeTruthy();
    await expect(pageA.getState().setActive("p3")).rejects.toThrow();
    expect(Object.keys(JSON.parse(store.getItem(STORAGE) ?? "{}").edits)).toHaveLength(2);

    // The other page records its edit in the gap between this page's read and the write
    // storage refuses. Its record must stay visible here: nothing this page did says it
    // is gone, and a record this page cannot see makes its retry a second edit.
    const setItem = store.setItem.bind(store);
    let armed = true;
    let fired = false;
    store.setItem = (key, value) => {
      if (!armed) {
        setItem(key, value);
        return;
      }
      armed = false;
      fired = true;
      const stored = JSON.parse(store.getItem(STORAGE) ?? "{}");
      setItem(
        STORAGE,
        JSON.stringify({
          ...stored,
          edits: { ...(stored.edits ?? {}), [otherKey]: otherId },
        }),
      );
      throw new Error("quota");
    };

    // p1's retry succeeds, so its record is retired — and that write is the refused one.
    bridge.mutate.mockResolvedValue(makeState());
    await pageA.getState().setActive("p1");
    store.setItem = setItem;
    expect(fired, "the refused write never reached storage").toBe(true);

    // The other page's id is still this page's id for that edit …
    await pageA.getState().setActive("p2");
    expect(bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[1]).toBe(otherId);

    // … while this page's own retired record stays retired.
    await pageA.getState().setActive("p1");
    expect(bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[1]).not.toBe(ownId);
  });

  it("does not put another page's replaced request id back", async () => {
    const STORAGE = "kasumi-proxy.pending-writes";
    const page = await reload();
    const key = (id: string) => JSON.stringify({ kind: "setActive", id });

    // This page records two failed edits, so both ids are on file.
    bridge.mutate.mockRejectedValue(new Error("disk full"));
    await expect(page.getState().setActive("p1")).rejects.toThrow();
    const first = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[1];
    await expect(page.getState().setActive("p2")).rejects.toThrow();
    const retired = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[1];
    expect(first).not.toBe(retired);

    // Retiring p1 needs a storage write, and storage refuses it: this page keeps its own
    // deletion in memory.
    const setItem = store.setItem.bind(store);
    store.setItem = () => {
      throw new Error("quota");
    };
    bridge.mutate.mockResolvedValue(makeState());
    await page.getState().setActive("p1");
    store.setItem = setItem;

    // Another page retires p2's request and records a new one, as it would after its own
    // retry landed.
    const replaced = "another-page-request";
    setItem(STORAGE, JSON.stringify({ edits: { [key("p2")]: replaced }, clones: {} }));

    // This page's next accepted write must not carry the id it merely remembered from
    // before: p2's id belongs to storage, which now says otherwise.
    bridge.mutate.mockRejectedValue(new Error("disk full"));
    await expect(page.getState().setActive("p3")).rejects.toThrow();
    expect(JSON.parse(store.getItem(STORAGE) ?? "{}").edits[key("p2")]).toMatchObject({
      requestId: replaced,
    });

    // And the retry of p2 uses the id storage holds.
    bridge.mutate.mockResolvedValue(makeState());
    await page.getState().setActive("p2");
    expect(bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[1]).toBe(replaced);
  });

  it("does not let a deferred edit tombstone delete a newer record for the same key", async () => {
    const STORAGE = "kasumi-proxy.pending-writes";
    const page = await reload();
    const key = (id: string) => JSON.stringify({ kind: "setActive", id });

    // p1's request P is waiting for a retry.
    bridge.mutate.mockRejectedValue(new Error("disk full"));
    await expect(page.getState().setActive("p1")).rejects.toThrow();
    const p = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[1];
    expect(p).toBeTruthy();

    // P succeeds, but storage refuses to forget it: the tombstone stays in the overlay.
    const setItem = store.setItem.bind(store);
    const removeItem = store.removeItem.bind(store);
    store.setItem = () => {
      throw new Error("quota");
    };
    store.removeItem = () => {
      throw new Error("quota");
    };
    bridge.mutate.mockResolvedValue(makeState());
    await page.getState().setActive("p1");
    store.setItem = setItem;
    store.removeItem = removeItem;

    // Another webview stores Q for the same edit key with a different request id.
    const q = "other-page-request";
    const stored = JSON.parse(store.getItem(STORAGE) ?? "{}");
    setItem(
      STORAGE,
      JSON.stringify({ ...stored, edits: { ...(stored.edits ?? {}), [key("p1")]: q } }),
    );

    // This page makes a successful write; it must not drop Q just because it retired P.
    bridge.mutate.mockRejectedValue(new Error("disk full"));
    await expect(page.getState().setActive("p2")).rejects.toThrow();
    expect(JSON.parse(store.getItem(STORAGE) ?? "{}").edits[key("p1")]).toMatchObject({
      requestId: q,
    });

    bridge.mutate.mockResolvedValue(makeState());
    await page.getState().setActive("p1");
    expect(bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[1]).toBe(q);
  });

  it("does not let a deferred clone tombstone delete a newer clone for the same source", async () => {
    const STORAGE = "kasumi-proxy.pending-writes";
    const page = await reload();
    page.setState({
      profiles: [makeVless({ meta: { id: "p1", remarks: "One" } })],
      groups: [],
      subscriptions: [],
      settings: DEFAULT_SETTINGS,
      activeId: null,
    });

    bridge.mutate.mockRejectedValueOnce(new Error("disk full"));
    await expect(page.getState().cloneProfile("p1")).rejects.toThrow();
    const firstIntent = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[0];
    const p = firstIntent && "newId" in firstIntent ? firstIntent.newId : undefined;
    const pReq = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[1];
    expect(p).toBeTruthy();

    const setItem = store.setItem.bind(store);
    const removeItem = store.removeItem.bind(store);
    store.setItem = () => {
      throw new Error("quota");
    };
    store.removeItem = () => {
      throw new Error("quota");
    };
    bridge.mutate.mockResolvedValue(makeState());
    await page.getState().cloneProfile("p1");
    store.setItem = setItem;
    store.removeItem = removeItem;

    const q = { newId: "other-new", requestId: "other-req", remarks: "Other" };
    const stored = JSON.parse(store.getItem(STORAGE) ?? "{}");
    setItem(STORAGE, JSON.stringify({ ...stored, clones: { ...(stored.clones ?? {}), p1: q } }));

    bridge.mutate.mockRejectedValue(new Error("disk full"));
    await expect(page.getState().setActive("p2")).rejects.toThrow();
    expect(JSON.parse(store.getItem(STORAGE) ?? "{}").clones.p1).toEqual(q);

    // The tombstone was for P; Q is still the record this source should retry with.
    expect(pReq).toBeTruthy();
  });

  it("does not overwrite a durable clone record with an unsent overlay clone on an unrelated write", async () => {
    const STORAGE = "kasumi-proxy.pending-writes";
    const page = await reload();
    page.setState({
      profiles: [makeVless({ meta: { id: "p1", remarks: "One" } })],
      groups: [],
      subscriptions: [],
      settings: DEFAULT_SETTINGS,
      activeId: null,
    });

    // Webview A: storage refuses writes, so clone Q is kept only in the overlay (unsent).
    const realSetItem = store.setItem.bind(store);
    const realRemoveItem = store.removeItem.bind(store);
    store.setItem = () => {
      throw new Error("quota");
    };
    store.removeItem = () => {
      throw new Error("quota");
    };
    await expect(page.getState().cloneProfile("p1")).rejects.toMatchObject({
      name: "ReportedError",
    });
    // Q never reached storage.
    expect(store.getItem(STORAGE)).toBeNull();

    // Webview B: saves durable clone record P for the same source and commits it but loses reply.
    store.setItem = realSetItem;
    store.removeItem = realRemoveItem;
    const pRecord = { newId: "other-new", requestId: "other-req", remarks: "Other" };
    realSetItem(STORAGE, JSON.stringify({ edits: {}, clones: { p1: pRecord }, routes: {} }));

    // Webview A makes an unrelated edit; this must not publish unsent Q over durable P.
    bridge.mutate.mockResolvedValue(makeState());
    await page.getState().setActive("p1");

    const stored = JSON.parse(store.getItem(STORAGE) ?? "{}");
    expect(stored.clones?.p1).toEqual(pRecord);
  });

  it("does not let a deferred route tombstone delete a newer route for the same name", async () => {
    const STORAGE = "kasumi-proxy.pending-writes";
    const page = await reload();

    bridge.mutate.mockRejectedValueOnce(new Error("disk full"));
    await expect(page.getState().addRoute("Work")).rejects.toThrow();
    const firstIntent = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[0];
    const pId =
      firstIntent && "route" in firstIntent ? (firstIntent.route as { id: string }).id : undefined;
    expect(pId).toBeTruthy();

    const setItem = store.setItem.bind(store);
    const removeItem = store.removeItem.bind(store);
    store.setItem = () => {
      throw new Error("quota");
    };
    store.removeItem = () => {
      throw new Error("quota");
    };
    bridge.mutate.mockResolvedValue(makeState());
    await page.getState().addRoute("Work");
    store.setItem = setItem;
    store.removeItem = removeItem;

    const q = { id: "other-route", requestId: "other-req", name: "Work", init: {} };
    const stored = JSON.parse(store.getItem(STORAGE) ?? "{}");
    setItem(STORAGE, JSON.stringify({ ...stored, routes: { ...(stored.routes ?? {}), Work: q } }));

    bridge.mutate.mockRejectedValue(new Error("disk full"));
    await expect(page.getState().setActive("p2")).rejects.toThrow();
    expect(JSON.parse(store.getItem(STORAGE) ?? "{}").routes.Work).toEqual(q);
  });

  it("keeps a __proto__ route creation's ids across a reload", async () => {
    bridge.mutate.mockRejectedValueOnce(new Error("disk full"));
    await expect(useAppStore.getState().addRoute("__proto__")).rejects.toThrow();
    const failedIntent = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[0];
    const failedId = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[1];
    expect(failedIntent).toMatchObject({
      kind: "upsertRoute",
      route: { name: "__proto__" },
    });

    const callsBefore = bridge.mutate.mock.calls.length;
    const reloaded = await reload();
    bridge.mutate.mockResolvedValue(makeState());
    await reloaded.getState().addRoute("__proto__");
    expect(bridge.mutate.mock.calls.length).toBe(callsBefore + 1);
    const retried = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1];
    expect(retried?.[0]).toEqual(failedIntent);
    expect(retried?.[1]).toBe(failedId);
  });

  it("gives a same-name route draft new ids when its content differs", async () => {
    bridge.mutate.mockRejectedValueOnce(new Error("disk full"));
    await expect(useAppStore.getState().addRoute("Work", { profiles: ["p1"] })).rejects.toThrow();
    const firstIntent = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[0];
    const firstReq = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[1];
    const firstRouteId =
      firstIntent && "route" in firstIntent ? (firstIntent.route as { id: string }).id : undefined;
    expect(firstRouteId).toBeTruthy();

    bridge.mutate.mockResolvedValue(makeState());
    await useAppStore.getState().addRoute("Work", { profiles: ["p2"] });
    const secondIntent = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[0];
    const secondReq = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[1];
    const secondRouteId =
      secondIntent && "route" in secondIntent
        ? (secondIntent.route as { id: string }).id
        : undefined;

    expect(secondRouteId).not.toBe(firstRouteId);
    expect(secondReq).not.toBe(firstReq);
    expect(secondIntent).toMatchObject({
      kind: "upsertRoute",
      route: { name: "Work", profiles: ["p2"] },
    });
  });

  it("blocks a retry when storage cannot confirm the request id is durable", async () => {
    bridge.mutate.mockRejectedValueOnce(new Error("disk full"));
    await expect(useAppStore.getState().reorderGroups(0, 1)).rejects.toThrow();
    const first = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[1];
    expect(first).toBeTruthy();

    // Storage becomes unreadable before the retry can confirm the recorded id.
    const getItem = store.getItem.bind(store);
    store.getItem = () => {
      throw new Error("unreadable");
    };
    bridge.mutate.mockClear();
    vi.useFakeTimers();
    try {
      const pending = useAppStore.getState().reorderGroups(0, 1);
      let err: unknown;
      pending.catch((e: unknown) => {
        err = e;
      });
      for (let i = 0; i < 15; i++) await vi.advanceTimersByTimeAsync(200);
      expect((err as Error)?.name).toBe("ReportedError");
    } finally {
      vi.useRealTimers();
      store.getItem = getItem;
    }
    expect(bridge.mutate).not.toHaveBeenCalled();

    // Once storage is readable again, the same retry reuses the durable id.
    bridge.mutate.mockResolvedValue(makeState());
    await useAppStore.getState().reorderGroups(0, 1);
    const retried = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[1];
    expect(retried).toBe(first);
  });

  it("keeps stored retry records when storage cannot be read", async () => {
    const key = (id: string) => JSON.stringify({ kind: "setActive", id });

    bridge.mutate.mockRejectedValueOnce(new Error("disk full"));
    await expect(useAppStore.getState().setActive("p1")).rejects.toThrow();
    const first = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[1];

    const getItem = store.getItem.bind(store);
    store.getItem = () => {
      throw new Error("unreadable");
    };

    bridge.mutate.mockRejectedValueOnce(new Error("disk full"));
    // Storage contents are unknown and no record identifies p2's original request,
    // so the dispatch must wait for readability instead of allocating a fresh id
    // that could double-apply a committed-but-unacknowledged retry.
    const p2 = useAppStore.getState().setActive("p2");
    await new Promise<void>((resolve) => setTimeout(resolve, 50));
    expect(bridge.mutate).toHaveBeenCalledTimes(1);

    store.getItem = getItem;
    await expect(p2).rejects.toThrow();
    const second = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[1];
    expect(second).toBeTruthy();

    const stored = JSON.parse(store.getItem(STORAGE_KEY) ?? "{}");
    expect(stored.edits[key("p1")]).toMatchObject({ requestId: first });
    // p2 failed after storage became readable, so its id is recorded there.
    expect(stored.edits[key("p2")]).toMatchObject({ requestId: second });

    // Once storage is readable again, the next write keeps the surviving record.
    bridge.mutate.mockResolvedValueOnce(makeState());
    await useAppStore.getState().setActive("p2");
    const merged = JSON.parse(store.getItem(STORAGE_KEY) ?? "{}");
    expect(merged.edits[key("p1")]).toMatchObject({ requestId: first });
    expect(bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[1]).toBe(second);
  });

  it("does not allocate a fresh request id when storage is unreadable after reload", async () => {
    const key = JSON.stringify({ kind: "reorderGroups", from: 0, to: 1 });
    const original = "original-request-id";
    store.setItem(
      STORAGE_KEY,
      JSON.stringify({ edits: { [key]: original }, clones: {}, routes: {} }),
    );

    const reloaded = await reload();
    const getItem = store.getItem.bind(store);
    store.getItem = () => {
      throw new Error("unreadable");
    };

    bridge.mutate.mockResolvedValue(makeState());
    const pending = reloaded.getState().reorderGroups(0, 1);
    await new Promise<void>((resolve) => setTimeout(resolve, 50));
    expect(bridge.mutate).not.toHaveBeenCalled();

    store.getItem = getItem;
    await pending;
    expect(bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[1]).toBe(original);
    expect(store.getItem(STORAGE_KEY)).toBeNull();
  });

  it("retries a failed route creation as the same route", async () => {
    useAppStore.setState({ routes: [], ruleBlocks: [] });
    bridge.mutate.mockRejectedValueOnce(new Error("disk full"));
    await expect(useAppStore.getState().addRoute("Work")).rejects.toThrow();
    const calls = bridge.mutate.mock.calls;
    const failed = calls[calls.length - 1];
    const failedId = (failed?.[0] as { route?: { id?: string } } | undefined)?.route?.id;
    expect(failedId).toBeTruthy();

    // The sheet stays open after an error, so saving again is the same creation: a fresh
    // route id with a fresh request id would ask for a second route with those settings.
    const callsBefore = bridge.mutate.mock.calls.length;
    await useAppStore.getState().addRoute("Work");
    expect(bridge.mutate.mock.calls.length).toBe(callsBefore + 1);
    const retried = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1];
    expect((retried?.[0] as { route?: { id?: string } } | undefined)?.route?.id).toBe(failedId);
    expect(retried?.[1]).toBe(failed?.[1]);

    // A route created after that one succeeded is a new route again.
    await useAppStore.getState().addRoute("Work");
    const after = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1];
    expect((after?.[0] as { route?: { id?: string } } | undefined)?.route?.id).not.toBe(failedId);
  });

  it("treats corrupt pending-write JSON as unreadable instead of overwriting it", async () => {
    store.setItem(STORAGE_KEY, "{ not json");
    const reloaded = await reload();
    bridge.mutate.mockResolvedValue(makeState());
    vi.useFakeTimers();
    try {
      const pending = reloaded.getState().setActive("p1");
      let err: unknown;
      const rejection = pending.catch((e: unknown) => {
        err = e;
      });
      await vi.advanceTimersByTimeAsync(2_500);
      await rejection;
      expect((err as Error)?.name).toBe("ReportedError");
      expect((err as Error).message).toBe(new PendingWritesUnreadableError().message);
      expect(store.getItem(STORAGE_KEY)).toBe("{ not json");
      expect(bridge.mutate).not.toHaveBeenCalled();
    } finally {
      vi.useRealTimers();
    }
  });

  it("ignores malformed pending-write entries it did not write", async () => {
    // A shape of somebody else's, and one with entries that are not ours.
    store.setItem(
      STORAGE_KEY,
      JSON.stringify({ edits: { weird: 42 }, clones: { p1: { newId: null } } }),
    );
    const reloaded = await reload();
    await reloaded.getState().setActive("p1");
    const first = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[1];
    expect(first).toBeTruthy();

    store.setItem(
      STORAGE_KEY,
      JSON.stringify({ edits: { weird: 42 }, clones: { p1: { newId: null } } }),
    );
    const reloadedAgain = await reload();
    await reloadedAgain.getState().setActive("p1");
    const second = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[1];
    expect(second).toBeTruthy();
    expect(second).not.toBe(first);
  });

  it("records a request id before sending, so a reload cannot lose it", async () => {
    // The page reloads after the backend committed the write but before the promise
    // settled: the id has to be on file already, or the retry would invent a new one
    // and apply the edit a second time.
    let finish!: (state: AppState) => void;
    let storedAtCall: string | null = null;
    let requestIdAtCall: string | undefined;
    bridge.mutate.mockImplementationOnce((_intent: unknown, requestId?: string) => {
      storedAtCall = store.getItem(STORAGE_KEY);
      requestIdAtCall = requestId;
      return new Promise<AppState>((resolve) => (finish = resolve));
    });
    const pending = useAppStore.getState().setActive("p1");
    await new Promise<void>((resolve) => setTimeout(resolve, 0));
    expect(requestIdAtCall).toBeTruthy();
    const stored = JSON.parse(storedAtCall ?? "{}");
    expect(Object.values(stored.edits ?? {})).toEqual([
      { requestId: requestIdAtCall, at: expect.any(Number) },
    ]);

    const callsBefore = bridge.mutate.mock.calls.length;
    const reloaded = await reload();
    await reloaded.getState().setActive("p1");
    expect(bridge.mutate.mock.calls.length).toBe(callsBefore + 1);
    expect(bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[1]).toBe(
      requestIdAtCall,
    );

    finish(makeState());
    await pending;
  });

  it("a finished retry removes only its own request id", async () => {
    // Two retries of the same edit share an id; a later, unrelated attempt with a new
    // id must survive the first one's success.
    bridge.mutate.mockRejectedValueOnce(new Error("disk full"));
    await expect(useAppStore.getState().setActive("p1")).rejects.toThrow();
    const first = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[1];

    let finish!: (state: AppState) => void;
    bridge.mutate.mockImplementationOnce(
      () => new Promise<AppState>((resolve) => (finish = resolve)),
    );
    const inFlight = useAppStore.getState().setActive("p1");
    await new Promise<void>((resolve) => setTimeout(resolve, 0));

    // A different attempt records its own id for the same edit.
    const other = JSON.parse(store.getItem(STORAGE_KEY) ?? "{}");
    const editKey = Object.keys(other.edits ?? {})[0];
    other.edits[editKey] = "later-request";
    store.setItem(STORAGE_KEY, JSON.stringify(other));

    finish(makeState());
    await inFlight;
    const after = JSON.parse(store.getItem(STORAGE_KEY) ?? "{}");
    const afterId = after.edits?.[editKey]?.requestId ?? after.edits?.[editKey];
    expect(afterId).toBe("later-request");
    expect(afterId).not.toBe(first);
  });

  it("keeps a failed clone's remarks so its retry is the same edit", async () => {
    useAppStore.setState({
      profiles: [makeVless({ meta: { id: "p1", remarks: "One" } })],
      groups: [],
      subscriptions: [],
      settings: DEFAULT_SETTINGS,
      activeId: null,
    });
    bridge.mutate.mockRejectedValueOnce(new Error("disk full"));
    await expect(useAppStore.getState().cloneProfile("p1")).rejects.toThrow();
    const calls = bridge.mutate.mock.calls;
    const [intent, requestId] = calls[calls.length - 1] ?? [];

    // The source is renamed before the retry: recomputing the copy's name would make
    // this a different intent, which the backend rejects on the stored new profile id.
    useAppStore.setState({
      profiles: [makeVless({ meta: { id: "p1", remarks: "Renamed" } })],
    });
    await useAppStore.getState().cloneProfile("p1");
    const retried = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1];
    expect(retried?.[0]).toEqual(intent);
    expect(retried?.[1]).toBe(requestId);
  });

  it("a clone that finishes retires its own record and leaves another's alone", async () => {
    useAppStore.setState({
      profiles: [
        makeVless({ meta: { id: "p1", remarks: "One" } }),
        makeVless({ meta: { id: "p2", remarks: "Two" } }),
      ],
      groups: [],
      subscriptions: [],
      settings: DEFAULT_SETTINGS,
      activeId: null,
    });

    // Two clones fail, each with ids of its own.
    bridge.mutate.mockRejectedValueOnce(new Error("disk full"));
    await expect(useAppStore.getState().cloneProfile("p1")).rejects.toThrow();
    const first = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[1];
    bridge.mutate.mockRejectedValueOnce(new Error("disk full"));
    await expect(useAppStore.getState().cloneProfile("p2")).rejects.toThrow();
    const second = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[1];
    expect(Object.keys(JSON.parse(store.getItem(STORAGE_KEY) ?? "{}").clones)).toEqual([
      "p1",
      "p2",
    ]);

    // p1's retry succeeds: only p1's record goes, p2's ids survive for its own retry.
    const callsBeforeFirstRetry = bridge.mutate.mock.calls.length;
    await useAppStore.getState().cloneProfile("p1");
    expect(bridge.mutate.mock.calls.length).toBe(callsBeforeFirstRetry + 1);
    expect(bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[1]).toBe(first);
    expect(Object.keys(JSON.parse(store.getItem(STORAGE_KEY) ?? "{}").clones)).toEqual(["p2"]);

    const callsBeforeSecondRetry = bridge.mutate.mock.calls.length;
    await useAppStore.getState().cloneProfile("p2");
    expect(bridge.mutate.mock.calls.length).toBe(callsBeforeSecondRetry + 1);
    expect(bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[1]).toBe(second);
    expect(store.getItem(STORAGE_KEY)).toBeNull();
  });

  it("persists a completed clone retirement when removeItem throws by writing the empty map", async () => {
    useAppStore.setState({
      profiles: [makeVless({ meta: { id: "p1", remarks: "One" } })],
      groups: [],
      subscriptions: [],
      settings: DEFAULT_SETTINGS,
      activeId: null,
    });
    // The clone fails, so its record is on file.
    bridge.mutate.mockRejectedValueOnce(new Error("disk full"));
    await expect(useAppStore.getState().cloneProfile("p1")).rejects.toThrow();
    const failed = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[0];
    const failedNewId = failed && "newId" in failed ? failed.newId : undefined;
    const recordBeforeCompletion = store.getItem(STORAGE_KEY);
    expect(recordBeforeCompletion).not.toBeNull();

    // removeItem throws, but the empty map can still be written.
    const removeItem = store.removeItem.bind(store);
    store.removeItem = () => {
      throw new Error("quota");
    };
    await useAppStore.getState().cloneProfile("p1");
    store.removeItem = removeItem;

    // The retirement was persisted via setItem fallback.
    expect(store.getItem(STORAGE_KEY)).toBe(JSON.stringify({ edits: {}, clones: {}, routes: {} }));

    // A later clone is a new copy, not the finished one.
    await useAppStore.getState().cloneProfile("p1");
    const last = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[0];
    expect(last && "newId" in last ? last.newId : undefined).not.toBe(failedNewId);
  });

  it("keeps a completed clone retirement in overlay when both removeItem and setItem throw", async () => {
    useAppStore.setState({
      profiles: [makeVless({ meta: { id: "p1", remarks: "One" } })],
      groups: [],
      subscriptions: [],
      settings: DEFAULT_SETTINGS,
      activeId: null,
    });
    // The clone fails, so its record is on file.
    bridge.mutate.mockRejectedValueOnce(new Error("disk full"));
    await expect(useAppStore.getState().cloneProfile("p1")).rejects.toThrow();
    const failed = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[0];
    const failedNewId = failed && "newId" in failed ? failed.newId : undefined;
    const recordBeforeCompletion = store.getItem(STORAGE_KEY);

    // Storage refuses both removal and fallback write.
    const removeItem = store.removeItem.bind(store);
    const setItem = store.setItem.bind(store);
    store.removeItem = () => {
      throw new Error("quota");
    };
    store.setItem = () => {
      throw new Error("quota");
    };
    await useAppStore.getState().cloneProfile("p1");
    store.removeItem = removeItem;
    store.setItem = setItem;

    // The deletion was refused, so the old record is still on file.
    expect(store.getItem(STORAGE_KEY)).toBe(recordBeforeCompletion);

    // The deletion is not lost: a later clone is a new copy, not the finished one.
    await useAppStore.getState().cloneProfile("p1");
    const last = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[0];
    expect(last && "newId" in last ? last.newId : undefined).not.toBe(failedNewId);
  });

  it("keeps a retired clone tombstone when a replacement clone write is also refused", async () => {
    useAppStore.setState({
      profiles: [makeVless({ meta: { id: "p1", remarks: "One" } })],
      groups: [],
      subscriptions: [],
      settings: DEFAULT_SETTINGS,
      activeId: null,
    });

    // First clone fails, so record P is stored.
    bridge.mutate.mockRejectedValueOnce(new Error("disk full"));
    await expect(useAppStore.getState().cloneProfile("p1")).rejects.toThrow();
    const failed = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[0];
    const pNewId = failed && "newId" in failed ? failed.newId : undefined;
    const recordWithP = store.getItem(STORAGE_KEY);

    // Retry succeeds, but retirement persistence is refused -> P tombstoned, P still in storage.
    const removeItem = store.removeItem.bind(store);
    const setItem = store.setItem.bind(store);
    store.removeItem = () => {
      throw new Error("quota");
    };
    store.setItem = () => {
      throw new Error("quota");
    };
    await useAppStore.getState().cloneProfile("p1");
    expect(store.getItem(STORAGE_KEY)).toBe(recordWithP);

    // Next clone record write is also refused; P's tombstone must stay masked.
    const callsBeforeRefusal = bridge.mutate.mock.calls.length;
    await expect(useAppStore.getState().cloneProfile("p1")).rejects.toMatchObject({
      name: "ReportedError",
    });
    expect(bridge.mutate).toHaveBeenCalledTimes(callsBeforeRefusal);
    store.setItem = setItem;
    store.removeItem = removeItem;

    // Once storage accepts writes again, the next clone must not reuse retired P.
    const callsBeforeRecovery = bridge.mutate.mock.calls.length;
    await useAppStore.getState().cloneProfile("p1");
    expect(bridge.mutate).toHaveBeenCalledTimes(callsBeforeRecovery + 1);
    const last = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[0];
    const lastNewId = last && "newId" in last ? last.newId : undefined;
    expect(lastNewId).toBeTruthy();
    expect(lastNewId).not.toBe(pNewId);

    // The retired record is gone after the successful write/removal.
    const stored = JSON.parse(store.getItem(STORAGE_KEY) ?? "{}");
    expect(stored.clones?.p1?.newId ?? null).not.toBe(pNewId);
  });

  it("keeps every clone tombstone when a later retirement for the same source is queued", async () => {
    useAppStore.setState({
      profiles: [makeVless({ meta: { id: "p1", remarks: "One" } })],
      groups: [],
      subscriptions: [],
      settings: DEFAULT_SETTINGS,
      activeId: null,
    });

    // First clone fails, so record R1 is stored.
    bridge.mutate.mockRejectedValueOnce(new Error("disk full"));
    await expect(useAppStore.getState().cloneProfile("p1")).rejects.toThrow();
    const r1 = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[0];
    const r1NewId = r1 && "newId" in r1 ? r1.newId : undefined;
    const recordWithR1 = store.getItem(STORAGE_KEY);

    // Retry succeeds, but retirement persistence is refused -> tombstone R1 stays.
    const removeItem = store.removeItem.bind(store);
    const setItem = store.setItem.bind(store);
    store.removeItem = () => {
      throw new Error("quota");
    };
    store.setItem = () => {
      throw new Error("quota");
    };
    await useAppStore.getState().cloneProfile("p1");
    expect(store.getItem(STORAGE_KEY)).toBe(recordWithR1);

    // Next clone write is also refused: R2 is kept in overlay, tombstone R1 must stay too.
    await expect(useAppStore.getState().cloneProfile("p1")).rejects.toMatchObject({
      name: "ReportedError",
    });
    expect(store.getItem(STORAGE_KEY)).toBe(recordWithR1);

    // No storage device: R2 can dispatch from the overlay, but retiring it must not
    // overwrite R1's tombstone.
    const realStorage = globalThis.localStorage;
    // @ts-expect-error test: simulate missing storage
    globalThis.localStorage = undefined;
    try {
      await useAppStore.getState().cloneProfile("p1");
    } finally {
      globalThis.localStorage = realStorage;
    }

    // Storage comes back with R1 still on disk. R1's tombstone must still hide it.
    store.setItem = setItem;
    store.removeItem = removeItem;
    await useAppStore.getState().cloneProfile("p1");
    const last = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[0];
    const lastNewId = last && "newId" in last ? last.newId : undefined;
    expect(lastNewId).toBeTruthy();
    expect(lastNewId).not.toBe(r1NewId);
  });

  it("does not read an inherited property as a clone record", async () => {
    // A profile id can be anything the backup carried, including `constructor`.
    useAppStore.setState({
      profiles: [makeVless({ meta: { id: "constructor", remarks: "Odd" } })],
      groups: [],
      subscriptions: [],
      settings: DEFAULT_SETTINGS,
      activeId: null,
    });
    await useAppStore.getState().cloneProfile("constructor");
    const last = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1]?.[0];
    expect(last).toMatchObject({ kind: "cloneProfile", id: "constructor" });
    expect(last && "newId" in last ? last.newId : undefined).toBeTruthy();
    expect(last && "remarks" in last ? last.remarks : undefined).toBe("Odd (copy)");
  });

  it("keeps a failed clone's ids across a reload", async () => {
    useAppStore.setState({
      profiles: [makeVless({ meta: { id: "p1", remarks: "One" } })],
      groups: [],
      subscriptions: [],
      settings: DEFAULT_SETTINGS,
      activeId: null,
    });
    bridge.mutate.mockRejectedValueOnce(new Error("disk full"));
    await expect(useAppStore.getState().cloneProfile("p1")).rejects.toThrow();
    const calls = bridge.mutate.mock.calls;
    const [intent, requestId] = calls[calls.length - 1] ?? [];

    const callsBefore = bridge.mutate.mock.calls.length;
    const reloaded = await reload();
    // The fresh store has to hold the profile the clone starts from, or the clone
    // returns before it dispatches anything.
    reloaded.setState({
      profiles: [makeVless({ meta: { id: "p1", remarks: "One" } })],
      groups: [],
      subscriptions: [],
      settings: DEFAULT_SETTINGS,
      activeId: null,
    });
    await reloaded.getState().cloneProfile("p1");
    expect(bridge.mutate.mock.calls.length).toBe(callsBefore + 1);
    const retried = bridge.mutate.mock.calls[bridge.mutate.mock.calls.length - 1];
    expect(retried?.[0]).toEqual(intent);
    expect(retried?.[1]).toBe(requestId);
  });

  it("keeps a backup restore request id stable across live asset changes", async () => {
    useAppStore.setState({
      assetFiles: [makeAsset({ id: "a1", remarks: "geoip.dat" })],
    });
    // Frontend-side only: this proves the store reuses the same request id when live
    // assetFiles change, because the key is hash(mode + backup json). It cannot prove
    // the backend accepts that retry when live defaults changed; that contract is
    // covered by replace_restore_retry_ignores_live_asset_file_defaults in
    // crates/kasumi-backend/src/commands.rs.
    const json = JSON.stringify({
      schemaVersion: SCHEMA_VERSION,
      profiles: [],
      groups: makeState().groups,
      subscriptions: [],
      ruleBlocks: [],
      routes: makeState().routes,
      settings: DEFAULT_SETTINGS,
    });

    bridge.importBackup.mockRejectedValueOnce(new Error("disk full"));
    await expect(useAppStore.getState().importBackup(json, "replace")).rejects.toThrow();
    const requestId =
      bridge.importBackup.mock.calls[bridge.importBackup.mock.calls.length - 1]?.[2];
    expect(requestId).toBeTruthy();

    const callsBefore = bridge.importBackup.mock.calls.length;
    const reloaded = await reload();
    // Live assets changed while the reply was lost; the same backup file must keep the
    // same frontend request id (backend acceptance of that retry is covered above).
    reloaded.setState({
      assetFiles: [makeAsset({ id: "a2", remarks: "other.dat" })],
    });
    bridge.importBackup.mockResolvedValueOnce({
      state: { ...makeState(), schemaVersion: SCHEMA_VERSION },
      skippedProfiles: 0,
    });
    await reloaded.getState().importBackup(json, "replace");
    expect(bridge.importBackup.mock.calls.length).toBe(callsBefore + 1);
    expect(bridge.importBackup.mock.calls[bridge.importBackup.mock.calls.length - 1]?.[2]).toBe(
      requestId,
    );
  });

  it("does not stop a running service when a Replace retry is acknowledged by receipt", async () => {
    const json = JSON.stringify({
      schemaVersion: SCHEMA_VERSION,
      profiles: [],
      groups: makeState().groups,
      subscriptions: [],
      ruleBlocks: [],
      routes: makeState().routes,
      settings: DEFAULT_SETTINGS,
    });

    // Record a pending restore request id (reply lost before the client heard success).
    bridge.importBackup.mockRejectedValueOnce(new Error("disk full"));
    await expect(useAppStore.getState().importBackup(json, "replace")).rejects.toThrow();

    // The user starts the service again before retrying the same Replace. The backend
    // may acknowledge it as a receipt match (no replace performed); stopping the service
    // would leave it down for no reason.
    const reloaded = await reload();
    reloaded.setState({ service: runningStatus("p1") });
    bridge.stop.mockClear();
    bridge.importBackup.mockResolvedValueOnce({
      state: { ...makeState(), schemaVersion: SCHEMA_VERSION },
      skippedProfiles: 0,
    });
    await reloaded.getState().importBackup(json, "replace");
    expect(bridge.stop).not.toHaveBeenCalled();

    // A fresh Replace (no recorded request id) must still stop the service first.
    const freshJson = JSON.stringify({
      schemaVersion: SCHEMA_VERSION,
      profiles: [],
      groups: makeState().groups,
      subscriptions: [],
      ruleBlocks: [],
      routes: makeState().routes,
      settings: { ...DEFAULT_SETTINGS, socksPort: 1081 },
    });
    bridge.stop.mockClear();
    bridge.importBackup.mockResolvedValueOnce({
      state: { ...makeState(), schemaVersion: SCHEMA_VERSION },
      skippedProfiles: 0,
    });
    await reloaded.getState().importBackup(freshJson, "replace");
    expect(bridge.stop).toHaveBeenCalled();
  });

  it("stops a failed-but-running core before a fresh Replace restore", async () => {
    const json = JSON.stringify({
      schemaVersion: SCHEMA_VERSION,
      profiles: [],
      groups: makeState().groups,
      subscriptions: [],
      ruleBlocks: [],
      routes: makeState().routes,
      settings: { ...DEFAULT_SETTINGS, autoUpdateSub: true },
    });
    useAppStore.setState({
      service: {
        ...DEFAULT_STATUS,
        state: "failed",
        engine: "sing-box",
        activeId: "p1",
        runningId: "p1",
      },
    });
    let resolveStop!: (status: ServiceStatus) => void;
    bridge.stop.mockImplementation(
      () =>
        new Promise<ServiceStatus>((resolve) => {
          resolveStop = resolve;
        }),
    );
    bridge.importBackup.mockResolvedValueOnce({
      state: { ...makeState(), schemaVersion: SCHEMA_VERSION },
      skippedProfiles: 0,
    });

    const restore = useAppStore.getState().importBackup(json, "replace");

    await vi.waitFor(() => {
      expect(bridge.stop).toHaveBeenCalledTimes(1);
    });
    expect(bridge.importBackup).not.toHaveBeenCalled();

    resolveStop({ ...DEFAULT_STATUS, state: "stopped" });
    await restore;

    expect(bridge.importBackup).toHaveBeenCalledTimes(1);
  });

  it("keeps a running service up when a Replace retry lookup is temporarily unreadable", async () => {
    const json = JSON.stringify({
      schemaVersion: SCHEMA_VERSION,
      profiles: [],
      groups: makeState().groups,
      subscriptions: [],
      ruleBlocks: [],
      routes: makeState().routes,
      settings: DEFAULT_SETTINGS,
    });

    bridge.importBackup.mockRejectedValueOnce(new Error("disk full"));
    await expect(useAppStore.getState().importBackup(json, "replace")).rejects.toThrow();
    const callsBefore = bridge.importBackup.mock.calls.length;
    const requestId = bridge.importBackup.mock.calls[callsBefore - 1]?.[2];

    const reloaded = await reload();
    reloaded.setState({ service: runningStatus("p1") });
    bridge.stop.mockClear();
    bridge.importBackup.mockClear();
    const getItem = store.getItem.bind(store);
    let failures = 0;
    store.getItem = (k: string) => {
      if (k === STORAGE_KEY && failures < 1) {
        failures += 1;
        throw new Error("unreadable");
      }
      return getItem(k);
    };
    bridge.importBackup.mockResolvedValueOnce({
      state: { ...makeState(), schemaVersion: SCHEMA_VERSION },
      skippedProfiles: 0,
    });

    await reloaded.getState().importBackup(json, "replace");

    store.getItem = getItem;
    expect(bridge.stop).not.toHaveBeenCalled();
    expect(bridge.importBackup).toHaveBeenCalledTimes(1);
    expect(bridge.importBackup.mock.calls[0]?.[2]).toBe(requestId);
  });

  it("does not silently replay a Replace after its receipt window expires", async () => {
    const now = Date.now();
    const nowSpy = vi.spyOn(Date, "now").mockReturnValue(now);
    try {
      const json = JSON.stringify({
        schemaVersion: SCHEMA_VERSION,
        profiles: [],
        groups: makeState().groups,
        subscriptions: [],
        ruleBlocks: [],
        routes: makeState().routes,
        settings: DEFAULT_SETTINGS,
      });

      bridge.importBackup.mockRejectedValueOnce(new Error("disk full"));
      await expect(useAppStore.getState().importBackup(json, "replace")).rejects.toThrow();
      const requestId =
        bridge.importBackup.mock.calls[bridge.importBackup.mock.calls.length - 1]?.[2];
      expect(requestId).toBeTruthy();

      // The backend keeps Replace receipts for 120 s; after that the outcome is
      // unverifiable and the same id must not be replayed silently.
      nowSpy.mockReturnValue(now + 121_000);
      bridge.importBackup.mockClear();
      bridge.stop.mockClear();

      await useAppStore.getState().importBackup(json, "replace");

      expect(bridge.stop).not.toHaveBeenCalled();
      expect(bridge.importBackup).not.toHaveBeenCalled();
      const toasts = useAppStore.getState().toasts;
      expect(JSON.stringify(toasts[toasts.length - 1])).toContain("no longer be verified");
    } finally {
      nowSpy.mockRestore();
    }
  });

  it("does not silently replay a Merge after its receipt window expires", async () => {
    const now = Date.now();
    const nowSpy = vi.spyOn(Date, "now").mockReturnValue(now);
    try {
      const json = JSON.stringify({
        schemaVersion: SCHEMA_VERSION,
        profiles: [],
        groups: makeState().groups,
        subscriptions: [],
        ruleBlocks: [],
        routes: makeState().routes,
        settings: DEFAULT_SETTINGS,
      });

      bridge.importBackup.mockRejectedValueOnce(new Error("disk full"));
      await expect(useAppStore.getState().importBackup(json, "merge")).rejects.toThrow();
      const requestId =
        bridge.importBackup.mock.calls[bridge.importBackup.mock.calls.length - 1]?.[2];
      expect(requestId).toBeTruthy();

      // The backend keeps Merge receipts for 120 s too; after that the outcome is
      // unverifiable and the same id must not be replayed silently.
      nowSpy.mockReturnValue(now + 121_000);
      bridge.importBackup.mockClear();

      await useAppStore.getState().importBackup(json, "merge");

      expect(bridge.importBackup).not.toHaveBeenCalled();
      const toasts = useAppStore.getState().toasts;
      expect(JSON.stringify(toasts[toasts.length - 1])).toContain("no longer be verified");
    } finally {
      nowSpy.mockRestore();
    }
  });

  it("builds Replace incoming after pending-write lookup resolves", async () => {
    useAppStore.setState({ assetFiles: [makeAsset({ id: "a1", remarks: "old.dat" })] });
    const json = JSON.stringify({
      schemaVersion: SCHEMA_VERSION,
      profiles: [],
      groups: makeState().groups,
      subscriptions: [],
      ruleBlocks: [],
      routes: makeState().routes,
      settings: DEFAULT_SETTINGS,
    });
    const getItem = store.getItem.bind(store);
    let throws = 0;
    let resolveFirstFailure!: () => void;
    const firstFailure = new Promise<void>((resolve) => {
      resolveFirstFailure = resolve;
    });
    store.getItem = (k: string) => {
      if (k === STORAGE_KEY && throws < 2) {
        throws++;
        if (throws === 1) resolveFirstFailure();
        throw new Error("unreadable");
      }
      return getItem(k);
    };
    bridge.importBackup.mockResolvedValueOnce({
      state: { ...makeState(), schemaVersion: SCHEMA_VERSION },
      skippedProfiles: 0,
    });
    vi.useFakeTimers();
    try {
      const pending = useAppStore.getState().importBackup(json, "replace");
      await firstFailure;
      useAppStore.setState({ assetFiles: [makeAsset({ id: "a2", remarks: "new.dat" })] });
      for (let i = 0; i < 4; i++) await vi.advanceTimersByTimeAsync(200);
      await pending;
    } finally {
      vi.useRealTimers();
      store.getItem = getItem;
    }
    const calls = bridge.importBackup.mock.calls;
    const incoming = calls[calls.length - 1]?.[0] as AppState_Serialize;
    expect(incoming.assetFiles).toEqual([
      expect.objectContaining({ id: "a2", remarks: "new.dat" }),
    ]);
  }, 15_000);

  it("does not dispatch a new request when its request id could not be persisted", async () => {
    bridge.mutate.mockResolvedValue(makeState());
    const setItem = store.setItem.bind(store);
    store.setItem = () => {
      throw new Error("quota");
    };
    try {
      await expect(useAppStore.getState().setActive("p1")).rejects.toMatchObject({
        name: "ReportedError",
      });
    } finally {
      store.setItem = setItem;
    }
    expect(bridge.mutate).not.toHaveBeenCalled();
  });

  it("reuses a durable pending edit id instead of overwriting it with an unsent in-memory id", async () => {
    bridge.mutate.mockResolvedValue(makeState());
    const intent = { kind: "setActive" as const, id: "p1" };
    const key = JSON.stringify(intent);

    // Webview A: storage refuses writes, so Q stays only in memory and is never dispatched.
    const setItem = store.setItem.bind(store);
    store.setItem = () => {
      throw new Error("quota");
    };
    await expect(useAppStore.getState().setActive("p1")).rejects.toMatchObject({
      name: "ReportedError",
    });
    expect(bridge.mutate).not.toHaveBeenCalled();

    // Webview B persists a different durable id P for the same edit.
    store.setItem = setItem;
    store.setItem(
      STORAGE_KEY,
      JSON.stringify({ edits: { [key]: "durable-p" }, clones: {}, routes: {} }),
    );

    // A retry must reuse P, not overwrite it with Q.
    await useAppStore.getState().setActive("p1");
    expect(bridge.mutate).toHaveBeenCalledTimes(1);
    expect(bridge.mutate.mock.calls[0]?.[1]).toBe("durable-p");
    expect(JSON.parse(store.getItem(STORAGE_KEY) ?? "{}").edits?.[key]).toBeUndefined();
  });

  it("does not create a clone with fresh ids while clone records are unreadable", async () => {
    useAppStore.setState({
      profiles: [makeVless({ meta: { id: "p1", remarks: "Node" } })],
      groups: [],
      subscriptions: [],
      settings: DEFAULT_SETTINGS,
      activeId: null,
    });
    bridge.mutate.mockResolvedValue(makeState());
    const getItem = store.getItem.bind(store);
    store.getItem = () => {
      throw new Error("unreadable");
    };
    vi.useFakeTimers();
    try {
      const pending = useAppStore.getState().cloneProfile("p1");
      let err: unknown;
      pending.catch((e: unknown) => {
        err = e;
      });
      for (let i = 0; i < 15; i++) await vi.advanceTimersByTimeAsync(200);
      expect((err as Error)?.name).toBe("ReportedError");
    } finally {
      vi.useRealTimers();
      store.getItem = getItem;
    }
    expect(bridge.mutate).not.toHaveBeenCalled();
  });

  it("does not report no-restart when route assignments were stale at capture time", async () => {
    const routeA = newRoute("route-a", "A");
    const routeB = { ...newRoute("route-b", "B"), enabled: true };
    useAppStore.setState({
      ...makeState(),
      profiles: [makeVless({ meta: { id: "p1" } })],
      routes: [routeA, routeB],
      activeId: "p1",
      service: runningStatus("p1"),
      routeAssignments: { p1: { routeId: "route-a", reason: "default" } },
      toasts: [],
    });
    await new Promise((r) => setTimeout(r, 0));

    let resolveStale:
      | ((v: Record<string, { routeId: string; reason: "default" }>) => void)
      | undefined;
    bridge.resolveRoutes.mockImplementationOnce(
      () =>
        new Promise((r) => {
          resolveStale = r;
        }),
    );
    useAppStore.setState({ routes: [...useAppStore.getState().routes] });
    await new Promise((r) => setTimeout(r, 0));

    bridge.resolveRoutes.mockImplementation(async () => ({
      p1: { routeId: "route-a", reason: "default" as const },
    }));
    bridge.mutate.mockResolvedValueOnce({
      ...makeState(),
      profiles: [makeVless({ meta: { id: "p1" } })],
      routes: [routeA, { ...routeB, enabled: false }],
      activeId: "p1",
    });

    const pending = useAppStore.getState().saveRoute({ ...routeB, enabled: false });
    await new Promise((r) => setTimeout(r, 0));
    resolveStale?.({ p1: { routeId: "route-a", reason: "default" } });
    await pending;
    await new Promise((r) => setTimeout(r, 50));

    const msgs = useAppStore.getState().toasts.map((t) => t.msg);
    expect(
      msgs.some(
        (m) => m.toLowerCase().includes("no restart needed") || m.includes("routingEditNoRestart"),
      ),
    ).toBe(false);
  });
});

/** A `Storage` in memory, so a test can play the part the webview provides. */
class MapStorage implements Storage {
  private readonly items = new Map<string, string>();
  get length() {
    return this.items.size;
  }
  clear() {
    this.items.clear();
  }
  getItem(key: string) {
    return this.items.get(key) ?? null;
  }
  key(index: number) {
    return [...this.items.keys()][index] ?? null;
  }
  removeItem(key: string) {
    this.items.delete(key);
  }
  setItem(key: string, value: string) {
    this.items.set(key, value);
  }
}
