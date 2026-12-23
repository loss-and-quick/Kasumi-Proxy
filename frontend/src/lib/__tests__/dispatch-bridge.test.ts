import { describe, expect, it, vi } from "vitest";
import type {
  AppState_Serialize,
  Profile,
  ResolvedIdentity,
  Response_Serialize,
} from "../../generated/bindings";
import { DEFAULT_ADVANCED_SETTINGS } from "../../generated/defaults";
import { type AppState, parseServiceStatus } from "../bridge";
import { createBridge, type Dispatch, type PushStreams } from "../dispatch-bridge";

const noPush: PushStreams = {
  subscribeStatus: () => () => {},
  subscribeSubApplied: () => () => {},
  subscribeAssetsUpdated: () => () => {},
};

// A bare AppState shell — the bridge only ever reads `.profiles`/`.settings` here.
const stateWith = (profiles: unknown[]): AppState =>
  ({ profiles, settings: {} }) as unknown as AppState;

const endpointProfile = (id: string) => ({
  meta: { id },
  endpoint: { address: `${id}.example`, port: 443 },
});

describe("dispatch-bridge batch diagnostics", () => {
  // Regression: batch ops used to filter the requested ids against the bridge's
  // cached `lastState`. A stale/empty cache collapsed the list to nothing, so the
  // batch resolved instantly without probing anything or surfacing an error — while
  // single-profile probes (which dispatch by id) kept working. These guard that the
  // batch fans out by id and never silently no-ops.

  it("realPingAll probes every requested id even with an empty state cache", async () => {
    const seen: string[] = [];
    const dispatch: Dispatch = vi.fn(async (cmd) => {
      if (cmd.cmd === "realPing") {
        seen.push(cmd.profileId);
        return { kind: "ping", value: 42 } as Response_Serialize;
      }
      throw new Error(`unexpected command ${cmd.cmd}`);
    });
    const bridge = createBridge(dispatch, noPush);

    const results: Record<string, number> = {};
    const out = await bridge.realPingAll(["a", "b", "c"], (id, ms) => {
      results[id] = ms;
    });

    expect(seen.sort()).toEqual(["a", "b", "c"]);
    expect(out).toEqual({ a: 42, b: 42, c: 42 });
    expect(results).toEqual({ a: 42, b: 42, c: 42 });
  });

  it("speedTestAll probes every requested id even with an empty state cache", async () => {
    const seen: string[] = [];
    const dispatch: Dispatch = vi.fn(async (cmd) => {
      if (cmd.cmd === "speedTest") {
        seen.push(cmd.profileId);
        return { kind: "speed", value: 1000 } as Response_Serialize;
      }
      throw new Error(`unexpected command ${cmd.cmd}`);
    });
    const bridge = createBridge(dispatch, noPush);

    const results: Record<string, number> = {};
    await bridge.speedTestAll(["a", "b"], (id, bps) => {
      results[id] = bps;
    });

    expect(seen.sort()).toEqual(["a", "b"]);
    expect(results).toEqual({ a: 1000, b: 1000 });
  });

  it("state replies carry the committed revision on every state path", async () => {
    // Both transports (Tauri IPC and the daemon WebSocket) build their Bridge
    // through createBridge, so the revision projection lives in this one
    // unwrapping: readState, mutate and applySubscription all surface it.
    const dispatch: Dispatch = vi.fn(async (cmd) => {
      if (cmd.cmd === "readState" || cmd.cmd === "mutate" || cmd.cmd === "applySubscription") {
        return {
          kind: "state",
          value: { revision: 5, state: stateWith([]) },
        } as unknown as Response_Serialize;
      }
      throw new Error(`unexpected command ${cmd.cmd}`);
    });
    const bridge = createBridge(dispatch, noPush);

    expect((await bridge.readState()).revision).toBe(5);
    expect(
      (await bridge.mutate({ kind: "renameGroup", id: "a", name: "A" } as never)).revision,
    ).toBe(5);
    expect((await bridge.applySubscription("s1")).revision).toBe(5);
  });

  it("mutateAtRevision sends the required revision and never falls back to mutate", async () => {
    const dispatch: Dispatch = vi.fn(async (cmd) => {
      if (cmd.cmd === "mutateAtRevision") {
        return {
          kind: "state",
          value: { revision: 8, state: stateWith([]) },
        } as unknown as Response_Serialize;
      }
      throw new Error(`unexpected command ${cmd.cmd}`);
    });
    const bridge = createBridge(dispatch, noPush);
    const intent = { kind: "renameGroup" as const, id: "a", name: "A" };

    const reply = await bridge.mutateAtRevision(7, intent);

    expect(reply.revision).toBe(8);
    // One command, with the revision as a required field; no legacy fallback.
    expect(dispatch).toHaveBeenCalledTimes(1);
    expect(dispatch).toHaveBeenCalledWith({
      cmd: "mutateAtRevision",
      expectedRevision: 7,
      intent,
    });
  });

  it("importBackupAtRevision sends the required revision and never falls back", async () => {
    const dispatch: Dispatch = vi.fn(async (cmd) => {
      if (cmd.cmd === "importBackupAtRevision") {
        return {
          kind: "backupRestored",
          value: { revision: 8, state: stateWith([]), skippedProfiles: 0 },
        } as unknown as Response_Serialize;
      }
      throw new Error(`unexpected command ${cmd.cmd}`);
    });
    const bridge = createBridge(dispatch, noPush);
    const backup = stateWith([]) as unknown as AppState_Serialize;

    const reply = await bridge.importBackupAtRevision(7, backup, "replace");

    expect(reply.revision).toBe(8);
    expect(dispatch).toHaveBeenCalledTimes(1);
    expect(dispatch).toHaveBeenCalledWith({
      cmd: "importBackupAtRevision",
      expectedRevision: 7,
      backup,
      mode: "replace",
    });
  });

  it("pingAll reads fresh state so a stale cache can't drop the requested ids", async () => {
    let readStateCalls = 0;
    const pinged: string[] = [];
    const dispatch: Dispatch = vi.fn(async (cmd) => {
      if (cmd.cmd === "readState") {
        readStateCalls++;
        return {
          kind: "state",
          value: { revision: 7, state: stateWith([endpointProfile("a"), endpointProfile("b")]) },
        } as unknown as Response_Serialize;
      }
      if (cmd.cmd === "ping") {
        pinged.push(cmd.profileId);
        return { kind: "ping", value: 7 } as Response_Serialize;
      }
      throw new Error(`unexpected command ${cmd.cmd}`);
    });
    const bridge = createBridge(dispatch, noPush);

    const results: Record<string, number> = {};
    await bridge.pingAll(["a", "b"], (id, ms) => {
      results[id] = ms;
    });

    expect(readStateCalls).toBe(1); // fresh read, once — not re-read per profile
    expect(pinged.sort()).toEqual(["a", "b"]);
    expect(results).toEqual({ a: 7, b: 7 });
  });
});

describe("dispatch-bridge core resolution", () => {
  it("resolveCores ships the profiles and unwraps the typed reply", async () => {
    const profiles = [endpointProfile("a"), endpointProfile("b")];
    const dispatch: Dispatch = vi.fn(async (cmd) => {
      if (cmd.cmd === "resolveCores") {
        expect(cmd.profiles).toHaveLength(2);
        return {
          kind: "coreResolutions",
          value: [
            { resolved: "xray", forced: null },
            { resolved: "sing-box", forced: "sing-box" },
          ],
        } as Response_Serialize;
      }
      throw new Error(`unexpected command ${cmd.cmd}`);
    });
    const bridge = createBridge(dispatch, noPush);

    const out = await bridge.resolveCores(profiles as unknown as Profile[]);
    expect(out).toEqual([
      { resolved: "xray", forced: null },
      { resolved: "sing-box", forced: "sing-box" },
    ]);
  });
});

describe("dispatch-bridge chain candidates", () => {
  it("chainCandidates ships the draft and unwraps the id list", async () => {
    const draft = endpointProfile("draft");
    const dispatch: Dispatch = vi.fn(async (cmd) => {
      if (cmd.cmd === "chainCandidates") {
        expect(cmd.profile.meta.id).toBe("draft");
        return { kind: "profileIds", value: ["a", "b"] } as Response_Serialize;
      }
      throw new Error(`unexpected command ${cmd.cmd}`);
    });
    const bridge = createBridge(dispatch, noPush);

    expect(await bridge.chainCandidates(draft as unknown as Profile)).toEqual(["a", "b"]);
  });

  it("chainConflicts ships the draft and unwraps the conflicting hops", async () => {
    const draft = endpointProfile("draft");
    const conflict = { kind: "chainCoreConflict", xray: "x", singBox: "s" } as const;
    const dispatch: Dispatch = vi.fn(async (cmd) => {
      if (cmd.cmd === "chainConflicts") {
        expect(cmd.profile.meta.id).toBe("draft");
        return { kind: "hopConflicts", value: [{ id: "a", conflict }] } as Response_Serialize;
      }
      throw new Error(`unexpected command ${cmd.cmd}`);
    });
    const bridge = createBridge(dispatch, noPush);

    expect(await bridge.chainConflicts(draft as unknown as Profile)).toEqual([
      { id: "a", conflict },
    ]);
  });
});

describe("dispatch-bridge local ports", () => {
  it("checkLocalPorts ships the draft settings and unwraps the clash", async () => {
    const clash = { port: 10808, first: "socks", second: "http" } as const;
    const dispatch: Dispatch = vi.fn(async (cmd) => {
      if (cmd.cmd === "checkLocalPorts") {
        expect(cmd.settings.localHttpPort).toBe(10808);
        return { kind: "portCollision", value: clash } as Response_Serialize;
      }
      throw new Error(`unexpected command ${cmd.cmd}`);
    });
    const bridge = createBridge(dispatch, noPush);

    const draft = { ...DEFAULT_ADVANCED_SETTINGS, localHttpPort: 10808 };
    expect(await bridge.checkLocalPorts(draft)).toEqual(clash);
  });
});

describe("dispatch-bridge catch-all rules", () => {
  it("catchAllRules ships the rules and unwraps one flag per rule", async () => {
    const rules = [
      { id: "a", remarks: "", enabled: true, outboundTag: "direct", domain: ["x"] },
      { id: "b", remarks: "", enabled: true, outboundTag: "direct", network: "tcp,udp" as const },
    ];
    const dispatch: Dispatch = vi.fn(async (cmd) => {
      if (cmd.cmd === "catchAllRules") {
        expect(cmd.rules).toEqual(rules);
        return { kind: "flags", value: [false, true] } as Response_Serialize;
      }
      throw new Error(`unexpected command ${cmd.cmd}`);
    });
    const bridge = createBridge(dispatch, noPush);

    expect(await bridge.catchAllRules(rules)).toEqual([false, true]);
  });
});

describe("dispatch-bridge status stream", () => {
  const statusFrame = (extra: Record<string, unknown>) => ({
    state: "connected",
    uploadBytes: 0,
    downloadBytes: 0,
    uptimeSec: 1,
    engine: "xray",
    activeId: "p1",
    runningId: "p1",
    core: "Xray 1.0",
    pendingRestart: false,
    ...extra,
  });

  const statusReply = (extra: Record<string, unknown>) =>
    ({ kind: "status", value: statusFrame(extra) }) as Response_Serialize;

  const pushStreams = () => {
    let pushStatus: ((raw: unknown) => void) | undefined;
    const push: PushStreams = {
      subscribeStatus: (cb) => {
        pushStatus = cb;
        return () => {};
      },
      subscribeSubApplied: () => () => {},
      subscribeAssetsUpdated: () => () => {},
    };
    return { push, deliver: (raw: unknown) => pushStatus?.(raw) };
  };

  it("reads the running profile from the reply, not from a stale push", async () => {
    // A start finished but its push frame has not arrived: the cache still names the
    // profile that ran before. Acting on it would leave a deleted profile dialing.
    const { push, deliver } = pushStreams();
    deliver(statusFrame({ runningId: "old", activeId: "old" }));
    const dispatch: Dispatch = vi.fn(async () =>
      statusReply({ runningId: "fresh", activeId: "fresh" }),
    ) as unknown as Dispatch;
    const bridge = createBridge(dispatch, push);

    const status = await bridge.status();
    expect(status.runningId).toBe("fresh");
    expect(status.activeId).toBe("fresh");
  });

  it("keeps the saved-state failure beside process truth", () => {
    // The overview banner reads this: dropping it shows an unreadable state as
    // "no profile selected".
    expect(
      parseServiceStatus({
        state: "connected",
        stateError: { code: "schemaTooNew", message: "app-state.json: newer schema" },
      }).stateError,
    ).toEqual({ code: "schemaTooNew", message: "app-state.json: newer schema" });

    // Absent or malformed on a healthy frame: no error, never a throw.
    expect(parseServiceStatus({ state: "connected" }).stateError).toBeNull();
    expect(parseServiceStatus({ state: "connected", stateError: "oops" }).stateError).toBeNull();
  });

  it("carries proxy-group health through the status parser", () => {
    // Generated bridge compatibility: per-member verdicts, the group
    // health error and staleness ride the same frame; malformed member
    // entries drop individually instead of failing the frame.
    const status = parseServiceStatus({
      state: "connected",
      proxyGroups: [
        {
          groupId: "pg1",
          mode: "autoLatency",
          desiredMemberKey: null,
          effectiveMemberKey: "kb",
          effectiveKnown: true,
          error: null,
          healthError: null,
          stale: false,
          members: [
            { memberKey: "ka", alive: false, delayMs: null, lastError: "refused", stale: false },
            { memberKey: "kb", alive: true, delayMs: 87, lastError: null, stale: false },
            { nope: true },
          ],
        },
        { nope: true },
      ],
    });
    expect(status.proxyGroups).toEqual([
      {
        groupId: "pg1",
        mode: "autoLatency",
        desiredMemberKey: null,
        effectiveMemberKey: "kb",
        effectiveKnown: true,
        error: null,
        healthError: null,
        stale: false,
        members: [
          { memberKey: "ka", alive: false, delayMs: null, lastError: "refused", stale: false },
          { memberKey: "kb", alive: true, delayMs: 87, lastError: null, stale: false },
        ],
      },
    ]);
    // A pre-health sender's frame parses with empty member detail.
    const legacy = parseServiceStatus({
      state: "connected",
      proxyGroups: [
        {
          groupId: "pg1",
          mode: "manual",
          desiredMemberKey: "ka",
          effectiveMemberKey: "ka",
          effectiveKnown: true,
          error: null,
        },
      ],
    });
    expect(legacy.proxyGroups?.[0]?.members).toEqual([]);
    expect(legacy.proxyGroups?.[0]?.healthError).toBeNull();
    expect(legacy.proxyGroups?.[0]?.stale).toBe(false);
  });

  it("keeps reading the whole status from the reply when a push agrees", async () => {
    const { push, deliver } = pushStreams();
    deliver(statusFrame({ pendingRestart: true, tetherOffloadBypass: true }));
    const dispatch: Dispatch = vi.fn(async () =>
      statusReply({ pendingRestart: true, tetherOffloadBypass: true }),
    ) as unknown as Dispatch;
    const bridge = createBridge(dispatch, push);

    const status = await bridge.status();
    expect(status).toMatchObject({
      state: "connected",
      activeId: "p1",
      runningId: "p1",
      core: "Xray 1.0",
      pendingRestart: true,
      tetherOffloadBypass: true,
    });

    // A reply from an older sender without the fields parses as not pending.
    const older: Dispatch = vi.fn(async () => ({
      kind: "status",
      value: {
        state: "connected",
        uploadBytes: 0,
        downloadBytes: 0,
        uptimeSec: 1,
        engine: "xray",
        activeId: "p1",
        core: "Xray 1.0",
      },
    })) as unknown as Dispatch;
    const olderBridge = createBridge(older, push);
    expect((await olderBridge.status()).pendingRestart).toBe(false);
    expect((await olderBridge.status()).runningId).toBe(null);
  });

  it("delivers pushed frames as they arrive", () => {
    const { push, deliver } = pushStreams();
    const bridge = createBridge(vi.fn() as unknown as Dispatch, push);
    const seen: (string | null | undefined)[] = [];
    bridge.onStatus((s) => seen.push(s.runningId));
    deliver(statusFrame({ runningId: "p1" }));
    deliver(statusFrame({ runningId: "p2" }));
    expect(seen).toEqual(["p1", "p2"]);
  });
});

describe("dispatch-bridge provider links", () => {
  it("openUrl sends the link to the backend", async () => {
    const dispatch: Dispatch = vi.fn(async () => ({ kind: "ok" }) as Response_Serialize);
    const bridge = createBridge(dispatch, noPush);
    await bridge.openUrl("https://example.org/renew");
    expect(dispatch).toHaveBeenCalledWith({ cmd: "openUrl", url: "https://example.org/renew" });
  });

  it("openUrl rejects when the backend refuses", async () => {
    const dispatch: Dispatch = vi.fn(async () => {
      throw new Error("refusing to open this link");
    });
    const bridge = createBridge(dispatch, noPush);
    await expect(bridge.openUrl("javascript:alert(1)")).rejects.toThrow("refusing");
  });
});

describe("dispatch-bridge request identity", () => {
  const view: ResolvedIdentity = {
    hwid: "0123456789abcdef",
    hwidSource: "happComputed",
    autoHwid: "0123456789abcdef",
    autoHwidSource: "happComputed",
    facts: { os: "Android", osVersion: "16", model: "Pixel 9", locale: "ru-RU" },
    headers: [{ name: "Connection", value: "close" }],
    cookieJar: true,
    locks: { userAgent: false, sendHwid: false, hwidInCookie: false },
    providerHidesDevice: false,
    providerHwidCookie: false,
  };

  it("resolveRequestIdentity sends the sub id and the unsaved input", async () => {
    const dispatch: Dispatch = vi.fn(
      async () => ({ kind: "requestIdentity", value: view }) as Response_Serialize,
    );
    const bridge = createBridge(dispatch, noPush);
    const input = {
      defaults: DEFAULT_ADVANCED_SETTINGS.requestIdentity,
      request: { sendHwid: false },
      userAgent: "",
      client: "happ" as const,
    };
    expect(await bridge.resolveRequestIdentity({ subId: "s1", input })).toEqual(view);
    expect(dispatch).toHaveBeenCalledWith({ cmd: "resolveRequestIdentity", subId: "s1", input });
    await bridge.resolveRequestIdentity({});
    expect(dispatch).toHaveBeenLastCalledWith({
      cmd: "resolveRequestIdentity",
      subId: null,
      input: null,
    });
  });
});

describe("dispatch-bridge import input", () => {
  it("resolveImportInput returns the backend's sorting", async () => {
    const value = {
      subscriptions: [{ url: "happ://crypt5/abc", encrypted: true, name: null, client: "happ" }],
      routing: [],
      unsupported: [{ text: "happ://toggle", kind: "control" as const }],
      shareText: "vless://x",
    };
    const dispatch: Dispatch = vi.fn(
      async () => ({ kind: "importInput", value }) as Response_Serialize,
    );
    const bridge = createBridge(dispatch, noPush);
    expect(await bridge.resolveImportInput("text")).toEqual(value);
    expect(dispatch).toHaveBeenCalledWith({ cmd: "resolveImportInput", text: "text" });
  });

  it("revealSubscriptionUrl asks for the link it was given", async () => {
    const dispatch: Dispatch = vi.fn(
      async () => ({ kind: "text", value: "https://sub.example/s" }) as Response_Serialize,
    );
    const bridge = createBridge(dispatch, noPush);
    expect(await bridge.revealSubscriptionUrl("happ://crypt5/abc")).toBe("https://sub.example/s");
    expect(dispatch).toHaveBeenCalledWith({
      cmd: "revealSubscriptionUrl",
      url: "happ://crypt5/abc",
    });
  });
});

describe("dispatch-bridge route sharing and parsing", () => {
  it("dispatches buildRouteShare and returns route share payload", async () => {
    const payload = {
      exportJson: '{"kasumiRoute": 1}',
      flatJson: "[]",
      namesProfiles: false,
    };
    const dispatch: Dispatch = vi.fn(
      async () => ({ kind: "routeShare", value: payload }) as Response_Serialize,
    );
    const bridge = createBridge(dispatch, noPush);
    const route = { id: "r1", name: "Default" } as Parameters<typeof bridge.buildRouteShare>[0];
    expect(await bridge.buildRouteShare(route, [], ["active"])).toEqual(payload);
    expect(dispatch).toHaveBeenCalledWith({
      cmd: "buildRouteShare",
      route,
      blocks: [],
      profileIds: ["active"],
    });
  });

  it("dispatches parseRoutePackage and returns parsed package or null", async () => {
    const pkg = {
      name: "Default",
      finalOutbound: "proxy",
      blocks: [],
    };
    const dispatch: Dispatch = vi.fn(
      async () => ({ kind: "routePackage", value: pkg }) as Response_Serialize,
    );
    const bridge = createBridge(dispatch, noPush);
    expect(await bridge.parseRoutePackage('{"kasumiRoute": 1}')).toEqual(pkg);
    expect(dispatch).toHaveBeenCalledWith({
      cmd: "parseRoutePackage",
      text: '{"kasumiRoute": 1}',
    });
  });

  it("dispatches validateAssetDraft and returns issues", async () => {
    const issues = [{ field: "remarks", issue: "filenameEmpty" as const }];
    const dispatch: Dispatch = vi.fn(
      async () => ({ kind: "assetDraftIssues", value: issues }) as Response_Serialize,
    );
    const bridge = createBridge(dispatch, noPush);
    const draft = { remarks: "", url: "https://example.com" };
    expect(await bridge.validateAssetDraft(draft, ["taken.dat"])).toEqual(issues);
    expect(dispatch).toHaveBeenCalledWith({
      cmd: "validateAssetDraft",
      draft,
      takenNames: ["taken.dat"],
    });
  });

  it("dispatches analyzeRuleBlocks and returns reports", async () => {
    const reports = [{ blockId: "b1", catchAllRuleIds: ["r1"], redundant: true }];
    const dispatch: Dispatch = vi.fn(
      async () => ({ kind: "blockCatchAllReports", value: reports }) as Response_Serialize,
    );
    const bridge = createBridge(dispatch, noPush);
    const blocks = [{ id: "b1", name: "B1", rules: [] }];
    expect(await bridge.analyzeRuleBlocks(blocks)).toEqual(reports);
    expect(dispatch).toHaveBeenCalledWith({
      cmd: "analyzeRuleBlocks",
      blocks,
    });
  });

  it("dispatches parseRoutingRules and returns parsed rules", async () => {
    const rules = [{ id: "r1", remarks: "", enabled: true, outboundTag: "direct" }];
    const dispatch: Dispatch = vi.fn(
      async () => ({ kind: "routingRules", value: rules }) as Response_Serialize,
    );
    const bridge = createBridge(dispatch, noPush);
    expect(await bridge.parseRoutingRules('[{"outboundTag":"direct"}]')).toEqual(rules);
    expect(dispatch).toHaveBeenCalledWith({
      cmd: "parseRoutingRules",
      text: '[{"outboundTag":"direct"}]',
    });
  });
});

describe("dispatch-bridge backup restore", () => {
  it("sends the backup as one command and returns what the backend left out", async () => {
    const restored = { state: { schemaVersion: 4 }, skippedProfiles: 1 };
    const dispatch: Dispatch = vi.fn(async (cmd) => {
      if (cmd.cmd === "importBackup" && cmd.mode === "merge")
        return { kind: "backupRestored", value: restored } as unknown as Response_Serialize;
      throw new Error(`unexpected command ${cmd.cmd}`);
    });
    const bridge = createBridge(dispatch, noPush);
    const backup = { profiles: [] } as unknown as Parameters<typeof bridge.importBackup>[0];
    await expect(bridge.importBackup(backup, "merge")).resolves.toEqual(restored);
  });
});

describe("dispatch-bridge check readiness", () => {
  it("dispatches checkReadiness with profileId and returns report", async () => {
    const report = {
      profileId: "p1",
      engine: "sing-box" as const,
      ok: true,
      issues: [],
    };
    const dispatch: Dispatch = vi.fn(
      async () => ({ kind: "readiness", value: report }) as Response_Serialize,
    );
    const bridge = createBridge(dispatch, noPush);
    expect(await bridge.checkReadiness("p1")).toEqual(report);
    expect(dispatch).toHaveBeenCalledWith({ cmd: "checkReadiness", profileId: "p1" });

    await bridge.checkReadiness();
    expect(dispatch).toHaveBeenLastCalledWith({ cmd: "checkReadiness", profileId: null });
  });
});

describe("dispatch-bridge subscription filter and security", () => {
  it("validateFilterRegex dispatches command and returns boolean", async () => {
    const dispatch: Dispatch = vi.fn(
      async () => ({ kind: "filterRegexValid", value: true }) as Response_Serialize,
    );
    const bridge = createBridge(dispatch, noPush);
    expect(await bridge.validateFilterRegex("(?i)germany")).toBe(true);
    expect(dispatch).toHaveBeenCalledWith({ cmd: "validateFilterRegex", pattern: "(?i)germany" });
  });

  it("checkSubscriptionUrlSecurity dispatches command and returns report", async () => {
    const sec = {
      isInsecureHttp: true,
      isLocalOrPrivate: true,
      suggestAllowInsecure: true,
    };
    const dispatch: Dispatch = vi.fn(
      async () => ({ kind: "subscriptionUrlSecurity", value: sec }) as Response_Serialize,
    );
    const bridge = createBridge(dispatch, noPush);
    expect(await bridge.checkSubscriptionUrlSecurity("http://192.168.1.1/sub")).toEqual(sec);
    expect(dispatch).toHaveBeenCalledWith({
      cmd: "checkSubscriptionUrlSecurity",
      url: "http://192.168.1.1/sub",
    });
  });

  it("probeTlsCert dispatches command and returns cert info", async () => {
    const certInfo = {
      sha256Hex: "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
      sha256Base64: "q83vASNFZ4mr3vASNFZ4mr3vASNFZ4mr3vASNFZ4mr4=",
      subject: "CN=example.com",
      issuer: "CN=example.com",
      validUntil: "2030-01-01T00:00:00Z",
    };
    const dispatch: Dispatch = vi.fn(
      async () => ({ kind: "tlsCert", value: certInfo }) as Response_Serialize,
    );
    const bridge = createBridge(dispatch, noPush);
    const res = await bridge.probeTlsCert({
      host: "example.com",
      port: 443,
      sni: "example.com",
      insecure: true,
      disableSni: false,
    });
    expect(res).toEqual(certInfo);
    expect(dispatch).toHaveBeenCalledWith({
      cmd: "probeTlsCert",
      host: "example.com",
      port: 443,
      sni: "example.com",
      alpn: [],
      insecure: true,
      disableSni: false,
    });
  });

  it("probeTlsCert dispatches command with alpn", async () => {
    const certInfo = {
      sha256Hex: "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
      sha256Base64: "q83vASNFZ4mr3vASNFZ4mr3vASNFZ4mr3vASNFZ4mr4=",
      subject: "CN=example.com",
      issuer: "CN=example.com",
      validUntil: "2030-01-01T00:00:00Z",
    };
    const dispatch: Dispatch = vi.fn(
      async () => ({ kind: "tlsCert", value: certInfo }) as Response_Serialize,
    );
    const bridge = createBridge(dispatch, noPush);
    const res = await bridge.probeTlsCert({
      host: "example.com",
      port: 443,
      sni: "example.com",
      alpn: ["h2", "http/1.1"],
      insecure: true,
      disableSni: false,
    });
    expect(res).toEqual(certInfo);
    expect(dispatch).toHaveBeenCalledWith({
      cmd: "probeTlsCert",
      host: "example.com",
      port: 443,
      sni: "example.com",
      alpn: ["h2", "http/1.1"],
      insecure: true,
      disableSni: false,
    });
  });
});

describe("dispatch-bridge share link building", () => {
  it("buildShareLink dispatches buildShareLink and returns text", async () => {
    const dispatch: Dispatch = vi.fn(
      async () => ({ kind: "text", value: "vless://example" }) as Response_Serialize,
    );
    const bridge = createBridge(dispatch, noPush);
    const profile = { protocol: "vless" } as Profile;
    expect(await bridge.buildShareLink(profile)).toBe("vless://example");
    expect(dispatch).toHaveBeenCalledWith({ cmd: "buildShareLink", profile });
  });

  it("buildShareLink propagates backend error on refusal", async () => {
    const dispatch: Dispatch = vi.fn(async () => {
      throw new Error("tuic share links do not support TLS pinning");
    });
    const bridge = createBridge(dispatch, noPush);
    const profile = { protocol: "tuic" } as Profile;
    await expect(bridge.buildShareLink(profile)).rejects.toThrow(
      "tuic share links do not support TLS pinning",
    );
  });
});

describe("dispatch-bridge route assignments and subscription ownership", () => {
  it("dispatches resolveRoutes and returns route assignments", async () => {
    const assignments = {
      p1: { routeId: "route-default", reason: "default" as const },
      p2: { routeId: "r-work", reason: "profile" as const },
    };
    const dispatch: Dispatch = vi.fn(
      async () => ({ kind: "routeAssignments", value: assignments }) as Response_Serialize,
    );
    const bridge = createBridge(dispatch, noPush);
    expect(await bridge.resolveRoutes()).toEqual(assignments);
    expect(dispatch).toHaveBeenCalledWith({ cmd: "resolveRoutes" });
  });

  it("dispatches subOwnership and returns ownership info", async () => {
    const info = {
      emptyOwnedGroup: { id: "gs", name: "Sub", subId: "s1" },
      providerConfigCount: 2,
    };
    const dispatch: Dispatch = vi.fn(
      async () => ({ kind: "subOwnership", value: info }) as Response_Serialize,
    );
    const bridge = createBridge(dispatch, noPush);
    expect(await bridge.subOwnership("s1")).toEqual(info);
    expect(dispatch).toHaveBeenCalledWith({ cmd: "subOwnership", subId: "s1" });
  });
});

describe("dispatch-bridge diagnostic scope", () => {
  it("names the group and the revision it resolved members at", async () => {
    const reply = {
      groupId: "pg1",
      revision: 7,
      memberProfileIds: ["p1", "p2"],
      unavailableMembers: 1,
    };
    const dispatch: Dispatch = vi.fn(
      async () => ({ kind: "diagnosticScope", value: reply }) as Response_Serialize,
    );
    const bridge = createBridge(dispatch, noPush);

    expect(await bridge.diagnosticScope("pg1", 7)).toEqual(reply);
    expect(dispatch).toHaveBeenCalledWith({
      cmd: "diagnosticScope",
      groupId: "pg1",
      expectedRevision: 7,
    });
  });

  it("propagates a revision conflict instead of returning targets", async () => {
    const conflict = new Error("state changed concurrently (expected revision 7, found 8)");
    const dispatch: Dispatch = vi.fn(async () => {
      throw conflict;
    });
    const bridge = createBridge(dispatch, noPush);

    await expect(bridge.diagnosticScope("pg1", 7)).rejects.toBe(conflict);
  });
});

describe("dispatch-bridge scoped probes", () => {
  const readState = (): Response_Serialize =>
    ({
      kind: "state",
      value: { revision: 3, state: stateWith([endpointProfile("a")]) },
    }) as unknown as Response_Serialize;

  it("carries the named scope into every probe of the batch", async () => {
    const scopes: unknown[] = [];
    const dispatch: Dispatch = vi.fn(async (cmd) => {
      if (cmd.cmd === "diagnosticScope")
        return {
          kind: "diagnosticScope",
          value: { groupId: "pg1", revision: 3, memberProfileIds: ["a"], unavailableMembers: 0 },
        } as Response_Serialize;
      if (cmd.cmd === "readState") return readState();
      if (cmd.cmd === "ping") {
        scopes.push(cmd.scope);
        return { kind: "ping", value: 10 } as Response_Serialize;
      }
      throw new Error(`unexpected command ${cmd.cmd}`);
    });
    const bridge = createBridge(dispatch, noPush);

    await bridge.pingAll(["a"], undefined, { groupId: "pg1", expectedRevision: 3 });

    expect(scopes).toEqual([{ groupId: "pg1", expectedRevision: 3 }]);
  });

  it("classifies a transport error as failed, not as a 0 ms result", async () => {
    const dispatch: Dispatch = vi.fn(async (cmd) => {
      if (cmd.cmd === "readState") return readState();
      if (cmd.cmd === "ping") throw new Error("socket closed");
      throw new Error(`unexpected command ${cmd.cmd}`);
    });
    const bridge = createBridge(dispatch, noPush);
    const streamed: Record<string, number> = {};

    const out = await bridge.pingAll(["a"], (id, value) => {
      streamed[id] = value;
    });

    expect(out.a).toBe(-2);
    expect(streamed.a).toBe(-2);
  });
});

describe("dispatch-bridge scope conflicts", () => {
  it("propagates a revision conflict from a probe instead of recording -2", async () => {
    const { CommandFailure } = await import("../../store/errors");
    const dispatch: Dispatch = vi.fn(async () => {
      throw new CommandFailure("revisionConflict", "state changed concurrently");
    });
    const bridge = createBridge(dispatch, noPush);

    await expect(bridge.realPingAll(["a"])).rejects.toMatchObject({
      code: "revisionConflict",
    });
  });
});

describe("dispatch-bridge scope entry and settling", () => {
  const scope = { groupId: "pg1", expectedRevision: 3 };
  const scopeReply = {
    kind: "diagnosticScope",
    value: { groupId: "pg1", revision: 3, memberProfileIds: ["a"], unavailableMembers: 0 },
  } as Response_Serialize;

  it("checks the named scope before filtering an empty batch", async () => {
    const dispatch: Dispatch = vi.fn(async () => {
      throw new Error("revisionConflict");
    });
    const bridge = createBridge(dispatch, noPush);

    await expect(bridge.pingAll([], undefined, scope)).rejects.toThrow("revisionConflict");
    expect(dispatch).toHaveBeenCalledWith({
      cmd: "diagnosticScope",
      groupId: "pg1",
      expectedRevision: 3,
    });
  });

  it("waits for deferred workers before rejecting, keeping streamed results", async () => {
    const { CommandFailure } = await import("../../store/errors");
    let releaseB: (() => void) | undefined;
    const dispatch: Dispatch = vi.fn(async (cmd) => {
      if (cmd.cmd === "diagnosticScope") return scopeReply;
      if (cmd.cmd === "realPing") {
        if (cmd.profileId === "a") throw new CommandFailure("revisionConflict", "stale");
        await new Promise<void>((resolve) => {
          releaseB = resolve;
        });
        return { kind: "ping", value: 20 } as Response_Serialize;
      }
      throw new Error(`unexpected command ${cmd.cmd}`);
    });
    const bridge = createBridge(dispatch, noPush);
    const streamed: Record<string, number> = {};
    let rejected = false;

    const run = bridge.realPingAll(
      ["a", "b"],
      (id, value) => {
        streamed[id] = value;
      },
      scope,
    );
    run.catch(() => {
      rejected = true;
    });
    await new Promise((resolve) => setTimeout(resolve, 0));

    expect(releaseB).toBeDefined();
    expect(rejected).toBe(false);
    releaseB?.();
    await expect(run).rejects.toMatchObject({ code: "revisionConflict" });
    expect(streamed.b).toBe(20);
  });
});

describe("dispatch-bridge TCP ping sentinels", () => {
  it("keeps a successful 0 ms ping and uses -1 only for a missing target", async () => {
    const dispatch: Dispatch = vi.fn(async (cmd) => {
      if (cmd.cmd === "readState") {
        return {
          kind: "state",
          value: { revision: 1, state: stateWith([endpointProfile("a")]) },
        } as unknown as Response_Serialize;
      }
      if (cmd.cmd === "ping") return { kind: "ping", value: 0 } as Response_Serialize;
      throw new Error(`unexpected command ${cmd.cmd}`);
    });
    const bridge = createBridge(dispatch, noPush);

    expect(await bridge.ping("a")).toBe(0);
    expect(await bridge.ping("missing")).toBe(-3);
  });
});

describe("dispatch-bridge scope/read consistency", () => {
  it("conflicts when a mutation lands between the scope reply and the batch read", async () => {
    const dispatched: string[] = [];
    const dispatch: Dispatch = vi.fn(async (cmd) => {
      dispatched.push(cmd.cmd);
      if (cmd.cmd === "diagnosticScope") {
        return {
          kind: "diagnosticScope",
          value: { groupId: "pg1", revision: 3, memberProfileIds: ["a"], unavailableMembers: 0 },
        } as Response_Serialize;
      }
      if (cmd.cmd === "readState") {
        // The scope said revision 3; the state moved on before the read.
        return {
          kind: "state",
          value: { revision: 4, state: stateWith([]) },
        } as unknown as Response_Serialize;
      }
      throw new Error(`unexpected command ${cmd.cmd}`);
    });
    const bridge = createBridge(dispatch, noPush);

    await expect(
      bridge.pingAll(["a"], undefined, { groupId: "pg1", expectedRevision: 3 }),
    ).rejects.toMatchObject({ code: "revisionConflict" });
    expect(dispatched).not.toContain("ping");
  });
});

describe("dispatch-bridge admission", () => {
  it("reports admission after the entry checks and before probes", async () => {
    const order: string[] = [];
    const dispatch: Dispatch = vi.fn(async (cmd) => {
      order.push(cmd.cmd);
      if (cmd.cmd === "diagnosticScope") {
        return {
          kind: "diagnosticScope",
          value: { groupId: "pg1", revision: 3, memberProfileIds: ["a"], unavailableMembers: 0 },
        } as Response_Serialize;
      }
      if (cmd.cmd === "readState") {
        return {
          kind: "state",
          value: { revision: 3, state: stateWith([endpointProfile("a")]) },
        } as unknown as Response_Serialize;
      }
      if (cmd.cmd === "ping") return { kind: "ping", value: 10 } as Response_Serialize;
      throw new Error(`unexpected command ${cmd.cmd}`);
    });
    const bridge = createBridge(dispatch, noPush);

    await bridge.pingAll(["a"], undefined, { groupId: "pg1", expectedRevision: 3 }, () => {
      order.push("admitted");
    });

    expect(order).toEqual(["diagnosticScope", "readState", "admitted", "ping"]);
  });
});

describe("dispatch-bridge TCP local skips", () => {
  it("uses -3 for a target without a dialable endpoint", async () => {
    const dispatch: Dispatch = vi.fn(async (cmd) => {
      if (cmd.cmd === "readState") {
        return {
          kind: "state",
          value: {
            revision: 1,
            state: stateWith([{ meta: { id: "custom" }, endpoint: { address: "", port: null } }]),
          },
        } as unknown as Response_Serialize;
      }
      throw new Error(`unexpected command ${cmd.cmd}`);
    });
    const bridge = createBridge(dispatch, noPush);

    expect(await bridge.ping("custom")).toBe(-3);
  });
});
