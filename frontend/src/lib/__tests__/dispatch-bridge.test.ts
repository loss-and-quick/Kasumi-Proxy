import { describe, expect, it, vi } from "vitest";
import type { Profile, ResolvedIdentity, Response_Serialize } from "../../generated/bindings";
import { DEFAULT_ADVANCED_SETTINGS } from "../../generated/defaults";
import type { AppState } from "../bridge";
import { parseServiceStatus } from "../bridge";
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

  it("pingAll reads fresh state so a stale cache can't drop the requested ids", async () => {
    let readStateCalls = 0;
    const pinged: string[] = [];
    const dispatch: Dispatch = vi.fn(async (cmd) => {
      if (cmd.cmd === "readState") {
        readStateCalls++;
        return {
          kind: "state",
          value: stateWith([endpointProfile("a"), endpointProfile("b")]),
        } as Response_Serialize;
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
      { id: "a", remarks: "", enabled: true, target: { kind: "direct" as const }, domain: ["x"] },
      {
        id: "b",
        remarks: "",
        enabled: true,
        target: { kind: "direct" as const },
        network: "tcp,udp" as const,
      },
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
    core: "Xray 1.0",
    ...extra,
  });

  it("carries pendingRestart from pushes into composed status() replies", async () => {
    let pushStatus: ((raw: unknown) => void) | undefined;
    const push: PushStreams = {
      subscribeStatus: (cb) => {
        pushStatus = cb;
        return () => {};
      },
      subscribeSubApplied: () => () => {},
      subscribeAssetsUpdated: () => () => {},
    };
    // The status command replies with the bare ServiceState — no pendingRestart —
    // so status() must fill it from the last push.
    const dispatch: Dispatch = vi.fn(async (cmd) => {
      if (cmd.cmd === "status") {
        return {
          kind: "status",
          value: {
            state: "connected",
            uploadBytes: 0,
            downloadBytes: 0,
            uptimeSec: 1,
            engine: "xray",
          },
        } as Response_Serialize;
      }
      throw new Error(`unexpected command ${cmd.cmd}`);
    });
    const bridge = createBridge(dispatch, push);

    const seen: boolean[] = [];
    bridge.onStatus((s) => seen.push(s.pendingRestart));

    pushStatus?.(statusFrame({ pendingRestart: true }));
    expect(seen).toEqual([true]);
    expect((await bridge.status()).pendingRestart).toBe(true);

    // A frame without the field (an older sender) parses as not pending.
    pushStatus?.(statusFrame({}));
    expect(seen).toEqual([true, false]);
    expect((await bridge.status()).pendingRestart).toBe(false);
  });

  it("reads the tethering offload flag from status replies and pushes", async () => {
    let pushStatus: ((raw: unknown) => void) | undefined;
    const push: PushStreams = {
      subscribeStatus: (cb) => {
        pushStatus = cb;
        return () => {};
      },
      subscribeSubApplied: () => () => {},
      subscribeAssetsUpdated: () => () => {},
    };
    // Unlike pendingRestart, the flag is part of the platform's ServiceState, so
    // the bare status reply carries it.
    const dispatch: Dispatch = vi.fn(async () => ({
      kind: "status",
      value: {
        state: "connected",
        uploadBytes: 0,
        downloadBytes: 0,
        uptimeSec: 1,
        engine: "sing-box",
        tetherOffloadBypass: true,
      },
    })) as Dispatch;
    const bridge = createBridge(dispatch, push);
    expect((await bridge.status()).tetherOffloadBypass).toBe(true);

    const seen: boolean[] = [];
    bridge.onStatus((s) => seen.push(s.tetherOffloadBypass));
    pushStatus?.(statusFrame({ tetherOffloadBypass: true }));
    // An older sender omits it: no warning.
    pushStatus?.(statusFrame({}));
    expect(seen).toEqual([true, false]);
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

describe("dispatch-bridge route resolution and sharing", () => {
  it("returns the backend route for an active target", async () => {
    const dispatch: Dispatch = vi.fn(
      async () => ({ kind: "text", value: "work" }) as Response_Serialize,
    );
    const bridge = createBridge(dispatch, noPush);
    const target = { kind: "profile" as const, id: "p1" };
    expect(await bridge.resolvedRoute(target)).toBe("work");
    expect(dispatch).toHaveBeenCalledWith({ cmd: "resolvedRoute", target });
  });

  it("returns an empty route id when the backend finds no route", async () => {
    const dispatch: Dispatch = vi.fn(
      async () => ({ kind: "text", value: "" }) as Response_Serialize,
    );
    expect(
      await createBridge(dispatch, noPush).resolvedRoute({ kind: "proxyGroup", id: "pg" }),
    ).toBe("");
  });

  it("consumes backend route engines and proxy group limits", async () => {
    const dispatch: Dispatch = vi.fn(async (cmd) => {
      if (cmd.cmd === "routeRootEngines")
        return { kind: "routeRootEngines", value: ["xray"] } as Response_Serialize;
      return {
        kind: "proxyGroupLimits",
        value: { maxGroups: 64, maxNameLen: 128 },
      } as Response_Serialize;
    });
    const bridge = createBridge(dispatch, noPush);
    expect(await bridge.routeRootEngines(["work"])).toEqual(["xray"]);
    expect(dispatch).toHaveBeenCalledWith({ cmd: "routeRootEngines", routeIds: ["work"] });
    expect(await bridge.routeRootEngines()).toEqual(["xray"]);
    expect(dispatch).toHaveBeenCalledWith({ cmd: "routeRootEngines", routeIds: null });
    expect(await bridge.proxyGroupLimits()).toEqual({ maxGroups: 64, maxNameLen: 128 });
    expect(dispatch).toHaveBeenCalledWith({ cmd: "proxyGroupLimits" });
  });

  it("dispatches buildRouteShare and returns route share payload", async () => {
    const payload = {
      exportJson: '{"kasumiRoute": 1}',
      flatJson: "[]",
      namesProfiles: false,
      namesGroups: true,
    };
    const dispatch: Dispatch = vi.fn(
      async () => ({ kind: "routeShare", value: payload }) as Response_Serialize,
    );
    const bridge = createBridge(dispatch, noPush);
    const route = { id: "r1", name: "Default" } as Parameters<typeof bridge.buildRouteShare>[0];
    expect(await bridge.buildRouteShare(route, [])).toEqual(payload);
    expect(dispatch).toHaveBeenCalledWith({ cmd: "buildRouteShare", route, blocks: [] });
  });

  it("dispatches parseRoutePackage and returns parsed package or null", async () => {
    const pkg = {
      name: "Default",
      finalTarget: { kind: "active" as const },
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
    const rules = [{ id: "r1", remarks: "", enabled: true, target: { kind: "direct" as const } }];
    const dispatch: Dispatch = vi.fn(
      async () => ({ kind: "routingRules", value: rules }) as Response_Serialize,
    );
    const bridge = createBridge(dispatch, noPush);
    expect(await bridge.parseRoutingRules('[{"target":{"kind":"direct"}}]')).toEqual(rules);
    expect(dispatch).toHaveBeenCalledWith({
      cmd: "parseRoutingRules",
      text: '[{"target":{"kind":"direct"}}]',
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
    expect(dispatch).toHaveBeenCalledWith({
      cmd: "checkReadiness",
      profileId: "p1",
      target: { kind: "profile", id: "p1" },
    });

    await bridge.checkReadiness();
    expect(dispatch).toHaveBeenLastCalledWith({
      cmd: "checkReadiness",
      profileId: null,
      target: null,
    });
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

describe("dispatch-bridge proxy groups and targets", () => {
  it("fetchSubscription unwraps fetchResult with profiles and groups", async () => {
    const fetchResult = {
      profiles: [{ protocol: "vless", meta: { id: "p1" } }] as Profile[],
      groups: [
        {
          sourceTag: "auto",
          name: "Auto Group",
          mode: "autoLatency" as const,
          members: [{ sourceTag: "m1", status: "available" as const }],
        },
      ],
    };
    const dispatch: Dispatch = vi.fn(
      async () => ({ kind: "fetchResult", value: fetchResult }) as Response_Serialize,
    );
    const bridge = createBridge(dispatch, noPush);
    const result = await bridge.fetchSubscription("https://sub.example/link");
    expect(result).toEqual(fetchResult);
    expect(dispatch).toHaveBeenCalledWith({
      cmd: "fetchSubscription",
      url: "https://sub.example/link",
      mode: "auto",
      userAgent: null,
      allowInsecure: false,
    });
  });

  it("selectGroupMember dispatches selectProxyGroupMember command", async () => {
    const dispatch: Dispatch = vi.fn(async () => ({ kind: "ok" }) as Response_Serialize);
    const bridge = createBridge(dispatch, noPush);
    const result = await bridge.selectGroupMember("pg-1", "member-a");
    expect(result).toEqual({ ok: true });
    expect(dispatch).toHaveBeenCalledWith({
      cmd: "selectProxyGroupMember",
      groupId: "pg-1",
      memberKey: "member-a",
    });
  });

  it("stampImportedGroups dispatches stampImportedGroups command", async () => {
    const groups = [
      {
        id: "pg-sub1-auto",
        name: "Auto",
        engine: "sing-box" as const,
        origin: { kind: "subscription" as const, subId: "sub1", sourceTag: "auto" },
        mode: "autoLatency" as const,
        membership: { kind: "explicit" as const },
        members: [],
        selectedMemberKey: null,
        singboxOptions: null,
      },
    ];
    const dispatch: Dispatch = vi.fn(
      async () => ({ kind: "proxyGroups", value: groups }) as Response_Serialize,
    );
    const bridge = createBridge(dispatch, noPush);
    const result = await bridge.stampImportedGroups([], [], "sub1");
    expect(result).toEqual(groups);
    expect(dispatch).toHaveBeenCalledWith({
      cmd: "stampImportedGroups",
      groups: [],
      profiles: [],
      subId: "sub1",
    });
  });

  it("validateProxyGroupMembers dispatches validateProxyGroupMembers command", async () => {
    const items = [
      {
        profileId: "p1",
        compatible: true,
        reason: null,
      },
      {
        profileId: "p2",
        compatible: false,
        reason: "customMultiOutbound" as const,
      },
    ];
    const dispatch: Dispatch = vi.fn(
      async () => ({ kind: "proxyGroupMemberCompatibility", value: items }) as Response_Serialize,
    );
    const bridge = createBridge(dispatch, noPush);
    const result = await bridge.validateProxyGroupMembers("xray", []);
    expect(result).toEqual(items);
    expect(dispatch).toHaveBeenCalledWith({
      cmd: "validateProxyGroupMembers",
      engine: "xray",
      profiles: [],
    });
  });

  it("dumpConfig dispatches with normalized target", async () => {
    const dispatch: Dispatch = vi.fn(
      async () => ({ kind: "text", value: "{}" }) as Response_Serialize,
    );
    const bridge = createBridge(dispatch, noPush);
    const res = await bridge.dumpConfig({ kind: "proxyGroup", id: "g1" });
    expect(res).toBe("{}");
    expect(dispatch).toHaveBeenCalledWith({
      cmd: "dumpConfig",
      target: { kind: "proxyGroup", id: "g1" },
      profileId: undefined,
    });
  });

  it("parseServiceStatus parses activeTarget and runtime groups", () => {
    const status = parseServiceStatus({
      state: "connected",
      activeId: "p1",
      activeTarget: { kind: "proxyGroup", id: "g1" },
      core: "sing-box 1.10",
      groups: [
        {
          groupId: "g1",
          desiredMemberKey: "m1",
          effectiveMemberKey: "m1",
          members: [{ memberKey: "m1", alive: true, delayMs: 45 }],
          stale: false,
        },
      ],
    });
    expect(status.state).toBe("connected");
    expect(status.activeTarget).toEqual({ kind: "proxyGroup", id: "g1" });
    expect(status.groups).toHaveLength(1);
    expect(status.groups[0].effectiveMemberKey).toBe("m1");
  });
});
