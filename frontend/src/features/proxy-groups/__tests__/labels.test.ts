import { describe, expect, it } from "vitest";
import type {
  AppState,
  ProxyGroup,
  ProxyGroupRuntimeStatus,
  Route,
  RuleBlock,
} from "../../../lib/bridge";
import { resolutionFingerprint } from "../hooks";
import {
  activeEngine,
  desiredMemberKey,
  groupDraftSaveBlocker,
  groupEngineMismatch,
  memberUnavailableReason,
  proxyGroupIdFromTag,
  proxyGroupReferences,
  runtimeMismatch,
} from "../labels";

const member = (key: string, profileId: string | null, withdrawn = false) => ({
  key,
  profileId,
  identity: { protocol: "trojan" as const, address: "a.example", port: 443, remarks: key },
  sourceTag: null,
  ...(withdrawn ? { withdrawn: true } : {}),
});

const group = (patch: Partial<ProxyGroup> = {}): ProxyGroup =>
  ({
    id: "pg1",
    name: "Group",
    engine: "xray",
    origin: { kind: "user" },
    mode: "manual",
    membership: { kind: "explicit" },
    members: [member("k-a", "p-a"), member("k-b", "p-b")],
    selectedMemberKey: null,
    probeUrl: null,
    probeIntervalSecs: null,
    ...patch,
  }) as ProxyGroup;

describe("proxyGroupReferences", () => {
  const routes = [
    { id: "r1", name: "Default", finalTarget: { kind: "proxyGroup", id: "pg1" } },
    { id: "r2", name: "Work", finalTarget: { kind: "direct" } },
  ] as unknown as Route[];
  const blocks = [
    {
      id: "b1",
      name: "Block",
      sourceSubId: null,
      rules: [
        {
          id: "rule1",
          remarks: "Stream",
          enabled: true,
          outboundTag: "",
          target: { kind: "proxyGroup", id: "pg1" },
        },
        {
          id: "rule2",
          remarks: "Other",
          enabled: true,
          outboundTag: "p-a",
          target: { kind: "profile", id: "p-a" },
        },
      ],
    },
  ] as unknown as RuleBlock[];

  it("names the active target, route finals and rules that point at the group", () => {
    expect(proxyGroupReferences("pg1", { kind: "proxyGroup", id: "pg1" }, routes, blocks)).toEqual({
      isActiveTarget: true,
      routeFinalNames: ["Default"],
      ruleRefs: [{ blockName: "Block", ruleRemarks: "Stream" }],
    });
    expect(
      proxyGroupReferences("pg1", { kind: "profile", id: "p-a" }, routes, blocks).isActiveTarget,
    ).toBe(false);
    expect(
      proxyGroupReferences("pg-other", { kind: "proxyGroup", id: "pg1" }, routes, blocks),
    ).toEqual({
      isActiveTarget: false,
      routeFinalNames: [],
      ruleRefs: [],
    });
  });
});

describe("desiredMemberKey", () => {
  it("is the persisted selection, else the first resolved member", () => {
    const members = group().members;
    expect(desiredMemberKey(group({ selectedMemberKey: "k-b" }), members)).toBe("k-b");
    expect(desiredMemberKey(group(), members)).toBe("k-a");
    expect(desiredMemberKey(group(), [])).toBeNull();
  });

  it("is always null for Auto groups (no persisted desire)", () => {
    expect(desiredMemberKey(group({ mode: "autoLatency" }), group().members)).toBeNull();
  });
});

describe("runtimeMismatch", () => {
  const runtime = (patch: Partial<ProxyGroupRuntimeStatus>): ProxyGroupRuntimeStatus => ({
    groupId: "pg1",
    mode: "manual",
    desiredMemberKey: "k-b",
    effectiveMemberKey: "k-a",
    effectiveKnown: true,
    error: null,
    members: [],
    healthError: null,
    stale: false,
    ...patch,
  });

  it("flags desired != effective and errored switches, never Auto groups", () => {
    expect(runtimeMismatch(runtime({}))).toBe(true);
    expect(runtimeMismatch(runtime({ effectiveMemberKey: "k-b" }))).toBe(false);
    expect(runtimeMismatch(runtime({ effectiveMemberKey: "k-b", error: "boom" }))).toBe(true);
    expect(runtimeMismatch(runtime({ mode: "autoLatency" }))).toBe(false);
  });
});

describe("memberUnavailableReason", () => {
  it("distinguishes withdrawn, unavailable and resolved members", () => {
    expect(memberUnavailableReason(member("k", "p-a", true))).toBe("withdrawn");
    expect(memberUnavailableReason(member("k", null))).toBe("unavailable");
    expect(memberUnavailableReason(member("k", "p-a"))).toBeNull();
  });
});

describe("groupEngineMismatch and tag decoding", () => {
  it("only mismatches against a known engine", () => {
    expect(groupEngineMismatch(group(), "sing-box")).toBe(true);
    expect(groupEngineMismatch(group(), "xray")).toBe(false);
    expect(groupEngineMismatch(group(), null)).toBe(false);
  });

  it("decodes the reserved legacy group tag for display", () => {
    expect(proxyGroupIdFromTag("group:pg1")).toBe("pg1");
    expect(proxyGroupIdFromTag(" group:pg1 ")).toBe("pg1");
    expect(proxyGroupIdFromTag("p-a")).toBeNull();
    expect(proxyGroupIdFromTag("group:")).toBeNull();
    expect(proxyGroupIdFromTag("proxy")).toBeNull();
  });
});

describe("groupDraftSaveBlocker", () => {
  const base = {
    name: "Group",
    filterValid: true,
    dynamic: false,
    resolving: false,
    resolveFailed: false,
    hasCurrentResolution: false,
    selectionStale: false,
  };

  it("blocks dynamic saves until the current resolution lands", () => {
    expect(groupDraftSaveBlocker({ ...base, dynamic: true, resolving: true })).toBe("resolution");
    expect(groupDraftSaveBlocker({ ...base, dynamic: true, resolveFailed: true })).toBe(
      "resolution",
    );
    expect(groupDraftSaveBlocker({ ...base, dynamic: true })).toBe("resolution");
    expect(
      groupDraftSaveBlocker({ ...base, dynamic: true, hasCurrentResolution: true }),
    ).toBeNull();
  });

  it("blocks a stale Manual selection, but not before a resolution exists", () => {
    expect(groupDraftSaveBlocker({ ...base, selectionStale: true })).toBe("selection");
    expect(
      groupDraftSaveBlocker({ ...base, dynamic: true, resolving: true, selectionStale: true }),
    ).toBe("resolution");
  });

  it("keeps name and filter gates first", () => {
    expect(groupDraftSaveBlocker({ ...base, name: "  " })).toBe("name");
    expect(groupDraftSaveBlocker({ ...base, filterValid: false })).toBe("filter");
    expect(groupDraftSaveBlocker(base)).toBeNull();
  });
});

describe("activeEngine", () => {
  const groups = [group(), group({ id: "pg2", engine: "sing-box" })];

  it("uses the active group's engine when a proxy group is the target", () => {
    expect(
      activeEngine({
        activeId: null,
        activeTarget: { kind: "proxyGroup", id: "pg2" },
        proxyGroups: groups,
        resolutions: {},
        serviceEngine: "xray",
      }),
    ).toBe("sing-box");
  });

  it("falls back to the active profile's resolved core, then the running engine", () => {
    expect(
      activeEngine({
        activeId: "p1",
        activeTarget: { kind: "profile", id: "p1" },
        proxyGroups: groups,
        resolutions: { p1: { resolved: "xray" } },
        serviceEngine: "sing-box",
      }),
    ).toBe("xray");
    expect(
      activeEngine({
        activeId: null,
        activeTarget: null,
        proxyGroups: groups,
        resolutions: {},
        serviceEngine: "sing-box",
      }),
    ).toBe("sing-box");
    expect(
      activeEngine({
        activeId: null,
        activeTarget: { kind: "proxyGroup", id: "gone" },
        proxyGroups: groups,
        resolutions: {},
      }),
    ).toBeNull();
  });
});

describe("resolutionFingerprint", () => {
  const state = (patch: Partial<AppState> = {}): AppState =>
    ({
      profiles: [
        {
          protocol: "trojan",
          meta: { id: "p-a", remarks: "A", groupId: "g-main" },
          endpoint: { address: "a.example", port: 443 },
          password: "pw",
        },
      ],
      groups: [{ id: "g-main", name: "Main" }],
      subscriptions: [],
      ruleBlocks: [],
      routes: [],
      assetFiles: [],
      settings: {} as AppState["settings"],
      activeId: "p-a",
      activeTarget: { kind: "profile", id: "p-a" },
      proxyGroups: [
        group({
          membership: { kind: "folder", folderId: "g-main", filter: "A" },
          members: [],
        }),
      ],
      version: "1",
      ...patch,
    }) as AppState;

  it("is stable across unrelated state changes", () => {
    const a = state();
    expect(resolutionFingerprint({ ...a, activeId: null, activeTarget: null }, "pg1")).toBe(
      resolutionFingerprint(a, "pg1"),
    );
  });

  it("changes when the membership source, filter or a profile's home changes", () => {
    const a = state();
    const fp = resolutionFingerprint(a, "pg1");
    const g = a.proxyGroups?.[0];
    if (!g) throw new Error("group missing");
    const renamed = group({
      ...g,
      membership: { kind: "folder", folderId: "g-main", filter: "B" },
    });
    expect(resolutionFingerprint({ ...a, proxyGroups: [renamed] }, "pg1")).not.toBe(fp);
    const moved = state({
      profiles: [
        {
          protocol: "trojan",
          meta: { id: "p-a", remarks: "A", groupId: "g-other" },
          endpoint: { address: "a.example", port: 443 },
          password: "pw",
        },
      ] as AppState["profiles"],
    });
    expect(resolutionFingerprint(moved, "pg1")).not.toBe(fp);
  });
});
