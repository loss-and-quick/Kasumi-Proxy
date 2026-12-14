import { describe, expect, it } from "vitest";
import type { ProxyGroup, ProxyGroupRuntimeStatus, Route, RuleBlock } from "../../../lib/bridge";
import {
  desiredMemberKey,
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
