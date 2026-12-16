import { describe, expect, it } from "vitest";
import type { ProxyGroupMember } from "../../../lib/bridge";
import { proxyGroupPingPlan } from "../ping";

const member = (patch: Partial<ProxyGroupMember>): ProxyGroupMember =>
  ({
    key: "k-1",
    profileId: "p-1",
    identity: { protocol: "vless", address: "a.example", port: 443, remarks: "One" },
    sourceTag: null,
    ...patch,
  }) as ProxyGroupMember;

describe("proxyGroupPingPlan", () => {
  it("tests every unique member profile once, in member order", () => {
    const plan = proxyGroupPingPlan([
      member({ key: "k-1", profileId: "p-2" }),
      member({ key: "k-2", profileId: "p-1" }),
      member({ key: "k-3", profileId: "p-2" }),
    ]);
    expect(plan).toEqual({ ids: ["p-2", "p-1"], unavailable: 0 });
  });

  it("skips withdrawn and unresolved members, and says how many", () => {
    const plan = proxyGroupPingPlan([
      member({ key: "k-1", profileId: "p-1" }),
      member({ key: "k-2", profileId: null }),
      member({ key: "k-3", profileId: "p-3", withdrawn: true }),
      member({ key: "k-4", profileId: null }),
    ]);
    expect(plan).toEqual({ ids: ["p-1"], unavailable: 3 });
  });

  it("has nothing to test when the resolution is empty or unknown", () => {
    expect(proxyGroupPingPlan([])).toEqual({ ids: [], unavailable: 0 });
    expect(proxyGroupPingPlan(null)).toEqual({ ids: [], unavailable: 0 });
  });
});
