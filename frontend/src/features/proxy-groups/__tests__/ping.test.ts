import { describe, expect, it } from "vitest";
import type { ProxyGroupMember } from "../../../lib/bridge";
import {
  isCurrentScopeRequest,
  pingNotice,
  proxyGroupPingPlan,
  proxyGroupPingStatus,
  proxyGroupPingSub,
  scopeFailureBlocks,
} from "../ping";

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
      member({ key: "k-5", profileId: "p-5", preserved: true }),
    ]);
    expect(plan).toEqual({ ids: ["p-1"], unavailable: 4 });
  });

  it("has nothing to test when the resolution is empty or unknown", () => {
    expect(proxyGroupPingPlan([])).toEqual({ ids: [], unavailable: 0 });
    expect(proxyGroupPingPlan(null)).toEqual({ ids: [], unavailable: 0 });
  });
});

describe("proxyGroupPingStatus", () => {
  const ready = { resolved: true, loading: false, error: null, ids: 2 };

  it("is ready only for a current resolution with targets", () => {
    expect(proxyGroupPingStatus(ready)).toBe("ready");
    expect(proxyGroupPingStatus({ ...ready, ids: 0 })).toBe("empty");
    expect(proxyGroupPingStatus({ ...ready, error: "boom" })).toBe("failed");
  });

  it("turns back to resolving when a revision advance invalidates the plan", () => {
    expect(proxyGroupPingStatus(ready)).toBe("ready");
    // The hook reports a stale outcome as loading and no resolved members.
    expect(proxyGroupPingStatus({ resolved: false, loading: true, error: null, ids: 0 })).toBe(
      "resolving",
    );
  });
});

describe("scopeFailureBlocks", () => {
  const ready = "ready" as const;

  it("blocks a conflict at the current revision", () => {
    expect(
      scopeFailureBlocks({ blocking: true, revision: 4, stateRevision: 4, status: ready }),
    ).toBe(true);
  });

  it("stops blocking once a newer revision resolves again, while staying visible", () => {
    expect(
      scopeFailureBlocks({ blocking: true, revision: 4, stateRevision: 5, status: ready }),
    ).toBe(false);
    // Still stale while the new resolution is in flight.
    expect(
      scopeFailureBlocks({ blocking: true, revision: 4, stateRevision: 5, status: "resolving" }),
    ).toBe(true);
  });

  it("never blocks a non-conflict failure", () => {
    expect(
      scopeFailureBlocks({ blocking: false, revision: 4, stateRevision: 4, status: ready }),
    ).toBe(false);
  });
});

describe("ping message priority", () => {
  it("a currently blocked reason wins over an older notice", () => {
    expect(pingNotice({ blockedReason: "blocked now", notice: "old failure" })).toBe("blocked now");
    expect(pingNotice({ notice: "old failure" })).toBe("old failure");
    expect(pingNotice({})).toBeUndefined();
  });

  it("the proxy-group sub-line uses the same order", () => {
    expect(
      proxyGroupPingSub({
        blockedReason: "blocked now",
        scopeNotice: "old scope failure",
        pingSub: "plan",
      }),
    ).toBe("blocked now");
    expect(proxyGroupPingSub({ scopeNotice: "old scope failure", pingSub: "plan" })).toBe(
      "old scope failure",
    );
    expect(proxyGroupPingSub({ pingSub: "plan" })).toBe("plan");
  });
});

describe("isCurrentScopeRequest", () => {
  const current = {
    mounted: true,
    request: 2,
    currentRequest: 2,
    groupId: "A",
    currentGroupId: "A",
  };

  it("accepts only the mounted, newest request for the same group", () => {
    expect(isCurrentScopeRequest(current)).toBe(true);
    expect(isCurrentScopeRequest({ ...current, mounted: false })).toBe(false);
    expect(isCurrentScopeRequest({ ...current, currentRequest: 3 })).toBe(false);
    expect(isCurrentScopeRequest({ ...current, currentGroupId: "B" })).toBe(false);
  });
});
