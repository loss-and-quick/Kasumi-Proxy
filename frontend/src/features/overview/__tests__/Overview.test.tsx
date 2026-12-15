import { describe, expect, it, vi } from "vitest";
import { useProfilesView } from "../../profiles/viewState";
import { openActiveProxyGroup, readinessNoticeKind } from "../Overview";

describe("readinessNoticeKind", () => {
  const base = {
    activeId: null,
    hasActiveGroup: false,
    checking: false,
    failed: false,
    up: false,
    busy: false,
  };

  it("shows checking/failed for an active proxy group with no active profile", () => {
    expect(readinessNoticeKind({ ...base, hasActiveGroup: true, failed: true })).toBe("failed");
    expect(readinessNoticeKind({ ...base, hasActiveGroup: true, checking: true })).toBe("checking");
  });

  it("still shows them for an active profile", () => {
    expect(readinessNoticeKind({ ...base, activeId: "p1", failed: true })).toBe("failed");
    expect(readinessNoticeKind({ ...base, activeId: "p1", checking: true })).toBe("checking");
  });

  it("stays quiet without a target, while up, or while busy", () => {
    expect(readinessNoticeKind({ ...base, failed: true })).toBeNull();
    expect(
      readinessNoticeKind({ ...base, hasActiveGroup: true, failed: true, up: true }),
    ).toBeNull();
    expect(
      readinessNoticeKind({ ...base, hasActiveGroup: true, failed: true, busy: true }),
    ).toBeNull();
    expect(readinessNoticeKind({ ...base, hasActiveGroup: true })).toBeNull();
  });
});

describe("openActiveProxyGroup", () => {
  it("selects the proxy-groups section (keeping the picked group) and navigates", () => {
    useProfilesView.setState({ groupFilter: "g-1", section: "profiles" });
    const onNavigate = vi.fn();
    openActiveProxyGroup(onNavigate);
    expect(onNavigate).toHaveBeenCalledTimes(1);
    const state = useProfilesView.getState();
    expect(state.section).toBe("proxyGroups");
    expect(state.groupFilter).toBe("g-1");
  });
});
