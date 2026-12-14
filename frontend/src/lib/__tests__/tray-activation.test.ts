import { describe, expect, it } from "vitest";
import { trayActivationTarget } from "../useTraySync";

describe("trayActivationTarget", () => {
  const profileIds = new Set(["shared", "p-only"]);
  const groupIds = new Set(["shared", "g-only"]);

  it("activates the profile when the profile item is clicked, even if a group shares the id", () => {
    expect(trayActivationTarget("activate:profile:shared", profileIds, groupIds)).toEqual({
      kind: "profile",
      id: "shared",
    });
  });

  it("activates the group when the group item is clicked, even if a profile shares the id", () => {
    expect(trayActivationTarget("activate:proxy-group:shared", profileIds, groupIds)).toEqual({
      kind: "proxyGroup",
      id: "shared",
    });
  });

  it("ignores clicks whose target no longer exists instead of guessing the other kind", () => {
    expect(trayActivationTarget("activate:proxy-group:gone", profileIds, groupIds)).toBeNull();
    expect(trayActivationTarget("activate:proxy-group:p-only", profileIds, groupIds)).toBeNull();
    expect(trayActivationTarget("activate:profile:g-only", profileIds, groupIds)).toBeNull();
    expect(trayActivationTarget("activate:shared", profileIds, groupIds)).toBeNull();
    expect(trayActivationTarget("activate:profile:", profileIds, groupIds)).toBeNull();
  });

  it("leaves non-activation actions alone", () => {
    expect(trayActivationTarget("restart", profileIds, groupIds)).toBeNull();
    expect(trayActivationTarget("routing:global", profileIds, groupIds)).toBeNull();
  });
});
