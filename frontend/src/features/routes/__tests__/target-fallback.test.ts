import { describe, expect, it } from "vitest";
import type { ActiveTarget, CoreResolution, RouteTarget } from "../../../generated/bindings";
import { translate } from "../../../i18n";
import {
  isSelfTarget,
  targetFallbackForEngine,
  targetFallbackText,
  targetIgnoredForEngine,
  targetIgnoredText,
} from "../labels";

const resolutions: Record<string, CoreResolution> = {
  active: { resolved: "xray", forced: null },
  tuic: {
    resolved: "sing-box",
    forced: "sing-box",
    ruleTargetFallback: { xray: { kind: "singBoxOnly" } },
  },
  custom: {
    resolved: "xray",
    forced: "xray",
    ruleTargetFallback: { xray: { kind: "customConfig" }, "sing-box": { kind: "customConfig" } },
  },
  "group:foo": {
    resolved: "sing-box",
    forced: "sing-box",
    ruleTargetFallback: { xray: { kind: "singBoxOnly" } },
  },
};

const profile = (id: string): RouteTarget => ({ kind: "profile", id });
const groupTarget = (id: string): RouteTarget => ({ kind: "proxyGroup", id });
const activeProfile = (id: string): ActiveTarget => ({ kind: "profile", id });
const activeGroup = (id: string): ActiveTarget => ({ kind: "proxyGroup", id });

const t: Parameters<typeof targetFallbackText>[0] = (key, vars) => translate("en", key, vars);
const formatters = {
  formatList: (v: Iterable<string>) => [...v].join(", "),
} as Parameters<typeof targetIgnoredText>[1];

describe("targetFallbackForEngine", () => {
  it("reads the fallback for the active target's engine", () => {
    expect(
      targetFallbackForEngine(profile("tuic"), activeProfile("active"), "xray", resolutions),
    ).toEqual({
      core: "xray",
      fallback: { kind: "singBoxOnly" },
    });
    expect(
      targetFallbackForEngine(profile("tuic"), activeProfile("active"), "sing-box", resolutions),
    ).toBeNull();
  });

  it("stays quiet for builtins, deleted profiles, the active target and unknown engine", () => {
    for (const target of [
      { kind: "active" } as RouteTarget,
      { kind: "direct" } as RouteTarget,
      profile("gone"),
      profile("active"),
    ]) {
      expect(
        targetFallbackForEngine(target, activeProfile("active"), "xray", resolutions),
      ).toBeNull();
    }
    expect(targetFallbackForEngine(profile("custom"), null, null, resolutions)).toBeNull();
    expect(
      targetFallbackForEngine(groupTarget("pg1"), activeProfile("active"), "xray", resolutions),
    ).toBeNull();
  });

  it("does not mistake a colliding profile id for the active group (or vice versa)", () => {
    // Active group foo; destination is the PROFILE literally named group:foo.
    // Typed identity differs, so the profile's warning still fires.
    expect(
      targetFallbackForEngine(profile("group:foo"), activeGroup("foo"), "xray", resolutions),
    ).toEqual({ core: "xray", fallback: { kind: "singBoxOnly" } });
    // Active profile group:foo; destination is the GROUP foo: not self, and
    // group destinations carry no per-profile fallback entry.
    expect(
      targetFallbackForEngine(groupTarget("foo"), activeProfile("group:foo"), "xray", resolutions),
    ).toBeNull();
    // Exact active group is self.
    expect(
      targetFallbackForEngine(groupTarget("foo"), activeGroup("foo"), "xray", resolutions),
    ).toBeNull();
  });

  it("says where the traffic goes and why", () => {
    const text = (tag: string) => {
      const why = targetFallbackForEngine(
        profile(tag),
        activeProfile("active"),
        "xray",
        resolutions,
      );
      return why && targetFallbackText(t, why);
    };
    expect(text("tuic")).toContain("on xray");
    expect(text("custom")).toContain("custom config");
    for (const tag of ["tuic", "custom"]) expect(text(tag)).toContain("active proxy");
  });
});

describe("isSelfTarget", () => {
  it("compares typed identity only", () => {
    expect(isSelfTarget(profile("group:foo"), activeGroup("foo"))).toBe(false);
    expect(isSelfTarget(groupTarget("foo"), activeProfile("group:foo"))).toBe(false);
    expect(isSelfTarget(profile("active"), activeProfile("active"))).toBe(true);
    expect(isSelfTarget(groupTarget("foo"), activeGroup("foo"))).toBe(true);
    expect(isSelfTarget(profile("active"), null)).toBe(false);
  });
});

describe("targetIgnoredForEngine", () => {
  const withIgnored: Record<string, CoreResolution> = {
    kcp: { resolved: "xray", forced: "xray", xrayOnlySettings: ["kcp", "vlessEncryption"] },
    plain: { resolved: "xray", forced: null },
    "group:foo": {
      resolved: "xray",
      forced: "xray",
      xrayOnlySettings: ["kcp"],
    },
  };

  it("lists what sing-box drops when it builds the target", () => {
    expect(
      targetIgnoredForEngine(profile("kcp"), activeProfile("active"), "sing-box", withIgnored),
    ).toEqual(["kcp", "vlessEncryption"]);
    expect(
      targetIgnoredForEngine(profile("plain"), activeProfile("active"), "sing-box", withIgnored),
    ).toEqual([]);
    const text = targetIgnoredText(t, formatters, ["kcp", "vlessEncryption"]);
    expect(text).toContain("sing-box these settings are ignored");
    expect(text).toContain("mKCP transport");
    expect(text).toContain("VLESS encryption");
  });

  it("stays quiet on xray, for the active target, and under engine mismatch by kind only", () => {
    expect(
      targetIgnoredForEngine(profile("kcp"), activeProfile("active"), "xray", withIgnored),
    ).toEqual([]);
    expect(
      targetIgnoredForEngine(profile("active"), activeProfile("active"), "sing-box", withIgnored),
    ).toEqual([]);
    expect(
      targetIgnoredForEngine(groupTarget("foo"), activeGroup("foo"), "sing-box", withIgnored),
    ).toEqual([]);
  });

  it("reports a colliding profile's settings under the active group of the same projection", () => {
    expect(
      targetIgnoredForEngine(profile("group:foo"), activeGroup("foo"), "sing-box", withIgnored),
    ).toEqual(["kcp"]);
  });
});
