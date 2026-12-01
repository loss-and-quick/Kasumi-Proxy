import { describe, expect, it } from "vitest";
import type {
  ActiveTarget,
  CoreResolution,
  GroupRuntime,
  Profile,
  ProxyGroup,
  Route,
  RuleBlock,
} from "../../generated/bindings";
import {
  findProfileProxyGroups,
  findProxyGroupUsages,
  getMemberDisplayName,
  getMemberLatency,
  resolveDesiredMemberKey,
  resolveEffectiveMemberKey,
  resolveRootEngine,
} from "../proxy-groups";

describe("proxy-groups lib helpers", () => {
  const sampleGroup: ProxyGroup = {
    id: "pg-1",
    name: "Sample Auto",
    engine: "sing-box",
    origin: { kind: "user" },
    mode: "autoLatency",
    membership: { kind: "explicit" },
    members: [
      {
        key: "m1",
        profileId: "p1",
        identity: { protocol: "vless", address: "node1.example", port: 443, remarks: "Node 1" },
      },
      {
        key: "m2",
        profileId: "p2",
        identity: { protocol: "vless", address: "node2.example", port: 443, remarks: "Node 2" },
      },
      {
        key: "m3",
        profileId: null,
        identity: { protocol: "trojan", address: "node3.example", port: 443, remarks: "Node 3" },
      },
    ],
    selectedMemberKey: null,
    singboxOptions: null,
  };

  const sampleManualGroup: ProxyGroup = {
    ...sampleGroup,
    id: "pg-2",
    name: "Sample Manual",
    mode: "manual",
    selectedMemberKey: "m2",
  };

  describe("resolveEffectiveMemberKey", () => {
    it("returns effectiveMemberKey from runtime when present", () => {
      const runtime: GroupRuntime = {
        groupId: "pg-1",
        effectiveMemberKey: "m2",
        members: [],
        stale: false,
      };
      expect(resolveEffectiveMemberKey(runtime)).toBe("m2");
    });

    it("returns null when runtime has no effectiveMemberKey (stopped or failed group)", () => {
      expect(resolveEffectiveMemberKey()).toBeNull();
      expect(
        resolveEffectiveMemberKey({
          groupId: "pg-1",
          members: [],
          stale: false,
        }),
      ).toBeNull();
      expect(resolveEffectiveMemberKey()).toBeNull();
    });

    it("keeps effective strictly native and does not fabricate current from desired or first member", () => {
      const runtimeWithDesired: GroupRuntime = {
        groupId: "pg-2",
        desiredMemberKey: "m1",
        effectiveMemberKey: null,
        members: [],
        stale: false,
      };
      expect(resolveEffectiveMemberKey(runtimeWithDesired)).toBeNull();
    });
  });

  describe("resolveDesiredMemberKey", () => {
    it("returns desiredMemberKey from runtime or group for manual groups", () => {
      expect(resolveDesiredMemberKey(sampleManualGroup, undefined)).toBe("m2");

      const runtimeWithDesired: GroupRuntime = {
        groupId: "pg-2",
        desiredMemberKey: "m1",
        members: [],
        stale: false,
      };
      expect(resolveDesiredMemberKey(sampleManualGroup, runtimeWithDesired)).toBe("m1");
    });

    it("returns null for autoLatency groups", () => {
      expect(resolveDesiredMemberKey(sampleGroup, undefined)).toBeNull();
    });
  });

  describe("getMemberLatency", () => {
    it("prioritizes core native health delayMs over store testResults", () => {
      const runtime: GroupRuntime = {
        groupId: "pg-1",
        members: [{ memberKey: "m1", alive: true, delayMs: 42 }],
        stale: false,
      };
      const testResults = { p1: { ping: 120 } };
      expect(getMemberLatency(sampleGroup, "m1", runtime, testResults)).toBe(42);
    });

    it("falls back to store testResults when native delayMs is missing", () => {
      const runtime: GroupRuntime = {
        groupId: "pg-1",
        members: [{ memberKey: "m1", alive: true, delayMs: null }],
        stale: false,
      };
      const testResults = { p1: { ping: 75 } };
      expect(getMemberLatency(sampleGroup, "m1", runtime, testResults)).toBe(75);
    });

    it("returns null when no latency data is available", () => {
      expect(getMemberLatency(sampleGroup, "m3", undefined, {})).toBeNull();
    });
  });

  describe("getMemberDisplayName", () => {
    const profiles = [{ meta: { id: "p1", remarks: "Resolved Profile 1" } } as unknown as Profile];

    it("uses resolved profile remarks if available", () => {
      expect(getMemberDisplayName(sampleGroup.members[0], profiles)).toBe("Resolved Profile 1");
    });

    it("falls back to identity remarks when profile is missing", () => {
      expect(getMemberDisplayName(sampleGroup.members[2], profiles)).toBe("Node 3");
    });

    it("falls back to sourceTag or key", () => {
      const taggedMember = {
        key: "key-xyz",
        profileId: null,
        identity: { protocol: "vless" as const, address: "", remarks: "" },
        sourceTag: "provider-tag",
      };
      expect(getMemberDisplayName(taggedMember, profiles)).toBe("provider-tag");
    });
  });

  describe("resolveRootEngine", () => {
    const proxyGroups = [
      { id: "pg-xray", engine: "xray" as const } as ProxyGroup,
      { id: "pg-sb", engine: "sing-box" as const } as ProxyGroup,
    ];
    const coreResolutions: Record<string, CoreResolution> = {
      p1: { resolved: "xray", forced: null },
      p2: { resolved: "sing-box", forced: null },
    };

    it("resolves from active proxy group engine", () => {
      const target: ActiveTarget = { kind: "proxyGroup", id: "pg-sb" };
      expect(resolveRootEngine(target, proxyGroups, coreResolutions)).toBe("sing-box");
    });

    it("resolves from active profile core resolution", () => {
      const target: ActiveTarget = { kind: "profile", id: "p1" };
      expect(resolveRootEngine(target, proxyGroups, coreResolutions)).toBe("xray");
    });

    it("returns null when active target is null", () => {
      expect(resolveRootEngine(null, proxyGroups, coreResolutions)).toBeNull();
    });
  });

  describe("findProxyGroupUsages", () => {
    const routes: Route[] = [
      {
        id: "r1",
        name: "Route 1",
        proxyGroups: ["pg-1"],
        blocks: [{ blockId: "b1", enabled: true }],
        finalTarget: { kind: "active" },
      },
      {
        id: "r2",
        name: "Route 2",
        proxyGroups: [],
        blocks: [{ blockId: "b2", enabled: true }],
        finalTarget: { kind: "proxyGroup", id: "pg-1" },
      },
    ];

    const ruleBlocks: RuleBlock[] = [
      {
        id: "b1",
        name: "Block 1",
        rules: [
          {
            id: "rule-1",
            remarks: "Rule to PG",
            enabled: true,
            target: { kind: "proxyGroup", id: "pg-1" },
          },
        ],
      },
      {
        id: "b2",
        name: "Block 2",
        rules: [
          {
            id: "rule-2",
            remarks: "Rule to Direct",
            enabled: true,
            target: { kind: "direct" },
          },
        ],
      },
    ];

    it("detects when group is active target", () => {
      const usage = findProxyGroupUsages("pg-1", {
        activeTarget: { kind: "proxyGroup", id: "pg-1" },
        routes,
        ruleBlocks,
      });
      expect(usage.isActive).toBe(true);
      expect(usage.attachedRoutes.map((r) => r.id)).toEqual(["r1"]);
      expect(usage.finalTargetRoutes.map((r) => r.id)).toEqual(["r2"]);
      expect(usage.referencingRules).toEqual([{ routeName: "Route 1", ruleRemarks: "Rule to PG" }]);
    });

    it("detects references in rule blocks NOT attached to any route", () => {
      const unattachedBlock: RuleBlock = {
        id: "b-unattached",
        name: "Unattached Block",
        rules: [
          {
            id: "rule-unattached",
            remarks: "Rule in Unattached Block",
            enabled: true,
            target: { kind: "proxyGroup", id: "pg-1" },
          },
        ],
      };

      const usage = findProxyGroupUsages("pg-1", {
        activeTarget: null,
        routes,
        ruleBlocks: [...ruleBlocks, unattachedBlock],
      });

      expect(usage.referencingRules).toContainEqual({
        routeName: "Unattached Block",
        ruleRemarks: "Rule in Unattached Block",
      });
    });

    it("reports clean usage when group is unused", () => {
      const usage = findProxyGroupUsages("pg-unused", {
        activeTarget: null,
        routes,
        ruleBlocks,
      });
      expect(usage.isActive).toBe(false);
      expect(usage.attachedRoutes).toEqual([]);
      expect(usage.finalTargetRoutes).toEqual([]);
      expect(usage.referencingRules).toEqual([]);
    });
  });

  describe("findProfileProxyGroups", () => {
    it("finds all proxy groups that contain the given profile ID", () => {
      const groups = [sampleGroup, sampleManualGroup];
      expect(findProfileProxyGroups("p1", groups).map((g) => g.id)).toEqual(["pg-1", "pg-2"]);
      expect(findProfileProxyGroups("p2", groups).map((g) => g.id)).toEqual(["pg-1", "pg-2"]);
      expect(findProfileProxyGroups("p-unknown", groups)).toEqual([]);
    });
  });
});
