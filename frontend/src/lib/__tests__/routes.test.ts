import { describe, expect, it } from "vitest";
import { buildRouteGraph } from "../../features/routes/graph";
import type { Profile, Route, RouteTarget } from "../../generated/bindings";
import type { RoutingRule } from "../bridge";
import {
  catchAllBlockIndex,
  DEFAULT_ROUTE_ID,
  exportRoutePackage,
  flattenRoute,
  newRoute,
  normalizeRoutes,
  PROXY_OUTBOUND,
  parseRoutePackage,
  type RuleBlock,
  routeFor,
  routeForTarget,
  routeNamesTarget,
  routePackageNamesTarget,
  routeTargetFromLegacy,
  routeTargetToLegacy,
  setProfileRoute,
  upsertRoute,
} from "../routes";

const rule = (id: string, fields: Partial<RoutingRule> = {}): RoutingRule => ({
  id,
  remarks: id,
  enabled: true,
  target: { kind: "direct" },
  domain: [`${id}.example`],
  ...fields,
});

const route = (id: string, blocks: string[], fields: Partial<Route> = {}): Route => ({
  ...newRoute(id, id),
  blocks: blocks.map((blockId) => ({ blockId, enabled: true })),
  ...fields,
});

const profile = (id: string, groupId: string) =>
  ({ meta: { id, groupId, remarks: id } }) as unknown as Profile;

describe("routes", () => {
  it("moves a proxy group to the saved route instead of assigning it twice", () => {
    const original = route("first", [], { proxyGroups: ["pg-1"] });
    const saved = route("second", [], { proxyGroups: ["pg-1"] });
    expect(upsertRoute([route(DEFAULT_ROUTE_ID, []), original, saved], saved)).toEqual([
      route(DEFAULT_ROUTE_ID, []),
      { ...original, proxyGroups: [] },
      saved,
    ]);
  });

  it("a profile's own route beats its group's, which beats the default", () => {
    const routes = [
      route(DEFAULT_ROUTE_ID, []),
      route("team", [], { groups: ["g2"] }),
      route("mine", [], { profiles: ["c"] }),
    ];
    expect(routeFor(routes, profile("a", "g-main"))?.id).toBe(DEFAULT_ROUTE_ID);
    expect(routeFor(routes, profile("b", "g2"))?.id).toBe("team");
    expect(routeFor(routes, profile("c", "g2"))?.id).toBe("mine");
    routes[2].enabled = false;
    expect(routeFor(routes, profile("c", "g2"))?.id).toBe("team");
  });

  it("finds the block after which nothing is reached", () => {
    // The backend's answer: "rest" in block "all" matches everything.
    const catchAll = { all: ["rest"] };
    expect(catchAllBlockIndex(route("r", ["a", "all"]), catchAll)).toBe(1);
    const off = route("r", ["a", "all"]);
    off.blocks = [
      { blockId: "a", enabled: true },
      { blockId: "all", enabled: false },
    ];
    expect(catchAllBlockIndex(off, catchAll)).toBe(-1);
  });

  it("normalizing folds a flat rule list into the default route and drops what is gone", () => {
    const state = {
      routes: [
        route("work", ["gone", "b"], {
          profiles: ["p", "deleted"],
          proxyGroups: ["pg", "pg-gone"],
        }),
      ],
      ruleBlocks: [{ id: "b", name: "B", rules: [] }],
      routingRules: [rule("old")],
      profiles: [profile("p", "g-main")],
      groups: [{ id: "g-main" }],
      proxyGroups: [{ id: "pg" }],
    };
    const next = normalizeRoutes(state, () => "folded");
    expect(next.routes.map((r) => r.id)).toEqual([DEFAULT_ROUTE_ID, "work"]);
    expect(next.routes[0].blocks).toEqual([{ blockId: "folded", enabled: true }]);
    expect(next.routes[1].blocks).toEqual([{ blockId: "b", enabled: true }]);
    expect(next.routes[1].profiles).toEqual(["p"]);
    expect(next.routes[1].proxyGroups).toEqual(["pg"]);
    expect(next.routingRules).toBeUndefined();
  });

  it("a profile pinned to the default route leaves its group's route", () => {
    const routes = setProfileRoute(
      [route(DEFAULT_ROUTE_ID, []), route("team", [], { groups: ["g2"], profiles: ["b"] })],
      "b",
      DEFAULT_ROUTE_ID,
    );
    expect(routes.map((r) => r.profiles)).toEqual([["b"], []]);
    expect(routeFor(routes, profile("b", "g2"))?.id).toBe(DEFAULT_ROUTE_ID);
    expect(routeFor(routes, profile("c", "g2"))?.id).toBe("team");
    const state = {
      routes,
      ruleBlocks: [],
      profiles: [profile("b", "g2")],
      groups: [{ id: "g2" }],
    };
    expect(normalizeRoutes(state, () => "x").routes[0].profiles).toEqual(["b"]);
    expect(setProfileRoute(routes, "b", null)[0].profiles).toEqual([]);
  });

  it("a shared route keeps its blocks and target references", () => {
    const blocks: RuleBlock[] = [
      { id: "b", name: "B", rules: [rule("x", { target: { kind: "profile", id: "p1" } })] },
    ];
    const text = exportRoutePackage(
      route("work", ["b"], { profiles: ["p1"], finalTarget: { kind: "direct" } }),
      blocks,
    );
    expect(text).toContain("p1");
    const pkg = parseRoutePackage(text);
    expect(pkg?.finalTarget).toEqual({ kind: "direct" });
    expect(pkg?.blocks[0].rules[0].target).toEqual({ kind: "profile", id: "p1" });
    expect(parseRoutePackage('[{"remarks":"x","outboundTag":"direct"}]')).toBeNull();
    expect(parseRoutePackage("not json")).toBeNull();
  });

  it("decodes every legacy package target kind without replacing device-local ids", () => {
    const targets: RouteTarget[] = [
      { kind: "active" },
      { kind: "direct" },
      { kind: "block" },
      { kind: "profile", id: "profile-local" },
      { kind: "proxyGroup", id: "group-local" },
    ];
    for (const finalTarget of targets) {
      const rules = targets.map((target, index) => ({
        id: `rule-${index}`,
        remarks: `Rule ${index}`,
        enabled: true,
        outboundTag: routeTargetToLegacy(target),
        domain: ["example.org"],
      }));
      const pkg = parseRoutePackage(
        JSON.stringify({
          kasumiRoute: 1,
          name: "Legacy",
          finalOutbound: routeTargetToLegacy(finalTarget),
          blocks: [{ name: "Legacy block", enabled: true, rules }],
        }),
      );
      expect(pkg?.finalTarget).toEqual(finalTarget);
      expect(pkg?.blocks[0].rules.map((rule) => rule.target)).toEqual(targets);
    }
  });

  it("prefers typed package targets over legacy outbound tags", () => {
    const pkg = parseRoutePackage(
      JSON.stringify({
        kasumiRoute: 1,
        name: "Typed",
        finalOutbound: "group:group-local",
        blocks: [
          {
            name: "Typed block",
            enabled: true,
            rules: [
              {
                id: "typed",
                remarks: "Typed wins",
                enabled: true,
                outboundTag: "direct",
                target: { kind: "profile", id: "profile-local" },
              },
            ],
          },
        ],
      }),
    );
    expect(pkg?.finalTarget).toEqual({ kind: "proxyGroup", id: "group-local" });
    expect(pkg?.blocks[0].rules[0].target).toEqual({
      kind: "profile",
      id: "profile-local",
    });
  });

  it("reports group targets for export and import warnings", () => {
    const blocks: RuleBlock[] = [
      { id: "b", name: "B", rules: [rule("group", { target: { kind: "proxyGroup", id: "pg" } })] },
    ];
    const shared = route("shared", ["b"], { finalTarget: { kind: "proxyGroup", id: "pg" } });
    expect(routeNamesTarget(shared, blocks, "proxyGroup")).toBe(true);
    const pkg = parseRoutePackage(exportRoutePackage(shared, blocks));
    expect(pkg && routePackageNamesTarget(pkg, "proxyGroup")).toBe(true);
  });

  it("does not warn for exports without group targets", () => {
    const plain = route("plain", [], { finalTarget: { kind: "direct" } });
    const pkg = parseRoutePackage(exportRoutePackage(plain, []));
    expect(routeNamesTarget(plain, [], "proxyGroup")).toBe(false);
    expect(pkg && routePackageNamesTarget(pkg, "proxyGroup")).toBe(false);
  });

  it("one list ends with the route's final outbound", () => {
    const blocks: RuleBlock[] = [{ id: "b", name: "B", rules: [rule("x")] }];
    const flat = JSON.parse(
      flattenRoute(route("r", ["b"], { finalTarget: { kind: "direct" } }), blocks),
    );
    expect(flat.map((r: RoutingRule) => r.target)).toEqual([
      { kind: "direct" },
      { kind: "direct" },
    ]);
    expect(flat[1].network).toBe("tcp,udp");
    const proxied = JSON.parse(flattenRoute(route("r", ["b"]), blocks));
    expect(proxied).toHaveLength(1);
  });

  it("a block shared by two routes is one node both routes pass through", () => {
    const blocks: RuleBlock[] = [
      { id: "ads", name: "Ads", rules: [rule("ad", { target: { kind: "block" } })] },
      { id: "work", name: "Work", rules: [rule("corp")] },
    ];
    const graph = buildRouteGraph(
      [
        route(DEFAULT_ROUTE_ID, ["ads"]),
        route("w", ["work", "ads"], { finalTarget: { kind: "direct" } }),
      ],
      blocks,
      {},
    );
    expect(graph.nodes.filter((n) => n.id === "block:ads")).toHaveLength(1);
    const into = graph.edges.filter((e) => e.target === "block:ads" && !e.ruleOut);
    expect(into.map((e) => e.routeId).sort()).toEqual([DEFAULT_ROUTE_ID, "w"]);
    const finals = graph.edges.filter((e) => e.id.endsWith(":final")).map((e) => e.target);
    expect(finals.sort()).toEqual(["out:direct", "out:proxy"]);
  });

  describe("routeForTarget", () => {
    const testProfiles = [profile("p1", "g1"), profile("p2", "g1"), profile("p3", "g2")];

    it("matches enabled route listing profile and skips disabled route", () => {
      const routes = [
        route(DEFAULT_ROUTE_ID, []),
        { ...route("r-disabled", [], { profiles: ["p1"] }), enabled: false },
        route("r-group", [], { groups: ["g1"] }),
      ];
      // Disabled route "r-disabled" listing p1 is skipped, matching "r-group"
      const res = routeForTarget(routes, { kind: "profile", id: "p1" }, testProfiles);
      expect(res?.id).toBe("r-group");
    });

    it("matches enabled route listing proxy group and skips disabled route", () => {
      const routes = [
        route(DEFAULT_ROUTE_ID, []),
        { ...route("r-disabled-group", [], { proxyGroups: ["pg1"] }), enabled: false },
        route("r-enabled-group", [], { proxyGroups: ["pg1"] }),
      ];
      const res = routeForTarget(routes, { kind: "proxyGroup", id: "pg1" }, testProfiles);
      expect(res?.id).toBe("r-enabled-group");
    });

    it("falls back to default route when no enabled route lists proxy group", () => {
      const routes = [
        route(DEFAULT_ROUTE_ID, []),
        { ...route("r-disabled-group", [], { proxyGroups: ["pg1"] }), enabled: false },
      ];
      const res = routeForTarget(routes, { kind: "proxyGroup", id: "pg1" }, testProfiles);
      expect(res?.id).toBe(DEFAULT_ROUTE_ID);
    });

    it("does not select a route without an active target", () => {
      const routes = [route(DEFAULT_ROUTE_ID, [])];
      const res = routeForTarget(routes, null, testProfiles);
      expect(res).toBeUndefined();
    });
  });

  describe("routeTarget legacy codec", () => {
    it("encodes and decodes canonical wire constants mirroring Rust", () => {
      expect(routeTargetToLegacy({ kind: "active" })).toBe(PROXY_OUTBOUND);
      expect(routeTargetToLegacy({ kind: "direct" })).toBe("direct");
      expect(routeTargetToLegacy({ kind: "block" })).toBe("block");
      expect(routeTargetToLegacy({ kind: "profile", id: "p1" })).toBe("p1");
      expect(routeTargetToLegacy({ kind: "proxyGroup", id: "pg1" })).toBe("group:pg1");

      expect(routeTargetFromLegacy("proxy")).toEqual({ kind: "active" });
      expect(routeTargetFromLegacy("active")).toEqual({ kind: "active" });
      expect(routeTargetFromLegacy("")).toEqual({ kind: "active" });
      expect(routeTargetFromLegacy(null)).toEqual({ kind: "active" });
      expect(routeTargetFromLegacy(undefined)).toEqual({ kind: "active" });
      expect(routeTargetFromLegacy("direct")).toEqual({ kind: "direct" });
      expect(routeTargetFromLegacy("block")).toEqual({ kind: "block" });
      expect(routeTargetFromLegacy("group:pg1")).toEqual({ kind: "proxyGroup", id: "pg1" });
      expect(routeTargetFromLegacy("  group:pg1  ")).toEqual({ kind: "proxyGroup", id: "pg1" });
      expect(routeTargetFromLegacy("p1")).toEqual({ kind: "profile", id: "p1" });

      const known = new Set(["known-group-id"]);
      expect(routeTargetFromLegacy("known-group-id", known)).toEqual({
        kind: "proxyGroup",
        id: "known-group-id",
      });
    });

    it("round-trips all RouteTarget kinds through legacy tags", () => {
      const targets = [
        { kind: "active" as const },
        { kind: "direct" as const },
        { kind: "block" as const },
        { kind: "profile" as const, id: "node-xyz" },
        { kind: "proxyGroup" as const, id: "group-abc" },
      ];
      for (const target of targets) {
        const wire = routeTargetToLegacy(target);
        const decoded = routeTargetFromLegacy(wire);
        expect(decoded).toEqual(target);
      }
    });
  });
});
