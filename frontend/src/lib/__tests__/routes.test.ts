import { describe, expect, it } from "vitest";
import {
  blockConnectionPlacement,
  buildRouteGraph,
  deletedRouteBlockIds,
  startConnectionPlacement,
} from "../../features/routes/graph";
import type { Route_Serialize, RoutingRule } from "../../generated/bindings";
import { mergeSettings } from "../../store/defaults";
import type { AppState } from "../bridge";
import { applyMutation, buildRouteShare, parseRoutePackage } from "../kasumi-wasm";
import { emptyProfile, type ProfileOf } from "../profile-utils";
import {
  blockPlacement,
  catchAllBlockIndex,
  catchAllRedundantOnScreen,
  DEFAULT_ROUTE_ID,
  newRoute,
  placementAt,
  type RuleBlock,
} from "../routes";

const rule = (id: string, fields: Partial<RoutingRule> = {}): RoutingRule => ({
  id,
  remarks: id,
  enabled: true,
  outboundTag: "direct",
  domain: [`${id}.example`],
  ...fields,
});

const route = (
  id: string,
  blocks: string[],
  fields: Partial<Route_Serialize> = {},
): Route_Serialize => ({
  ...newRoute(id, id),
  blocks: blocks.map((blockId) => ({ blockId, enabled: true })),
  ...fields,
});

const baseState = (routes: Route_Serialize[], profileIds: string[] = []): AppState => {
  const template = emptyProfile("vless") as ProfileOf<"vless">;
  return {
    profiles: profileIds.map((id) => ({
      ...template,
      meta: { ...template.meta, id, remarks: id },
    })),
    groups: [{ id: "g-main", name: "Main" }],
    subscriptions: [],
    ruleBlocks: [],
    routes,
    assetFiles: [],
    settings: mergeSettings({}),
    activeId: null,
  };
};

describe("routes", () => {
  it("keeps the redundancy verdict only while the rows match the saved order", () => {
    const saved = ["specific", "catch-all"];
    expect(catchAllRedundantOnScreen(true, saved, saved)).toBe(true);
    // A projected drop changes what is reachable before the backend confirms
    // it, so the saved verdict must not be shown for the new order.
    expect(catchAllRedundantOnScreen(true, saved, ["catch-all", "specific"])).toBe(false);
    expect(catchAllRedundantOnScreen(false, saved, saved)).toBe(false);
    // A shorter projection is not the saved order either.
    expect(catchAllRedundantOnScreen(true, saved, ["specific"])).toBe(false);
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

  it("a profile pinned to the default route leaves its group's route", async () => {
    const initial = baseState(
      [route(DEFAULT_ROUTE_ID, []), route("team", [], { groups: ["g2"], profiles: ["b"] })],
      ["b"],
    );
    const pinned = await applyMutation(initial, {
      kind: "setProfileRoute",
      profileId: "b",
      routeId: DEFAULT_ROUTE_ID,
    });
    expect(pinned.routes.map((r) => r.profiles)).toEqual([["b"], []]);
    const cleared = await applyMutation(pinned, {
      kind: "setProfileRoute",
      profileId: "b",
      routeId: null,
    });
    expect(cleared.routes[0].profiles).toEqual([]);
  });

  it("a shared route keeps its blocks and loses its profiles", async () => {
    const blocks: RuleBlock[] = [{ id: "b", name: "B", rules: [rule("x", { outboundTag: "p1" })] }];
    const share = await buildRouteShare(
      route("work", ["b"], { profiles: ["p1"], finalOutbound: "direct" }),
      blocks,
      ["p1"],
    );
    expect(share.exportJson).not.toContain("p1");
    expect(share.namesProfiles).toBe(true);
    const pkg = await parseRoutePackage(share.exportJson);
    expect(pkg?.finalOutbound).toBe("direct");
    expect(pkg?.blocks[0].rules[0].outboundTag).toBe("proxy");
    expect(await parseRoutePackage('[{"remarks":"x","outboundTag":"direct"}]')).toBeNull();
    expect(await parseRoutePackage("not json")).toBeNull();
  });

  it("one list ends with the route's final outbound", async () => {
    const blocks: RuleBlock[] = [{ id: "b", name: "B", rules: [rule("x")] }];
    const directShare = await buildRouteShare(
      route("r", ["b"], { finalOutbound: "direct" }),
      blocks,
      [],
    );
    const flat = JSON.parse(directShare.flatJson);
    expect(flat.map((r: RoutingRule) => r.outboundTag)).toEqual(["direct", "direct"]);
    expect(flat[1].network).toBe("tcp,udp");
    const proxiedShare = await buildRouteShare(route("r", ["b"]), blocks, []);
    const proxied = JSON.parse(proxiedShare.flatJson);
    expect(proxied).toHaveLength(1);
  });

  it("exports legacy-only destinations naming stored profiles as profiles", async () => {
    const blocks: RuleBlock[] = [
      { id: "b", name: "B", rules: [rule("x", { outboundTag: "active" })] },
    ];
    // Stored profile `active` behind legacy-only rule and final tags: both
    // flatten to the proxy and the share warns a profile reference is lost.
    const share = await buildRouteShare(route("r", ["b"], { finalOutbound: "active" }), blocks, [
      "active",
    ]);
    expect(share.namesProfiles).toBe(true);
    const pkg = await parseRoutePackage(share.exportJson);
    expect(pkg?.finalOutbound).toBe("proxy");
    expect(pkg?.blocks[0].rules[0].outboundTag).toBe("proxy");
    const flat = JSON.parse(share.flatJson) as RoutingRule[];
    expect(flat.map((r) => r.outboundTag)).toEqual(["proxy"]);

    // Without that stored profile the same tags read as the active proxy.
    const bare = await buildRouteShare(route("r", ["b"], { finalOutbound: "active" }), blocks, []);
    expect(bare.namesProfiles).toBe(false);

    // A typed/legacy mismatch resolves with the stored-profile precedence:
    // a legacy `active` edit over a typed direct final exports as the
    // profile (proxy), not as the typed direct.
    const mismatched = await buildRouteShare(
      route("r", ["b"], { finalOutbound: "active", finalTarget: { kind: "direct" } }),
      blocks,
      ["active"],
    );
    expect((await parseRoutePackage(mismatched.exportJson))?.finalOutbound).toBe("proxy");
  });

  it("a block shared by two routes is one node both routes pass through", () => {
    const blocks: RuleBlock[] = [
      { id: "ads", name: "Ads", rules: [rule("ad", { outboundTag: "block" })] },
      { id: "work", name: "Work", rules: [rule("corp")] },
    ];
    const graph = buildRouteGraph(
      [route(DEFAULT_ROUTE_ID, ["ads"]), route("w", ["work", "ads"], { finalOutbound: "direct" })],
      blocks,
      {},
    );
    expect(graph.nodes.filter((n) => n.id === "block:ads")).toHaveLength(1);
    const into = graph.edges.filter((e) => e.target === "block:ads" && !e.ruleOut);
    expect(into.map((e) => e.routeId).sort()).toEqual([DEFAULT_ROUTE_ID, "w"]);
    const finals = graph.edges.filter((e) => e.id.endsWith(":final")).map((e) => e.target);
    expect(finals.sort()).toEqual(["out:active:", "out:direct:"]);
  });

  it("keeps a typed group target and a colliding profile id as distinct out nodes", () => {
    const blocks: RuleBlock[] = [
      {
        id: "b",
        name: "B",
        rules: [
          rule("to-group", {
            outboundTag: "group:foo",
            target: { kind: "proxyGroup", id: "foo" },
          }),
          rule("to-profile", {
            outboundTag: "group:foo",
            target: { kind: "profile", id: "group:foo" },
          }),
        ],
      },
    ];
    const graph = buildRouteGraph(
      [route(DEFAULT_ROUTE_ID, ["b"])],
      blocks,
      {},
      new Set(["group:foo"]),
    );
    const outs = graph.nodes.filter((n) => n.kind === "out");
    expect(outs.map((n) => n.id).sort()).toEqual([
      "out:active:",
      "out:profile:group:foo",
      "out:proxyGroup:foo",
    ]);
    const ruleOuts = graph.edges.filter((e) => e.ruleOut).map((e) => e.target);
    expect(ruleOuts.sort()).toEqual(["out:profile:group:foo", "out:proxyGroup:foo"]);
  });

  it("decodes a legacy group tag to the group only when no typed target and no colliding profile", () => {
    const blocks: RuleBlock[] = [
      { id: "b", name: "B", rules: [rule("legacy", { outboundTag: "group:foo" })] },
    ];
    const asGroup = buildRouteGraph([route(DEFAULT_ROUTE_ID, ["b"])], blocks, {});
    expect(asGroup.nodes.some((n) => n.id === "out:proxyGroup:foo")).toBe(true);
    const asProfile = buildRouteGraph(
      [route(DEFAULT_ROUTE_ID, ["b"])],
      blocks,
      {},
      new Set(["group:foo"]),
    );
    expect(asProfile.nodes.some((n) => n.id === "out:profile:group:foo")).toBe(true);
    expect(asProfile.nodes.some((n) => n.id === "out:proxyGroup:foo")).toBe(false);
  });

  it("addresses an insertion by the stable id now at that index", () => {
    expect(placementAt(["a", "b"], 0)).toEqual({ kind: "before", id: "a" });
    expect(placementAt(["a", "b"], 1)).toEqual({ kind: "before", id: "b" });
    // Past the end (or an empty chain) is the end, never an index.
    expect(placementAt(["a"], 1)).toEqual({ kind: "end" });
    expect(placementAt([], 0)).toEqual({ kind: "end" });
  });

  it("derives one graph deletion batch and ignores an unchanged start link", () => {
    expect(
      deletedRouteBlockIds([
        { target: "block:a" },
        { target: "block:b" },
        { target: "block:a" },
        { target: "out:direct" },
      ]),
    ).toEqual(["a", "b"]);
    expect(startConnectionPlacement(["a", "b"], "a")).toBeNull();
    expect(startConnectionPlacement(["a", "b"], "b")).toEqual({ kind: "before", id: "a" });
    expect(startConnectionPlacement([], "b")).toEqual({ kind: "end" });
    expect(blockConnectionPlacement("a", "a")).toBeNull();
    expect(blockConnectionPlacement("a", "b")).toEqual({ kind: "after", id: "a" });
  });

  it("maps a rule placement onto the block chain", () => {
    expect(blockPlacement({ kind: "before", id: "b1" })).toEqual({ kind: "before", id: "b1" });
    expect(blockPlacement({ kind: "after", id: "b1" })).toEqual({ kind: "after", id: "b1" });
    expect(blockPlacement({ kind: "append" })).toEqual({ kind: "end" });
  });
});
