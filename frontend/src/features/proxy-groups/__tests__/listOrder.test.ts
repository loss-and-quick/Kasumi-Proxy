import { describe, expect, it } from "vitest";
import type { ProxyGroup } from "../../../lib/bridge";
import { arrangeProxyGroups, bestPing } from "../listOrder";

const group = (id: string, name: string) => ({ id, name }) as ProxyGroup;

describe("bestPing", () => {
  it("takes the lowest valid member result, counting 0 as a measurement", () => {
    expect(bestPing(["a", "b", "c"], { a: { ping: 120 }, b: { ping: 0 }, c: { ping: -1 } })).toBe(
      0,
    );
  });

  it("ignores failed and missing results, and member ids it has no result for", () => {
    expect(bestPing(["a", "b"], { a: { ping: -1 }, b: { ping: null } })).toBeNull();
    expect(bestPing(["a"], {})).toBeNull();
    expect(bestPing(undefined, {})).toBeNull();
  });
});

describe("arrangeProxyGroups", () => {
  const groups = [group("b", "Bravo"), group("a", "Alpha"), group("c", "Charlie")];
  const pings: Record<string, number> = { a: 200, b: 40 };

  it("sorts by name when asked", () => {
    expect(arrangeProxyGroups(groups, "", "name", () => null).map((g) => g.id)).toEqual([
      "a",
      "b",
      "c",
    ]);
  });

  it("sorts by aggregate ping with untested groups last", () => {
    expect(
      arrangeProxyGroups(groups, "", "ping", (id) => pings[id] ?? null).map((g) => g.id),
    ).toEqual(["b", "a", "c"]);
  });

  it("uses fuzzy relevance while searching instead of the sort", () => {
    expect(arrangeProxyGroups(groups, "charl", "ping", () => null).map((g) => g.id)).toEqual(["c"]);
  });
});
