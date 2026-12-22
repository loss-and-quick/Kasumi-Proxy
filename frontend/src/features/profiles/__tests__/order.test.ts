import { describe, expect, it } from "vitest";
import type { Profile } from "../../../generated/bindings";
import { compareByNamePing, orderProfiles, pingRank } from "../order";

const p = (id: string, remarks: string, groupId: string) =>
  ({ meta: { id, remarks, groupId } }) as unknown as Profile;

describe("orderProfiles", () => {
  const groups = [{ id: "g-main" }, { id: "g2" }];
  // Stored newest first, groups mixed: the order a subscription refresh leaves.
  const stored = [p("c", "Charlie", "g2"), p("b", "Bravo", "g-main"), p("a", "Alpha", "g2")];

  it("groups in group order and sorts by name inside each, like the Profiles screen", () => {
    expect(orderProfiles(stored, groups, "name", {}).map((x) => x.meta.id)).toEqual([
      "b",
      "a",
      "c",
    ]);
  });

  it("by ping puts the fastest first inside a group and the untested last", () => {
    const pings = { a: { ping: 300 }, c: { ping: 40 } };
    expect(orderProfiles(stored, groups, "ping", pings).map((x) => x.meta.id)).toEqual([
      "b",
      "c",
      "a",
    ]);
  });
});

describe("pingRank", () => {
  it("treats 0 as a real measurement and a failed or missing ping as last", () => {
    expect(pingRank(0)).toBe(0);
    expect(pingRank(120)).toBe(120);
    expect(pingRank(-1)).toBe(Number.MAX_SAFE_INTEGER);
    expect(pingRank(null)).toBe(Number.MAX_SAFE_INTEGER);
    expect(pingRank(undefined)).toBe(Number.MAX_SAFE_INTEGER);
  });
});

describe("compareByNamePing", () => {
  it("orders by name, or by ping with missing last and name breaking ties", () => {
    const rows = [
      { name: "Bravo", ping: undefined },
      { name: "Alpha", ping: 0 },
      { name: "Charlie", ping: -1 },
      { name: "Delta", ping: 0 },
      { name: "Echo", ping: 40 },
    ];
    expect([...rows].sort((a, b) => compareByNamePing(a, b, "name")).map((r) => r.name)).toEqual([
      "Alpha",
      "Bravo",
      "Charlie",
      "Delta",
      "Echo",
    ]);
    expect([...rows].sort((a, b) => compareByNamePing(a, b, "ping")).map((r) => r.name)).toEqual([
      "Alpha",
      "Delta",
      "Echo",
      "Bravo",
      "Charlie",
    ]);
  });
});
