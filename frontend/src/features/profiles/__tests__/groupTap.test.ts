import { describe, expect, it } from "vitest";
import type { ProxyGroup } from "../../../generated/bindings";
import { groupRowTap } from "../groupTap";

const group: ProxyGroup = {
  id: "pg-1",
  name: "Asia Select",
  engine: "xray",
  origin: { kind: "user" },
  mode: "manual",
  membership: { kind: "explicit" },
  members: [],
  selectedMemberKey: null,
  singboxOptions: null,
};

describe("groupRowTap", () => {
  it("activates a group that is not the current target", () => {
    expect(groupRowTap(group, null)).toBe("activate");
    expect(groupRowTap(group, { kind: "profile", id: "p1" })).toBe("activate");
    expect(groupRowTap(group, { kind: "proxyGroup", id: "pg-other" })).toBe("activate");
  });

  it("manages the connection when the tapped group is already active", () => {
    expect(groupRowTap(group, { kind: "proxyGroup", id: "pg-1" })).toBe("manage");
  });
});
