import { describe, expect, it } from "vitest";
import type { RouteTarget } from "../../../generated/bindings";
import { translate } from "../../../i18n";
import type { ProfileLabels } from "../../profiles/labels";
import { outboundLabel, outboundParts, routeTargetLabel } from "../labels";

const t = (key: Parameters<typeof translate>[1], vars?: Parameters<typeof translate>[2]) =>
  translate("en", key, vars);

const labels = new Map([
  [
    "group:foo",
    {
      id: "group:foo",
      name: "Profile Foo",
      detail: ["trojan", "a.example:443"],
    },
  ],
  [
    "p-plain",
    {
      id: "p-plain",
      name: "Plain",
      detail: ["vless", "b.example:443"],
    },
  ],
]) as unknown as ProfileLabels;

const groups = [{ id: "foo", name: "Group Foo" }];

describe("routeTargetLabel", () => {
  it("names a typed profile target by the profile, not the colliding group", () => {
    const target: RouteTarget = { kind: "profile", id: "group:foo" };
    expect(routeTargetLabel(target, t, labels, groups)).toBe(
      "Profile Foo (trojan · a.example:443)",
    );
  });

  it("names a typed group target by the group, not the colliding profile", () => {
    const target: RouteTarget = { kind: "proxyGroup", id: "foo" };
    expect(routeTargetLabel(target, t, labels, groups)).toBe("Group Foo");
  });

  it("names builtins and deleted targets", () => {
    expect(routeTargetLabel({ kind: "active" }, t, labels, groups)).toBe("Proxy");
    expect(routeTargetLabel({ kind: "direct" }, t, labels, groups)).toBe("Direct");
    expect(routeTargetLabel({ kind: "proxyGroup", id: "gone" }, t, labels, groups)).toBe(
      "Proxy (profile deleted)",
    );
  });
});

describe("legacy outbound naming precedence", () => {
  it("resolves a colliding legacy tag to the stored profile, like the backend", () => {
    expect(outboundParts("group:foo", t, labels, groups).title).toBe("Profile Foo");
    expect(outboundLabel("group:foo", t, labels, groups)).toBe(
      "Profile Foo (trojan · a.example:443)",
    );
  });

  it("still names a group when no profile owns the tag", () => {
    const noCollision = new Map() as unknown as ProfileLabels;
    expect(outboundParts("group:foo", t, noCollision, groups).title).toBe("Group Foo");
  });
});
