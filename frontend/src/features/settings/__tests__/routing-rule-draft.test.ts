import { describe, expect, it } from "vitest";
import type { RoutingRule } from "../../../generated/bindings";
import { makeDraft } from "../RoutingRuleSheet";

const rule = (patch: Partial<RoutingRule>): RoutingRule =>
  ({
    id: "r1",
    remarks: "Rule",
    enabled: true,
    outboundTag: "proxy",
    ...patch,
  }) as RoutingRule;

describe("makeDraft target preservation", () => {
  it("keeps an explicit typed profile target named group:foo a profile, not a group", () => {
    const draft = makeDraft(
      rule({
        outboundTag: "group:foo",
        target: { kind: "profile", id: "group:foo" },
      }),
      new Set(["group:foo"]),
    );
    expect(draft.targetGroupId).toBeNull();
    expect(draft.outboundTag).toBe("group:foo");
  });

  it("keeps an explicit typed group target a group even when a profile shares the legacy tag", () => {
    const draft = makeDraft(
      rule({
        outboundTag: "group:foo",
        target: { kind: "proxyGroup", id: "foo" },
      }),
      new Set(["group:foo"]),
    );
    expect(draft.targetGroupId).toBe("foo");
  });

  it("decodes a legacy group tag only when no typed target exists and no profile owns the tag", () => {
    expect(makeDraft(rule({ outboundTag: "group:foo" }), new Set()).targetGroupId).toBe("foo");
    expect(
      makeDraft(rule({ outboundTag: "group:foo" }), new Set(["group:foo"])).targetGroupId,
    ).toBeNull();
  });
});
