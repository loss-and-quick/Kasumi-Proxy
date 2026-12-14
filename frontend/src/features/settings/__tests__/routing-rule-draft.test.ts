import { describe, expect, it } from "vitest";
import type { RoutingRule } from "../../../generated/bindings";
import { makeDraft, ruleTargetForDraft } from "../RoutingRuleSheet";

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

  it("projects a typed profile id back into the picker field", () => {
    const draft = makeDraft(
      rule({ outboundTag: "", target: { kind: "profile", id: "group:foo" } }),
      new Set(["group:foo"]),
    );
    expect(draft.outboundTag).toBe("group:foo");
    expect(draft.targetGroupId).toBeNull();
  });
});

describe("ruleTargetForDraft", () => {
  it("always writes an explicit typed target, replacing a group destination atomically", () => {
    expect(ruleTargetForDraft({ targetGroupId: "foo", outboundTag: "group:foo" })).toEqual({
      kind: "proxyGroup",
      id: "foo",
    });
    // Switching the picker from the group to the profile literally named
    // group:foo must write the profile target, never omit it (which would
    // merge over the old group target in the store patch).
    expect(ruleTargetForDraft({ targetGroupId: null, outboundTag: "group:foo" })).toEqual({
      kind: "profile",
      id: "group:foo",
    });
    expect(ruleTargetForDraft({ targetGroupId: null, outboundTag: "proxy" })).toEqual({
      kind: "active",
    });
    expect(ruleTargetForDraft({ targetGroupId: null, outboundTag: "direct" })).toEqual({
      kind: "direct",
    });
    expect(ruleTargetForDraft({ targetGroupId: null, outboundTag: "block" })).toEqual({
      kind: "block",
    });
  });
});
