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
    expect(draft.target).toEqual({ kind: "profile", id: "group:foo" });
    expect(draft.outboundTag).toBe("group:foo");
  });

  it("keeps an explicit typed profile target named active a profile, not the builtin", () => {
    const draft = makeDraft(
      rule({ outboundTag: "", target: { kind: "profile", id: "active" } }),
      new Set(["active"]),
    );
    expect(draft.target).toEqual({ kind: "profile", id: "active" });
    expect(ruleTargetForDraft(draft)).toEqual({ kind: "profile", id: "active" });
  });

  it("keeps an explicit typed group target a group even when a profile shares the legacy tag", () => {
    const draft = makeDraft(
      rule({
        outboundTag: "group:foo",
        target: { kind: "proxyGroup", id: "foo" },
      }),
      new Set(["group:foo"]),
    );
    expect(draft.target).toEqual({ kind: "proxyGroup", id: "foo" });
  });

  it("decodes a legacy group tag only when no typed target exists and no profile owns the tag", () => {
    expect(makeDraft(rule({ outboundTag: "group:foo" }), new Set()).target).toEqual({
      kind: "proxyGroup",
      id: "foo",
    });
    expect(makeDraft(rule({ outboundTag: "group:foo" }), new Set(["group:foo"])).target).toEqual({
      kind: "profile",
      id: "group:foo",
    });
  });

  it("projects a typed profile id back into the picker field", () => {
    const draft = makeDraft(
      rule({ outboundTag: "", target: { kind: "profile", id: "group:foo" } }),
      new Set(["group:foo"]),
    );
    expect(draft.outboundTag).toBe("group:foo");
    expect(draft.target).toEqual({ kind: "profile", id: "group:foo" });
  });
});

describe("ruleTargetForDraft", () => {
  it("returns the draft's explicit typed target unchanged", () => {
    expect(ruleTargetForDraft({ target: { kind: "proxyGroup", id: "foo" } })).toEqual({
      kind: "proxyGroup",
      id: "foo",
    });
    // Switching the picker from the group to the profile literally named
    // group:foo writes the profile target, never an omission that would
    // merge over the old group target in the store patch.
    expect(ruleTargetForDraft({ target: { kind: "profile", id: "group:foo" } })).toEqual({
      kind: "profile",
      id: "group:foo",
    });
    expect(ruleTargetForDraft({ target: { kind: "active" } })).toEqual({ kind: "active" });
    expect(ruleTargetForDraft({ target: { kind: "direct" } })).toEqual({ kind: "direct" });
    expect(ruleTargetForDraft({ target: { kind: "block" } })).toEqual({ kind: "block" });
  });
});
