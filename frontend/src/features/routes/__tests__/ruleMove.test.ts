import { describe, expect, it } from "vitest";
import { resolveRuleMove } from "../ruleMove";

const base = (ids: string[], revision = 4) => ({ ids, revision });

describe("resolveRuleMove", () => {
  it("places the moved rule before its new follower", () => {
    expect(resolveRuleMove(base(["a", "b", "c"]), base(["a", "b", "c"]), "c", "a")).toEqual({
      from: 2,
      to: 0,
      placement: { kind: "before", id: "a" },
    });
  });

  it("uses an explicit append when the rule lands last", () => {
    expect(resolveRuleMove(base(["a", "b", "c"]), base(["a", "b", "c"]), "a", "c")).toEqual({
      from: 0,
      to: 2,
      placement: { kind: "append" },
    });
  });

  it("cancels when the list changed under the gesture", () => {
    expect(resolveRuleMove(base(["a", "b"]), base(["b", "a"]), "a", "b")).toBeNull();
    expect(resolveRuleMove(base(["a", "b"]), base(["a", "b"], 5), "a", "b")).toBeNull();
    expect(resolveRuleMove(base(["a"]), base(["a", "b"]), "a", "b")).toBeNull();
  });

  it("cancels a no-op or an id that is no longer shown", () => {
    expect(resolveRuleMove(base(["a", "b"]), base(["a", "b"]), "a", "a")).toBeNull();
    expect(resolveRuleMove(base(["a", "b"]), base(["a", "b"]), "gone", "a")).toBeNull();
    expect(resolveRuleMove(base(["a", "b"]), base(["a", "b"]), "a", "gone")).toBeNull();
  });
});
