import { describe, expect, it } from "vitest";
import { assertStableRevision } from "../revision-guard";

describe("assertStableRevision", () => {
  it("returns the revision when the caller and the snapshot agree", () => {
    expect(assertStableRevision(3, 3, 3)).toBe(3);
  });

  it("rejects a caller that resolved at another revision", () => {
    expect(() => assertStableRevision(2, 3, 3)).toThrow(/expected revision 2, found 3/);
  });

  it("rejects a revision that moved while the operation awaited", () => {
    // Mid-await mutation: read at 3, the state committed 4 before the reply.
    expect(() => assertStableRevision(3, 3, 4)).toThrow(/expected revision 3, found 4/);
  });
});
