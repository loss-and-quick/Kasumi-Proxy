import { describe, expect, it } from "vitest";
import { beginNameDraft, nameDraftSubmission } from "../BlockNameField";

describe("block name draft", () => {
  it("keeps the revision captured when editing started", () => {
    const draft = beginNameDraft(null, "b1", "original", 4);
    const typed = { ...draft, text: "alpha" };
    // A remote rename lands while alpha is uncommitted: the draft and its
    // base revision survive, so the guarded save conflicts instead of
    // overwriting beta from the newer snapshot.
    const afterRemote = beginNameDraft(typed, "b1", "beta", 5);
    expect(afterRemote).toBe(typed);
    expect(nameDraftSubmission(afterRemote)).toEqual({
      id: "b1",
      name: "alpha",
      revision: 4,
    });
  });

  it("submits nothing for an unchanged or blank name", () => {
    const draft = beginNameDraft(null, "b1", "original", 4);
    expect(nameDraftSubmission(draft)).toBeNull();
    expect(nameDraftSubmission({ ...draft, text: " original " })).toBeNull();
    expect(nameDraftSubmission({ ...draft, text: "   " })).toBeNull();
    expect(nameDraftSubmission({ ...draft, text: " renamed " })).toEqual({
      id: "b1",
      name: "renamed",
      revision: 4,
    });
  });

  it("starts a fresh draft for another block", () => {
    const draft = beginNameDraft(null, "b1", "original", 4);
    expect(beginNameDraft(draft, "b2", "other", 9)).toEqual({
      blockId: "b2",
      initial: "other",
      revision: 9,
      text: "other",
    });
  });
});
