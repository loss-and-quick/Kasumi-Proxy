import { describe, expect, it, vi } from "vitest";
import { canSaveRouteDraft } from "../routeSave";

describe("canSaveRouteDraft", () => {
  it("notifies and prevents both save and close when an edited route was missing at open", () => {
    const notify = vi.fn();
    const save = vi.fn();
    const close = vi.fn();
    if (canSaveRouteDraft("deleted", false, notify)) {
      save();
      close();
    }
    expect(notify).toHaveBeenCalledOnce();
    expect(save).not.toHaveBeenCalled();
    expect(close).not.toHaveBeenCalled();
  });

  it("admits an existing route or an explicit create", () => {
    const notify = vi.fn();
    expect(canSaveRouteDraft("existing", true, notify)).toBe(true);
    expect(canSaveRouteDraft(null, false, notify)).toBe(true);
    expect(notify).not.toHaveBeenCalled();
  });
});
