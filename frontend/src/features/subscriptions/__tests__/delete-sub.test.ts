import { describe, expect, it, vi } from "vitest";
import { ReportedError } from "../../../store/errors";
import { deleteSubscription } from "../delete-sub";

const messages = { deleted: "Subscription deleted", error: (e: string) => `Service error: ${e}` };

describe("deleteSubscription", () => {
  it("reports the deletion once the removal went through", async () => {
    const notify = vi.fn();
    await deleteSubscription(async () => {}, notify, messages);
    expect(notify.mock.calls).toEqual([["Subscription deleted"]]);
  });

  it("announces no deletion when the removal fails, leaving the store's message", async () => {
    const notify = vi.fn();
    await deleteSubscription(
      async () => {
        throw new ReportedError(new Error("stop failed"));
      },
      notify,
      messages,
    );
    // The store already said what went wrong; a success toast would contradict it.
    expect(notify).not.toHaveBeenCalled();
  });

  it("says why when the removal fails unreported", async () => {
    const notify = vi.fn();
    await deleteSubscription(
      async () => {
        throw new Error("stop failed");
      },
      notify,
      messages,
    );
    expect(notify.mock.calls).toEqual([["Service error: stop failed"]]);
  });
});
