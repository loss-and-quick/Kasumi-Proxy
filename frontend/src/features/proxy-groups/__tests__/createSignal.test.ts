import { describe, expect, it } from "vitest";
import {
  consumeCreate,
  initialCreateSignalState,
  pendingCreateSignal,
  requestCreate,
} from "../createSignal";

describe("createSignal state machine", () => {
  it("has nothing pending initially", () => {
    expect(pendingCreateSignal(initialCreateSignalState)).toBe(0);
  });

  it("keeps a press pending until the manager acknowledges it", () => {
    const pressed = requestCreate(initialCreateSignalState);
    expect(pendingCreateSignal(pressed)).toBe(1);
    // Still pending on a later read (e.g. the manager mounting after its
    // lazy chunk arrives): only acknowledgement consumes it.
    expect(pendingCreateSignal(pressed)).toBe(1);

    const consumed = consumeCreate(pressed, 1);
    expect(pendingCreateSignal(consumed)).toBe(0);
  });

  it("does not reopen on remount after cancel/save consumed the request", () => {
    // "+" → editor opens (consume 1) → cancel/save → switch to an ordinary
    // group (manager unmounts) → back to Proxy groups (manager remounts
    // with the same parent state). Nothing is pending, so no editor.
    const afterConsume = consumeCreate(requestCreate(initialCreateSignalState), 1);
    expect(pendingCreateSignal(afterConsume)).toBe(0);
    expect(pendingCreateSignal(afterConsume)).toBe(0);
  });

  it("issues a fresh signal on the next press", () => {
    const consumed = consumeCreate(requestCreate(initialCreateSignalState), 1);
    const pressedAgain = requestCreate(consumed);
    expect(pendingCreateSignal(pressedAgain)).toBe(2);
  });

  it("ignores a stale acknowledgement for an older signal", () => {
    const pressedTwice = requestCreate(requestCreate(initialCreateSignalState));
    const afterStale = consumeCreate(pressedTwice, 1);
    expect(pendingCreateSignal(afterStale)).toBe(2);
    expect(pendingCreateSignal(consumeCreate(afterStale, 2))).toBe(0);
  });
});
