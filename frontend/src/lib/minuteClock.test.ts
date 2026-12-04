import { afterEach, describe, expect, it, vi } from "vitest";
import { createMinuteClock } from "./minuteClock";

function makeClock(start: number) {
  let now = start;
  const clock = createMinuteClock({
    now: () => now,
    setTimeout: (fn, ms) => globalThis.setTimeout(fn, ms),
    clearTimeout: (id) => globalThis.clearTimeout(id),
  });
  return {
    clock,
    setNow(value: number) {
      now = value;
    },
  };
}

afterEach(() => {
  vi.useRealTimers();
});

describe("createMinuteClock", () => {
  it("returns the current time as snapshot and notifies on syncNow", () => {
    vi.useFakeTimers();
    const base = 1_700_000_000_000;
    vi.setSystemTime(base);
    const { clock } = makeClock(base);
    const listener = vi.fn();
    clock.subscribe(listener);

    expect(clock.getSnapshot()).toBe(base);

    clock.syncNow(base + 90_000);
    expect(clock.getSnapshot()).toBe(base + 90_000);
    expect(listener).toHaveBeenCalledTimes(1);
  });

  it("notifies subscribers at the next minute boundary", () => {
    vi.useFakeTimers();
    const base = 1_700_000_000_000 - (1_700_000_000_000 % 60_000);
    vi.setSystemTime(base);
    const { clock, setNow } = makeClock(base);
    const listener = vi.fn();
    clock.subscribe(listener);

    setNow(base + 60_000);
    vi.advanceTimersByTime(60_000);

    expect(clock.getSnapshot()).toBe(base + 60_000);
    expect(listener).toHaveBeenCalledTimes(1);
  });

  it("syncs to current now on first subscription after idle time", () => {
    vi.useFakeTimers();
    const base = 1_700_000_000_000;
    vi.setSystemTime(base);
    const { clock, setNow } = makeClock(base);

    setNow(base + 5 * 60_000);
    vi.setSystemTime(base + 5 * 60_000);
    clock.subscribe(() => {});

    expect(clock.getSnapshot()).toBe(base + 5 * 60_000);
  });

  it("clears the timer when the last subscriber unsubscribes", () => {
    vi.useFakeTimers();
    const base = 1_700_000_000_000 - (1_700_000_000_000 % 60_000);
    vi.setSystemTime(base);
    const { clock, setNow } = makeClock(base);
    const listener = vi.fn();
    const unsubscribe = clock.subscribe(listener);

    unsubscribe();
    setNow(base + 60_000);
    vi.advanceTimersByTime(60_000);

    expect(listener).not.toHaveBeenCalled();
  });
});
