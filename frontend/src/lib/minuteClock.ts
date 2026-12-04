export interface MinuteClock {
  subscribe(listener: () => void): () => void;
  getSnapshot(): number;
  /** Move the clock to a value (default: current now()) and notify subscribers. */
  syncNow(value?: number): void;
}

interface MinuteClockDeps {
  now: () => number;
  setTimeout: (fn: () => void, ms: number) => ReturnType<typeof globalThis.setTimeout>;
  clearTimeout: (id: ReturnType<typeof globalThis.setTimeout>) => void;
}

function msUntilNextMinute(value: number): number {
  return 60_000 - (value % 60_000);
}

export function createMinuteClock(deps: MinuteClockDeps): MinuteClock {
  let current = deps.now();
  let timer: ReturnType<typeof globalThis.setTimeout> | null = null;
  const listeners = new Set<() => void>();

  function notify() {
    for (const listener of listeners) listener();
  }

  function schedule() {
    if (timer != null || listeners.size === 0) return;
    timer = deps.setTimeout(
      () => {
        timer = null;
        current = deps.now();
        notify();
        schedule();
      },
      Math.max(1, msUntilNextMinute(current)),
    );
  }

  function subscribe(listener: () => void) {
    listeners.add(listener);
    if (listeners.size === 1) {
      // Sync once on first subscription so a long-idle tab or a fake-timer jump
      // does not show a stale relative time until the next minute boundary.
      current = deps.now();
    }
    schedule();
    return () => {
      listeners.delete(listener);
      if (listeners.size === 0 && timer != null) {
        deps.clearTimeout(timer);
        timer = null;
      }
    };
  }

  return {
    subscribe,
    getSnapshot: () => current,
    syncNow(value = deps.now()) {
      current = value;
      notify();
    },
  };
}

export const minuteClock = createMinuteClock({
  now: () => Date.now(),
  setTimeout: (fn, ms) => globalThis.setTimeout(fn, ms),
  clearTimeout: (id) => globalThis.clearTimeout(id),
});

export function syncMinuteNow(value = Date.now()) {
  minuteClock.syncNow(value);
}
