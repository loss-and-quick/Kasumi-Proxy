import { useSyncExternalStore } from "react";

let now = Date.now();
let timer: ReturnType<typeof setTimeout> | null = null;
const listeners = new Set<() => void>();

function msUntilNextMinute(value: number): number {
  return 60_000 - (value % 60_000);
}

function schedule() {
  if (timer != null || listeners.size === 0) return;
  timer = setTimeout(
    () => {
      timer = null;
      now = Date.now();
      for (const listener of listeners) listener();
      schedule();
    },
    Math.max(1, msUntilNextMinute(now)),
  );
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  if (listeners.size === 1) {
    // Sync once on first subscription so a long-idle tab or a fake-timer jump
    // does not show a stale relative time until the next minute boundary.
    now = Date.now();
  }
  schedule();
  return () => {
    listeners.delete(listener);
    if (listeners.size === 0 && timer != null) {
      clearTimeout(timer);
      timer = null;
    }
  };
}

function getSnapshot() {
  return now;
}

export function useMinuteNow(): number {
  return useSyncExternalStore(subscribe, getSnapshot, getSnapshot);
}

/** Test helper: move the shared clock forward and notify subscribers. */
export function syncMinuteNow(value = Date.now()) {
  now = value;
  for (const listener of listeners) listener();
}
