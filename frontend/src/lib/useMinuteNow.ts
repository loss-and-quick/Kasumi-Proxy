import { useSyncExternalStore } from "react";
import { minuteClock, syncMinuteNow } from "./minuteClock";

export { syncMinuteNow };

export function useMinuteNow(): number {
  return useSyncExternalStore(
    minuteClock.subscribe,
    minuteClock.getSnapshot,
    minuteClock.getSnapshot,
  );
}
