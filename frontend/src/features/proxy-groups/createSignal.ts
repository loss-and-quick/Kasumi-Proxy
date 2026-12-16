// ============================================================
// features/proxy-groups/createSignal.ts
// The contextual "+" create request for proxy groups, as a tiny
// request/acknowledge state machine owned by the Profiles screen.
//
// Pressing "+" records a request; the manager acknowledges the exact
// signal it opened the editor for, and only then is the request consumed.
// A request therefore stays pending across the manager's lazy load (it is
// consumed by acknowledgement, not by pressing), and once consumed it can
// never reopen the editor on a later remount of the manager.
// ============================================================

export type CreateSignalState = {
  /** Last signal issued by a "+" press. */
  requested: number;
  /** Last signal the manager acknowledged by opening the editor for it. */
  consumed: number;
};

export const initialCreateSignalState: CreateSignalState = { requested: 0, consumed: 0 };

/** A "+" press in the proxy-groups section: issue the next signal. */
export function requestCreate(state: CreateSignalState): CreateSignalState {
  return { requested: state.requested + 1, consumed: state.consumed };
}

/** The manager opened the editor for `signal`: acknowledge exactly that one.
 *  A stale acknowledgement (an older signal than the latest request) must
 *  not clear the newer pending request. */
export function consumeCreate(state: CreateSignalState, signal: number): CreateSignalState {
  return signal > state.consumed ? { requested: state.requested, consumed: signal } : state;
}

/** The signal still waiting to be acknowledged, or 0 when none is. This is
 *  what the manager is given: 0 on every mount after consumption, so leaving
 *  and re-entering the section cannot reopen the editor by itself. */
export function pendingCreateSignal(state: CreateSignalState): number {
  return state.requested > state.consumed ? state.requested : 0;
}
