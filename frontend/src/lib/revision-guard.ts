import { CommandFailure } from "../store/errors";

/**
 * Bind a read-then-act operation to one state revision: the caller's expected
 * revision must match the snapshot it read, and the revision must not move
 * while the operation runs. Returns the validated revision. Used by the mock
 * bridge so its diagnostic scope is a snapshot, not a read of two moments.
 */
export function assertStableRevision(expected: number, before: number, after: number): number {
  if (expected !== before) {
    throw new CommandFailure(
      "revisionConflict",
      `state changed concurrently (expected revision ${expected}, found ${before})`,
    );
  }
  if (after !== before) {
    throw new CommandFailure(
      "revisionConflict",
      `state changed concurrently (expected revision ${before}, found ${after})`,
    );
  }
  return before;
}
