export function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/** A failed write the store has already told the user about, so a caller that
 *  catches it for control flow doesn't toast it a second time. */
export class ReportedError extends Error {
  constructor(cause: unknown) {
    super(errorMessage(cause));
    this.name = "ReportedError";
  }
}

export const wasReported = (error: unknown): boolean => error instanceof ReportedError;

/** Pending-write storage could not be read in time; dispatching under a fresh
 *  request id would risk double-applying a committed-but-unacknowledged edit. */
export class PendingWritesUnreadableError extends Error {
  constructor() {
    super("Cannot safely allocate a request id while pending writes are unreadable");
    this.name = "PendingWritesUnreadableError";
  }
}
