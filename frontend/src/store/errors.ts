import type { CommandError, CommandErrorCode } from "../generated/bindings";

/** A failed backend call, carrying the machine-readable code the transports send.
 *  Callers branch on `code`; `message` is human-readable context only. */
export class CommandFailure extends Error {
  readonly code: CommandErrorCode;

  constructor(code: CommandErrorCode, message: string) {
    super(message);
    this.name = "CommandFailure";
    this.code = code;
  }
}

/** The error the backend sent, as `{ code, message }` on both the WS reply and the
 *  Tauri IPC result. */
export const commandFailure = (error: CommandError): CommandFailure =>
  new CommandFailure(error.code, error.message);

/** Whether a transport payload really carries the `{ code, message }` shape. A
 *  native Tauri or socket failure can arrive as a plain string, and its text must
 *  survive instead of becoming a typed failure with an undefined code. */
export function isCommandError(value: unknown): value is CommandError {
  if (typeof value !== "object" || value === null) return false;
  const { code, message } = value as Partial<CommandError>;
  return typeof code === "string" && typeof message === "string";
}

/** The code of a failed call, or `null` for a failure that carries none (a closed
 *  socket, a local throw). */
export function errorCode(error: unknown): CommandErrorCode | null {
  return error instanceof CommandFailure ? error.code : null;
}

/** Whether the failure says this build cannot read the stored state because it was
 *  written by a newer one — the case where the user has to update the app rather
 *  than retry. */
export const isStateSchemaTooNew = (error: unknown): boolean =>
  errorCode(error) === "stateSchemaTooNew";

/** Whether the stored state could not be read at all: corrupt, unreadable, or from a
 *  schema this build refuses. Anything that would write over it must stop instead. */
export const isStateUnreadable = (error: unknown): boolean => {
  const code = errorCode(error);
  return code === "stateUnreadable" || code === "stateSchemaTooNew";
};

/** Whether the update was superseded: the subscription was repointed while its
 *  fetch was in flight, so the failure belongs to the old source. Nothing may be
 *  recorded against the replacement subscription, and no success may be reported. */
export const isSuperseded = (error: unknown): boolean => errorCode(error) === "superseded";

/** Whether saving the fetch error itself failed. The fetch failure is still shown,
 *  but it must not be recorded against the subscription by id. */
export const isErrorSaveFailed = (error: unknown): boolean =>
  errorCode(error) === "errorSaveFailed";

export function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/** A failed write the store has already told the user about, so a caller that
 *  catches it for control flow doesn't toast it a second time. `canonical`
 *  settles when that write's canonical re-read does: true once a snapshot was
 *  rendered, false when the read failed. A relative edit must not be applied
 *  before it confirms the order the edit addresses. */
export class ReportedError extends Error {
  readonly canonical: Promise<boolean> | null;

  constructor(cause: unknown, canonical: Promise<boolean> | null = null) {
    super(errorMessage(cause));
    this.name = "ReportedError";
    this.canonical = canonical;
  }
}

/** The canonical re-read still running after a failed write, when the failure
 *  carries one. Structural rather than `instanceof`: a test or a rebuilt store
 *  module can hold a second copy of this class. */
export const canonicalRecovery = (error: unknown): Promise<boolean> | null => {
  if (typeof error !== "object" || error === null || !("canonical" in error)) return null;
  const canonical = (error as { canonical?: unknown }).canonical;
  return canonical instanceof Promise ? canonical : null;
};

export const wasReported = (error: unknown): boolean => error instanceof ReportedError;

/** A dependent write refused because canonical state could not be confirmed. */
export class UnconfirmedState extends ReportedError {
  constructor() {
    super(new Error("state not confirmed"));
    this.name = "UnconfirmedState";
  }
}

export const isUnconfirmedState = (error: unknown): boolean =>
  error instanceof UnconfirmedState ||
  (error instanceof Error && error.name === "UnconfirmedState");
