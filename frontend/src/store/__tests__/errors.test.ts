import { describe, expect, it } from "vitest";

import {
  CommandFailure,
  errorCode,
  errorMessage,
  isCommandError,
  isErrorSaveFailed,
  isRestartFailed,
  isStateSchemaTooNew,
  isStateUnreadable,
  isSuperseded,
} from "../errors";

describe("CommandFailure", () => {
  it("keeps the code the backend sent", () => {
    const e = new CommandFailure(
      "stateUnreadable",
      "cannot read /data/app-state.json: Permission denied",
    );
    expect(e.code).toBe("stateUnreadable");
    expect(e.message).toBe("cannot read /data/app-state.json: Permission denied");
  });
});

describe("errorCode", () => {
  it("returns the code of a backend failure", () => {
    expect(errorCode(new CommandFailure("stateSchemaTooNew", "newer"))).toBe("stateSchemaTooNew");
  });

  it("returns null for a failure that carries no code", () => {
    expect(errorCode(new Error("the daemon stopped responding"))).toBeNull();
    expect(errorCode("plain string")).toBeNull();
    expect(errorCode(undefined)).toBeNull();
  });
});

describe("isSuperseded", () => {
  it("is true only for the superseded code", () => {
    expect(isSuperseded(new CommandFailure("superseded", "source changed"))).toBe(true);
    expect(isSuperseded(new CommandFailure("stateUnreadable", "corrupt"))).toBe(false);
    expect(isSuperseded(new Error("other"))).toBe(false);
  });
});

describe("isRestartFailed", () => {
  it("is true only for the restart-failed code", () => {
    expect(isRestartFailed(new CommandFailure("restartFailed", "restart failed"))).toBe(true);
    expect(isRestartFailed(new CommandFailure("superseded", "source changed"))).toBe(false);
    expect(isRestartFailed(new Error("other"))).toBe(false);
  });
});

describe("isErrorSaveFailed", () => {
  it("is true only for the error-save-failed code", () => {
    expect(isErrorSaveFailed(new CommandFailure("errorSaveFailed", "could not save"))).toBe(true);
    expect(isErrorSaveFailed(new CommandFailure("superseded", "source changed"))).toBe(false);
    expect(isErrorSaveFailed(new Error("other"))).toBe(false);
  });
});

describe("isStateSchemaTooNew", () => {
  it("is true only for the too-new schema code", () => {
    expect(isStateSchemaTooNew(new CommandFailure("stateSchemaTooNew", "newer"))).toBe(true);
    expect(isStateSchemaTooNew(new CommandFailure("stateUnreadable", "corrupt"))).toBe(false);
    expect(isStateSchemaTooNew(new Error("other"))).toBe(false);
  });
});

describe("isStateUnreadable", () => {
  it("covers every read failure that must stop a write", () => {
    expect(isStateUnreadable(new CommandFailure("stateUnreadable", "corrupt"))).toBe(true);
    expect(isStateUnreadable(new CommandFailure("stateSchemaTooNew", "newer"))).toBe(true);
    expect(isStateUnreadable(new CommandFailure("outcomeUnknown", "other"))).toBe(false);
  });
});

describe("errorMessage", () => {
  it("reads the message of an Error and stringifies anything else", () => {
    expect(errorMessage(new CommandFailure("stateUnreadable", "corrupt"))).toBe("corrupt");
    expect(errorMessage("plain string")).toBe("plain string");
  });
});

describe("isCommandError", () => {
  it("accepts only the backend's { code, message } shape", () => {
    expect(isCommandError({ code: "stateUnreadable", message: "corrupt" })).toBe(true);
    // A native transport failure keeps its own text: it is not a typed failure.
    expect(isCommandError("channel closed")).toBe(false);
    expect(isCommandError({ message: "no code" })).toBe(false);
    expect(isCommandError({ code: "stateUnreadable" })).toBe(false);
    expect(isCommandError(null)).toBe(false);
    expect(isCommandError(undefined)).toBe(false);
  });
});
