import { describe, expect, it } from "vitest";
import type { ServiceState, ServiceStatus } from "../bridge";
import { isCoreRunning, isServiceUp, isStoppable } from "../bridge";

const status = (state: ServiceState, engine: ServiceStatus["engine"]): ServiceStatus =>
  ({
    state,
    engine,
    core: "",
    activeId: null,
    uploadBytes: 0,
    downloadBytes: 0,
    uptimeSec: 0,
    pendingRestart: false,
    latencyMs: null,
    tetherOffloadBypass: false,
  }) as ServiceStatus;

describe("service state helpers", () => {
  it("counts every live run state as up", () => {
    for (const state of ["connecting", "connected", "noInternet"] as const) {
      expect(isServiceUp(state)).toBe(true);
    }
    expect(isServiceUp("stopped")).toBe(false);
    expect(isServiceUp("failed")).toBe(false);
  });

  it("sees the engine of a data path that failed closed on an unreadable state", () => {
    // The saved state cannot be read, so the run state fails closed — but the core is
    // running, and the user has to be able to stop it.
    const failed = status("failed", "xray");
    expect(isServiceUp(failed.state)).toBe(false);
    expect(isCoreRunning(failed)).toBe(true);

    // Nothing running, nothing to stop.
    expect(isCoreRunning(status("failed", null))).toBe(false);
    expect(isCoreRunning(status("stopped", null))).toBe(false);
  });

  it("leaves Stop enabled when readiness does not apply to it", () => {
    // The Stop button is disabled by `busy` alone (plus readiness for Start): a core a
    // failed-closed state made `failed` is still stoppable when `ready` is false.
    const failedButRunning = status("failed", "xray");
    const stoppable = isStoppable(failedButRunning, false);
    const ready = false;
    const busy = false;
    expect(stoppable).toBe(true);
    expect(busy || (!stoppable && !ready)).toBe(false);
    // Start still needs readiness.
    expect(busy || (!isStoppable(status("stopped", null), false) && !ready)).toBe(true);
  });

  it("offers Stop while a core runs, even when the run state failed closed", () => {
    // The state file cannot be read, so the run state fails closed — but the core is
    // up, and leaving it unstoppable would strand a running tunnel.
    expect(isStoppable(status("failed", "xray"), false)).toBe(true);
    expect(isStoppable(status("connecting", "xray"), false)).toBe(true);
    expect(isStoppable(status("connected", "xray"), false)).toBe(true);

    // Nothing to stop, or an action of ours already in flight.
    expect(isStoppable(status("failed", null), false)).toBe(false);
    expect(isStoppable(status("stopped", null), false)).toBe(false);
    expect(isStoppable(status("connected", "xray"), true)).toBe(false);
  });
});
