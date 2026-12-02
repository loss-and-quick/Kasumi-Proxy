import { describe, expect, it } from "vitest";
import type { Subscription } from "../../../lib/bridge";
import { runExclusiveSessionAction, savedName, saveSubEditorSession } from "../sub-edit";

const opened = (remarks: string, manualTitle: boolean): Subscription => ({
  id: "s1",
  remarks,
  url: "https://sub.example.org/s/abc",
  enabled: true,
  groupId: null,
  autoUpdate: false,
  interval: 90,
  allowInsecure: false,
  userAgent: "",
  filter: "",
  updateMode: "auto",
  lastUpdated: "",
  count: 0,
  manualTitle,
  intervalOverride: false,
  bodyEncrypted: false,
  insecureByProvider: false,
  allowProviderConfigs: false,
});

describe("savedName", () => {
  it("sends an untouched name back as it was opened", () => {
    const sub = opened("Old Title ", false);
    expect(savedName("Old Title ", sub, "Old Title", "Old Title")).toEqual({
      remarks: "Old Title ",
      manualTitle: false,
    });
    const own = opened("Mine", true);
    expect(savedName("Mine", own, "Mine", "Mine")).toEqual({ remarks: "Mine", manualTitle: true });
  });

  it("marks a typed name as the user's and the default as not", () => {
    const sub = opened("Old Title", false);
    expect(savedName("Mine", sub, "Mine", "Old Title")).toEqual({
      remarks: "Mine",
      manualTitle: true,
    });
    expect(savedName("", sub, "Old Title", "Old Title")).toEqual({
      remarks: "Old Title",
      manualTitle: false,
    });
    expect(savedName("", null, "sub.example.org", "sub.example.org")).toEqual({
      remarks: "sub.example.org",
      manualTitle: false,
    });
  });
});

describe("runExclusiveSessionAction", () => {
  it("blocks overlapping actions across the shared lock and keeps busy true until completion", async () => {
    const actionRef = { current: false };
    const sessionRef = { current: 1 };
    const busyStates: boolean[] = [];
    let releaseFirst!: () => void;
    const firstGate = new Promise<void>((r) => {
      releaseFirst = r;
    });

    const first = runExclusiveSessionAction(
      actionRef,
      sessionRef,
      (b) => busyStates.push(b),
      async () => {
        await firstGate;
      },
    );
    expect(actionRef.current).toBe(true);
    expect(busyStates).toEqual([true]);

    // A second action (e.g. withdrawConfigs while submit is awaiting) is rejected immediately.
    let secondRan = false;
    const second = await runExclusiveSessionAction(
      actionRef,
      sessionRef,
      (b) => busyStates.push(b),
      async () => {
        secondRan = true;
      },
    );
    expect(second).toBe(false);
    expect(secondRan).toBe(false);
    expect(busyStates).toEqual([true]);

    releaseFirst();
    expect(await first).toBe(true);
    expect(actionRef.current).toBe(false);
    expect(busyStates).toEqual([true, false]);
  });

  it("does not clear a newer session's lock or busy state when an older session settles", async () => {
    const actionRef = { current: false };
    const sessionRef = { current: 1 };
    const busyStates: boolean[] = [];
    let releaseStale!: () => void;
    const staleGate = new Promise<void>((r) => {
      releaseStale = r;
    });

    const stale = runExclusiveSessionAction(
      actionRef,
      sessionRef,
      (b) => busyStates.push(b),
      async (isCurrent) => {
        await staleGate;
        expect(isCurrent()).toBe(false);
      },
    );

    // Sheet reopens: session increments and lock resets for the new session.
    sessionRef.current += 1;
    actionRef.current = false;
    let releaseFresh!: () => void;
    const freshGate = new Promise<void>((r) => {
      releaseFresh = r;
    });
    const fresh = runExclusiveSessionAction(
      actionRef,
      sessionRef,
      (b) => busyStates.push(b),
      async (isCurrent) => {
        await freshGate;
        expect(isCurrent()).toBe(true);
      },
    );

    releaseStale();
    await stale;
    expect(actionRef.current).toBe(true);
    expect(busyStates).toEqual([true, true]);

    releaseFresh();
    await fresh;
    expect(actionRef.current).toBe(false);
    expect(busyStates).toEqual([true, true, false]);
  });
});

describe("saveSubEditorSession", () => {
  it("does not close a newer editor or add sheet when a cancelled save resolves", async () => {
    const editSessionRef = { current: 0 };
    let edit: string | null = null;
    let addOpen = true;
    const openEditor = (target: string | null) => {
      editSessionRef.current += 1;
      edit = target;
    };

    // Open editor A ("new" draft 1) and start saving.
    openEditor("new");
    let resolveSaveA!: () => void;
    const saveA = saveSubEditorSession({
      editSessionRef,
      isNew: true,
      save: () =>
        new Promise<void>((r) => {
          resolveSaveA = r;
        }),
      closeEditor: () => openEditor(null),
      closeAddSheet: () => {
        addOpen = false;
      },
      onSaved: () => {},
      onError: () => {},
    });

    // Cancel editor A and open editor B (a second "new" draft) while A's save is pending.
    openEditor(null);
    openEditor("new");
    expect(edit).toBe("new");
    expect(addOpen).toBe(true);

    // Resolving A's save must not close editor B or the add sheet.
    resolveSaveA();
    await saveA;
    expect(edit).toBe("new");
    expect(addOpen).toBe(true);

    // Saving editor B without cancelling closes both editor B and the add sheet.
    await saveSubEditorSession({
      editSessionRef,
      isNew: true,
      save: async () => {},
      closeEditor: () => openEditor(null),
      closeAddSheet: () => {
        addOpen = false;
      },
      onSaved: () => {},
      onError: () => {},
    });
    expect(edit).toBeNull();
    expect(addOpen).toBe(false);
  });
});
