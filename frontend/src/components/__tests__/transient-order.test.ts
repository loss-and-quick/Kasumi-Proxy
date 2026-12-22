import { describe, expect, it, vi } from "vitest";
import { projectOrder, routeOrderKey, ruleOrderKey, TransientOrderStore } from "../transient-order";

const ids = ["a", "b", "c"];
const route = routeOrderKey("work");
const rules = ruleOrderKey("work");

function deferred() {
  let resolve!: () => void;
  let reject!: (reason: Error) => void;
  const promise = new Promise<void>((ok, fail) => {
    resolve = ok;
    reject = fail;
  });
  return { promise, resolve, reject };
}

describe("transient list order", () => {
  it("shows the moved row immediately and releases the projection on acknowledgement", async () => {
    const store = new TransientOrderStore();
    const save = deferred();
    const changed = vi.fn();
    const unsubscribe = store.subscribe(changed);
    expect(store.move(route, ids, 1, 0, () => save.promise)).toBe(true);
    expect(store.ids(route, ids)).toEqual(["b", "a", "c"]);
    expect(store.ids(rules, ids)).toEqual(ids);
    expect(store.pending(route)).toBe(true);
    expect(changed).toHaveBeenCalledTimes(1);
    save.resolve();
    await save.promise;
    expect(store.getSnapshot().size).toBe(0);
    expect(store.ids(route, ["b", "a", "c"])).toEqual(["b", "a", "c"]);
    expect(changed).toHaveBeenCalledTimes(2);
    unsubscribe();
  });

  it("uses the latest rows when another edit lands during a drop", () => {
    expect(projectOrder(["a", "c", "d"], ["b", "c", "a"])).toEqual(["c", "d", "a"]);
    expect(projectOrder(["x", "y"], ids)).toEqual(["x", "y"]);
  });

  it("drops the projection without replaying a rejected save", async () => {
    const store = new TransientOrderStore();
    const save = deferred();
    const dispatch = vi.fn(() => save.promise);
    store.move(route, ids, 0, 2, dispatch);
    save.reject(new Error("save failed"));
    await save.promise.catch(() => {});
    expect(dispatch).toHaveBeenCalledTimes(1);
    expect(store.ids(route, ids)).toEqual(ids);
    expect(store.pending(route)).toBe(false);
  });

  it("blocks competing drops and graph writes, without leaking into other routes", () => {
    const store = new TransientOrderStore();
    const dispatch = vi.fn(() => deferred().promise);
    expect(store.move(route, ids, 0, 1, dispatch)).toBe(true);
    expect(store.move(route, ids, 1, 2, dispatch)).toBe(false);
    expect(store.run([route], dispatch)).toBe(false);
    expect(store.run([routeOrderKey("other")], dispatch)).toBe(true);
    expect(dispatch).toHaveBeenCalledTimes(2);
  });

  it.each([
    "folders",
    route,
    rules,
  ])("blocks dragging during an editor write on %s", async (key) => {
    const store = new TransientOrderStore();
    const save = deferred();
    const dispatch = vi.fn(async () => {});
    expect(store.run([key], () => save.promise)).toBe(true);
    expect(store.move(key, ids, 1, 0, dispatch)).toBe(false);
    expect(store.run([key], dispatch)).toBe(false);
    expect(dispatch).not.toHaveBeenCalled();
    save.resolve();
    await save.promise;
    expect(store.move(key, ids, 1, 0, dispatch)).toBe(true);
  });

  it("takes every route using a deleted block or none, releasing them even on failure", async () => {
    const store = new TransientOrderStore();
    const other = routeOrderKey("other");
    const first = deferred();
    const deletion = deferred();
    const remove = vi.fn(() => deletion.promise);
    store.run([other], () => first.promise);
    expect(store.run([rules, route, other], remove)).toBe(false);
    expect(store.pending(route)).toBe(false);
    expect(store.pending(rules)).toBe(false);
    expect(remove).not.toHaveBeenCalled();
    first.resolve();
    await first.promise;
    expect(store.run([rules, route, other], remove)).toBe(true);
    for (const key of [route, rules, other]) {
      expect(store.move(key, ids, 0, 1, vi.fn())).toBe(false);
    }
    deletion.reject(new Error("failed"));
    await deletion.promise.catch(() => {});
    expect(store.getSnapshot().size).toBe(0);
  });

  it("unlocks when a dispatch throws synchronously", () => {
    const store = new TransientOrderStore();
    store.run([rules], () => {
      throw new Error("unavailable");
    });
    expect(store.pending(rules)).toBe(false);
  });

  it("keeps relative edits off until an unconfirmed save's canonical read lands", async () => {
    const store = new TransientOrderStore();
    let confirm!: (ok: boolean) => void;
    const canonical = new Promise<boolean>((resolve) => {
      confirm = resolve;
    });
    const save = deferred();
    store.move(route, ids, 0, 1, () => save.promise);
    save.reject(Object.assign(new Error("lost"), { canonical }));
    await save.promise.catch(() => {});
    expect(store.pending(route)).toBe(false);
    expect(store.confirming(route)).toBe(true);

    const dispatch = vi.fn(async () => {});
    expect(store.move(route, ids, 0, 1, dispatch)).toBe(false);
    expect(dispatch).not.toHaveBeenCalled();
    // Absolute entry points (graph, share, editor upserts) stay usable.
    expect(store.run([route], dispatch)).toBe(true);
    await vi.waitFor(() => expect(store.pending(route)).toBe(false));

    confirm(true);
    await canonical;
    expect(store.confirming(route)).toBe(false);
    expect(store.move(route, ids, 0, 1, dispatch)).toBe(true);
  });

  it("keeps a scope confirming until every overlapping failed write's read settles", async () => {
    const store = new TransientOrderStore();
    let settleFirst!: (ok: boolean) => void;
    let settleSecond!: (ok: boolean) => void;
    const firstRead = new Promise<boolean>((resolve) => {
      settleFirst = resolve;
    });
    const secondRead = new Promise<boolean>((resolve) => {
      settleSecond = resolve;
    });

    const first = deferred();
    store.move(route, ids, 0, 1, () => first.promise);
    first.reject(Object.assign(new Error("lost A"), { canonical: firstRead }));
    await first.promise.catch(() => {});
    expect(store.confirming(route)).toBe(true);

    // An absolute write is allowed while the order is unconfirmed, and it fails too.
    const second = deferred();
    expect(store.run([route], () => second.promise)).toBe(true);
    second.reject(Object.assign(new Error("lost B"), { canonical: secondRead }));
    await second.promise.catch(() => {});
    expect(store.confirming(route)).toBe(true);

    settleFirst(true);
    await firstRead;
    // The second unconfirmed write still holds the scope.
    expect(store.confirming(route)).toBe(true);
    expect(
      store.move(
        route,
        ids,
        0,
        1,
        vi.fn(async () => {}),
      ),
    ).toBe(false);

    settleSecond(true);
    await secondRead;
    expect(store.confirming(route)).toBe(false);
  });

  it("a later successful write clears a failed confirmation", async () => {
    const store = new TransientOrderStore();
    const failed = deferred();
    store.move(route, ids, 0, 1, () => failed.promise);
    failed.reject(Object.assign(new Error("lost"), { canonical: Promise.resolve(false) }));
    await failed.promise.catch(() => {});
    await vi.waitFor(() => expect(store.confirming(route)).toBe(true));

    const recovered = deferred();
    expect(store.run([route], () => recovered.promise)).toBe(true);
    recovered.resolve();
    await recovered.promise;
    await vi.waitFor(() => expect(store.confirming(route)).toBe(false));
  });

  it("an older successful read does not clear a newer failure", async () => {
    const store = new TransientOrderStore();
    let settleOlder!: (ok: boolean) => void;
    let settleNewer!: (ok: boolean) => void;
    const older = new Promise<boolean>((resolve) => {
      settleOlder = resolve;
    });
    const newer = new Promise<boolean>((resolve) => {
      settleNewer = resolve;
    });
    const first = deferred();
    store.move(route, ids, 0, 1, () => first.promise);
    first.reject(Object.assign(new Error("lost A"), { canonical: older }));
    await first.promise.catch(() => {});
    const second = deferred();
    store.run([route], () => second.promise);
    second.reject(Object.assign(new Error("lost B"), { canonical: newer }));
    await second.promise.catch(() => {});

    settleNewer(false);
    await newer;
    // The older read answers late and successfully: it cannot overrule the
    // newer failure.
    settleOlder(true);
    await older;
    await vi.waitFor(() => expect(store.confirming(route)).toBe(true));

    // A later successful write supersedes both.
    const recovered = deferred();
    store.run([route], () => recovered.promise);
    recovered.resolve();
    await recovered.promise;
    await vi.waitFor(() => expect(store.confirming(route)).toBe(false));
  });

  it("a successful write supersedes a stalled read", async () => {
    const store = new TransientOrderStore();
    const failed = deferred();
    store.move(route, ids, 0, 1, () => failed.promise);
    failed.reject(Object.assign(new Error("lost"), { canonical: new Promise<boolean>(() => {}) }));
    await failed.promise.catch(() => {});
    await vi.waitFor(() => expect(store.confirming(route)).toBe(true));

    const recovered = deferred();
    store.run([route], () => recovered.promise);
    recovered.resolve();
    await recovered.promise;
    await vi.waitFor(() => expect(store.confirming(route)).toBe(false));
  });

  it("rejects invalid indices without changing the list", () => {
    const store = new TransientOrderStore();
    const dispatch = vi.fn(async () => {});
    for (const [from, to] of [
      [1, 1],
      [-1, 1],
      [0, 3],
    ] as const) {
      expect(store.move(route, ids, from, to, dispatch)).toBe(false);
    }
    expect(dispatch).not.toHaveBeenCalled();
  });
});
