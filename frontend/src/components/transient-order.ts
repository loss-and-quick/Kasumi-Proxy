import { useSyncExternalStore } from "react";
import { errorStack, logWarn } from "../lib/logger";
import { canonicalRecovery } from "../store/errors";

/** Keep the pending order of surviving rows without hiding newly arrived rows. */
export function projectOrder(canonical: readonly string[], pending: readonly string[] | null) {
  if (!pending) return [...canonical];
  const present = new Set(canonical);
  const projected = pending.filter((id) => present.has(id));
  const placed = new Set(projected);
  let previous: string | undefined;
  for (const id of canonical) {
    if (!placed.has(id)) {
      const index = previous === undefined ? 0 : projected.indexOf(previous) + 1;
      projected.splice(index, 0, id);
    }
    previous = id;
  }
  return projected;
}

export const routeOrderKey = (id: string) => `route:${id}`;
export const ruleOrderKey = (id: string) => `rules:${id}`;

/** Only in-flight operations have entries. A sheet can unmount before its
 * write settles, so the list and all of its editors share one registry. */
export class TransientOrderStore {
  #entries = new Map<string, readonly string[] | null>();
  // Per scope: reads still running and the newest settled verdict. A later
  // recovery supersedes an older one: an older success must not clear a newer
  // failure, and a newer success supersedes a stalled older read. They stay
  // outside #entries so ordinary writes (graph, share, an editor upsert by id)
  // are not locked, while a relative move is refused: applying the user's
  // from/to to a list the backend has since reordered would move a different
  // item.
  #outstanding = new Map<string, Set<number>>();
  #settled = new Map<string, number>();
  #failed = new Map<string, number>();
  #seq = 0;
  #listeners = new Set<() => void>();

  subscribe = (listener: () => void) => {
    this.#listeners.add(listener);
    return () => this.#listeners.delete(listener);
  };

  getSnapshot = () => this.#entries as ReadonlyMap<string, readonly string[] | null>;

  ids(scope: string, canonical: readonly string[]) {
    return projectOrder(canonical, this.#entries.get(scope) ?? null);
  }

  pending(scope: string) {
    return this.#entries.has(scope);
  }

  /** A relative edit in this scope must wait until the canonical order is known. */
  confirming(scope: string) {
    const settled = this.#settled.get(scope) ?? 0;
    const failed = this.#failed.get(scope) ?? 0;
    // The newest settled verdict is the failure itself (failed === settled).
    if (failed > 0 && failed >= settled) return true;
    for (const seq of this.#outstanding.get(scope) ?? []) if (seq > settled) return true;
    return false;
  }

  #publish(entries: Map<string, readonly string[] | null>) {
    this.#entries = entries;
    for (const notify of this.#listeners) notify();
  }

  /** Check all affected lists before taking any of them. Never queue a
   * relative edit: its indices would belong to the previous snapshot. */
  run(
    scopes: readonly string[],
    save: () => Promise<unknown>,
    order: readonly string[] | null = null,
  ) {
    if (scopes.some((key) => this.pending(key))) return false;
    const entries = new Map(this.#entries);
    for (const key of scopes) entries.set(key, order);
    this.#publish(entries);
    const settle = async () => {
      try {
        await save();
        // The answered write's snapshot is canonical, so it supersedes every
        // older confirmation, including a stalled or failed read.
        const seq = ++this.#seq;
        for (const key of scopes) this.#settled.set(key, seq);
      } catch (error) {
        // The store already reports the error and re-reads canonical state.
        logWarn("list edit failed; keeping canonical order", {}, errorStack(error));
        // A failed relative write may still have committed, so the order on
        // screen is not evidence of the backend's list. Hold relative edits
        // until the store's canonical re-read confirms it; a read that never
        // confirms keeps them off rather than guessing.
        const canonical = canonicalRecovery(error);
        if (canonical) {
          const seq = ++this.#seq;
          for (const key of scopes) {
            const outstanding = this.#outstanding.get(key) ?? new Set<number>();
            outstanding.add(seq);
            this.#outstanding.set(key, outstanding);
          }
          void canonical.then((confirmed) => {
            for (const key of scopes) {
              this.#outstanding.get(key)?.delete(seq);
              // An older read finishing late cannot overrule a newer verdict.
              if (seq < (this.#settled.get(key) ?? 0)) continue;
              this.#settled.set(key, seq);
              if (!confirmed) this.#failed.set(key, seq);
            }
            this.#publish(new Map(this.#entries));
          });
        }
      } finally {
        const next = new Map(this.#entries);
        for (const key of scopes) next.delete(key);
        this.#publish(next);
      }
    };
    void settle();
    return true;
  }

  move(
    scope: string,
    ids: readonly string[],
    from: number,
    to: number,
    save: () => Promise<unknown>,
  ) {
    if (this.confirming(scope)) return false;
    if (from === to || from < 0 || to < 0 || from >= ids.length || to >= ids.length) return false;
    const next = [...ids];
    const [moved] = next.splice(from, 1);
    if (moved === undefined) return false;
    next.splice(to, 0, moved);
    return this.run([scope], save, next);
  }
}

const lists = new TransientOrderStore();

export function useListWrite(...keys: string[]) {
  const entries = useSyncExternalStore(lists.subscribe, lists.getSnapshot, lists.getSnapshot);
  return {
    locked: keys.some((key) => entries.has(key)),
    run: (write: () => Promise<unknown>, extra: readonly string[] = []) =>
      lists.run([...keys, ...extra], write),
  };
}

export function useTransientOrder<T>(
  items: readonly T[],
  idOf: (item: T) => string,
  scope: string,
) {
  const entries = useSyncExternalStore(lists.subscribe, lists.getSnapshot, lists.getSnapshot);
  const ids = items.map(idOf);
  const pending = entries.get(scope);
  let shown = items;
  if (pending) {
    const byId = new Map(items.map((item) => [idOf(item), item]));
    shown = projectOrder(ids, pending).flatMap((id) => {
      const item = byId.get(id);
      return item === undefined ? [] : [item];
    });
  }
  return {
    items: shown,
    locked: entries.has(scope),
    reorderBlocked: entries.has(scope) || lists.confirming(scope),
    run: (write: () => Promise<unknown>) => lists.run([scope], write),
    move: (from: number, to: number, save: () => Promise<unknown>) =>
      lists.move(scope, ids, from, to, save),
  };
}
