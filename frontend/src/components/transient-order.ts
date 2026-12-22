import { useSyncExternalStore } from "react";
import { errorStack, logWarn } from "../lib/logger";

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
      } catch (error) {
        // The store already reports the error and re-reads canonical state.
        logWarn("list edit failed; keeping canonical order", {}, errorStack(error));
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
    run: (write: () => Promise<unknown>) => lists.run([scope], write),
    move: (from: number, to: number, save: () => Promise<unknown>) =>
      lists.move(scope, ids, from, to, save),
  };
}
