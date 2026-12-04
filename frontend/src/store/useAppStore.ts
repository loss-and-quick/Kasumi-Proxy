// ============================================================
// src/store/useAppStore.ts
// Zustand store — the single in-memory source the UI reads from.
// It hydrates from the bridge (app-state.json on device, mock in
// dev) and writes through on every mutation (debounced).
// ============================================================

import { create } from "zustand";
import type { AppState_Serialize, Profile, Route, TestKind } from "../generated/bindings";
import { SCHEMA_VERSION } from "../generated/defaults";
import { translateCurrent } from "../i18n";
import type {
  AdvancedSettings,
  AppState,
  AssetFile,
  AssetsUpdatedEvent,
  BackupRestored,
  Capabilities,
  CoreResolution,
  MutationIntent,
  ReadinessReport,
  ResourceUpdateMode,
  RouteAssignment,
  RoutingImport,
  RoutingRule,
  ServiceStatus,
  SubAppliedEvent,
  Subscription,
} from "../lib/bridge";
import { isCoreRunning, isServiceUp } from "../lib/bridge";
import { bridge } from "../lib/bridge-provider";
import { BASE_GROUP_ID, type GroupChoice } from "../lib/groups";
import { showNativeToast } from "../lib/ksu-webui";
import { errorStack, logError, logWarn } from "../lib/logger";
import { type CatchAllRules, newRoute, type RoutePackage, routeBlocks } from "../lib/routes";
import { trimRustWhitespace, uid } from "../lib/utils";
import type { ActivityEvent } from "./activity";
import { ActivityService } from "./activity";
import { EMPTY_SETTINGS, mergeSettings } from "./defaults";
import { errorMessage, PendingWritesUnreadableError, ReportedError } from "./errors";

/** Where a pending retry's ids live, so a page reload does not change them.
 *
 *  The backend matches a retry against the record an interrupted commit left behind
 *  (`app-state.receipt`), and that record is keyed by the request id: a reload that
 *  invented a new id would let the same edit apply twice. Persisting it is safe in the
 *  other direction too — the backend drops the record once the commit lands, so a stale
 *  id matches nothing and the edit simply applies as a normal one.
 *
 *  `localStorage` (not `sessionStorage`): a webview reload and a dev-server reload both
 *  keep it, and losing the ids when the app is closed is fine.
 */
const PENDING_WRITES_KEY = "kasumi-proxy.pending-writes";

/** The ids — and the name — of the clone this client is in the middle of making. The
 *  remarks are kept with them: recomputing them on a retry (a renamed source, another
 *  locale) would change the intent, so the backend would see a different edit while the
 *  stored new profile id is already taken. */
interface PendingClone {
  newId: string;
  requestId: string;
  remarks: string;
}

/** A route creation this client has not heard a success for yet. The route id and the
 *  request id are kept together: a retry that recomputed either would ask the backend for
 *  a second route instead of the one whose commit already landed. `init` is the draft's
 *  route content; a same-name creation with different content is a different draft. */
interface PendingRoute {
  id: string;
  requestId: string;
  name: string;
  init: Partial<Route>;
}

interface PendingEdit {
  requestId: string;
  at: number;
}

/** Every write this client has not heard a success for yet, keyed by the edit's key (a
 *  route creation by its name, which is what the sheet resends). */
interface PendingWrites {
  edits: Record<string, PendingEdit>;
  clones: Record<string, PendingClone>;
  routes: Record<string, PendingRoute>;
}

const emptyPendingWrites = (): PendingWrites => ({
  edits: {},
  clones: {},
  routes: Object.create(null) as Record<string, PendingRoute>,
});

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isFilledString(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

/** The stored bookkeeping, only the entries that still look like ours. Anything else
 *  under the key — another version, a hand-edited file, garbage — is ignored: this is
 *  an optimisation for retries, never a reason to fail a write. */
/** The storage this session can persist to, when the platform has one. */
function pendingStorage(): Storage | undefined {
  try {
    return globalThis.localStorage ?? undefined;
  } catch {
    return undefined;
  }
}

/** The identity a tombstone must match before it hides a stored record. A bare key
 *  is not enough: another webview can store a newer record under the same key after
 *  this session decided to retire the old one, and deleting it on a later write would
 *  make its retry take a fresh request id. */
interface DeletedEdit {
  requestId: string;
}

interface DeletedClone {
  newId: string;
  requestId: string;
}

interface DeletedRoute {
  id: string;
  requestId: string;
}

/** What this session could not persist — no storage, or one that refused the write.
 *  While it is dirty it is authoritative: the values it holds override what storage
 *  still says, and the keys it tombstones are gone even though storage still lists
 *  them. An empty in-memory map alone cannot say "deleted", which is how a completed
 *  clone used to come back on the next read. */
interface Overlay {
  dirty: boolean;
  /** The last storage read failed, so storage contents are unknown; do not overwrite
   *  them with a partial map until a successful read permits a merge. */
  readFailed: boolean;
  edits: Map<string, PendingEdit>;
  deletedEdits: Map<string, DeletedEdit[]>;
  clones: Map<string, PendingClone>;
  deletedClones: Map<string, DeletedClone[]>;
  routes: Map<string, PendingRoute>;
  deletedRoutes: Map<string, DeletedRoute[]>;
}

const overlay: Overlay = {
  dirty: false,
  readFailed: false,
  edits: new Map(),
  clones: new Map(),
  deletedEdits: new Map(),
  deletedClones: new Map(),
  routes: new Map(),
  deletedRoutes: new Map(),
};

function clearOverlay() {
  overlay.dirty = false;
  overlay.readFailed = false;
  overlay.edits.clear();
  overlay.clones.clear();
  overlay.deletedEdits.clear();
  overlay.deletedClones.clear();
  overlay.routes.clear();
  overlay.deletedRoutes.clear();
}

function addDeletedEdit(key: string, tombstone: DeletedEdit) {
  const list = overlay.deletedEdits.get(key) ?? [];
  if (!list.some((t) => t.requestId === tombstone.requestId)) list.push(tombstone);
  overlay.deletedEdits.set(key, list);
  overlay.edits.delete(key);
}

function addDeletedClone(key: string, tombstone: DeletedClone) {
  const list = overlay.deletedClones.get(key) ?? [];
  if (!list.some((t) => t.newId === tombstone.newId && t.requestId === tombstone.requestId)) {
    list.push(tombstone);
  }
  overlay.deletedClones.set(key, list);
  overlay.clones.delete(key);
}

function addDeletedRoute(key: string, tombstone: DeletedRoute) {
  const list = overlay.deletedRoutes.get(key) ?? [];
  if (!list.some((t) => t.id === tombstone.id && t.requestId === tombstone.requestId)) {
    list.push(tombstone);
  }
  overlay.deletedRoutes.set(key, list);
  overlay.routes.delete(key);
}

function clearMatchingDeletedEdit(key: string, requestId: string) {
  const list = overlay.deletedEdits.get(key);
  if (!list) return;
  const next = list.filter((t) => t.requestId !== requestId);
  if (next.length === 0) overlay.deletedEdits.delete(key);
  else overlay.deletedEdits.set(key, next);
}

function clearMatchingDeletedClone(key: string, clone: PendingClone) {
  const list = overlay.deletedClones.get(key);
  if (!list) return;
  const next = list.filter((t) => t.newId !== clone.newId || t.requestId !== clone.requestId);
  if (next.length === 0) overlay.deletedClones.delete(key);
  else overlay.deletedClones.set(key, next);
}

function clearMatchingDeletedRoute(key: string, route: PendingRoute) {
  const list = overlay.deletedRoutes.get(key);
  if (!list) return;
  const next = list.filter((t) => t.id !== route.id || t.requestId !== route.requestId);
  if (next.length === 0) overlay.deletedRoutes.delete(key);
  else overlay.deletedRoutes.set(key, next);
}

/** Only the entries storage holds, ignoring the overlay. Returns null when storage
 *  cannot be read, so callers keep their changes in the overlay instead of overwriting
 *  records they could not see. */
function readStoredWrites(): PendingWrites | null {
  const pending = emptyPendingWrites();
  const storage = pendingStorage();
  if (!storage) return pending;
  let raw: string | null;
  try {
    raw = storage.getItem(PENDING_WRITES_KEY);
  } catch {
    return null;
  }
  if (raw === null) return pending;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    // Corrupt bytes are unknown contents, like a thrown getItem: keeping them
    // unreadable lets the wait/deadline path fail safely instead of silently
    // overwriting records that may still be inside.
    return null;
  }
  if (!isPlainObject(parsed)) return pending;
  if (isPlainObject(parsed.edits)) {
    for (const [key, value] of Object.entries(parsed.edits)) {
      if (isFilledString(value)) {
        // Legacy format: requestId string with no recorded attempt time.
        pending.edits[key] = { requestId: value, at: 0 };
      } else if (isPlainObject(value) && isFilledString(value.requestId)) {
        pending.edits[key] = {
          requestId: value.requestId,
          at: typeof value.at === "number" && Number.isFinite(value.at) ? value.at : 0,
        };
      }
    }
  }
  if (isPlainObject(parsed.clones)) {
    for (const [key, value] of Object.entries(parsed.clones)) {
      if (
        isPlainObject(value) &&
        isFilledString(value.newId) &&
        isFilledString(value.requestId) &&
        isFilledString(value.remarks)
      ) {
        pending.clones[key] = {
          newId: value.newId,
          requestId: value.requestId,
          remarks: value.remarks,
        };
      }
    }
  }
  if (isPlainObject(parsed.routes)) {
    for (const [key, value] of Object.entries(parsed.routes)) {
      if (
        isPlainObject(value) &&
        isFilledString(value.id) &&
        isFilledString(value.requestId) &&
        isFilledString(value.name)
      ) {
        pending.routes[key] = {
          id: value.id,
          requestId: value.requestId,
          name: value.name,
          init: isPlainObject(value.init) ? (value.init as Partial<Route>) : {},
        };
      }
    }
  }
  return pending;
}

/** The stored map with this session's unsaved changes applied on top. A failed
 *  storage read leaves the stored contents unknown, so only the overlay is trusted
 *  until a later successful read permits a merge. */
function readPendingWrites(): PendingWrites {
  const stored = readStoredWrites();
  const pending = stored ?? emptyPendingWrites();
  if (stored === null) {
    overlay.readFailed = true;
    overlay.dirty = true;
  }
  if (!overlay.dirty) return pending;
  return applyOverlay(pending);
}

/** The keys a call really removed, beside the full content it wants stored. A deletion
 *  is stated, never inferred: storage is read again inside this function only when it
 *  refuses the write, and a record another webview stored in between would then look
 *  like one of ours to drop — hiding it from this page, where its retry then takes a
 *  fresh request id and can apply the edit twice. */
interface PendingWriteChange {
  /** The keys this call itself wrote. Only these are kept in the overlay when storage
   *  refuses the write: copying the whole map would pin values this page read before
   *  another one replaced them, and the next accepted write would put the older ones
   *  back — restoring a request id another page already retired. */
  written?: { edits?: string[]; clones?: string[]; routes?: string[] };
  deleted?: {
    edits?: Record<string, DeletedEdit>;
    clones?: Record<string, DeletedClone>;
    routes?: Record<string, DeletedRoute>;
  };
}

/** The entries of `all` this call wrote, and nothing else. */
function writtenEntries<T>(all: Record<string, T>, keys: string[] | undefined): Map<string, T> {
  const kept = new Map<string, T>();
  for (const key of keys ?? []) {
    // Own property only, like every other read of a stored map.
    // biome-ignore lint/suspicious/noPrototypeBuiltins: no `Object.hasOwn` in the lib target
    if (Object.prototype.hasOwnProperty.call(all, key)) kept.set(key, all[key]);
  }
  return kept;
}

function applyOverlay(base: PendingWrites): PendingWrites {
  for (const [key, tombstones] of overlay.deletedEdits) {
    const stored = base.edits[key];
    if (stored !== undefined && tombstones.some((t) => t.requestId === stored.requestId)) {
      delete base.edits[key];
    }
  }
  for (const [key, value] of overlay.edits) {
    // A durable unresolved record wins over an unsent overlay entry: another webview
    // may have persisted it while this page could not write. Only publish the unsent
    // record when storage holds no durable record for this key.
    if (base.edits[key] === undefined) base.edits[key] = value;
  }
  for (const [key, tombstones] of overlay.deletedClones) {
    const stored = base.clones[key];
    if (
      stored &&
      tombstones.some((t) => t.newId === stored.newId && t.requestId === stored.requestId)
    ) {
      delete base.clones[key];
    }
  }
  for (const [key, value] of overlay.clones) {
    if (base.clones[key] === undefined) base.clones[key] = value;
  }
  for (const [key, tombstones] of overlay.deletedRoutes) {
    const stored = base.routes[key];
    if (stored && tombstones.some((t) => t.id === stored.id && t.requestId === stored.requestId)) {
      delete base.routes[key];
    }
  }
  for (const [key, value] of overlay.routes) {
    if (base.routes[key] === undefined) base.routes[key] = value;
  }
  return base;
}

function writePendingWrites(next: PendingWrites, change: PendingWriteChange = {}): boolean {
  const storage = pendingStorage();
  if (storage) {
    let toWrite = next;
    if (overlay.readFailed) {
      const stored = readStoredWrites();
      if (stored === null) {
        // Still unreadable: keep only this call's changes in the overlay until a
        // successful read permits a merge, otherwise we'd overwrite records we
        // could not see.
        overlay.dirty = true;
        overlay.readFailed = true;
        for (const [key, tombstone] of Object.entries(change.deleted?.edits ?? {})) {
          addDeletedEdit(key, tombstone);
        }
        for (const [key, tombstone] of Object.entries(change.deleted?.clones ?? {})) {
          addDeletedClone(key, tombstone);
        }
        for (const [key, tombstone] of Object.entries(change.deleted?.routes ?? {})) {
          addDeletedRoute(key, tombstone);
        }
        for (const [key, value] of writtenEntries(next.edits, change.written?.edits)) {
          overlay.edits.set(key, value);
          clearMatchingDeletedEdit(key, value.requestId);
        }
        for (const [key, value] of writtenEntries(next.clones, change.written?.clones)) {
          overlay.clones.set(key, value);
          clearMatchingDeletedClone(key, value);
        }
        for (const [key, value] of writtenEntries(next.routes, change.written?.routes)) {
          overlay.routes.set(key, value);
          clearMatchingDeletedRoute(key, value);
        }
        return false;
      }
      toWrite = applyOverlay(stored);
      for (const [key, tombstone] of Object.entries(change.deleted?.edits ?? {})) {
        if (toWrite.edits[key]?.requestId === tombstone.requestId) delete toWrite.edits[key];
      }
      for (const [key, tombstone] of Object.entries(change.deleted?.clones ?? {})) {
        const storedClone = toWrite.clones[key];
        if (
          storedClone?.newId === tombstone.newId &&
          storedClone.requestId === tombstone.requestId
        ) {
          delete toWrite.clones[key];
        }
      }
      for (const [key, tombstone] of Object.entries(change.deleted?.routes ?? {})) {
        const storedRoute = toWrite.routes[key];
        if (storedRoute?.id === tombstone.id && storedRoute.requestId === tombstone.requestId) {
          delete toWrite.routes[key];
        }
      }
      for (const [key, value] of writtenEntries(next.edits, change.written?.edits)) {
        toWrite.edits[key] = value;
      }
      for (const [key, value] of writtenEntries(next.clones, change.written?.clones)) {
        toWrite.clones[key] = value;
      }
      for (const [key, value] of writtenEntries(next.routes, change.written?.routes)) {
        toWrite.routes[key] = value;
      }
    }
    const emptied =
      Object.keys(toWrite.edits).length === 0 &&
      Object.keys(toWrite.clones).length === 0 &&
      Object.keys(toWrite.routes).length === 0;
    try {
      if (emptied) {
        try {
          storage.removeItem(PENDING_WRITES_KEY);
        } catch {
          // removeItem can throw on some implementations; writing the empty map
          // still retires the record. If that also fails, storage refuses writes and
          // the retirement survives only in this session's overlay (a reload can
          // restore the old record).
          storage.setItem(PENDING_WRITES_KEY, JSON.stringify(toWrite));
        }
      } else {
        storage.setItem(PENDING_WRITES_KEY, JSON.stringify(toWrite));
      }
      clearOverlay();
      return true;
    } catch {
      // A storage that refuses the write (private mode, quota): keep an authoritative
      // copy of what this page wants, its own deletions included, until storage accepts
      // one. Other pages' records stay visible: they are still in storage, and nothing
      // here says they are gone.
    }
  }
  overlay.dirty = true;
  for (const [key, tombstone] of Object.entries(change.deleted?.edits ?? {})) {
    addDeletedEdit(key, tombstone);
  }
  for (const [key, tombstone] of Object.entries(change.deleted?.clones ?? {})) {
    addDeletedClone(key, tombstone);
  }
  for (const [key, tombstone] of Object.entries(change.deleted?.routes ?? {})) {
    addDeletedRoute(key, tombstone);
  }
  for (const [key, value] of writtenEntries(next.edits, change.written?.edits)) {
    overlay.edits.set(key, value);
    clearMatchingDeletedEdit(key, value.requestId);
  }
  for (const [key, value] of writtenEntries(next.clones, change.written?.clones)) {
    overlay.clones.set(key, value);
    clearMatchingDeletedClone(key, value);
  }
  for (const [key, value] of writtenEntries(next.routes, change.written?.routes)) {
    overlay.routes.set(key, value);
    clearMatchingDeletedRoute(key, value);
  }
  // No storage device at all: keep the session overlay and allow dispatch, since there
  // is nowhere to persist a retry id across a reload anyway.
  return !storage;
}

// Every change is a fresh read-modify-write of the stored map rather than a copy held in
// memory: another webview on the same device writes the same key, and a cached copy
// would both miss its records and overwrite them on the next write.

type ResolvedRequestId = { edit: PendingEdit; isRetry: boolean };

/// The request id for an edit: the one already recorded for it, or a new one that is
/// recorded **before** it is sent. A reload between the backend committing the write
/// and the promise settling must still retry under the same id, or the retry would
/// apply the edit a second time. When storage contents are unknown, wait for them to
/// become readable before allocating a fresh id — dispatching under a new id while
/// the original record may still be in unreadable storage can double-apply a
/// non-idempotent edit. The normal readable path stays synchronous so mutate
/// dispatch timing is unchanged. A new id is dispatched only after storage accepts it;
/// a durable retry keeps its recorded id. The resolved record and its retry status come
/// from the same read, so a transient storage failure cannot make an existing retry look
/// like a fresh write.
function requestIdFor(key: string): ResolvedRequestId | Promise<ResolvedRequestId> {
  const writes = readPendingWrites();
  const recorded = writes.edits[key];
  if (recorded) {
    const stored = readStoredWrites();
    const durable = stored?.edits[key];
    if (durable?.requestId === recorded.requestId) return { edit: recorded, isRetry: true };
    if (pendingStorage() === undefined) return { edit: recorded, isRetry: true };
    if (durable) {
      const tombstones = overlay.deletedEdits.get(key) ?? [];
      if (!tombstones.some((t) => t.requestId === durable.requestId)) {
        // Another webview persisted a different unresolved id for this key. Keep it so
        // this unsent in-memory id cannot overwrite a durable retry record.
        overlay.edits.delete(key);
        return { edit: durable, isRetry: true };
      }
    }
    const next = readPendingWrites();
    next.edits[key] = recorded;
    if (writePendingWrites(next, { written: { edits: [key] } }))
      return { edit: recorded, isRetry: true };
    throw new PendingWritesUnreadableError();
  }
  if (!overlay.readFailed) {
    const entry = { requestId: uid(), at: Date.now() };
    writes.edits[key] = entry;
    if (writePendingWrites(writes, { written: { edits: [key] } }))
      return { edit: entry, isRetry: false };
    throw new PendingWritesUnreadableError();
  }
  // overlay.readFailed is sticky across a successful read; re-check so a
  // recovered storage can reveal the original id or confirm there is none.
  const recovered = readStoredWrites();
  if (recovered !== null) {
    const durable = recovered.edits[key];
    if (durable) {
      overlay.edits.set(key, durable);
      return { edit: durable, isRetry: true };
    }
    const entry = { requestId: uid(), at: Date.now() };
    writes.edits[key] = entry;
    if (writePendingWrites(writes, { written: { edits: [key] } }))
      return { edit: entry, isRetry: false };
    throw new PendingWritesUnreadableError();
  }
  return waitForReadableRequestId(key);
}

async function waitForReadableRequestId(key: string): Promise<ResolvedRequestId> {
  let deadline: number | null = null;
  for (;;) {
    deadline ??= performance.now() + 2_000;
    if (performance.now() >= deadline) {
      throw new PendingWritesUnreadableError();
    }
    await new Promise<void>((resolve) => setTimeout(resolve, 200));
    const writes = readPendingWrites();
    const recorded = writes.edits[key];
    if (recorded) {
      const stored = readStoredWrites();
      const durable = stored?.edits[key];
      if (durable?.requestId === recorded.requestId) return { edit: recorded, isRetry: true };
      if (pendingStorage() === undefined) return { edit: recorded, isRetry: true };
      if (durable) {
        const tombstones = overlay.deletedEdits.get(key) ?? [];
        if (!tombstones.some((t) => t.requestId === durable.requestId)) {
          // Another webview persisted a different unresolved id for this key. Keep it so
          // this unsent in-memory id cannot overwrite a durable retry record.
          overlay.edits.delete(key);
          return { edit: durable, isRetry: true };
        }
      }
      const next = readPendingWrites();
      next.edits[key] = recorded;
      if (writePendingWrites(next, { written: { edits: [key] } }))
        return { edit: recorded, isRetry: true };
      throw new PendingWritesUnreadableError();
    }
    const recovered = readStoredWrites();
    if (recovered !== null) {
      const durable = recovered.edits[key];
      if (durable) {
        overlay.edits.set(key, durable);
        return { edit: durable, isRetry: true };
      }
      const entry = { requestId: uid(), at: Date.now() };
      writes.edits[key] = entry;
      if (writePendingWrites(writes, { written: { edits: [key] } }))
        return { edit: entry, isRetry: false };
      throw new PendingWritesUnreadableError();
    }
  }
}

/// Retire the record of a request that finished, but only while it is still that
/// request's: another retry may have recorded its own id in the meantime. When storage
/// cannot be read, the retirement is still queued as an identity-matched tombstone so a
/// later successful read can drop it without touching a replacement write.
function forgetFailedWrite(key: string, requestId: string) {
  const writes = readPendingWrites();
  const current = writes.edits[key];
  if (current !== undefined && current.requestId !== requestId) return;
  if (current === undefined && !overlay.readFailed) return;
  delete writes.edits[key];
  writePendingWrites(writes, { deleted: { edits: { [key]: { requestId } } } });
}

/// The clone record for a source: the durable one already recorded, or a new one that
/// is recorded before it is sent. When storage is unreadable, wait for a readable result
/// or report the error — allocating a fresh id while the original record may still be in
/// unreadable storage can create a second copy on retry.
function resolvePendingClone(
  sourceId: string,
  make: () => PendingClone,
): PendingClone | Promise<PendingClone> {
  const writes = readPendingWrites();
  // biome-ignore lint/suspicious/noPrototypeBuiltins: no `Object.hasOwn` in the lib target
  if (Object.prototype.hasOwnProperty.call(writes.clones, sourceId)) {
    const clone = writes.clones[sourceId];
    const stored = readStoredWrites();
    if (
      stored !== null &&
      // biome-ignore lint/suspicious/noPrototypeBuiltins: no `Object.hasOwn` in the lib target
      Object.prototype.hasOwnProperty.call(stored.clones, sourceId) &&
      stored.clones[sourceId].newId === clone.newId &&
      stored.clones[sourceId].requestId === clone.requestId
    ) {
      return stored.clones[sourceId];
    }
    if (pendingStorage() === undefined) return clone;
    // biome-ignore lint/suspicious/noPrototypeBuiltins: no `Object.hasOwn` in the lib target
    if (stored !== null && Object.prototype.hasOwnProperty.call(stored.clones, sourceId)) {
      const storedClone = stored.clones[sourceId];
      const tombstones = overlay.deletedClones.get(sourceId) ?? [];
      const tombstoned = tombstones.some(
        (t) => t.newId === storedClone.newId && t.requestId === storedClone.requestId,
      );
      if (!tombstoned) {
        // Another webview persisted a different unresolved record for this source.
        // Keep it so this unsent in-memory id cannot overwrite a durable retry record.
        overlay.clones.delete(sourceId);
        return storedClone;
      }
    }
    const next = readPendingWrites();
    next.clones[sourceId] = clone;
    if (writePendingWrites(next, { written: { clones: [sourceId] } })) return clone;
    throw new PendingWritesUnreadableError();
  }
  if (!overlay.readFailed) {
    const clone = make();
    writes.clones[sourceId] = clone;
    if (writePendingWrites(writes, { written: { clones: [sourceId] } })) return clone;
    throw new PendingWritesUnreadableError();
  }
  if (readStoredWrites() !== null) {
    const clone = make();
    const next = readPendingWrites();
    next.clones[sourceId] = clone;
    if (writePendingWrites(next, { written: { clones: [sourceId] } })) return clone;
    throw new PendingWritesUnreadableError();
  }
  return waitForReadablePendingClone(sourceId, make);
}

async function waitForReadablePendingClone(
  sourceId: string,
  make: () => PendingClone,
): Promise<PendingClone> {
  let deadline: number | null = null;
  for (;;) {
    deadline ??= performance.now() + 2_000;
    if (performance.now() >= deadline) {
      throw new PendingWritesUnreadableError();
    }
    await new Promise<void>((resolve) => setTimeout(resolve, 200));
    const writes = readPendingWrites();
    // biome-ignore lint/suspicious/noPrototypeBuiltins: no `Object.hasOwn` in the lib target
    if (Object.prototype.hasOwnProperty.call(writes.clones, sourceId)) {
      const clone = writes.clones[sourceId];
      const stored = readStoredWrites();
      if (
        stored !== null &&
        // biome-ignore lint/suspicious/noPrototypeBuiltins: no `Object.hasOwn` in the lib target
        Object.prototype.hasOwnProperty.call(stored.clones, sourceId) &&
        stored.clones[sourceId].newId === clone.newId &&
        stored.clones[sourceId].requestId === clone.requestId
      ) {
        return stored.clones[sourceId];
      }
      if (pendingStorage() === undefined) return clone;
      // biome-ignore lint/suspicious/noPrototypeBuiltins: no `Object.hasOwn` in the lib target
      if (stored !== null && Object.prototype.hasOwnProperty.call(stored.clones, sourceId)) {
        const storedClone = stored.clones[sourceId];
        const tombstones = overlay.deletedClones.get(sourceId) ?? [];
        const tombstoned = tombstones.some(
          (t) => t.newId === storedClone.newId && t.requestId === storedClone.requestId,
        );
        if (!tombstoned) {
          // Another webview persisted a different unresolved record for this source.
          // Keep it so this unsent in-memory id cannot overwrite a durable retry record.
          overlay.clones.delete(sourceId);
          return storedClone;
        }
      }
      const next = readPendingWrites();
      next.clones[sourceId] = clone;
      if (writePendingWrites(next, { written: { clones: [sourceId] } })) return clone;
      throw new PendingWritesUnreadableError();
    }
    if (readStoredWrites() !== null) {
      const clone = make();
      const next = readPendingWrites();
      next.clones[sourceId] = clone;
      if (writePendingWrites(next, { written: { clones: [sourceId] } })) return clone;
      throw new PendingWritesUnreadableError();
    }
  }
}

function routeDraftMatches(stored: PendingRoute, init: Partial<Route>): boolean {
  return JSON.stringify(stored.init) === JSON.stringify(init);
}

/// A route creation still waiting for its answer, for the same draft. A same-name
/// creation with different content is a different draft and must get its own ids.
/// The record must be durable before dispatch.
function resolvePendingRoute(
  name: string,
  init: Partial<Route>,
  make: () => PendingRoute,
): PendingRoute | Promise<PendingRoute> {
  const writes = readPendingWrites();
  // biome-ignore lint/suspicious/noPrototypeBuiltins: no `Object.hasOwn` in the lib target
  if (Object.prototype.hasOwnProperty.call(writes.routes, name)) {
    const route = writes.routes[name];
    if (routeDraftMatches(route, init)) {
      const stored = readStoredWrites();
      if (
        stored !== null &&
        // biome-ignore lint/suspicious/noPrototypeBuiltins: no `Object.hasOwn` in the lib target
        Object.prototype.hasOwnProperty.call(stored.routes, name) &&
        stored.routes[name].id === route.id &&
        stored.routes[name].requestId === route.requestId &&
        routeDraftMatches(stored.routes[name], init)
      ) {
        return stored.routes[name];
      }
      if (pendingStorage() === undefined) return route;
      if (
        stored !== null &&
        // biome-ignore lint/suspicious/noPrototypeBuiltins: no `Object.hasOwn` in the lib target
        Object.prototype.hasOwnProperty.call(stored.routes, name) &&
        routeDraftMatches(stored.routes[name], init)
      ) {
        const storedRoute = stored.routes[name];
        const tombstones = overlay.deletedRoutes.get(name) ?? [];
        const tombstoned = tombstones.some(
          (t) => t.id === storedRoute.id && t.requestId === storedRoute.requestId,
        );
        if (!tombstoned) {
          // Another webview persisted a different unresolved record for the same draft.
          // Keep it so this unsent in-memory id cannot overwrite a durable retry record.
          overlay.routes.delete(name);
          return storedRoute;
        }
      }
      const next = readPendingWrites();
      next.routes[name] = route;
      if (writePendingWrites(next, { written: { routes: [name] } })) return route;
      throw new PendingWritesUnreadableError();
    }
  }
  if (!overlay.readFailed) {
    const route = make();
    writes.routes[name] = route;
    if (writePendingWrites(writes, { written: { routes: [name] } })) return route;
    throw new PendingWritesUnreadableError();
  }
  if (readStoredWrites() !== null) {
    const route = make();
    const next = readPendingWrites();
    next.routes[name] = route;
    if (writePendingWrites(next, { written: { routes: [name] } })) return route;
    throw new PendingWritesUnreadableError();
  }
  return waitForReadablePendingRoute(name, init, make);
}

async function waitForReadablePendingRoute(
  name: string,
  init: Partial<Route>,
  make: () => PendingRoute,
): Promise<PendingRoute> {
  let deadline: number | null = null;
  for (;;) {
    deadline ??= performance.now() + 2_000;
    if (performance.now() >= deadline) {
      throw new PendingWritesUnreadableError();
    }
    await new Promise<void>((resolve) => setTimeout(resolve, 200));
    const writes = readPendingWrites();
    // biome-ignore lint/suspicious/noPrototypeBuiltins: no `Object.hasOwn` in the lib target
    if (Object.prototype.hasOwnProperty.call(writes.routes, name)) {
      const route = writes.routes[name];
      if (routeDraftMatches(route, init)) {
        const stored = readStoredWrites();
        if (
          stored !== null &&
          // biome-ignore lint/suspicious/noPrototypeBuiltins: no `Object.hasOwn` in the lib target
          Object.prototype.hasOwnProperty.call(stored.routes, name) &&
          stored.routes[name].id === route.id &&
          stored.routes[name].requestId === route.requestId &&
          routeDraftMatches(stored.routes[name], init)
        ) {
          return stored.routes[name];
        }
        if (pendingStorage() === undefined) return route;
        if (
          stored !== null &&
          // biome-ignore lint/suspicious/noPrototypeBuiltins: no `Object.hasOwn` in the lib target
          Object.prototype.hasOwnProperty.call(stored.routes, name) &&
          routeDraftMatches(stored.routes[name], init)
        ) {
          const storedRoute = stored.routes[name];
          const tombstones = overlay.deletedRoutes.get(name) ?? [];
          const tombstoned = tombstones.some(
            (t) => t.id === storedRoute.id && t.requestId === storedRoute.requestId,
          );
          if (!tombstoned) {
            // Another webview persisted a different unresolved record for the same draft.
            // Keep it so this unsent in-memory id cannot overwrite a durable retry record.
            overlay.routes.delete(name);
            return storedRoute;
          }
        }
        const next = readPendingWrites();
        next.routes[name] = route;
        if (writePendingWrites(next, { written: { routes: [name] } })) return route;
        throw new PendingWritesUnreadableError();
      }
    }
    if (readStoredWrites() !== null) {
      const route = make();
      const next = readPendingWrites();
      next.routes[name] = route;
      if (writePendingWrites(next, { written: { routes: [name] } })) return route;
      throw new PendingWritesUnreadableError();
    }
  }
}

/// Retire `name`'s record, but only while it is still this call's: another page (or a
/// later creation) keeps its own ids. When storage cannot be read, queue the retirement
/// as an identity-matched tombstone so a later successful read can drop it without
/// touching a replacement write.
function forgetPendingRoute(name: string, route: PendingRoute) {
  const writes = readPendingWrites();
  const stored = writes.routes[name];
  if (stored && (stored.id !== route.id || stored.requestId !== route.requestId)) return;
  if (!stored && !overlay.readFailed) return;
  delete writes.routes[name];
  writePendingWrites(writes, {
    deleted: { routes: { [name]: { id: route.id, requestId: route.requestId } } },
  });
}

/// Retire `sourceId`'s record, but only while it is still this call's: a record another
/// clone wrote since (this session or another webview) keeps its own ids. When storage
/// cannot be read, queue the retirement as an identity-matched tombstone so a later
/// successful read can drop it without touching a replacement write.
function forgetPendingClone(sourceId: string, clone: PendingClone) {
  const writes = readPendingWrites();
  const stored = writes.clones[sourceId];
  if (stored && (stored.newId !== clone.newId || stored.requestId !== clone.requestId)) return;
  if (!stored && !overlay.readFailed) return;
  delete writes.clones[sourceId];
  writePendingWrites(writes, {
    deleted: { clones: { [sourceId]: { newId: clone.newId, requestId: clone.requestId } } },
  });
}

/** A queued, auto-dismissing notification shown by the <Toaster>. */
export interface ToastItem {
  id: string;
  msg: string;
}

/** A profile's last test result. Keyed by profile id. Fresh measurements are
 *  marked non-restored for that metric; persisted measurements are rehydrated as
 *  restored with a visible age. Freshness is tracked per metric so a speed test
 *  does not overwrite an old ping's age. */
export interface ProfileTest {
  ping: number | null; // ms; -1 unreachable, -2 probe failed, null no result
  speed: number | null; // bytes/sec; -2 probe failed, null no result
  pingMeasuredAt: number | null; // epoch ms when ping was measured
  speedMeasuredAt: number | null; // epoch ms when speed was measured
  pingRestored: boolean; // true when ping loaded from a previous session
  speedRestored: boolean; // true when speed loaded from a previous session
}

const TEST_RESULTS_STORAGE_KEY = "kasumi-proxy.test-results.v2";
const TEST_RESULTS_STORAGE_VERSION = 2;
const TEST_RESULTS_STORAGE_KEY_V1 = "kasumi-proxy.test-results.v1";
const TEST_RESULTS_STORAGE_VERSION_V1 = 1;
const MAX_PERSISTED_TEST_RESULTS = 500;

interface StoredProfileTest {
  ping: number | null;
  speed: number | null;
  pingMeasuredAt: number | null;
  speedMeasuredAt: number | null;
}

interface StoredTestResults {
  v: number;
  results: Record<string, StoredProfileTest>;
}

function isFiniteNumber(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value);
}

function isMeasuredAt(value: unknown): value is number | null {
  return value === null || (isFiniteNumber(value) && value > 0);
}

function isStoredProfileTest(value: unknown): value is StoredProfileTest {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const r = value as Record<string, unknown>;
  const pingOk = r.ping === null || isFiniteNumber(r.ping);
  const speedOk = r.speed === null || isFiniteNumber(r.speed);
  const pingMeasuredAtOk = isMeasuredAt(r.pingMeasuredAt);
  const speedMeasuredAtOk = isMeasuredAt(r.speedMeasuredAt);
  if (!pingOk || !speedOk || !pingMeasuredAtOk || !speedMeasuredAtOk) return false;
  // A value and its timestamp must agree: measured value => timestamp, no value => no timestamp.
  if ((r.ping === null) !== (r.pingMeasuredAt === null)) return false;
  if ((r.speed === null) !== (r.speedMeasuredAt === null)) return false;
  return true;
}

interface StoredProfileTestV1 {
  ping: number | null;
  speed: number | null;
  measuredAt: number;
}

function isStoredProfileTestV1(value: unknown): value is StoredProfileTestV1 {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const r = value as Record<string, unknown>;
  const pingOk = r.ping === null || isFiniteNumber(r.ping);
  const speedOk = r.speed === null || isFiniteNumber(r.speed);
  return pingOk && speedOk && isFiniteNumber(r.measuredAt) && r.measuredAt > 0;
}

function parseStoredTestResultsV1(raw: string): Record<string, StoredProfileTestV1> | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return null;
  const obj = parsed as Record<string, unknown>;
  if (obj.v !== TEST_RESULTS_STORAGE_VERSION_V1) return null;
  if (typeof obj.results !== "object" || obj.results === null || Array.isArray(obj.results)) {
    return null;
  }
  const results = obj.results as Record<string, unknown>;
  const out: Record<string, StoredProfileTestV1> = {};
  for (const [id, value] of Object.entries(results)) {
    if (!isStoredProfileTestV1(value)) return null;
    out[id] = { ping: value.ping, speed: value.speed, measuredAt: value.measuredAt };
  }
  return out;
}

function migrateStoredTestResultsV1(
  v1: Record<string, StoredProfileTestV1>,
): Record<string, ProfileTest> {
  const out: Record<string, ProfileTest> = {};
  for (const [id, value] of Object.entries(v1)) {
    out[id] = {
      ping: value.ping,
      speed: value.speed,
      pingMeasuredAt: value.ping !== null ? value.measuredAt : null,
      speedMeasuredAt: value.speed !== null ? value.measuredAt : null,
      pingRestored: value.ping !== null,
      speedRestored: value.speed !== null,
    };
  }
  return out;
}

function parseStoredTestResults(raw: string): Record<string, StoredProfileTest> | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return null;
  const obj = parsed as Record<string, unknown>;
  if (obj.v !== TEST_RESULTS_STORAGE_VERSION) return null;
  if (typeof obj.results !== "object" || obj.results === null || Array.isArray(obj.results)) {
    return null;
  }
  const results = obj.results as Record<string, unknown>;
  const out: Record<string, StoredProfileTest> = {};
  for (const [id, value] of Object.entries(results)) {
    if (!isStoredProfileTest(value)) return null;
    out[id] = {
      ping: value.ping,
      speed: value.speed,
      pingMeasuredAt: value.pingMeasuredAt,
      speedMeasuredAt: value.speedMeasuredAt,
    };
  }
  return out;
}

function availableLocalStorage(): Storage | null {
  try {
    return typeof localStorage !== "undefined" ? localStorage : null;
  } catch {
    return null;
  }
}

function hasAnyMeasurement(value: Pick<ProfileTest, "pingMeasuredAt" | "speedMeasuredAt">) {
  return value.pingMeasuredAt !== null || value.speedMeasuredAt !== null;
}

function latestMeasuredAt(value: Pick<ProfileTest, "pingMeasuredAt" | "speedMeasuredAt">) {
  return Math.max(value.pingMeasuredAt ?? 0, value.speedMeasuredAt ?? 0);
}

function storedToProfileTests(
  parsed: Record<string, StoredProfileTest>,
): Record<string, ProfileTest> {
  const out: Record<string, ProfileTest> = {};
  for (const [id, value] of Object.entries(parsed)) {
    out[id] = {
      ping: value.ping,
      speed: value.speed,
      pingMeasuredAt: value.pingMeasuredAt,
      speedMeasuredAt: value.speedMeasuredAt,
      pingRestored: value.pingMeasuredAt !== null,
      speedRestored: value.speedMeasuredAt !== null,
    };
  }
  return out;
}

export function readStoredTestResults(): Record<string, ProfileTest> {
  const storage = availableLocalStorage();
  if (!storage) return {};
  try {
    const raw = storage.getItem(TEST_RESULTS_STORAGE_KEY);
    if (raw !== null) {
      const parsed = parseStoredTestResults(raw);
      if (parsed === null) {
        logWarn("test results in storage are corrupt or unreadable, ignoring", {});
        return {};
      }
      return storedToProfileTests(parsed);
    }

    const rawV1 = storage.getItem(TEST_RESULTS_STORAGE_KEY_V1);
    if (rawV1 === null) return {};
    const parsedV1 = parseStoredTestResultsV1(rawV1);
    if (parsedV1 === null) {
      logWarn("test results in storage are corrupt or unreadable, ignoring", {});
      return {};
    }
    const migrated = migrateStoredTestResultsV1(parsedV1);
    const persisted = persistTestResults(migrated);
    if (persisted) {
      try {
        storage.removeItem(TEST_RESULTS_STORAGE_KEY_V1);
      } catch {
        // Best-effort cleanup; v2 is already persisted.
      }
    }
    return migrated;
  } catch (e: unknown) {
    logWarn("test results in storage are unreadable, ignoring", {}, errorStack(e));
    return {};
  }
}

export function persistTestResults(results: Record<string, ProfileTest>): boolean {
  const storage = availableLocalStorage();
  if (!storage) return false;
  try {
    const entries = Object.entries(results).filter(([, v]) => hasAnyMeasurement(v));
    entries.sort((a, b) => latestMeasuredAt(b[1]) - latestMeasuredAt(a[1]));
    const capped = entries.slice(0, MAX_PERSISTED_TEST_RESULTS);
    const out: Record<string, StoredProfileTest> = {};
    for (const [id, v] of capped) {
      out[id] = {
        ping: v.ping,
        speed: v.speed,
        pingMeasuredAt: v.pingMeasuredAt,
        speedMeasuredAt: v.speedMeasuredAt,
      };
    }
    const payload: StoredTestResults = { v: TEST_RESULTS_STORAGE_VERSION, results: out };
    storage.setItem(TEST_RESULTS_STORAGE_KEY, JSON.stringify(payload));
    return true;
  } catch (e: unknown) {
    logWarn("failed to persist test results", {}, errorStack(e));
    return false;
  }
}

// Most toasts the stack shows at once; older ones drop off as new ones arrive.
const TOAST_LIMIT = 3;
const TOAST_DURATION_MS = 2600;

interface Store extends AppState {
  service: ServiceStatus;
  uploadRate: number;
  downloadRate: number;
  caps: Capabilities | null;
  hydrated: boolean;
  busy: boolean; // true while a service lifecycle op is in flight
  pinging: Set<string>; // profile ids currently being pinged
  updatingSubs: Set<string>; // subscription ids being fetched
  speedTesting: Set<string>; // profile ids currently being speed-tested
  testResults: Record<string, ProfileTest>; // last ping/speed per profile id
  // Which core each profile runs on, resolved by the backend (`resolveCores`) and
  // keyed by profile id. Refreshed whenever profiles/settings change; the UI reads
  // it instead of re-implementing the resolution matrix.
  coreResolutions: Record<string, CoreResolution>;
  // Which rules match every connection, per block: the backend's answer
  // (`catchAllRules`), refreshed whenever the rule blocks change.
  catchAllRules: CatchAllRules;
  // Whether the first catch-all rule in each block is redundant (repeating proxy fallback).
  redundantCatchAll: Record<string, boolean>;
  // Active route and assignment reason per profile id, resolved by the backend.
  routeAssignments: Record<string, RouteAssignment>;
  readinessReport: ReadinessReport | null;
  readinessChecking: boolean;
  readinessFailed: boolean;
  toasts: ToastItem[];
  recentActivity: ActivityEvent[];
  recentProfileIds: string[]; // most-recently-activated first, for the tray quick-switch

  hydrate: () => Promise<void>;
  refreshReadiness: () => void;
  notify: (msg: string) => void;
  dismissToast: (id: string) => void;

  // service
  setActive: (id: string) => Promise<void>;
  toggleService: () => Promise<void>;
  restart: () => Promise<void>;
  refreshStatus: () => Promise<void>;

  // profiles
  upsertProfile: (p: Profile) => Promise<void>;
  removeProfile: (id: string) => Promise<void>;
  removeProfiles: (ids: string[]) => Promise<void>;
  cloneProfile: (id: string) => Promise<void>;
  moveProfiles: (ids: string[], groupId: string) => Promise<void>;
  addProfiles: (profiles: Profile[]) => Promise<void>;
  // One profile / a whole group, parameterised by which diagnostic to run
  // (tcp-ping · real-ping · speed-test) — see the `TestKind` enum shared with Rust.
  testProfile: (id: string, kind: TestKind) => Promise<void>;
  testAll: (kind: TestKind, groupId?: string) => Promise<void>;
  // Re-check the running connection now and refresh the active profile's ping.
  probeActive: () => Promise<void>;
  removeUnreachable: (groupId?: string) => Promise<void>;
  removeDuplicates: (groupId?: string) => Promise<void>;
  selectBest: (groupId?: string) => Promise<void>;

  // groups
  /** Add a group; `subId` marks it as made for that subscription. */
  addGroup: (name: string, subId?: string) => Promise<string>;
  /** The id a form's group choice saves to, creating the group when it's new
   *  (or reusing one with the same name). An empty name falls back to `fallbackName`. */
  resolveGroup: (choice: GroupChoice, fallbackName: string, subId?: string) => Promise<string>;
  renameGroup: (id: string, name: string) => Promise<void>;
  removeGroup: (id: string) => Promise<void>;
  reorderGroups: (from: number, to: number) => Promise<void>;

  // subscriptions
  /** With `original`, the copy the edit started from, only what differs from it is saved. */
  upsertSub: (s: Subscription, original?: Subscription) => Promise<void>;
  /** With `deleteGroup`, the group made for the subscription goes too when it's left empty. */
  removeSub: (id: string, deleteGroup?: boolean) => Promise<void>;
  /** Accept or reject provider-proposed changes; `activate` answers a routing import. */
  resolveSubChange: (
    subId: string,
    digests: string[],
    accept: boolean,
    activate?: boolean,
  ) => Promise<void>;
  /** Make a routing profile from a pasted `happ://routing` link the route of a group. */
  importRoutingLink: (routing: RoutingImport, groupId: string, activate: boolean) => Promise<void>;
  /** Save a subscription into its chosen group, creating the group if it's new. */
  saveSubscription: (
    sub: Subscription,
    group: GroupChoice,
    original?: Subscription,
  ) => Promise<void>;
  updateSub: (id: string) => Promise<void>;
  updateAllSubs: () => Promise<void>;

  // routing rules (each lives in a block)
  addRoutingRule: (blockId: string, rule: RoutingRule) => Promise<void>;
  updateRoutingRule: (blockId: string, id: string, patch: Partial<RoutingRule>) => Promise<void>;
  removeRoutingRule: (blockId: string, id: string) => Promise<void>;
  reorderRoutingRules: (blockId: string, from: number, to: number) => Promise<void>;
  importRoutingRules: (
    blockId: string,
    rules: RoutingRule[],
    mode: "merge" | "replace",
  ) => Promise<void>;

  // rule blocks and routes
  /** Create a block and, with `place`, put it into that route (at `index`, else last). */
  addRuleBlock: (
    name: string,
    rules?: RoutingRule[],
    place?: { routeId: string; index?: number },
  ) => Promise<string>;
  renameRuleBlock: (id: string, name: string) => Promise<void>;
  removeRuleBlock: (id: string) => Promise<void>;
  /** Give `routeId` its own copy of a shared block; other routes keep the original. */
  forkRuleBlock: (blockId: string, routeId: string) => Promise<string>;
  saveRoute: (route: Route) => Promise<void>;
  addRoute: (name: string, init?: Partial<Route>) => Promise<string>;
  removeRoute: (id: string) => Promise<void>;
  /** Run a profile with `routeId`; `null` leaves it to its group's route or the default. */
  setProfileRoute: (profileId: string, routeId: string | null) => Promise<void>;
  /** Add a route shared as a package; blocks identical to the user's own are reused. */
  importRoutePackage: (pkg: RoutePackage) => Promise<string>;

  // asset files
  addAssetFile: (asset: AssetFile) => Promise<void>;
  updateAssetFile: (id: string, patch: Partial<AssetFile>) => Promise<void>;
  removeAssetFile: (id: string) => Promise<void>;
  downloadAsset: (id: string, mode?: ResourceUpdateMode) => Promise<void>;

  // settings
  setSetting: <K extends keyof AdvancedSettings>(k: K, v: AdvancedSettings[K]) => Promise<void>;
  setAppFilterMode: (key: string, mode: "force-proxy" | "bypass" | null) => Promise<void>;

  // backup
  importBackup: (json: string, mode: "merge" | "replace") => Promise<void>;
}

/** Profiles in the group (all of them for none / "all") whose last ping failed. */
export function unreachableIds(
  profiles: Profile[],
  testResults: Record<string, ProfileTest>,
  groupId?: string,
): Set<string> {
  const inScope =
    !groupId || groupId === "all" ? profiles : profiles.filter((p) => p.meta.groupId === groupId);
  return new Set(inScope.filter((p) => testResults[p.meta.id]?.ping === -1).map((p) => p.meta.id));
}

export const useAppStore = create<Store>((set, get) => {
  const activity = new ActivityService();
  const pushActivity = (icon: string, text: string, color?: string) => {
    set({ recentActivity: activity.add(icon, text, color) });
  };
  // Merge one profile's test result into the map, defaulting the untouched metric.
  // Freshness is tracked per metric so a speed test does not overwrite an old
  // ping's age (and vice versa).
  const withTest = (
    s: Pick<Store, "testResults">,
    id: string,
    patch: Partial<Pick<ProfileTest, "ping" | "speed">>,
  ): Record<string, ProfileTest> => {
    const prev = s.testResults[id] ?? {
      ping: null,
      speed: null,
      pingMeasuredAt: null,
      speedMeasuredAt: null,
      pingRestored: false,
      speedRestored: false,
    };
    const now = Date.now();
    const nextEntry: ProfileTest = { ...prev, ...patch };
    if ("ping" in patch) {
      nextEntry.pingMeasuredAt = patch.ping === null ? null : now;
      nextEntry.pingRestored = false;
    }
    if ("speed" in patch) {
      nextEntry.speedMeasuredAt = patch.speed === null ? null : now;
      nextEntry.speedRestored = false;
    }
    const next = { ...s.testResults, [id]: nextEntry };
    persistTestResults(next);
    return next;
  };
  // Re-resolve every profile's core through the backend and adopt the answer.
  // Fire-and-forget: the engine tags render/refresh once the reply lands.
  const refreshCoreResolutions = (profiles: Profile[]) => {
    bridge
      .resolveCores(profiles)
      .then((rs) =>
        set({
          coreResolutions: Object.fromEntries(profiles.map((p, i) => [p.meta.id, rs[i]])),
        }),
      )
      .catch((e: unknown) => logError("core resolution failed", {}, errorStack(e)));
  };
  // Adopt the canonical persisted-state slice the backend returned (the rest of
  // the store — service status, toasts, etc. — is UI-only and left untouched).
  const applyState = (next: AppState) => {
    refreshCoreResolutions(next.profiles);
    set((s) => {
      // Drop test results for profiles that no longer exist so memory and storage
      // can't grow without bound (cheap no-op when nothing went stale).
      const ids = new Set(next.profiles.map((p) => p.meta.id));
      const stale = Object.keys(s.testResults).some((id) => !ids.has(id));
      const testResults = stale
        ? Object.fromEntries(Object.entries(s.testResults).filter(([id]) => ids.has(id)))
        : s.testResults;
      if (stale) persistTestResults(testResults);
      return {
        profiles: next.profiles,
        groups: next.groups,
        subscriptions: next.subscriptions,
        ruleBlocks: next.ruleBlocks,
        routes: next.routes,
        assetFiles: next.assetFiles,
        settings: mergeSettings(next.settings),
        activeId: next.activeId,
        version: next.version ?? __MODULE_VERSION__,
        testResults,
      };
    });
    get().refreshReadiness();
  };
  // The single write path: dispatch one domain intent and render the canonical
  // AppState the backend returns. No local invariant logic, no full-state shipping.
  // A rejected write is never silent: the user hears about it here, once, and
  // the caller still sees the failure (as a ReportedError) for its own flow.
  const blockOf = (id: string) => get().ruleBlocks.find((b) => b.id === id);
  // Routing edits that cannot reach the running data path (a route the active
  // profile doesn't run, a block that route doesn't use) apply with nothing to
  // restart; silence there reads as "the toggle got lost", so say so. Edits
  // that do reach it flip pending_restart and the status frame toasts the cue.
  const ROUTING_KINDS = new Set([
    "upsertRoute",
    "removeRoute",
    "setProfileRoute",
    "upsertRuleBlock",
    "removeRuleBlock",
    "upsertRoutingRule",
    "removeRoutingRule",
    "reorderRoutingRules",
    "importRoutingRules",
  ]);
  const routingEditTouchesRunningPath = (
    intent: MutationIntent,
    prevRouteId: string | undefined,
    prevActiveRoute: Route | undefined,
    assignmentsSettled: boolean,
  ): boolean => {
    const { routes, activeId, routeAssignments } = get();
    if (activeId === null) return false;
    // A dispatch-time assignment from a refresh that has not landed yet may already be
    // stale; like a missing id, it is no evidence the edit stays off the running path.
    if (!assignmentsSettled) return true;
    const nextRouteId = routeAssignments[activeId]?.routeId;
    // If route resolution failed or omitted the active profile, assume the edit reaches it.
    if (!prevRouteId || !prevActiveRoute || !nextRouteId) return true;
    if (prevRouteId !== nextRouteId) return true;
    const activeRoute = routes.find((r) => r.id === nextRouteId);
    if (!activeRoute) return true;
    const uses = (blockId: string) =>
      routeBlocks(activeRoute).some((r) => r.blockId === blockId) ||
      routeBlocks(prevActiveRoute).some((r) => r.blockId === blockId);
    switch (intent.kind) {
      case "upsertRoute":
        return intent.route.id === nextRouteId || intent.route.id === prevRouteId;
      case "removeRoute":
        return intent.id === nextRouteId || intent.id === prevRouteId;
      case "setProfileRoute":
        return intent.profileId === activeId;
      case "upsertRuleBlock":
        return uses(intent.block.id);
      case "removeRuleBlock":
        return uses(intent.id);
      case "upsertRoutingRule":
      case "removeRoutingRule":
      case "reorderRoutingRules":
      case "importRoutingRules":
        return uses(intent.blockId);
      default:
        return true;
    }
  };
  const captureRoutingContext = () => {
    const prevActiveId = get().activeId;
    const prevRouteId = prevActiveId ? get().routeAssignments[prevActiveId]?.routeId : undefined;
    const prevActiveRoute = prevRouteId
      ? get().routes.find((r) => r.id === prevRouteId)
      : undefined;
    return { prevRouteId, prevActiveRoute, assignmentsSettled: routeAssignmentsAreSettled() };
  };
  const notifyRoutingIfUntouched = async (
    intent: MutationIntent,
    prevRouteId: string | undefined,
    prevActiveRoute: Route | undefined,
    assignmentsSettledBefore: boolean,
  ): Promise<void> => {
    if (!ROUTING_KINDS.has(intent.kind) || !isServiceUp(get().service.state)) return;
    await routeAssignmentsPromise;
    // Recheck: a refresh may have settled or restarted while this mutation was in flight.
    if (
      !routingEditTouchesRunningPath(
        intent,
        prevRouteId,
        prevActiveRoute,
        assignmentsSettledBefore && routeAssignmentsAreSettled(),
      )
    ) {
      get().notify(translateCurrent("store.routingEditNoRestart"));
    }
  };
  // A failed write keeps its request id (see `PENDING_WRITES_KEY`) so its retry is the
  // same edit after a reload as before it; an edit that succeeded has nothing left to
  // retry and forgets its id.
  const mutateState = async (
    intent: MutationIntent,
    opts: { notifyRouting?: boolean; requestId?: string } = {},
  ): Promise<AppState> => {
    const { notifyRouting = true } = opts;
    const { prevRouteId, prevActiveRoute, assignmentsSettled } = captureRoutingContext();
    // The id of this write, recorded before it is sent (see `requestIdFor`): a reload
    // between the commit and the answer must not invent a new one.
    const key = JSON.stringify(intent);
    try {
      let requestId = opts.requestId;
      if (!requestId) {
        const r = requestIdFor(key);
        const resolved = r instanceof Promise ? await r : r;
        requestId = resolved.edit.requestId;
      }
      const next = await bridge.mutate(intent, requestId);
      forgetFailedWrite(key, requestId);
      applyState(next);
      if (notifyRouting) {
        await notifyRoutingIfUntouched(intent, prevRouteId, prevActiveRoute, assignmentsSettled);
      }
      return next;
    } catch (e: unknown) {
      // The id was recorded before the send, so a failure only has to keep it; the
      // records of other edits are untouched.
      if (e instanceof PendingWritesUnreadableError) {
        logError("pending writes unreadable", {}, errorStack(e));
        get().notify(translateCurrent("store.write.pendingWritesUnreadable"));
      } else {
        get().notify(translateCurrent("store.write.failed", { error: errorMessage(e) }));
      }
      throw new ReportedError(e);
    }
  };
  const mutate = (
    intent: MutationIntent,
    opts?: { notifyRouting?: boolean; requestId?: string },
  ): Promise<void> => mutateState(intent, opts).then(() => undefined);
  // Settings edits are merged and written in order. Each write sends the whole
  // settings block, built from the store, which only updates once the backend
  // answers; two edits in a row (or in one tick) would otherwise each start from
  // the old block and the second would undo the first.
  let settingsPatch: Partial<AdvancedSettings> | null = null;
  let settingsChain: Promise<void> = Promise.resolve();
  const writeSettings = (patch: Partial<AdvancedSettings>): Promise<void> => {
    const startsFlush = settingsPatch === null;
    settingsPatch = { ...(settingsPatch ?? {}), ...patch };
    if (startsFlush) {
      settingsChain = settingsChain
        .catch(() => {})
        .then(() => {
          const merged = settingsPatch ?? {};
          settingsPatch = null;
          return mutate({ kind: "setSettings", settings: { ...get().settings, ...merged } });
        });
    }
    return settingsChain;
  };
  // Fetch one subscription and reflect the result (the body of `updateSub`).
  const fetchSub = async (id: string): Promise<void> => {
    const { subscriptions, service } = get();
    const sub = subscriptions.find((x) => x.id === id);
    if (!sub) return;

    // "proxy" mode can only fetch through a live core — guard it client-side so
    // the failure is explained up front rather than as a fetch timeout (the
    // backend can't tell a stopped proxy from an unreachable URL).
    if (sub.updateMode === "proxy" && !isServiceUp(service.state)) {
      await mutate({
        kind: "setSubError",
        id,
        message: translateCurrent("common.proxyNotRunning"),
      });
      get().notify(translateCurrent("common.proxyNotRunning"));
      return;
    }

    get().notify(translateCurrent("store.sub.updating", { name: sub.remarks }));
    let next: AppState;
    try {
      // The backend fetches, maps, dedups, applies, persists, and restarts the
      // active data-path when affected; we just reflect the result.
      next = await bridge.applySubscription(id);
    } catch (e: unknown) {
      await mutate({ kind: "setSubError", id, message: errorMessage(e) });
      get().notify(translateCurrent("store.sub.updateFailed", { name: sub.remarks }));
      return;
    }

    applyState(next);
    await get().refreshStatus();

    const updated = next.subscriptions.find((x) => x.id === id);
    if (updated?.lastError) {
      get().notify(translateCurrent("store.sub.updateFailed", { name: sub.remarks }));
      return;
    }
    get().notify(
      translateCurrent("store.sub.updatedProfiles", {
        count: updated?.count ?? 0,
        name: sub.remarks,
      }),
    );
    pushActivity("cloud_sync", translateCurrent("activity.subUpdated", { name: sub.remarks }));
  };
  let lastTrafficSample: { uploadBytes: number; downloadBytes: number; at: number } | null = null;
  // hydrate() can run more than once (tests, dev StrictMode) — register the
  // background watchers a single time.
  let daemonPushWatchStarted = false;
  let readinessSeq = 0;
  const syncService = (service: ServiceStatus) => {
    const now = Date.now();
    let uploadRate = 0;
    let downloadRate = 0;

    if (isServiceUp(service.state) && lastTrafficSample) {
      const elapsedSec = Math.max((now - lastTrafficSample.at) / 1000, 0.001);
      const uploadDelta =
        service.uploadBytes >= lastTrafficSample.uploadBytes
          ? service.uploadBytes - lastTrafficSample.uploadBytes
          : 0;
      const downloadDelta =
        service.downloadBytes >= lastTrafficSample.downloadBytes
          ? service.downloadBytes - lastTrafficSample.downloadBytes
          : 0;
      uploadRate = Math.round(uploadDelta / elapsedSec);
      downloadRate = Math.round(downloadDelta / elapsedSec);
    }

    lastTrafficSample = isServiceUp(service.state)
      ? { uploadBytes: service.uploadBytes, downloadBytes: service.downloadBytes, at: now }
      : null;

    // While this client drives a start/stop, the restart it's running is the
    // answer to any "restart to apply" — a frame from just before it (the saved
    // profile switch) must not flash the cue. The closing refreshStatus reports
    // the settled flag.
    const pendingRestart = service.pendingRestart && !get().busy;
    // The backend's connectivity check measures the live path of the active
    // profile, so its round trip is that profile's current ping. A restored
    // value is promoted only when the frame carries a verdict timestamp newer
    // than the stored measurement; a cached verdict keeps the original age.
    const { activeId, latencyMs, latencyCheckedAtMs } = service;
    const activeTest = activeId ? get().testResults[activeId] : undefined;
    const freshPing =
      activeId && latencyMs != null
        ? (() => {
            if (!activeTest) {
              return { testResults: withTest(get(), activeId, { ping: latencyMs }) };
            }
            if (activeTest.pingRestored) {
              const measuredAt = activeTest.pingMeasuredAt ?? 0;
              return latencyCheckedAtMs != null && latencyCheckedAtMs > measuredAt
                ? { testResults: withTest(get(), activeId, { ping: latencyMs }) }
                : {};
            }
            return activeTest.ping !== latencyMs
              ? { testResults: withTest(get(), activeId, { ping: latencyMs }) }
              : {};
          })()
        : {};
    const wasPending = get().service.pendingRestart;
    set({ service: { ...service, pendingRestart }, uploadRate, downloadRate, ...freshPing });
    // The cue also lands as a toast on the flip, so it reaches whichever
    // screen the edit was made from, not only Settings and Overview.
    if (!wasPending && pendingRestart) get().notify(translateCurrent("overview.pendingRestart"));
  };
  // The daemon fetched & applied a subscription headlessly (it owns the restart
  // decision too) — re-read the persisted state so the UI reflects the new
  // profiles. Safe to overwrite in-memory data: every user mutation writes
  // through immediately, so at most an in-flight edit races this.
  const onDaemonSubApplied = async (info: SubAppliedEvent) => {
    try {
      const state = await bridge.readState();
      applyState(state);
    } catch {
      return;
    }
    pushActivity("cloud_sync", translateCurrent("activity.subUpdated", { name: info.remarks }));
  };
  // The daemon refreshed the geo assets headlessly: it stamped each asset's
  // `lastUpdated` and may have restarted the core, so re-read the persisted state
  // the same way a headless sub-apply does.
  const onDaemonAssetsUpdated = async (info: AssetsUpdatedEvent) => {
    try {
      const state = await bridge.readState();
      set({ assetFiles: state.assetFiles, settings: mergeSettings(state.settings) });
      get().refreshReadiness();
    } catch {
      return;
    }
    for (const name of info.remarks) {
      pushActivity("folder_zip", translateCurrent("activity.assetDownloaded", { name }));
    }
    // The running core keeps the old data until the user restarts it.
    if (info.restartPending) {
      pushActivity("restart_alt", translateCurrent("activity.assetRestartPending"));
    }
  };
  const waitForUiPaint = () =>
    new Promise<void>((resolve) => {
      if (typeof window !== "undefined" && typeof window.requestAnimationFrame === "function") {
        window.requestAnimationFrame(() => setTimeout(resolve, 0));
        return;
      }
      setTimeout(resolve, 0);
    });
  const showStartingState = async (nextActiveId: string | null) => {
    lastTrafficSample = null;
    set((s) => ({
      busy: true,
      uploadRate: 0,
      downloadRate: 0,
      service: {
        ...s.service,
        state: "connecting",
        activeId: nextActiveId,
        pendingRestart: false,
        latencyMs: null,
      },
    }));
    await waitForUiPaint();
  };

  const stopServiceIfRunning = async (reason?: string) => {
    const service = get().service;
    // A failed state can still have an attached running core (the state fails closed
    // when the saved pair cannot be read). Stopping must reach that core too.
    if (!isServiceUp(service.state) && !isCoreRunning(service)) return;
    set({ busy: true });
    try {
      syncService(await bridge.stop());
      if (reason) get().notify(reason);
    } finally {
      set({ busy: false });
      await get().refreshStatus();
    }
  };

  return {
    profiles: [],
    groups: [],
    subscriptions: [],
    ruleBlocks: [],
    routes: [],
    assetFiles: [],
    settings: EMPTY_SETTINGS,
    activeId: null,
    hydrated: false,
    busy: false,
    pinging: new Set<string>(),
    updatingSubs: new Set<string>(),
    speedTesting: new Set<string>(),
    testResults: {},
    coreResolutions: {},
    catchAllRules: {},
    redundantCatchAll: {},
    routeAssignments: {},
    readinessReport: null,
    readinessChecking: false,
    readinessFailed: false,
    toasts: [],
    recentActivity: [],
    recentProfileIds: [],
    caps: null,
    uploadRate: 0,
    downloadRate: 0,
    service: {
      state: "stopped",
      activeId: null,
      runningId: null,
      uploadBytes: 0,
      downloadBytes: 0,
      uptimeSec: 0,
      core: "",
      engine: null,
      pendingRestart: false,
      latencyMs: null,
      tetherOffloadBypass: false,
    },

    async hydrate() {
      const state = await bridge.readState();
      const needsMigration = !state.version;
      // Base group, legacy subscription intervals, default assets and a dangling
      // active_id are normalized by the backend read path; the frontend just renders
      // what it returns.
      const assetFiles0 = state.assetFiles;
      const settings = mergeSettings(state.settings);
      const profileIds = new Set(state.profiles.map((p) => p.meta.id));
      const storedTestResults = readStoredTestResults();
      let restoredEntries = Object.entries(storedTestResults).filter(([id]) => profileIds.has(id));
      if (restoredEntries.length > MAX_PERSISTED_TEST_RESULTS) {
        restoredEntries = restoredEntries
          .sort((a, b) => latestMeasuredAt(b[1]) - latestMeasuredAt(a[1]))
          .slice(0, MAX_PERSISTED_TEST_RESULTS);
      }
      const restoredTestResults = Object.fromEntries(restoredEntries);
      if (restoredEntries.length !== Object.keys(storedTestResults).length) {
        persistTestResults(restoredTestResults);
      }
      set({
        ...state,
        assetFiles: assetFiles0,
        settings,
        version: __MODULE_VERSION__,
        hydrated: true,
        recentProfileIds: state.activeId ? [state.activeId] : [],
        testResults: restoredTestResults,
      });
      refreshCoreResolutions(state.profiles);
      get().refreshReadiness();
      // Status/caps first — fast and needed for UI responsiveness.
      bridge.onStatus((service) => syncService(service));
      try {
        syncService(await bridge.status());
      } catch (e: unknown) {
        logWarn("status unavailable at startup", {}, errorStack(e));
      }
      try {
        set({ caps: await bridge.capabilities() });
      } catch (e: unknown) {
        logWarn("capabilities unavailable at startup", {}, errorStack(e));
      }
      // Post-hydrate: verify asset files on disk, write if migration needed.
      let assetFiles = assetFiles0;
      try {
        const onDisk = new Set(await bridge.listAssets());
        assetFiles = assetFiles0.map((a) =>
          a.lastUpdated != null && !onDisk.has(a.remarks) ? { ...a, lastUpdated: null } : a,
        );
      } catch (e: unknown) {
        logWarn("could not list the asset files on disk", {}, errorStack(e));
      }
      // The daemon fetches subscriptions and geo assets headlessly; reload the
      // persisted state whenever it pushes about one. Register before the migration
      // write so a blocked migration does not leave the UI deaf to later pushes.
      if (!daemonPushWatchStarted) {
        daemonPushWatchStarted = true;
        bridge.onSubApplied((info) => void onDaemonSubApplied(info));
        bridge.onAssetsUpdated((info) => void onDaemonAssetsUpdated(info));
      }
      if (
        needsMigration ||
        assetFiles.length !== state.assetFiles.length ||
        assetFiles.some((a, i) => a.lastUpdated !== state.assetFiles[i]?.lastUpdated) ||
        settings.routingMode !== state.settings.routingMode
      ) {
        set({ assetFiles });
        // One-time client migration: patch only the migrated fields on the
        // current state. A full ReplaceState snapshot would overwrite concurrent
        // writes (e.g. a group rename) that landed after this snapshot was read.
        // The migration is idempotent, so it does not need a durable pending-write
        // record: blocking on an unwritable (e.g. quota-exceeded) store would break
        // in-session startup for a mutation that is safe to re-apply.
        await mutate(
          {
            kind: "migrateState",
            assetFiles,
            // Only the setting the migration actually re-shapes travels with it: a
            // whole settings payload would replay values a concurrent save changed
            // after this snapshot was read.
            routingMode: settings.routingMode,
            version: __MODULE_VERSION__,
          },
          { requestId: uid() },
        );
      }
    },
    refreshReadiness() {
      const targetId = get().activeId;
      const seq = ++readinessSeq;
      set({
        readinessReport: null,
        readinessChecking: true,
        readinessFailed: false,
      });
      bridge
        .checkReadiness(targetId ?? undefined)
        .then((report) => {
          if (
            seq === readinessSeq &&
            get().activeId === targetId &&
            (report.profileId == null || report.profileId === targetId)
          ) {
            set({
              readinessReport: report,
              readinessChecking: false,
              readinessFailed: false,
            });
          }
        })
        .catch((e: unknown) => {
          if (seq === readinessSeq && get().activeId === targetId) {
            set({
              readinessReport: null,
              readinessChecking: false,
              readinessFailed: true,
            });
          }
          logError("readiness check failed", {}, errorStack(e));
        });
    },

    notify(msg) {
      showNativeToast(msg);
      const id = uid();
      set((s) => ({ toasts: [...s.toasts, { id, msg }].slice(-TOAST_LIMIT) }));
      setTimeout(() => {
        get().dismissToast(id);
      }, TOAST_DURATION_MS);
    },
    dismissToast(id) {
      set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) }));
    },

    async refreshStatus() {
      try {
        syncService(await bridge.status());
      } catch {
        /* ignore */
      }
    },

    async setActive(id) {
      set((s) => ({
        recentProfileIds: [id, ...s.recentProfileIds.filter((x) => x !== id)].slice(0, 5),
      }));
      await mutate({ kind: "setActive", id });
      if (isServiceUp(get().service.state)) {
        try {
          await showStartingState(id);
          syncService(await bridge.start(id));
          const remarks = get().profiles.find((p) => p.meta.id === id)?.meta.remarks ?? id;
          pushActivity(
            "swap_horiz",
            translateCurrent("activity.profileSwitched", { remarks }),
            "var(--primary)",
          );
          get().notify(translateCurrent("store.service.switched"));
        } catch (e: unknown) {
          get().notify(translateCurrent("store.service.restartFailed", { error: errorMessage(e) }));
        } finally {
          set({ busy: false });
          await get().refreshStatus();
        }
      }
    },
    async toggleService() {
      const { service, activeId } = get();
      try {
        // A running engine can be stopped whatever the run state says: the state fails
        // closed when the saved pair cannot be read, while the core keeps running.
        if (isServiceUp(service.state) || isCoreRunning(service)) {
          set({ busy: true });
          syncService(await bridge.stop());
          pushActivity("stop_circle", translateCurrent("activity.serviceStopped"), "var(--error)");
          get().notify(translateCurrent("store.service.stopped"));
        } else if (activeId) {
          await showStartingState(activeId);
          syncService(await bridge.start(activeId));
          const remarks =
            get().profiles.find((p) => p.meta.id === activeId)?.meta.remarks ?? activeId;
          pushActivity(
            "play_circle",
            translateCurrent("activity.serviceStarted", { remarks }),
            "var(--running)",
          );
          get().notify(translateCurrent("store.service.started"));
        } else {
          get().notify(translateCurrent("store.service.selectActiveFirst"));
        }
      } catch (e: unknown) {
        get().notify(translateCurrent("store.service.error", { error: errorMessage(e) }));
      } finally {
        set({ busy: false });
        await get().refreshStatus();
      }
    },
    async restart() {
      const { activeId } = get();
      try {
        if (activeId) {
          await showStartingState(activeId);
          syncService(await bridge.start(activeId));
        } else {
          await showStartingState(get().service.activeId);
          syncService(await bridge.restart());
        }
        const remarks =
          get().profiles.find((p) => p.meta.id === (activeId ?? get().service.activeId))?.meta
            .remarks ?? "";
        pushActivity(
          "restart_alt",
          translateCurrent("activity.serviceRestarted", { remarks }),
          "var(--warn)",
        );
        get().notify(translateCurrent("store.service.restarted"));
      } catch (e: unknown) {
        get().notify(translateCurrent("store.service.restartFailed", { error: errorMessage(e) }));
      } finally {
        set({ busy: false });
        await get().refreshStatus();
      }
    },

    async upsertProfile(p) {
      await mutate({ kind: "upsertProfile", profile: p });
      pushActivity(
        "edit_note",
        translateCurrent("activity.profileSaved", { remarks: p.meta.remarks }),
      );
    },
    async removeProfile(id) {
      if (get().activeId === id)
        await stopServiceIfRunning(translateCurrent("store.service.stoppedProfileRemoved"));
      await mutate({ kind: "removeProfiles", ids: [id] });
    },
    async removeProfiles(ids) {
      const activeId = get().activeId;
      if (activeId != null && ids.includes(activeId))
        await stopServiceIfRunning(translateCurrent("store.service.stoppedProfileDeleted"));
      await mutate({ kind: "removeProfiles", ids });
    },
    async cloneProfile(id) {
      const src = get().profiles.find((p) => p.meta.id === id);
      if (!src) return Promise.resolve();
      // The new id is fixed before the write so a retry is the same edit: a fresh id
      // per attempt would look like a different clone and be applied on top of the one
      // the failed attempt already committed. The record must be durable before
      // dispatch, otherwise a reload can lose it and reapply the clone.
      let clone: PendingClone;
      try {
        clone = await resolvePendingClone(id, () => ({
          newId: uid(),
          requestId: uid(),
          remarks: `${src.meta.remarks} (${translateCurrent("store.profile.copySuffix")})`,
        }));
      } catch (e: unknown) {
        if (e instanceof PendingWritesUnreadableError) {
          logError("pending writes unreadable", {}, errorStack(e));
          get().notify(translateCurrent("store.write.pendingWritesUnreadable"));
        } else {
          get().notify(translateCurrent("store.write.failed", { error: errorMessage(e) }));
        }
        throw new ReportedError(e);
      }
      // A failure keeps this clone's record, so its retry is the same clone — same new
      // id, same request id, same remarks — under the same request; a success retires
      // this call's record and leaves any other clone's alone.
      await mutate(
        { kind: "cloneProfile", id, newId: clone.newId, remarks: clone.remarks },
        { requestId: clone.requestId },
      );
      forgetPendingClone(id, clone);
    },
    moveProfiles(ids, groupId) {
      return mutate({ kind: "moveProfiles", ids, groupId });
    },
    async addProfiles(profiles) {
      if (!profiles.length) return;
      await mutate({ kind: "addProfiles", profiles });
      pushActivity(
        "download",
        translateCurrent("activity.profileImported", { count: profiles.length }),
      );
      get().notify(translateCurrent("store.profile.imported", { count: profiles.length }));
    },

    async probeActive() {
      const id = get().service.activeId;
      if (!id || get().pinging.has(id)) return;
      set((s) => ({ pinging: new Set([...s.pinging, id]) }));
      // The answer belongs to the profile whose core it went through: not `id`
      // while a saved switch is still restarting.
      let measured: string | null = id;
      let value: number;
      try {
        const probe = await bridge.probeConnection();
        measured = probe.profileId;
        value = probe.latencyMs ?? -1;
      } catch (e) {
        value = -2;
        get().notify(translateCurrent("store.ping.testFailed", { error: errorMessage(e) }));
      }
      set((s) => ({
        ...(measured ? { testResults: withTest(s, measured, { ping: value }) } : {}),
        pinging: new Set([...s.pinging].filter((x) => x !== id)),
      }));
    },

    // One diagnostic on one profile. tcp-ping and real-ping write `meta.ping`;
    // speed-test writes `meta.speed`. Only the core-backed tests (real-ping /
    // speed-test) can fail with a surfaced error → the infra-failure sentinel
    // (-2 → "err") plus a toast; tcp-ping just drops its spinner (its `0`/unreachable
    // result already maps to null/"✗").
    async testProfile(id, kind) {
      const speed = kind === "speed";
      if ((speed ? get().speedTesting : get().pinging).has(id)) return;
      set((s) =>
        speed
          ? { speedTesting: new Set([...s.speedTesting, id]) }
          : { pinging: new Set([...s.pinging, id]) },
      );
      const finish = (value: number | null) =>
        set((s) => ({
          testResults: withTest(s, id, speed ? { speed: value } : { ping: value }),
          ...(speed
            ? { speedTesting: new Set([...s.speedTesting].filter((x) => x !== id)) }
            : { pinging: new Set([...s.pinging].filter((x) => x !== id)) }),
        }));
      try {
        const v =
          kind === "tcpPing"
            ? await bridge.ping(id)
            : kind === "realPing"
              ? await bridge.realPing(id)
              : await bridge.speedTest(id);
        // tcp-ping treats 0 as "no result" (→ null); the core tests keep their value.
        finish(kind === "tcpPing" ? v || null : v);
      } catch (e) {
        if (kind === "tcpPing") {
          set((s) => ({ pinging: new Set([...s.pinging].filter((x) => x !== id)) }));
          return;
        }
        finish(-2);
        get().notify(translateCurrent("store.ping.testFailed", { error: errorMessage(e) }));
      }
    },

    // The same diagnostic across a group (or all). Batch concurrency + port
    // allocation live inside the bridge (so the on-demand test cores never collide
    // on a SOCKS port — see ws-bridge realPingAll); each result streams back via the
    // callback the moment it resolves, so we update that one profile and clear its
    // spinner progressively instead of waiting for the whole run.
    async testAll(kind, groupId) {
      const speed = kind === "speed";
      if ((speed ? get().speedTesting : get().pinging).size) return;
      const ids = get()
        .profiles.filter((p) => !groupId || groupId === "all" || p.meta.groupId === groupId)
        .map((p) => p.meta.id);
      if (!ids.length) return;
      get().notify(translateCurrent(speed ? "store.speed.started" : "store.ping.started"));
      set(speed ? { speedTesting: new Set(ids) } : { pinging: new Set(ids) });
      const apply = (id: string, value: number) =>
        set((s) => ({
          testResults: withTest(
            s,
            id,
            speed ? { speed: value } : { ping: kind === "tcpPing" ? value || null : value },
          ),
          ...(speed
            ? { speedTesting: new Set([...s.speedTesting].filter((x) => x !== id)) }
            : { pinging: new Set([...s.pinging].filter((x) => x !== id)) }),
        }));
      try {
        if (kind === "tcpPing") await bridge.pingAll(ids, apply);
        else if (kind === "realPing") await bridge.realPingAll(ids, apply);
        else await bridge.speedTestAll(ids, apply);
      } finally {
        set(speed ? { speedTesting: new Set() } : { pinging: new Set() });
      }
      get().notify(translateCurrent(speed ? "store.speed.complete" : "store.ping.complete"));
      pushActivity(
        "speed",
        translateCurrent(speed ? "activity.speedTestComplete" : "activity.pingComplete", {
          count: ids.length,
        }),
      );
    },

    async removeUnreachable(groupId?: string) {
      const { profiles, activeId, testResults } = get();
      const unreachable = unreachableIds(profiles, testResults, groupId);
      if (!unreachable.size) {
        get().notify(translateCurrent("store.ping.noUnreachable"));
        return;
      }
      if (activeId != null && unreachable.has(activeId))
        await stopServiceIfRunning(translateCurrent("store.service.stoppedProfileRemoved"));
      // Test results live only in the frontend store, so the backend can't tell
      // which profiles are unreachable — remove them by the ids we resolved here.
      await mutate({ kind: "removeProfiles", ids: [...unreachable] });
      pushActivity(
        "delete_sweep",
        translateCurrent("activity.unreachableRemoved", { count: unreachable.size }),
        "var(--error)",
      );
      get().notify(translateCurrent("store.ping.removeUnreachable", { count: unreachable.size }));
    },

    async selectBest(groupId?: string) {
      const { profiles, testResults } = get();
      const ping = (id: string) => testResults[id]?.ping ?? null;
      const candidates =
        !groupId || groupId === "all"
          ? profiles
          : profiles.filter((p) => p.meta.groupId === groupId);
      const best = candidates
        .filter((p) => ping(p.meta.id) != null && (ping(p.meta.id) as number) > 0)
        .sort((a, b) => (ping(a.meta.id) ?? Infinity) - (ping(b.meta.id) ?? Infinity))[0];
      if (!best) {
        get().notify(translateCurrent("store.ping.noPingData"));
        return;
      }
      const done = get().setActive(best.meta.id);
      pushActivity(
        "stars",
        translateCurrent("activity.bestSelected", { remarks: best.meta.remarks }),
        "var(--primary)",
      );
      get().notify(translateCurrent("store.ping.selectBest"));
      await done;
    },

    async removeDuplicates(groupId?: string) {
      const { profiles, activeId } = get();
      const before = profiles.length;
      // Dedup runs server-side and always keeps the active profile, so the running
      // data-path is never affected.
      await mutate({ kind: "deduplicateProfiles", activeId, groupId: groupId ?? null });
      const removed = before - get().profiles.length;
      if (!removed) {
        get().notify(translateCurrent("store.dedup.none"));
        return;
      }
      pushActivity(
        "content_cut",
        translateCurrent("activity.duplicatesRemoved", { count: removed }),
      );
      get().notify(translateCurrent("store.dedup.done", { count: removed }));
    },

    async addGroup(name, subId) {
      const id = uid();
      await mutate({ kind: "addGroup", id, name, subId: subId ?? null });
      return id;
    },
    async resolveGroup(choice, fallbackName, subId) {
      if ("id" in choice) return choice.id;
      const typed = trimRustWhitespace(choice.newName);
      const fallback = trimRustWhitespace(fallbackName);
      // Emptiness is Rust's: `trimRustWhitespace` already ran, and `String.trim` here
      // would drop a name that is only U+FEFF — which the backend keeps.
      const name = typed || fallback;
      if (!name) return BASE_GROUP_ID;
      const id = uid();
      const next = await mutateState({ kind: "ensureGroup", id, name, subId: subId ?? null });
      const key = name.toLowerCase();
      return (
        next.groups.find((g) => g.id === id)?.id ??
        next.groups.find((g) => trimRustWhitespace(g.name).toLowerCase() === key)?.id ??
        BASE_GROUP_ID
      );
    },
    renameGroup(id, name) {
      return mutate({ kind: "renameGroup", id, name });
    },
    reorderGroups(from, to) {
      return mutate({ kind: "reorderGroups", from, to });
    },
    async removeGroup(id) {
      if (id === "g-main") return;
      const { profiles, activeId } = get();
      const activeProfile = profiles.find((p) => p.meta.id === activeId);
      // The group holding the active profile is protected from deletion.
      if (activeProfile?.meta.groupId === id) {
        get().notify(translateCurrent("profiles.groups.lockedActive"));
        return;
      }
      await mutate({ kind: "removeGroup", id });
    },

    async upsertSub(sub, original) {
      // The daemon's auto-update loop re-reads state every tick, so a new or
      // edited subscription is picked up within a minute — no wakeup needed.
      await mutate({ kind: "upsertSub", subscription: sub, original });
    },
    async saveSubscription(sub, group, original) {
      const beforeActiveId = get().activeId;
      const runningId = get().service.activeId ?? beforeActiveId;
      if ("id" in group) {
        await mutate({ kind: "upsertSub", subscription: { ...sub, groupId: group.id }, original });
      } else {
        const typedName = trimRustWhitespace(group.newName);
        const fallbackName = trimRustWhitespace(sub.remarks);
        const name = typedName || fallbackName;
        if (!name) {
          await mutate({
            kind: "upsertSub",
            subscription: { ...sub, groupId: BASE_GROUP_ID },
            original,
          });
        } else {
          await mutate({
            kind: "upsertSub",
            subscription: { ...sub, groupId: null },
            original,
            createGroup: { id: uid(), name },
          });
        }
      }
      const afterActiveId = get().activeId;
      const runningRemoved =
        runningId != null && !get().profiles.some((p) => p.meta.id === runningId);
      // Only what this save did to the running path asks for a service command: a
      // profile it removed, or a selection it moved to another profile.
      const activeMoved = afterActiveId !== beforeActiveId && afterActiveId !== runningId;
      if (!isServiceUp(get().service.state) || (!runningRemoved && !activeMoved)) return;
      if (afterActiveId && afterActiveId !== runningId) await get().setActive(afterActiveId);
      else await stopServiceIfRunning(translateCurrent("store.service.stoppedProviderConfigs"));
    },
    async removeSub(id, deleteGroup = false) {
      // Nothing is stopped before the removal is written: a write that fails must
      // leave the tunnel exactly as it was.
      const had = new Set(get().profiles.map((p) => p.meta.id));
      await mutate({ kind: "removeSub", id, deleteGroup });
      // Which profile the core dials now, read from the daemon rather than the saved
      // selection: a saved switch names a profile the core may not run yet.
      await get().refreshStatus();
      const after = get();
      if (!isServiceUp(after.service.state)) return;
      const running = after.service.runningId;
      // A profile the daemon cannot name (a core that outlived the process that
      // started it, with no selection to recover it from) cannot be checked against
      // the list: the removal's own deletions are the only evidence there is, and
      // leaving a deleted profile dialing is worse than stopping a core we can't
      // attribute.
      const lost = running
        ? !after.profiles.some((p) => p.meta.id === running)
        : [...had].some((id) => !after.profiles.some((p) => p.meta.id === id));
      if (!lost) return;
      try {
        await stopServiceIfRunning(translateCurrent("store.service.stoppedSubRemoved"));
      } catch (e) {
        // The subscription is gone but its core still runs a profile that no longer
        // exists: a removal to act on, not one to report as done.
        get().notify(translateCurrent("store.service.error", { error: errorMessage(e) }));
        throw new ReportedError(e);
      }
    },
    async resolveSubChange(subId, digests, accept, activate) {
      if (!digests.length) return;
      const pending = get().subscriptions.find((s) => s.id === subId)?.pendingChanges ?? [];
      // Allowed configs are fetched right away rather than at the next scheduled update.
      const fetchConfigs =
        accept &&
        pending.some((p) => digests.includes(p.digest) && p.action.kind === "allowProviderConfigs");
      await mutate({
        kind: "resolveSubChange",
        subId,
        digests,
        accept,
        activate: activate ?? null,
        at: new Date().toISOString(),
      });
      if (fetchConfigs) void get().updateSub(subId);
    },
    importRoutingLink(routing, groupId, activate) {
      return mutate({ kind: "importRoutingLink", routing, groupId, activate });
    },
    async updateSub(id) {
      // One fetch per subscription at a time; a second tap waits for the first.
      if (get().updatingSubs.has(id)) return;
      set((s) => ({ updatingSubs: new Set([...s.updatingSubs, id]) }));
      try {
        await fetchSub(id);
      } finally {
        set((s) => ({ updatingSubs: new Set([...s.updatingSubs].filter((x) => x !== id)) }));
      }
    },
    async updateAllSubs() {
      const enabled = get().subscriptions.filter((s) => s.enabled);
      if (!enabled.length) {
        get().notify(translateCurrent("store.sub.noneEnabled"));
        return;
      }
      for (const sub of enabled) await get().updateSub(sub.id);
    },

    async addRoutingRule(blockId, rule) {
      const before = blockOf(blockId)?.rules ?? [];
      const isNew = !before.some((r) => r.id === rule.id);
      const caught = get().catchAllRules[blockId] ?? [];
      const catchAll = before.findIndex((r) => caught.includes(r.id));
      const { prevRouteId, prevActiveRoute, assignmentsSettled } = captureRoutingContext();
      const firstIntent: MutationIntent = { kind: "upsertRoutingRule", blockId, rule };
      await mutate(firstIntent, { notifyRouting: false });
      // Appended below a rule that matches everything, a new rule would never
      // match; it goes just above that rule instead.
      let finalIntent: MutationIntent = firstIntent;
      if (isNew && catchAll >= 0) {
        const [itself] = await bridge.catchAllRules([rule]).catch(() => [false]);
        if (!itself) {
          const at = blockOf(blockId)?.rules.findIndex((r) => r.id === rule.id) ?? -1;
          if (at > catchAll) {
            finalIntent = { kind: "reorderRoutingRules", blockId, from: at, to: catchAll };
            await mutate(finalIntent, { notifyRouting: false });
            get().notify(
              translateCurrent("store.rule.addedAboveCatchAll", { name: before[catchAll].remarks }),
            );
          }
        }
      }
      await notifyRoutingIfUntouched(finalIntent, prevRouteId, prevActiveRoute, assignmentsSettled);
    },
    updateRoutingRule(blockId, id, rulePatch) {
      const rule = blockOf(blockId)?.rules.find((r) => r.id === id);
      if (!rule) return Promise.resolve();
      return mutate({ kind: "upsertRoutingRule", blockId, rule: { ...rule, ...rulePatch } });
    },
    removeRoutingRule(blockId, id) {
      return mutate({ kind: "removeRoutingRule", blockId, id });
    },
    reorderRoutingRules(blockId, from, to) {
      return mutate({ kind: "reorderRoutingRules", blockId, from, to });
    },
    importRoutingRules(blockId, rules, mode) {
      // Re-id imported rules so they never collide with existing ones.
      const incoming = rules.map((rule) => ({ ...rule, id: uid() }));
      return mutate({ kind: "importRoutingRules", blockId, rules: incoming, mode });
    },

    async addRuleBlock(name, rules = [], place) {
      const id = uid();
      const block = { id, name, rules: rules.map((rule) => ({ ...rule, id: uid() })) };
      const { prevRouteId, prevActiveRoute, assignmentsSettled } = captureRoutingContext();
      const blockIntent: MutationIntent = { kind: "upsertRuleBlock", block };
      await mutate(blockIntent, { notifyRouting: false });
      const route = place && get().routes.find((r) => r.id === place.routeId);
      let finalIntent: MutationIntent = blockIntent;
      if (route) {
        const refs = [...routeBlocks(route)];
        refs.splice(place.index ?? refs.length, 0, { blockId: id, enabled: true });
        finalIntent = { kind: "upsertRoute", route: { ...route, blocks: refs } };
        await mutate(finalIntent, { notifyRouting: false });
      }
      await notifyRoutingIfUntouched(finalIntent, prevRouteId, prevActiveRoute, assignmentsSettled);
      return id;
    },
    renameRuleBlock(id, name) {
      const block = blockOf(id);
      if (!block) return Promise.resolve();
      return mutate({ kind: "upsertRuleBlock", block: { ...block, name } });
    },
    removeRuleBlock(id) {
      return mutate({ kind: "removeRuleBlock", id });
    },
    async forkRuleBlock(blockId, routeId) {
      const block = blockOf(blockId);
      const route = get().routes.find((r) => r.id === routeId);
      if (!block || !route) return blockId;
      const id = uid();
      const copy = {
        id,
        name: translateCurrent("routes.block.copyName", { name: block.name }),
        rules: block.rules.map((rule) => ({ ...rule, id: uid() })),
      };
      await mutate({ kind: "upsertRuleBlock", block: copy });
      const blocks = routeBlocks(route).map((ref) =>
        ref.blockId === blockId ? { ...ref, blockId: id } : ref,
      );
      await mutate({ kind: "upsertRoute", route: { ...route, blocks } });
      return id;
    },
    saveRoute(route) {
      return mutate({ kind: "upsertRoute", route });
    },
    async addRoute(name, init = {}) {
      // A create that failed keeps its route id and request id: a retry with fresh ones
      // asks for a second route instead of the one whose commit already landed. A
      // same-name creation with different content is a different draft. The record must
      // be durable before dispatch, otherwise a reload can lose it and reapply the route.
      let record: PendingRoute;
      try {
        record = await resolvePendingRoute(name, init, () => ({
          id: uid(),
          requestId: uid(),
          name,
          init,
        }));
      } catch (e: unknown) {
        if (e instanceof PendingWritesUnreadableError) {
          logError("pending writes unreadable", {}, errorStack(e));
          get().notify(translateCurrent("store.write.pendingWritesUnreadable"));
        } else {
          get().notify(translateCurrent("store.write.failed", { error: errorMessage(e) }));
        }
        throw new ReportedError(e);
      }
      await mutate(
        { kind: "upsertRoute", route: { ...newRoute(record.id, name), ...init, id: record.id } },
        {
          requestId: record.requestId,
        },
      );
      forgetPendingRoute(name, record);
      return record.id;
    },
    removeRoute(id) {
      return mutate({ kind: "removeRoute", id });
    },
    setProfileRoute(profileId, routeId) {
      return mutate({ kind: "setProfileRoute", profileId, routeId });
    },
    async importRoutePackage(pkg) {
      let id = uid();
      while (get().routes.some((route) => route.id === id)) {
        id = uid();
      }
      await mutate({ kind: "importRoutePackage", id, package: pkg });
      return id;
    },

    addAssetFile(asset) {
      return mutate({ kind: "upsertAssetFile", asset });
    },
    updateAssetFile(id, assetPatch) {
      const asset = get().assetFiles.find((a) => a.id === id);
      if (!asset) return Promise.resolve();
      return mutate({ kind: "upsertAssetFile", asset: { ...asset, ...assetPatch } });
    },
    removeAssetFile(id) {
      return mutate({ kind: "removeAssetFile", id });
    },
    async downloadAsset(id, mode = "auto") {
      const asset = get().assetFiles.find((item) => item.id === id);
      if (!asset) return;
      const result = await bridge.downloadAsset(asset.remarks, asset.url, mode);
      if (!result.ok) {
        get().notify(
          result.error
            ? translateCurrent("store.asset.downloadFailedReason", {
                mode,
                name: asset.remarks,
                reason: result.error,
              })
            : translateCurrent("store.asset.downloadFailed", { mode, name: asset.remarks }),
        );
        return;
      }
      await mutate({
        kind: "upsertAssetFile",
        asset: { ...asset, lastUpdated: Date.now() },
      });
      get().refreshReadiness();
      pushActivity(
        "file_download_done",
        translateCurrent("activity.assetDownloaded", { name: asset.remarks }),
      );
      get().notify(translateCurrent("store.asset.updated", { mode, name: asset.remarks }));
    },

    setSetting(k, v) {
      return writeSettings({ [k]: v });
    },

    setAppFilterMode(key, mode) {
      // Start from an edit still waiting to be written, so quick taps add up.
      const appFilter = { ...(settingsPatch?.appFilter ?? get().settings.appFilter ?? {}) };
      if (mode === null) delete appFilter[key];
      else appFilter[key] = mode;
      return writeSettings({ appFilter });
    },

    async importBackup(json, mode) {
      let parsedJson: unknown;
      try {
        parsedJson = JSON.parse(json);
      } catch {
        get().notify(translateCurrent("store.backup.invalidJson"));
        return;
      }
      const { BackupSchema } = await import("../lib/backup-schema");
      const parsed = BackupSchema.safeParse(parsedJson);
      if (!parsed.success) {
        get().notify(translateCurrent("store.backup.invalidStructure"));
        return;
      }
      // Narrow to the all-fields phase the importBackup intent carries.
      const { profiles, ...rest } = parsed.data;
      const parsedState = rest as Omit<AppState_Serialize, "profiles">;
      // The backend refuses it as well; checking first keeps a running service up.
      if ((parsedState.schemaVersion ?? 0) > SCHEMA_VERSION) {
        get().notify(translateCurrent("store.backup.newerVersion"));
        return;
      }
      // Older backups carry no routing rules or resource files. Reading those as
      // "none" would wipe the current ones on Replace, so they stay as they are.
      // A backup from before routes carries a flat rule list instead, which the
      // backend turns into a block of the default route.
      const raw = parsedJson as Record<string, unknown>;
      const hasRoutes = "routes" in raw;
      const keepRoutes = !hasRoutes && !("routingRules" in raw);
      // A restore is a write like any other: retrying the same backup file repeats its
      // request id, so the backend does not apply it a second time. The identity is
      // the file contents and mode only — never live defaults filled in for omitted
      // fields — and only the small hash key is kept in browser storage.
      const hashBuf = await crypto.subtle.digest(
        "SHA-256",
        new TextEncoder().encode(`${mode}\0${json}`),
      );
      const hashHex = Array.from(new Uint8Array(hashBuf), (b) =>
        b.toString(16).padStart(2, "0"),
      ).join("");
      const key = `restore:${hashHex}`;
      const IMPORT_RECEIPT_WINDOW_MS = 120_000;
      let restored: BackupRestored;
      try {
        // Resolve the durable retry record and its request id together before any
        // service side effect. A failed storage read must not make an existing retry
        // look like a fresh import: that would stop the core and, after the receipt
        // window, could replay the import over newer settings.
        const r = requestIdFor(key);
        const { edit: recordedEdit, isRetry } = r instanceof Promise ? await r : r;
        if (
          isRetry &&
          (recordedEdit.at <= 0 || Date.now() - recordedEdit.at >= IMPORT_RECEIPT_WINDOW_MS)
        ) {
          // The backend keeps import receipts for 120 s. After that window the
          // outcome is unverifiable: reusing the id could take the write path and
          // overwrite newer settings. Drop the stale record and require a fresh,
          // explicitly confirmed import.
          forgetFailedWrite(key, recordedEdit.requestId);
          get().notify(
            translateCurrent(
              mode === "replace"
                ? "store.backup.replaceOutcomeUnverifiable"
                : "store.backup.mergeOutcomeUnverifiable",
            ),
          );
          return;
        }
        const requestId = recordedEdit.requestId;
        const service = get().service;
        if (
          mode === "replace" &&
          (isServiceUp(service.state) || isCoreRunning(service)) &&
          !isRetry
        ) {
          await stopServiceIfRunning(translateCurrent("store.service.stoppedBeforeBackupRestore"));
        }
        // Read the live lists after the last await, so the omitted fields match the store at dispatch.
        const incoming: AppState_Serialize = {
          ...parsedState,
          // Possibly an older shape; the backend migrates them before typing them.
          profiles: (profiles ?? []) as Profile[],
          ruleBlocks: keepRoutes ? get().ruleBlocks : (parsedState.ruleBlocks ?? []),
          routes: keepRoutes ? get().routes : (parsedState.routes ?? []),
          routingRules: hasRoutes ? undefined : parsedState.routingRules,
          assetFiles: "assetFiles" in raw ? parsedState.assetFiles : get().assetFiles,
        };
        restored = await bridge.importBackup(incoming, mode, requestId);
        forgetFailedWrite(key, requestId);
      } catch (e: unknown) {
        // As for a mutation: the id is already recorded, so a failure only has to keep it.
        if (e instanceof PendingWritesUnreadableError) {
          logError("pending writes unreadable", {}, errorStack(e));
          get().notify(translateCurrent("store.write.pendingWritesUnreadable"));
        } else {
          get().notify(translateCurrent("store.write.failed", { error: errorMessage(e) }));
        }
        throw new ReportedError(e);
      }
      applyState(restored.state);
      pushActivity("backup", translateCurrent("activity.backupRestored"));
      get().notify(
        restored.skippedProfiles > 0
          ? translateCurrent("store.backup.profilesSkipped", { count: restored.skippedProfiles })
          : translateCurrent(mode === "replace" ? "store.backup.restored" : "store.backup.merged"),
      );
    },
  };
});

let routeAssignmentsSeq = 0;
let routeAssignmentsSettledSeq = 0;
let routeAssignmentsPromise: Promise<void> = Promise.resolve();

/** Whether the assignments in the store come from the newest refresh. */
const routeAssignmentsAreSettled = (): boolean =>
  routeAssignmentsSeq === routeAssignmentsSettledSeq;

const refreshRouteAssignments = (): Promise<void> => {
  const seq = ++routeAssignmentsSeq;
  const p = bridge
    .resolveRoutes()
    .then((assignments) => {
      if (seq !== routeAssignmentsSeq) return routeAssignmentsPromise;
      const routeAssignments: Record<string, RouteAssignment> = Object.create(null);
      for (const [id, a] of Object.entries(assignments)) {
        if (a) routeAssignments[id] = a;
      }
      routeAssignmentsSettledSeq = seq;
      useAppStore.setState({ routeAssignments });
    })
    .catch((e: unknown) => {
      logError("route assignments not loaded", {}, errorStack(e));
      if (seq !== routeAssignmentsSeq) return routeAssignmentsPromise;
      routeAssignmentsSettledSeq = seq;
      useAppStore.setState({ routeAssignments: {} });
    });
  routeAssignmentsPromise = p;
  return p;
};

// Every path that replaces the rule blocks (a mutation, hydrate, a subscription
// refresh) re-asks the backend which rules catch everything and whether they are redundant.
useAppStore.subscribe((state, prev) => {
  if (
    state.routes !== prev.routes ||
    state.profiles !== prev.profiles ||
    state.groups !== prev.groups ||
    (state.hydrated && !prev.hydrated)
  ) {
    void refreshRouteAssignments();
  }
  if (state.ruleBlocks === prev.ruleBlocks) return;
  const blocks = state.ruleBlocks;
  bridge
    .analyzeRuleBlocks(blocks)
    .then((reports) => {
      if (useAppStore.getState().ruleBlocks !== blocks) return;
      const catchAllRules: CatchAllRules = {};
      const redundantCatchAll: Record<string, boolean> = {};
      for (const r of reports) {
        catchAllRules[r.blockId] = r.catchAllRuleIds;
        redundantCatchAll[r.blockId] = r.redundant;
      }
      useAppStore.setState({ catchAllRules, redundantCatchAll });
    })
    .catch((e: unknown) => {
      logError("catch-all rules not loaded", {}, errorStack(e));
      if (useAppStore.getState().ruleBlocks !== blocks) return;
      useAppStore.setState({ catchAllRules: {}, redundantCatchAll: {} });
    });
});

export type StoreProfile = Profile & { subId: string | null };
