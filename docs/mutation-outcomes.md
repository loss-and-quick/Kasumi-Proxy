# Mutation outcomes

A backend commit and a client response are different events. A rejected or
lost response does not prove the write was not applied: the commit may have
landed and only the reply was lost. Conversely, a client that never received
a reply has no evidence about which generation the backend now holds.

## The contract

- After an ambiguous write, the frontend reads the canonical backend state
  (`readState`) and renders that. The in-memory copy is never treated as
  evidence of what the backend holds. In this client that re-read is
  implemented for failed/ambiguous Mutate and backup Import (merge/replace)
  dispatches in the store — not unconditionally for every write-like path:
  e.g. a subscription fetch whose update was superseded keeps its own error
  handling and records nothing against the replacement subscription. Every
  snapshot the backend returns (successful Mutate/Import, subscription
  apply, `readState`) carries the StateStore revision it was committed at,
  and the store applies only a generation at least as new as the newest one
  it has applied. A delayed reply therefore cannot overwrite a newer
  result whatever order completions arrive in on either transport — that
  one guard covers a failed write's recovery re-read, a delayed hydrate, a
  daemon-push refresh (headless subscription apply or asset update), and a
  subscription apply whose fetch finished before a newer edit committed.
  The guard is per store instance: a page load re-baselines from its hydrate
  snapshot, and reconnect/reset semantics for a store whose backend was
  externally cleared are out of scope here. If the re-read itself fails (e.g. its
  connection attempt), the store logs the error and keeps the previous
  in-memory state; reconnecting does not by itself re-read state, so the
  displayed state can remain stale until the user reloads. The caller waits
  for the re-read only for a bounded time (10 s): when it expires, the store
  logs a warning and reports the original write error, releasing the UI's
  edit lock, while the read keeps running and its snapshot still applies
  through the revision guard if it lands later. Releasing the caller does not
  mean acting on unconfirmed state: a relative list edit (a drag whose
  from/to indices address the list on screen) stays disabled in that scope
  until the re-read confirms the canonical order, while absolute entry points
  (graph, share, editor upserts by id) stay usable. A whole-route write is
  applied to the canonical route, not to the copy captured before the failed
  write, so a committed block reorder is not undone (and a deleted route is
  not recreated). Each queued settings batch is built from canonical settings
  right before it is sent and owns its outcome: a batch is dropped, with its
  caller notified and rejected, when settings cannot be confirmed, instead of
  merging into the pre-write copy and reverting a field the lost reply
  committed. A failed re-read keeps relative edits off until a later
  successful canonical refresh of that list. Recoveries are ordered by
  generation: an older success never clears a newer failure, and a newer
  canonical snapshot (a mutation reply, a daemon push) supersedes an older
  recovery that is still running - that read is not cancelled, it keeps
  applying under the revision guard. A bridge request's generation is fixed
  when it starts - a mutation, a daemon read, a subscription apply, a backup
  import - so a delayed older reply cannot supersede a newer recovery, and a
  confirmation wait (including the retry read) ends as soon as a newer
  snapshot supersedes the read it was waiting for. A dependent write reads state, builds
  its payload and dispatches in the same tick as the last confirmation
  check, and refuses with a notice when confirmation cannot be established.
  A rule or block insert that was saved but whose placement could not be
  confirmed is reported as such, never replayed.
- A non-idempotent intent — a relative reorder, a clone with a freshly
  generated id, a backup merge or replace — is **never automatically replayed**.
  Re-sending it after a lost response could apply it twice. There are no
  mutation request ids, receipts, `localStorage` correctness journals,
  overlays or tombstones, and the wire carries no `Fresh`/`Retry` attempt
  marker or expected revision for this purpose.
- A reload performs a hydrate only. It never replays a write that was in
  flight when the page went away.
- A repeated action the user explicitly confirms is a **new** dispatch of a
  new logical action, not a retry of the old one: a clone generates a new
  entity id, a reorder is computed from the canonical state now on screen.
  While an earlier relative reorder in that scope is unconfirmed, the scope
  refuses another one rather than apply the old indices to the backend's
  current list.
- The numeric id on the WebSocket transport only correlates a reply with its
  request. A reconnect never resends an in-flight mutation; the waiting call
  fails and the store's failed-write handling above re-reads canonical state.
- Internal backend retries are a different layer: `StateStore` re-deriving
  the next envelope when its snapshot changed under it is backend-internal
  revision handling, not a client retry, and it is unaffected by this policy.

## Backup replace

A replace stops the service before dispatching, so a running core never reads
a half-replaced document. An ambiguous outcome afterwards does not restart
it: the canonical re-read only refreshes the persisted slice. Restarting is
a separate, explicit user action.

## Why no exactly-once protocol

A bounded receipt store cannot distinguish "never seen" from "seen and
pruned", so a bounded exactly-once protocol would need a fail-closed
`OutcomeUnknown` state and a backend-owned retention design. That is only
worth building behind an explicit product requirement for automatic retries;
it is not promised by the current behaviour. If that requirement ever
arrives, it is a separate design, not an extension of this page.
