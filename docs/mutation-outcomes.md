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
  displayed state can remain stale until the user reloads.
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
- The numeric id on the WebSocket transport only correlates a reply with its
  request. A reconnect never resends an in-flight mutation; the waiting call
  fails and the store's failed-write handling above re-reads canonical state.
- Internal backend retries are a different layer: `StateStore` re-deriving
  the next envelope when its snapshot changed under it is backend-internal
  revision handling, not a client retry, and it is unaffected by this policy.

## Conditional writes

`MutateAtRevision` is the fail-closed form the interactive rule-reordering path
uses: the backend reads one snapshot, applies the intent to it, and commits only
if the persisted revision is still the expected one. A concurrent writer (in the
same process or another) makes the whole command return a typed
`revisionConflict` with nothing written, no re-derivation on the newer state and
no post-commit side effects; the frontend re-reads canonical state and keeps the
original error. It never falls back to the legacy command or replays the intent.

The plain `Mutate` command and the index-based `reorderRoutingRules` intent
remain the legacy paths for actions not yet migrated; their existing retry and
reconciliation behavior is unchanged.

The routing sheets use id-addressed intents instead of shipping a whole route
back from a captured render: putting, moving, switching or removing a block in
a route, creating a block together with its place in a route, forking a shared
block for one route and inserting or editing a rule. Each is one commit, so a
rejected intent leaves no half-made block or orphaned reference behind, and
their structural writes are conditional on the revision the sheet was rendered
from. Route and rule editors retain their opening revision with their drafts;
concurrent changes reject the save instead of being overwritten. Graph edge
removals are one validated batch at the displayed revision. Legacy store callers
that omit an expected revision still use plain `Mutate` and are not guarded.
A new rule is placed by the backend above the block's first enabled
catch-all rule (the same classifier the catch-all report uses) unless the rule
itself matches every connection; a creating intent never replaces an existing
rule and an editing intent never re-adds a rule that is gone.

Atomicity is the backend's guarantee, not the client's knowledge. A typed
`revisionConflict` proves nothing was written, but a lost reply is still
ambiguous: the commit may have landed. The frontend therefore re-reads canonical
state, keeps the original error and shows a neutral "could not be confirmed"
notice instead of claiming the move failed. That recovery read is bounded for
this path only; a stalled write RPC itself is still unbounded.

## Backup import

Both merge and replace dispatch conditionally (`ImportBackupAtRevision`)
against the snapshot the import was built from; a stale import conflicts
with nothing written and is never replayed. A running core keeps its
in-memory configuration until it stops, and the persisted document itself
only ever changes by one atomic rename, so it never reads a half-replaced
document. A conditional replace stops the service only after its commit
lands (under the lifecycle serializer, so no start or reconcile can
interleave); if that stop fails, the committed import stands and the
failure is logged, not reported as a failed restore. An ambiguous outcome
does not restart anything: the canonical re-read only refreshes the
persisted slice. Restarting is a separate, explicit user action. A crash
between the replace commit and its stop can leave the old core running on
the old configuration until restarted; the persisted state is already the
restored one.

## Why no exactly-once protocol

A bounded receipt store cannot distinguish "never seen" from "seen and
pruned", so a bounded exactly-once protocol would need a fail-closed
`OutcomeUnknown` state and a backend-owned retention design. That is only
worth building behind an explicit product requirement for automatic retries;
it is not promised by the current behaviour. If that requirement ever
arrives, it is a separate design, not an extension of this page.
