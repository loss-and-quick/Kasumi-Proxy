# Reading the saved state

`app-state.json` is the authoritative copy of what the user configured —
profiles, subscriptions, routing rules, app capture policy, settings — held in
one document: a backend-private storage envelope (storage version, a monotonic
local revision, and the full state, profiles included). It is atomically
replaced on every commit, so a reader only ever observes one complete
generation. Other copies of the state exist, but none of them is consulted as
current state: a backup the user exports, and the preserved pre-envelope files
described below.

A pre-envelope install keeps its state in that file plus a legacy
`profiles.json` sidecar (or inline profiles in older documents). That pair is
still read strictly, and the first commit migrates it: the shell at
`app-state.json` is replaced by the live envelope, and only
`app-state.legacy-backup.json` retains the original shell bytes (the original
sidecar bytes likewise survive in `profiles.legacy-backup.json`, when a sidecar
exists). The legacy files themselves are never deleted — the backup holds the
old shell, and the original `profiles.json` remains at its existing path — but
neither is read as current state afterwards.

A reader that cannot tell "nothing is stored" from "the file is damaged" turns
the second into the first, and the caller then behaves as if the user had
chosen an empty policy. That is the failure mode this page exists to prevent.

## The two outcomes

Every read distinguishes them, and no reader collapses one into the other:

- **absent** — the file is not there. Defaults are permitted, because absence is
  positively established.
- **damaged** — the file is there and cannot be used: IO error, not JSON, wrong shape,
  `schemaVersion` malformed or newer than this build reads, missing companion file.
  Never a default.

`schemaVersion` is validated **before** the migration ladder runs. The ladder clamps a
future stamp to the current one, so a document written by a newer build would otherwise
be rewritten into a shape this build only half understands.

Errors are typed (`kasumi_core::state::StateReadError`) and carry a code
(`Unreadable`, `NotJson`, `WrongShape`, `SchemaMalformed`, `SchemaTooNew`,
`MissingCompanion`). Callers match the code; nothing classifies an error by substring.
The `Display` text names the file and the category only — never a stored value, and
never serde's own rendering of the offending value, which is how a subscription URL, a
password or a UUID would reach a log or a client.

Commits go through `StateStore`: the next envelope (revision bumped by one) is
staged, flushed and synced in a temp sibling, then atomically renamed over the
document. A failure before the rename leaves the old generation and revision
untouched. The rename is the commit point — a directory-sync failure after it
is reported as a committed outcome with a durability warning, never as an
uncommitted error a caller could replay. Readers observe the complete old or
the complete new document and never write or recover anything.

## Upgrading and rolling back across a schema bump

`app-state.json` is stamped with the schema version of the build that saved it. When a
release bumps that schema (as the 6 → 7 multi-source proxy group change does), an older
build cannot read the new state: after the first successful save it reports
`SchemaTooNew` instead of guessing. Rolling the binary back then needs a state copy the
old build can read, taken **before** upgrading; restoring it brings back the old
configuration and loses everything the newer build changed after it was taken. A release
that keeps the schema version has no such limit.

## Strict readers

These are the general-purpose API. They are the default choice.

| Reader | Returns |
| --- | --- |
| `state::try_read_app_state` | `Result<Option<AppState>, StateReadError>` — the document, normalized |
| `state::try_read_state_snapshot` | `Result<Option<StateSnapshot>, StateReadError>` — the document with its storage revision |
| `state::try_read_state_shell_on` | `Result<Option<AppState>, StateReadError>` — the state inside the envelope (settings, active id); for a legacy split pair, `app-state.json` alone |
| `fsjson::try_read_json` | `Result<Option<T>, StateReadError>` |

## Best-effort readers and their policies

A lenient reader is a policy, not a convenience. It is named for the policy it
implements, so a new call site cannot reach for a generic `read_app_state()` by
accident, and each one states what it does with a failure.

| Reader | Policy |
| --- | --- |
| `state::read_app_state_or_skip` | Skip the action; the caller's schedule retries later. Never build a security/routing policy from a `None`. |
| `state::read_app_state_locked_or_skip` | Same, serialized in-process with state writers. |
| `state::read_http_port` | Settings-only; the default port stands, logged at debug. |
| `state::read_app_log_level` | Settings-only; the process keeps its own default level. |
| `android::read_settings` | Fail visible: no caller substitutes a default policy — a start fails, and the tethering watcher keeps the last policy it read. |

Call sites that match on a strict read instead of using a helper state their fallback
inline, and that fallback is the policy: the default log-rotation cap, the default delay
URL and timeout for a probe the user asked for, an unknown profile name, a skipped tick.

## Consumer policy

| Consumer | Behaviour on a damaged document |
| --- | --- |
| Primary commands and mutations | Return the coded error (`CommandError`); never write defaults |
| `status` | Answered from process truth: liveness and `Stop` survive, `activeId` is `null`, and the failure is reported in `stateError`. A running core is not called `Connected` without a probe that landed, so it stays `Connecting` while the document is unreadable |
| Background ticks and watchers | Skip this action, retry on the next tick; one warning per outage, not one per tick |
| Android guards and TUN policy | Resolve the capture policy once at start and fail the start if it is unreadable; never substitute an empty policy. The tethering watcher keeps the last policy it read rather than treating a failure as "off" |
| Desktop TUN exclusions | Fail the start rather than run without the user's exclusions |
| Connectivity probes | A background probe is paused — an unreadable document does not say the check is on; an explicit probe still runs with the default URL |
| Settings-only readers (log level, log cap, HTTP port) | Keep working from the settings-only projection when only a legacy split pair's `profiles.json` sidecar is damaged; if the document itself fails validation (an envelope with an invalid profile included), they follow their own error or fallback path instead |
| Boot auto-start | Retries the read briefly, then hands the single attempt back so a later trigger can start |
| Log trimming | Reads the shell only; a damaged stamp is not migrated by the trimmer |

## Transports

`CommandError { code, message }` is the wire shape, from the backend out through the
daemon's WebSocket replies and Tauri's `dispatch`, into the generated frontend bindings.
The frontend branches on `code` (`isStateUnreadable`, `isStateSchemaTooNew`); localized
text is presentation only.

What the frontend does after a write whose outcome it cannot see — canonical
re-read, never an automatic replay — is [mutation outcomes](mutation-outcomes.md).
