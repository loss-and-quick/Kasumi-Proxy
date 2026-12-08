# Reading the saved state

`app-state.json` and `profiles.json` are the only copy of what the user configured:
profiles, subscriptions, routing rules, app capture policy, settings. A reader that
cannot tell "nothing is stored" from "the file is damaged" turns the second into the
first, and the caller then behaves as if the user had chosen an empty policy. That is
the failure mode this page exists to prevent.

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

## Strict readers

These are the general-purpose API. They are the default choice.

| Reader | Returns |
| --- | --- |
| `state::try_read_app_state` | `Result<Option<AppState>, StateReadError>` — the pair, normalized |
| `state::try_read_state_shell_on` | `Result<Option<AppState>, StateReadError>` — `app-state.json` alone (settings, active id) |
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
| Settings-only readers (log level, log cap, HTTP port) | Keep working from the settings-only projection; a corrupt `profiles.json` does not disable them |
| Boot auto-start | Retries the read briefly, then hands the single attempt back so a later trigger can start |
| Log trimming | Reads the shell only; a damaged stamp is not migrated by the trimmer |

## Transports

`CommandError { code, message }` is the wire shape, from the backend out through the
daemon's WebSocket replies and Tauri's `dispatch`, into the generated frontend bindings.
The frontend branches on `code` (`isStateUnreadable`, `isStateSchemaTooNew`); localized
text is presentation only.
