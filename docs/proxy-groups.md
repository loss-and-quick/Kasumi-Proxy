# Proxy groups

A proxy group is a set of member profiles that one core executes as a single
routing destination. Where a profile answers "which server does traffic leave
through", a group answers "which of these servers, decided now" — either the
user picks a member (Manual) or the core keeps picking the lowest-latency live
member on its own (Auto). Groups exist because a subscription often delivers
dozens of nodes of which only a handful work at any moment, and re-selecting a
profile by hand (with the core restart that implies) is the wrong tool for
that.

Groups are a domain concept of their own (`crates/kasumi-core/src/proxy_group.rs`).
The existing `Group` type remains a folder: it organizes the profile list and
owns nothing about routing. A proxy group can be the global active target or
the target of an individual routing rule, exactly like a profile.

## Native execution, one engine

Kasumi does not run a scheduler that pings nodes and swaps the active profile.
The core itself owns the group, because only the core can change the exit of a
live connection without tearing the data path down:

- **sing-box**: a Manual group is a `selector` outbound, an Auto group a
  `urltest` outbound. Selection and current-member state travel through the
  Clash API (`GET/PUT /proxies/{tag}`); `urltest` probes members itself.
- **Xray**: a group is a routing balancer. Auto is `leastPing` backed by one
  top-level `observatory` covering every auto-group member; Manual is
  `roundRobin` whose selection is pinned with `OverrideBalancerTarget`
  (RoutingService gRPC). Xray has no group outbound, so a root group is reached
  through the same loopback entry the provider linker uses: `proxy` →
  `proxy-select` → the root balancer.

A group therefore declares its engine at creation, and it never changes with
the selected member. Every member (and its whole `via` chain) must be buildable
on that engine; a group referenced by a rule must share the root target's
engine. Mismatches are readiness/build errors — a group is never silently
replaced by `proxy`, `direct`, or `block`, because that would send traffic
somewhere the user did not choose. Cross-engine groups, nested groups, and
running a second core to satisfy a rule are out of scope.

## Desired vs effective member

The persisted state stores only the *desired* Manual member
(`selected_member_key`, a stable member key). The generated semantic config is
selection-independent: member order, tags, and strategies do not depend on it,
so switching members never shows up as a pending restart. The launch config
materialized at start narrows Xray's Manual balancer to the desired initial
member (sing-box starts at the first member), and once the core's control API
is ready Kasumi applies the desired member and verifies the readback — sing-box
`now`, Xray's override echo. A startup that cannot verify Manual selection is
torn down rather than left round-robining through arbitrary members.

The *effective* member is runtime truth, reported per group in the status push
(`GroupRuntime`): desired, effective, native health/latency where the core
exposes it (sing-box delay history, Xray `ObservatoryService`), errors, and
staleness. A live switch that fails keeps the previous effective member and
surfaces `desired != effective`; it never pretends success and never asks for a
restart. Auto groups have no desired member — the core's pick is the only
authority, and Kasumi follows it.

Member keys are stable identities, not profile UUIDs: explicit members get a
generated key once, dynamic members a hash of their protocol/address/port/name
identity, imported members their source outbound tag. A subscription refresh
that recreates profile UUIDs therefore changes nothing about selection.

## Membership: explicit, dynamic, imported

- **Explicit**: an ordered, user-authored member list with a user-provided name.
- **Dynamic**: the group names a source — a whole folder or a whole
  subscription, with an optional name/regex filter (the same matcher
  subscriptions use). Choosing a source fills a blank group name from that
  folder or subscription; a name already entered by the user is kept. The
  resolved member list is recomputed whenever profiles
  move, appear, or disappear, so a scraped subscription with a hundred nodes
  becomes one Auto group that heals itself. The per-group member limit is a
  setting (`groupMemberLimit`, default 256, minimum 2, no upper bound — neither
  core caps member count); resolution truncates deterministically and the UI
  says so.
- **Imported**: a sing-box subscription body carrying `selector`/`urltest`
  outbounds yields subscription-owned groups (`singbox_import.rs`). Their
  structure — name, mode, members, probe options — belongs to the provider and
  is reconciled on every successful refresh; the user's Manual selection
  survives. "Clone as editable" copies one into a user-owned explicit group.
  Members the import cannot resolve (service outbounds, unknown tags, nested
  groups) stay visible as unavailable entries with warnings instead of
  vanishing. A failed or partial fetch changes neither profiles nor groups.

A member whose profile disappears is not silently pruned: it stays in the
group as unavailable and recovers when a profile of the same identity returns.
Only an explicit user deletion removes it.

## Probes and their cost

Auto groups probe every member each interval (`groupProbeIntervalSecs`,
default 180 s) through the group's probe URL (`delayTestUrl`, falling back to
the shared default). That is real background traffic through every node — the
price of knowing which of a hundred scraped nodes is alive — and the reason
the interval is a setting and the UI surfaces the cost. Xray runs one
observatory for all auto groups, so its probe settings are global; sing-box
carries per-group options imported from the provider. Manual groups generate
no background probes; their diagnostics are the existing on-demand
TCPing/RealPing/SpeedTest jobs. Auto selection is latency-based by design:
recurring throughput downloads would be a far heavier tax for a decision the
core can make from a 204 fetch.

## Control-plane security

Group control needs a local API on the running core, enabled only when a
materialized group exists and never on diagnostic test cores. Both listeners
bind `127.0.0.1` regardless of the allow-LAN setting, on an OS-assigned port
allocated at start. sing-box's Clash API carries a cryptographically random
per-run bearer secret; Xray's gRPC API has no authentication in its contract,
so loopback-only plus an unadvertised per-run port is the baseline and the
limitation is documented here. Ports, secrets, and control errors stay out of
logs and out of the UI contract; only group/member ids are logged.

The random control values live only in the launch materialization, never in
the semantic config that restart-diffing compares — otherwise every rebuild
would look like a change. If the backend loses its control session while a
group-bearing core survives (e.g. the daemon restarted), it deliberately
restarts that core rather than talking to an API it cannot authenticate to.

## Routing

A rule or a route's final destination can name a group; `proxy` (the `Active`
target) always means the root active profile or group. An active group runs
the route attached to it (`Route.proxyGroups`), else the default route — never
the route of its currently selected member, which would let a member switch
rewrite the rule set. Switching members inside a materialized group is live;
switching the active target between profiles/groups, or editing group
structure, is an ordinary semantic change and restarts the core when it
differs.
