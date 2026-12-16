# Provider Xray configuration imports

## 1. Architectural model

When a subscription imports a complete Xray JSON configuration ("provider-origin custom profile"), Kasumi treats it as an exit fragment rather than an independent application configuration.

Kasumi's own routing remains authoritative:
- Client listening ports, TUN/VPN routing, socks/http inbounds, and DNS configurations belong exclusively to Kasumi.
- Kasumi routing rules and operating modes (Global, Rules, Custom) decide whether traffic connects directly, is blocked, or routes through a proxy profile.
- Once Kasumi directs traffic to a profile, Xray executes the provider's connection topology: server chains (`dialerProxy`), balancers, observation engines, and internal loopback failovers. Kasumi neither emulates nor second-guesses internal balancing decisions.
- Provider external routing policy (such as geo/domain/ip entry rules or listener definitions) is not imported into Kasumi. Dropped external rules are reported to the user as diagnostic warnings.
- Previously imported profiles in existing state must be refreshed from their subscription to compile under this linker contract.

## 2. Compilation pipeline

The compilation pipeline converts untrusted provider JSON into a validated, linked configuration fragment through seven discrete stages:

1. **Strip client-owned and host-level settings** (`custom_sanitize.rs`):
   Client listeners (`inbounds`), logging configurations (`log`), control APIs (`api`, `stats`, `policy`), DNS/metrics subsystems, and reverse tunnels (`reverse`) are dropped from the top-level and never passed to the core. Their inbound tags (`dns.tag` / default `dns-module` when a `dns` object omits `tag` — a common config convention; upstream Xray generates `xray.system.<uuid>` when `dns.tag` is empty), `dns.servers[*].tag`, `api.tag`, `reverse.portals[*].tag` / `reverse.bridges[*].tag`, `metrics.tag` / default `"Metrics"` when a `metrics` object omits `tag`) are recorded so routing rules that only target these non-listener subsystems can be dropped as internal plumbing. Inert unknown keys absent from Xray's own structs (such as `tag`, `remarks`, or `comment` on `routing.rules`, `observatory`, `burstObservatory`, or `burstObservatory.pingConfig`) are likewise stripped with a warning rather than failing the profile. Outbound stream settings are cleaned in two ways: `masterKeyLog` is stripped from `tlsSettings` (local filesystem path), and socket option fields outside the allowlist (`SOCKOPT_KEYS`) are stripped from `sockopt`. Local certificate and key files (`certificateFile`, `keyFile`) inside `streamSettings` are forbidden rather than silently stripped, because removing them would silently weaken the security posture; a forbidden config refuses the whole subscription update (see section 3). Non-canonical casing of any monitored field is likewise forbidden.
2. **Build typed fragment in a single validation pass** (`provider_graph.rs`):
   A `ProviderFragment` is constructed directly from the sanitized outbounds, balancers, observatory, and routing rules. All structural bounds, prefix expansions, references, and cycle detections are validated in this single pass. Runtime and probe builders only render this fragment; they never re-validate or re-expand selectors.
3. **Make Xray implicit behavior explicit**:
   - The provider config's first outbound (`outbounds[0]`) is designated as the explicit `default_handler`.
   - An observation-driven balancer (`leastPing`, `leastLoad`) without a `fallbackTag` receives an explicit fallback pointing to `default_handler`. Those strategies return an empty pick when no member is qualified, and Xray then dispatches to its first outbound; in the linked config that would be `proxy` again, an endless loop. `random` and `roundRobin` never return an empty pick on their own (unobserved candidate members are treated as alive, matching native Xray behavior), and naming a fallback for them would make Xray start filtering their members by health, so they are left as written.
   - The reverse case: a `random` or `roundRobin` balancer that names a `fallbackTag` while the profile has no observatory. Xray then requires an observatory and refuses to start. Such a balancer never had health data to fall back on, so the `fallbackTag` is dropped with a warning and the balancer keeps its plain member choice. Kasumi does not synthesize an observatory, since that would add background probe traffic the provider never configured.
   - Routing rules are field rules whether or not they carry `"type": "field"`; Xray never reads that key, so it is not required.
   - A balancer whose selector prefixes match no outbound still loads in Xray: every pick lands on its fallback (the explicit `fallbackTag`, or the first outbound for observation strategies), so such a balancer collapses onto that fallback as its only candidate. An empty selector list, a stateless balancer with no fallback to land on, and a service fallback it would collapse onto stay rejected. An observatory whose `subjectSelector` matches nothing is likewise inert in Xray (it probes nothing and observation balancers fall back) and is kept rather than rejected.
   - A loopback entry is followed through its context before deciding whether the default route is a proxy.
   - Any context where no rule matches routes explicitly to `default_handler`.
4. **Resolve entry and context targets using Xray semantics**:
   - Loopback outbounds (`settings.inboundTag`) define virtual context inbounds. Rules whose `inboundTag` entries match virtual inbounds belong to those contexts; mixing virtual and real listener tags in one rule is rejected.
   - For the external entry and each context, applicable rules are traversed in declaration order. A rule is conditional when it sets any Xray match key other than `inboundTag`, `network` and a full-range `port`; the key list is `XRAY_RULE_CONDITIONS` in `xray_config.rs`, the same one Xray's own "rule has no effective fields" check uses. `domains` is a separate key in Xray's `RawFieldRule`, not an alias of `domain`, so it counts as a condition. External conditional rules (not scoped to a virtual loopback inbound) are external policy and skipped with a warning without requiring their `outboundTag` or `balancerTag` to exist in `outbounds` or `balancers`; context-scoped conditional rules are rejected. `ruleTag` is metadata; inert keys absent from Xray's `RouterRule`/`RawFieldRule` (such as `tag` or `comment`) are stripped during sanitization with a warning, while unsupported real Xray rule fields (such as `webhook`) and non-canonical casing of Xray rule fields are rejected.
   - Non-virtual rules whose `inboundTag` entries only target non-listener internal subsystems are also dropped with a warning and stripped from sanitized routing: `dns.tag` (or `dns-module` when a `dns` object omits `tag` — common convention; upstream Xray generates `xray.system.<uuid>` for an empty `dns.tag`), `dns.servers[*].tag`, `api.tag`, `reverse.portals[*].tag`, `reverse.bridges[*].tag`, `metrics.tag` (or `"Metrics"` when a `metrics` object omits `tag`, Xray's default), and, when `inbounds` are declared, any tag absent from declared `inbounds`. These rules are subsystem plumbing, not client-listener entry routes; dropping them before target lookup also avoids false unknown-target failures (for example `api -> outboundTag: "api"`). A rule that mixes a real listener tag with such a subsystem tag remains in force for the real listener.
   - The first unconditional rule covering all TCP traffic (`rule_covers_network`) determines the TCP target; if none, it routes to `default_handler`. UDP follows the same logic. If UDP targets a service outbound (`freedom`, `blackhole`, `dns`) while TCP targets a proxy, a warning is recorded and the TCP target is used. If TCP and UDP resolve to differing proxy targets, the configuration is rejected as ambiguous. When listener-scoped unconditional rules remain, entry resolution is evaluated per listener tag (declared `inbounds` tags when present, otherwise the distinct listener tags referenced by remaining rules): each listener resolves TCP/UDP in declaration order with the same UDP-service fallback, and the resolved targets must agree across listeners.
   - If the entry resolves to a service outbound or an all-service balancer (evaluated recursively through nested loopback and balancer members), the configuration is rejected because a profile's default route must be a proxy. Balancers and observatories permit loopback members (such as cascaded balancing pools), while plain service members remain excluded.
5. **Namespace tags with prefix-free identities**:
   A deterministic seed is derived via `provider_outbounds_identity` (SHA-256 of outbounds with tags and REALITY picks removed). Outbounds, balancers, and virtual inbounds receive fixed-length, colon-terminated tags (`ks-provider:{seed}:{o|b|v}:{index:08x}:`). This ensures prefix-free selector matching and prevents core restarts when subscription updates only refresh server picks.
   - `leastLoad.strategy.settings.costs` resolution:
     Because provider configurations may rely on pattern or substring matching over original human tags (such as `node-cost-3.5`), translating cost rules across hashed namespaces would corrupt numeric auto-weight extraction. Kasumi evaluates cost rules against each member's original outbound tag (untagged outbounds evaluate as `""`), resolves effective per-member numeric weights at validation time, and renders exact rewritten opaque tag matches (`regexp: false`) with explicit positive values in the linked configuration.
     - First non-empty match wins in declaration order. Unmatched members receive default weight 1.
     - Explicit positive numbers are checked for finite single-precision range (`f32`) and reused.
     - Numbers <= 0 or omitted trigger auto-weight extraction of `\d+(\.\d+)?` from the matched text (falling back to 1 if no digits exist or on overflow). Auto-extracted values of zero (unrepresentable under Xray's `value > 0` explicit path) or values not exactly representable as `f32` are rejected fail-closed to prevent silent priority inversion.
     - Regexp cost rules require an ASCII pattern and ASCII candidate tags, validated against a Go RE2-compatible ASCII grammar over `regex-syntax` AST and normalized to Go whitespace semantics (where `\s` excludes vertical tab `\v`), while literal substring costs support arbitrary Unicode via exact substring search. Unsupported syntax (such as stacked repetitions `a**`, repetition counts or products exceeding 1000, non-canonical quantifier spellings with whitespace or leading zeroes, non-alphanumeric capture names, non-Go flags, nested classes `[a[b]]`, non-canonical hyphen spellings `[--9]`, class operators `&&`/`--`/`~~`, and non-Go escapes `\u`/`\U`/`\<`/`\>`/`\1`) is rejected fail-closed.
6. **Link at `proxy`**:
   - If the entry target is a plain outbound not referenced by any balancer, observer, fallback, dialer, or context, it takes the tag `proxy` directly with no loopback hop.
   - Otherwise, `proxy` is created as a loopback outbound targeting `proxy-select`, paired with an internal rule `proxy-select -> entry_target`. Context rules and the `proxy-select` rule are placed ahead of user rules in routing.
7. **Consistent probe execution**:
   Connection probes reuse the exact same `ProviderFragment` and entry target as the runtime. User-origin custom configurations execute verbatim at runtime, while their probes compile through the fragment, reporting diagnostic errors when unrepresentable.

## 3. Preserved, warned, and rejected settings

Inert provider labels absent from Xray's own structs (such as `tag`, `remarks`, or `comment` on `routing.rules`, `observatory`, `burstObservatory`, or `burstObservatory.pingConfig`) are omitted with a warning. This does not change probe destinations, HTTP methods, or routing.

| Category | Settings | Rationale |
| --- | --- | --- |
| **Preserved** | Proxy outbounds, credentials, stream settings, `dialerProxy` chains, balancers, `leastLoad` `costs` (evaluated against original outbound tags at fragment build time and rendered as rewritten full opaque exact tags), single observation engine (`observatory` or `burstObservatory` with idempotent `httpMethod` `HEAD`/`GET`), virtual loopbacks (`settings.inboundTag`), context routing rules. | Necessary to reproduce the provider's intended connection topology and multi-node exit strategies. |
| **Ignored (Warning)** | Listener settings (`inbounds`), log file paths (`log`), management services (`api`, `stats`, `policy`), external conditional routing rules (any Xray match key: `domain`, `ip`, `port`, `sourcePort`, `process`, `user`, `attrs` and the rest), routing rules scoped only to dropped non-listener subsystem inboundTags (`dns.tag`/`dns-module` convention, `dns.servers[*].tag`, `api.tag`, reverse tags, `metrics.tag`/`"Metrics"`, or tags absent from declared `inbounds`), inert unknown keys on rules/observatories (absent from Xray's structs), UDP service policies differing from TCP proxy targets, a `random`/`roundRobin` `fallbackTag` in a profile without an observatory (Xray would refuse to start), and `burstObservatory.pingConfig.connectivity` (direct HTTP diagnostic check belongs to Kasumi; when the host network is down, failed node probes are recorded rather than preserving stale RTT baselines). | Kasumi's platform routing and DNS policy are authoritative. Provider configurations cannot override system egress or intercept client-owned traffic. |
| **Forbidden (whole update refused)** | Local certificate or key files (`certificateFile`, `keyFile`), non-canonical field aliases (including `sockopt`, `proxySettings.tag`, rule, balancer, and observatory casing, since Xray binds JSON keys case-insensitively and an alias would hide a graph edge or condition), and unsupported real Xray rule fields (`webhook`). | The config reaches for the host or the core's trust boundary, or would be read differently by Xray than by this validator. The update is refused whole so no sibling profile is refreshed from a subscription that is crossing that line. |
| **Skipped (this config only)** | Any other refusal: unknown protocols, cyclic dependencies, graph depth or node limit violations, ambiguous entry targets, simultaneous standard and burst observatories, unsupported balancer/observatory/cost shapes, a balancer selector matching nothing with no fallback to land on. Profiles with no proxy outbounds or whose default route is not a proxy likewise cannot serve as exit fragments. (Unpinned `allowInsecure` is neither: the config is kept as sent and flagged `insecureByProvider`, and Xray refuses to build it.) | Only this config is unrepresentable as an exit fragment; it threatens nothing on the host. The rest of the batch still refreshes, and the `RejectedConfigs` warning names each skipped config with its refusal reason. |

## 4. Worked example: balancer cascade

### Provider configuration (before compilation)

```json
{
  "outbounds": [
    { "tag": "decoy", "protocol": "socks", "settings": { "servers": [{ "address": "127.0.0.1", "port": 1 }] } },
    { "tag": "node-1", "protocol": "vless", "settings": { "vnext": [{ "address": "a.example", "port": 443 }] } },
    { "tag": "node-2", "protocol": "vless", "settings": { "vnext": [{ "address": "b.example", "port": 443 }] } },
    { "tag": "loop-fallback", "protocol": "loopback", "settings": { "inboundTag": "v-fallback" } }
  ],
  "routing": {
    "balancers": [
      { "tag": "bal-all", "selector": ["node-2"], "strategy": { "type": "leastLoad" } },
      { "tag": "bal-sticky", "selector": ["node-1"], "strategy": { "type": "leastLoad" }, "fallbackTag": "loop-fallback" }
    ],
    "rules": [
      { "type": "field", "inboundTag": ["v-fallback"], "balancerTag": "bal-all" },
      { "type": "field", "network": "tcp,udp", "balancerTag": "bal-sticky" }
    ]
  },
  "burstObservatory": {
    "pingConfig": { "destination": "https://example.org/generate_204", "interval": "10s", "timeout": "2s", "sampling": 1 },
    "subjectSelector": ["node-1", "node-2"]
  }
}
```

### Linked configuration (after compilation)

```json
{
  "outbounds": [
    { "tag": "proxy", "protocol": "loopback", "settings": { "inboundTag": "proxy-select" } },
    { "tag": "ks-provider:c1b0...:o:00000000:", "protocol": "socks", "settings": { "servers": [{ "address": "127.0.0.1", "port": 1 }] } },
    { "tag": "ks-provider:c1b0...:o:00000001:", "protocol": "vless", "settings": { "vnext": [{ "address": "a.example", "port": 443 }] } },
    { "tag": "ks-provider:c1b0...:o:00000002:", "protocol": "vless", "settings": { "vnext": [{ "address": "b.example", "port": 443 }] } },
    { "tag": "ks-provider:c1b0...:o:00000003:", "protocol": "loopback", "settings": { "inboundTag": "ks-provider:c1b0...:v:00000000:" } }
  ],
  "routing": {
    "balancers": [
      {
        "tag": "ks-provider:c1b0...:b:00000000:",
        "selector": ["ks-provider:c1b0...:o:00000002:"],
        "fallbackTag": "ks-provider:c1b0...:o:00000000:",
        "strategy": { "type": "leastLoad" }
      },
      {
        "tag": "ks-provider:c1b0...:b:00000001:",
        "selector": ["ks-provider:c1b0...:o:00000001:"],
        "fallbackTag": "ks-provider:c1b0...:o:00000003:",
        "strategy": { "type": "leastLoad" }
      }
    ],
    "rules": [
      { "type": "field", "inboundTag": ["force-in"], "network": "tcp,udp", "outboundTag": "proxy" },
      { "type": "field", "inboundTag": ["proxy-select"], "network": "tcp,udp", "balancerTag": "ks-provider:c1b0...:b:00000001:" },
      { "type": "field", "inboundTag": ["ks-provider:c1b0...:v:00000000:"], "network": "tcp,udp", "balancerTag": "ks-provider:c1b0...:b:00000000:" },
      { "type": "field", "inboundTag": ["socks-in", "http-in"], "port": 53, "outboundTag": "direct" },
      { "type": "field", "inboundTag": ["socks-in", "http-in"], "network": "tcp,udp", "outboundTag": "proxy" }
    ]
  },
  "burstObservatory": {
    "pingConfig": { "destination": "https://example.org/generate_204", "interval": "10s", "timeout": "2s", "sampling": 1 },
    "subjectSelector": ["ks-provider:c1b0...:o:00000001:", "ks-provider:c1b0...:o:00000002:"]
  }
}
```

Notice:
- `bal-all` had no `fallbackTag`; compilation gave it an explicit fallback pointing to the default handler (`ks-provider:...:o:00000000:`), preventing recursion.
- User traffic hitting `socks-in` routes to `proxy`, loops into `proxy-select`, and enters `bal-sticky`.
- If `bal-sticky` fails, traffic cascades to `loop-fallback` -> `v-fallback` -> `bal-all`.
- If `bal-all` fails, traffic falls back to `o:00000000:` and terminates cleanly.

## 5. Implementation architecture & resource bounds

### Resource bounds

| Parameter | Limit | Purpose |
| --- | --- | --- |
| Max graph nodes | 1024 | Prevents resource exhaustion from oversized declarations. |
| Max graph depth | 256 | Binds DAG traversal and dialer chain recursion. |
| Max selector members | 64 | Binds candidate sets for balancers and observatories. |
| Max cost rules per balancer | 64 | Binds cost rule evaluation per balancer. |
| Max profile cost rules | 1024 | Binds total cost rules across all balancers in a profile. |
| Max profile matching text budget | 64 MiB | Binds total tag-byte length times cost rule count evaluation work. |
| Max compiled regex size | 64 KiB | Binds regex compilation and DFA state graph size. |
| Max regex AST depth | 64 | Binds recursive regex AST parsing and traversal depth. |
| Max regex repeat product | 1000 | Binds quantifier repetition counts and nested expansion product. |
| Min probe interval | 10 s | Prevents abusive health check frequencies. |
| Max burst timeout | 60 s | Binds background observation probe duration. |
| Max burst sampling | 20 | Binds packet bursts per observation check. |
| Default burst interval | 60 s | Default period between burst checks. |
| Default burst timeout | 5 s | Default timeout per burst probe packet. |
| Default burst sampling | 10 | Default packet count per burst check. |

### Code locations

- `crates/kasumi-core/src/provider_graph.rs`: Defines `ProviderFragment`, `FragmentOutbound`, `FragmentBalancer`, `FragmentObservatory`, `FragmentContext`, and `TargetRef`. Implements fragment building, cycle and depth validation, explicit default assignment, target resolution, and prefix-free rendering (`render`, `compile_custom_profile`).
- `crates/kasumi-core/src/costs.rs`: Resolves Xray `leastLoad` weights with bounded Go-compatible matching, numeric extraction and single-precision checks. This helper stays private to the core; the fragment renderer links its resolved weights to opaque outbound tags.
- `crates/kasumi-core/src/custom_sanitize.rs`: Implements `sanitize_provider_xray` and `SanitizedXray`. Strips client-owned top-level keys, `masterKeyLog` from TLS settings (`strip_host_files`), and non-allowlisted sockopt fields. Rejects `certificateFile`, `keyFile`, unpinned `allowInsecure`, and non-canonical field-name casing (`validate_stream_security`, inline proxySettings check).
- `crates/kasumi-core/src/custom_target.rs`: Defines `Target` and `describe()` for probe diagnostics and UI representations.
- `crates/kasumi-core/src/xray_config.rs`: Merges rendered `ActiveOutbounds` from the fragment compiler into Kasumi's top-level Xray configuration.
- `crates/kasumi-backend/src/jobs.rs`: Builds test core configurations for profile latency probes via `build_xray_probe_config`.
