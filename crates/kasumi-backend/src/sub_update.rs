//! Headless subscription auto-update. The daemon fetches every enabled
//! auto-update subscription on its own interval, applies the parsed profiles
//! through the shared core logic, and restarts the core only when the active
//! profile's rebuilt config actually changed. No UI is involved — an open one gets
//! a `subApplied` push and reloads.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use chrono::{SecondsFormat, Utc};
use happ_sub::happ_request::{RequestProfile, RetryCause};
use happ_sub::{MergeMode, MetaMap, RoutingAction};
use tokio::sync::Mutex;

use kasumi_core::contract::SubAppliedEvent;
use kasumi_core::core_config::{CoreBuildInput, active_config_changed};
use kasumi_core::data_path_plan::HostTraits;
use kasumi_core::import_input::{is_encrypted_url, subscription_fetch_url};
use kasumi_core::mutate::rename_owned_group;
use kasumi_core::profile::Profile;
use kasumi_core::proxy_group::stamp_imported_groups;
use kasumi_core::request_identity::{IdentityInput, RequestIdentityDefaults};
use kasumi_core::route::{repoint_profile_ids, resolve_route_for_target};
use kasumi_core::singbox_import::ImportedGroup;
use kasumi_core::state::{
    ActiveTarget, AppState, AuditEntry, AuditOutcome, BASE_GROUP_ID, SubErrorKind, SubWarning,
    Subscription,
};
use kasumi_core::sub_apply::{
    apply_subscription_profiles, bound_subscription_group_members,
    deduplicate_profiles_scoped_with_remap, filter_imported_groups_for_profiles,
    map_fetched_subscription_profiles, profile_filter_regex,
    reconcile_subscription_proxy_groups_in_group, refreshed_id_in_group,
};
use kasumi_core::sub_changes::{
    consented_keys, host_of, offer_changes, offer_provider_configs, push_audit, routing_off,
};
use kasumi_core::sub_ingest::{
    IngestError, IngestInput, StoredSubMeta, ingest, limits, record_after, stored_for_url,
    withhold_unavailable_profiles,
};
use kasumi_core::sub_policy::{apply_auto, effective_interval_minutes};

use crate::identity::resolve_request;
use crate::net::{
    BodyTooLarge, FetchResponse, FetchUrlOptions, HttpStatusError, fetch, fetch_deadline,
    out_of_time,
};
use crate::platform::Platform;
use crate::state::read_app_state;
use crate::sub_cookies::SubCookies;
use crate::sub_meta;
use crate::updater::{self, LifecycleControl, now_ms};
use kasumi_log::{Area, ks_error, ks_info, ks_warn};

/// Used unless the provider sends `subscription-request-timeout`. Longer than
/// Happ's 7 s: a fetch through the proxy can be slow.
const FETCH_TIMEOUT: Duration = Duration::from_secs(30);

/// One fetch at a time per subscription, shared by the manual path and the headless
/// tick: a slow manual fetch must not race a tick's fetch into applying an older
/// response over a newer one. Values live for the process's life; stale entries
/// hold one unused mutex each, which is fine at subscription counts.
type FetchKey = (PathBuf, String);

static FETCH_LOCKS: std::sync::Mutex<Option<HashMap<FetchKey, Arc<Mutex<()>>>>> =
    std::sync::Mutex::new(None);
static FETCH_GENERATIONS: std::sync::Mutex<Option<HashMap<FetchKey, u64>>> =
    std::sync::Mutex::new(None);

async fn subscription_fetch_guard(
    data_dir: &Path,
    sub_id: &str,
) -> tokio::sync::OwnedMutexGuard<()> {
    let lock = {
        let mut guard = FETCH_LOCKS.lock().unwrap();
        let map = guard.get_or_insert_with(HashMap::new);
        map.entry((data_dir.to_path_buf(), sub_id.to_owned()))
            .or_default()
            .clone()
    };
    lock.lock_owned().await
}

fn next_fetch_generation(data_dir: &Path, sub_id: &str) -> u64 {
    let mut guard = FETCH_GENERATIONS.lock().unwrap();
    let map = guard.get_or_insert_with(HashMap::new);
    let entry = map
        .entry((data_dir.to_path_buf(), sub_id.to_owned()))
        .or_insert(0);
    *entry += 1;
    *entry
}

fn is_current_fetch_generation(data_dir: &Path, sub_id: &str, generation: u64) -> bool {
    FETCH_GENERATIONS.lock().unwrap().as_ref().and_then(|map| {
        map.get(&(data_dir.to_path_buf(), sub_id.to_owned()))
            .copied()
    }) == Some(generation)
}

fn now_iso() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn parse_iso_ms(s: &str) -> i64 {
    chrono::DateTime::parse_from_rfc3339(s)
        .map(|d| d.timestamp_millis())
        .unwrap_or(0)
}

fn is_due(sub: &Subscription, last_attempt: Option<i64>, now: i64) -> bool {
    updater::is_due(
        parse_iso_ms(&sub.last_updated),
        last_attempt,
        now,
        effective_interval_minutes(sub).saturating_mul(60_000),
    )
}

fn fetch_timeout(sub: &Subscription) -> Duration {
    sub.request_timeout_secs
        .map(|s| Duration::from_secs(s.into()))
        .unwrap_or(FETCH_TIMEOUT)
}

/// One pass: fetch and apply every due subscription. `last_attempt` is the caller's
/// persistent map so a failed fetch backs off; `serialize` is the lifecycle lock
/// shared with the command path so applies never interleave with a start/stop.
/// `cookies` is the jar every subscription fetch shares.
pub async fn tick(
    platform: &dyn Platform,
    lifecycle: &dyn LifecycleControl,
    serialize: &Mutex<()>,
    state_write: &Mutex<()>,
    cookies: &Arc<SubCookies>,
    last_attempt: &mut HashMap<String, i64>,
    on_applied: &(dyn Fn(SubAppliedEvent) + Send + Sync),
) {
    let Some(state) = read_app_state(platform).await else {
        return;
    };
    let now = now_ms();
    let due_ids: Vec<String> = state
        .subscriptions
        .iter()
        .filter(|s| s.enabled && s.auto_update && !s.url.trim().is_empty())
        .filter(|s| is_due(s, last_attempt.get(&s.id).copied(), now))
        .map(|s| s.id.clone())
        .collect();

    for sub_id in due_ids {
        let _fetch_guard = subscription_fetch_guard(&platform.paths().data_dir, &sub_id).await;
        let Some(live_state) = read_app_state(platform).await else {
            continue;
        };
        let Some(sub) = live_state
            .subscriptions
            .iter()
            .find(|s| s.id == sub_id)
            .cloned()
        else {
            continue;
        };
        let now = now_ms();
        if !sub.enabled
            || !sub.auto_update
            || sub.url.trim().is_empty()
            || !is_due(&sub, last_attempt.get(&sub.id).copied(), now)
        {
            continue;
        }
        last_attempt.insert(sub.id.clone(), now);
        let filter = profile_filter_regex(&sub.filter);
        // A non-empty filter that didn't compile would match everything; skip it
        // rather than import the whole subscription. The UI surfaces it on edit.
        if !sub.filter.trim().is_empty() && filter.is_unfiltered() {
            continue;
        }
        ks_info!(Area::Sub, "sub-update {}: fetching", sub.remarks);
        // Happ's background update keeps meta keys a response omits.
        let identity = live_state.settings.request_identity.clone();
        let generation = next_fetch_generation(&platform.paths().data_dir, &sub.id);
        match fetch_and_map(
            platform,
            &identity,
            cookies,
            &sub,
            MergeMode::Partial,
            Some(generation),
        )
        .await
        {
            Ok(fetched) => {
                let _g = serialize.lock().await;
                // Headless: a user toggling the subscription off mid-fetch must
                // abort the apply, so re-check `enabled` against the live state.
                match apply_outcome(platform, lifecycle, state_write, &sub, fetched, true).await {
                    ApplyOutcome::Applied(next) => {
                        let count = next
                            .subscriptions
                            .iter()
                            .find(|x| x.id == sub.id)
                            .map_or(0, |x| x.count as u32);
                        ks_info!(
                            Area::Sub,
                            "sub-update {}: applied {count} profiles",
                            sub.remarks
                        );
                        // The provider may have renamed it.
                        let remarks = next
                            .subscriptions
                            .iter()
                            .find(|x| x.id == sub.id)
                            .map_or_else(|| sub.remarks.clone(), |x| x.remarks.clone());
                        on_applied(SubAppliedEvent {
                            sub_id: sub.id.clone(),
                            remarks,
                            count,
                        });
                    }
                    ApplyOutcome::SoftError(_) => {
                        ks_warn!(
                            Area::Sub,
                            "sub-update {}: no profiles matched after filter",
                            sub.remarks
                        );
                    }
                    ApplyOutcome::Aborted(reason) => {
                        ks_warn!(Area::Sub, "sub-update {}: {reason}", sub.remarks);
                    }
                    ApplyOutcome::Failed(reason) => {
                        ks_error!(Area::Sub, "sub-update {}: {reason}", sub.remarks);
                    }
                }
            }
            Err(e) => {
                ks_warn!(
                    Area::Sub,
                    "sub-update {}: failed: {}",
                    sub.remarks,
                    e.message
                );
                let _g = serialize.lock().await;
                let _sw = state_write.lock().await;
                let ctx = FetchContext {
                    sub: &sub,
                    identity: &identity,
                    generation: Some(generation),
                    require_enabled: true,
                };
                let _ = record_error(platform, &ctx, &e).await;
            }
        }
    }
}

/// Manually update one subscription (the UI's "update now"): fetch its URL and apply
/// the parsed profiles through the same path the headless updater uses, returning the
/// new merged state. Soft failures (empty URL, broken filter, fetch error) are
/// recorded as the subscription's `last_error` in the returned state rather than
/// thrown, so the UI surfaces them by reloading; a missing subscription or an
/// aborted/failed apply is a hard error.
pub async fn update_subscription(
    platform: &dyn Platform,
    lifecycle: &dyn LifecycleControl,
    serialize: &Mutex<()>,
    state_write: &Mutex<()>,
    cookies: &Arc<SubCookies>,
    sub_id: &str,
) -> Result<AppState, String> {
    let _fetch_guard = subscription_fetch_guard(&platform.paths().data_dir, sub_id).await;
    let Some(state) = read_app_state(platform).await else {
        return Err("no app state".into());
    };
    let Some(sub) = state.subscriptions.iter().find(|s| s.id == sub_id).cloned() else {
        return Err(format!("subscription not found: {sub_id}"));
    };
    let identity = state.settings.request_identity.clone();
    let generation = next_fetch_generation(&platform.paths().data_dir, &sub.id);

    if sub.url.trim().is_empty() {
        let e = SubFetchError::plain("subscription URL is required");
        let ctx = FetchContext {
            sub: &sub,
            identity: &identity,
            generation: Some(generation),
            require_enabled: false,
        };
        return record_and_reload(platform, serialize, state_write, &ctx, e).await;
    }
    let filter = profile_filter_regex(&sub.filter);
    if !sub.filter.trim().is_empty() && filter.is_unfiltered() {
        let e = SubFetchError::plain("invalid profile filter");
        let ctx = FetchContext {
            sub: &sub,
            identity: &identity,
            generation: Some(generation),
            require_enabled: false,
        };
        return record_and_reload(platform, serialize, state_write, &ctx, e).await;
    }

    match fetch_and_map(
        platform,
        &identity,
        cookies,
        &sub,
        MergeMode::Full,
        Some(generation),
    )
    .await
    {
        Ok(fetched) => {
            let _g = serialize.lock().await;
            // The user explicitly triggered this, so apply even to a disabled sub
            // (unless its enabled state changed mid-fetch).
            match apply_outcome(platform, lifecycle, state_write, &sub, fetched, false).await {
                ApplyOutcome::Applied(next) | ApplyOutcome::SoftError(next) => Ok(next),
                ApplyOutcome::Aborted(reason) | ApplyOutcome::Failed(reason) => Err(reason),
            }
        }
        Err(e) => {
            let ctx = FetchContext {
                sub: &sub,
                identity: &identity,
                generation: Some(generation),
                require_enabled: false,
            };
            record_and_reload(platform, serialize, state_write, &ctx, e).await
        }
    }
}

/// Record a soft failure on the subscription and return the reloaded state.
async fn record_and_reload(
    platform: &dyn Platform,
    serialize: &Mutex<()>,
    state_write: &Mutex<()>,
    ctx: &FetchContext<'_>,
    e: SubFetchError,
) -> Result<AppState, String> {
    let recorded = {
        let _g = serialize.lock().await;
        let _sw = state_write.lock().await;
        record_error(platform, ctx, &e).await?
    };
    if !recorded {
        return Err("subscription update aborted: subscription changed during fetch".into());
    }
    read_app_state(platform).await.ok_or(e.message)
}

/// A failed update: the message for the log, the kind for the UI to translate.
struct SubFetchError {
    message: String,
    kind: Option<SubErrorKind>,
    /// The body was full Xray configs the user has not allowed yet.
    needs_consent: bool,
}

impl SubFetchError {
    fn plain(message: &str) -> Self {
        Self {
            message: message.to_owned(),
            kind: None,
            needs_consent: false,
        }
    }
}

/// A fetch error trimmed for the UI. reqwest's outer wrapper repeats the URL
/// (`error sending request for url (https://…)`) the UI already shows next to the
/// field, so drop it and surface the underlying cause(s) — `operation timed out`,
/// `connection refused`. Errors we raise ourselves (`HTTP 403`, `proxy not running`)
/// have no inner cause and pass through unchanged. The full chain still hits the log.
fn display_fetch_error(e: &anyhow::Error) -> String {
    let causes: Vec<String> = e.chain().skip(1).map(|c| c.to_string()).collect();
    if causes.is_empty() {
        e.to_string()
    } else {
        causes.join(": ")
    }
}

fn fetch_error_kind(e: &anyhow::Error) -> SubErrorKind {
    if let Some(HttpStatusError(status)) = e.downcast_ref() {
        SubErrorKind::Http { status: *status }
    } else if e.downcast_ref::<BodyTooLarge>().is_some() {
        SubErrorKind::Limit
    } else {
        SubErrorKind::Network
    }
}

struct FetchContext<'a> {
    sub: &'a Subscription,
    identity: &'a RequestIdentityDefaults,
    generation: Option<u64>,
    require_enabled: bool,
}

enum ApplyOutcome {
    Applied(AppState),
    SoftError(AppState),
    Aborted(String),
    Failed(String),
}

impl ApplyOutcome {
    #[cfg(test)]
    fn into_applied(self) -> Option<AppState> {
        match self {
            Self::Applied(state) => Some(state),
            Self::SoftError(_) | Self::Aborted(_) | Self::Failed(_) => None,
        }
    }
}

fn redact_urls_completely(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = find_http_scheme(rest) {
        out.push_str(&rest[..start]);
        let tail = &rest[start..];
        let end = tail.find(char::is_whitespace).unwrap_or(tail.len());
        let (token, remainder) = tail.split_at(end);
        let trimmed = token.trim_end_matches(['.', ',', ';', ':', ')', ']', '\'', '"']);
        let punctuation = &token[trimmed.len()..];
        out.push_str("[redacted]");
        out.push_str(punctuation);
        rest = remainder;
    }
    out.push_str(rest);
    out
}

fn find_http_scheme(text: &str) -> Option<usize> {
    let lower = text.to_ascii_lowercase();
    match (lower.find("http://"), lower.find("https://")) {
        (Some(http), Some(https)) => Some(http.min(https)),
        (Some(found), None) | (None, Some(found)) => Some(found),
        (None, None) => None,
    }
}

fn redact_fetch_text(text: &str, encrypted: bool, secret_urls: &[&str]) -> String {
    if !encrypted {
        return kasumi_log::redact::in_text(text);
    }
    let mut out = text.to_owned();
    for secret in secret_urls {
        if !secret.is_empty() {
            out = out.replace(secret, "[redacted]");
            let wire = happ_sub::meta::fetch_url(secret);
            if !wire.is_empty() {
                out = out.replace(wire, "[redacted]");
            }
            let host = host_of(secret);
            if host.len() >= 4 && (host.contains('.') || host.contains(':')) {
                out = out.replace(&host, "[redacted]");
            }
        }
    }
    redact_urls_completely(&out)
}

struct Fetched {
    raw: Vec<Profile>,
    groups: Vec<ImportedGroup>,
    used_legacy_parser: bool,
    outcome: Outcome,
    identity: RequestIdentityDefaults,
    generation: Option<u64>,
}

/// What a successful fetch carries besides its profiles.
struct Outcome {
    record: StoredSubMeta,
    /// The stored meta this fetch merged into, to tell what the provider changed.
    previous: Option<MetaMap>,
    routing: Vec<RoutingAction>,
    warnings: Vec<SubWarning>,
    /// No stored meta matched: this fetch read the URL fragment.
    imported: bool,
}

/// Fetch and ingest a subscription. Any error leaves its profiles and sub-meta as
/// they were: an error page, a failed decryption or an empty list must never wipe
/// a subscription (possibly stopping the tunnel).
async fn fetch_and_map(
    platform: &dyn Platform,
    identity: &RequestIdentityDefaults,
    cookies: &Arc<SubCookies>,
    sub: &Subscription,
    merge: MergeMode,
    generation: Option<u64>,
) -> Result<Fetched, SubFetchError> {
    let encrypted = is_encrypted_url(&sub.url);
    let url = subscription_fetch_url(&sub.url).map_err(|e| {
        let msg = redact_fetch_text(&e.to_string(), encrypted, &[&sub.url]);
        ks_warn!(Area::Sub, "subscription {}: {msg}", sub.remarks);
        SubFetchError {
            message: format!("the encrypted link could not be decrypted: {msg}"),
            kind: Some(SubErrorKind::UrlDecrypt),
            needs_consent: false,
        }
    })?;
    let proxy = platform
        .proxy_status()
        .await
        .map_err(|e| SubFetchError::plain(&e.to_string()))?;
    let stored = sub_meta::read_all(platform).await;
    let stored = stored_for_url(stored.get(&sub.id), &sub.url);
    let consented = consented_keys(sub, stored.map(|s| &s.meta));
    let request = resolve_request(
        platform,
        &IdentityInput::stored(identity, Some(sub)),
        stored.map(|s| &s.meta),
        &consented,
    )
    .await
    .profile;
    let opts = FetchUrlOptions {
        mode: sub.update_mode,
        proxy: Some(proxy),
        allow_insecure: sub.allow_insecure,
        timeout: Some(fetch_timeout(sub)),
        headers: request.headers.clone(),
        max_body_bytes: Some(limits().max_body_bytes),
        cookie_jar: (identity.cookie_jar && request.use_cookie_jar).then(|| cookies.clone()),
        gzip_only: true,
        // Offer HTTP/2 as Happ's OkHttp does; downloads and probes keep HTTP/1.1.
        http2: true,
        // As close to Happ's request as reqwest allows; it still adds `Accept: */*`,
        // which no client or request option removes. Incy spells its `x-` headers in
        // lower case; one case has to win, and theirs is the one a server can tell.
        title_case_headers: sub.client.is_happ(),
        // The retry and the fallback URL fit in the same time as one fetch.
        deadline: Some(fetch_deadline()),
        ..Default::default()
    };
    // The fragment carries provider directives for the import and never goes on
    // the wire.
    let primary = fetch_like_happ(happ_sub::meta::fetch_url(&url), opts.clone(), &request);
    let mut merge = merge;
    let mut used_fallback = None;
    let res = match primary.await {
        Ok(res) => res,
        Err(e) => {
            // Full cause chain to the log — the manual "update now" path logs
            // nowhere else; the UI gets just the cause. Both are redacted so
            // neither plain credentials nor decrypted URLs leak into logs or
            // persisted `last_error`.
            let chain = redact_fetch_text(&format!("{e:#}"), encrypted, &[&url, &sub.url]);
            let cause = redact_fetch_text(&display_fetch_error(&e), encrypted, &[&url, &sub.url]);
            ks_warn!(
                Area::Sub,
                "subscription {}: fetch failed: {chain}",
                sub.remarks
            );
            let failed = SubFetchError {
                message: cause,
                kind: Some(fetch_error_kind(&e)),
                needs_consent: false,
            };
            // Only a fallback URL the user accepted is ever contacted, and a redirect
            // from it may not lead to a private address.
            let Some(fallback) = sub.fallback_url.as_deref() else {
                return Err(failed);
            };
            let opts = FetchUrlOptions {
                redirect_guard: true,
                ..opts
            };
            match fetch_like_happ(happ_sub::meta::fetch_url(fallback), opts, &request).await {
                Ok(res) => {
                    ks_info!(
                        Area::Sub,
                        "subscription {}: used the fallback URL",
                        sub.remarks
                    );
                    used_fallback = Some(host_of(fallback));
                    // Happ merges a fallback response like a background update.
                    merge = MergeMode::Partial;
                    res
                }
                Err(e) => {
                    let chain = redact_fetch_text(
                        &format!("{e:#}"),
                        encrypted,
                        &[fallback, &url, &sub.url],
                    );
                    ks_warn!(
                        Area::Sub,
                        "subscription {}: fallback failed: {chain}",
                        sub.remarks
                    );
                    return Err(failed);
                }
            }
        }
    };
    // The stored meta stays keyed by the link as saved; the fragment and `?key=`
    // are read from the URL it leads to.
    let mut ingested = ingest(&IngestInput {
        url: &url,
        headers: &res.headers,
        body: &res.body,
        stored,
        merge,
        allow_provider_configs: sub.allow_provider_configs,
        title: &sub.remarks,
    })
    .map_err(|e| {
        let msg = redact_fetch_text(&e.to_string(), encrypted, &[&url, &sub.url]);
        ks_warn!(Area::Sub, "subscription {}: {msg}", sub.remarks);
        SubFetchError {
            message: msg,
            kind: Some(e.kind()),
            needs_consent: matches!(e, IngestError::UnsupportedPayload(_)),
        }
    })?;
    withhold_unavailable_profiles(&mut ingested, platform.unavailable_protocols());
    if ingested.profiles.is_empty() {
        let msg = IngestError::NoProfiles.to_string();
        ks_warn!(Area::Sub, "subscription {}: {msg}", sub.remarks);
        return Err(SubFetchError {
            message: msg,
            kind: Some(SubErrorKind::NoProfiles),
            needs_consent: false,
        });
    }
    let mut warnings = ingested.warnings.clone();
    if let Some(host) = used_fallback {
        warnings.insert(0, SubWarning::UsedFallback { host });
    }
    log_warnings(sub, &warnings);
    let record = record_after(&sub.url, &ingested);
    Ok(Fetched {
        raw: ingested.profiles,
        groups: ingested.groups,
        used_legacy_parser: ingested.used_legacy_parser,
        identity: identity.clone(),
        generation,
        outcome: Outcome {
            record,
            previous: stored.map(|s| s.meta.clone()),
            routing: ingested.routing,
            warnings,
            imported: stored.is_none(),
        },
    })
}

/// Fetch with Happ's retries. A reply with any status is final; a failed attempt is
/// retried as [`RequestProfile::retry`] says.
async fn fetch_like_happ(
    url: &str,
    opts: FetchUrlOptions,
    request: &RequestProfile,
) -> anyhow::Result<FetchResponse> {
    let mut result = fetch(url, opts.clone()).await;
    for _ in 0..request.retries {
        let Some(cause) = result.as_ref().err().and_then(retry_cause) else {
            break;
        };
        // A retry with no time left would only replace the real error.
        if out_of_time(opts.deadline) {
            break;
        }
        ks_info!(Area::Sub, "subscription fetch failed ({cause:?}), retrying");
        let retry = request.retry(cause);
        let opts = FetchUrlOptions {
            headers: retry.headers,
            ipv4_only: retry.ipv4_only,
            ..opts.clone()
        };
        result = fetch(url, opts).await;
    }
    result
}

/// How a transport failure maps onto Happ's retry rule. Errors raised after a reply
/// (a status, the body limit) or before any attempt (no proxy) are not retried.
fn retry_cause(e: &anyhow::Error) -> Option<RetryCause> {
    if !e.chain().any(|c| c.is::<reqwest::Error>()) {
        return None;
    }
    let reset = e.chain().any(|c| {
        c.downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::ConnectionReset)
            || c.to_string().to_ascii_lowercase().contains("reset")
    });
    Some(if reset {
        RetryCause::ConnectionReset
    } else {
        RetryCause::TimeoutOrIo
    })
}

fn log_warnings(sub: &Subscription, warnings: &[SubWarning]) {
    for w in warnings {
        match w {
            SubWarning::SkippedLines { count, .. } => {
                ks_info!(
                    Area::Sub,
                    "subscription {}: skipped {count} line(s)",
                    sub.remarks
                );
            }
            SubWarning::UnsupportedLinks { count } => {
                ks_info!(
                    Area::Sub,
                    "subscription {}: skipped {count} unsupported link(s)",
                    sub.remarks
                );
            }
            SubWarning::InvalidRouting { .. } => {
                ks_info!(
                    Area::Sub,
                    "subscription {}: ignored invalid routing directive",
                    sub.remarks
                );
            }
            SubWarning::InvalidFragment => {
                ks_info!(
                    Area::Sub,
                    "subscription {}: ignored invalid URL fragment",
                    sub.remarks
                );
            }
            SubWarning::LegacyParser => {
                ks_info!(
                    Area::Sub,
                    "subscription {}: used legacy link parser",
                    sub.remarks
                );
            }
            SubWarning::UsedFallback { .. } => {
                ks_info!(Area::Sub, "subscription {}: used fallback URL", sub.remarks);
            }
            SubWarning::RejectedConfigs { count } => {
                ks_info!(
                    Area::Sub,
                    "subscription {}: rejected {count} provider config(s)",
                    sub.remarks
                );
            }
            SubWarning::SkippedOutbounds { count } => {
                ks_info!(
                    Area::Sub,
                    "subscription {}: skipped {count} sing-box outbound(s)",
                    sub.remarks
                );
            }
            SubWarning::UnavailableProtocols { count } => {
                ks_info!(
                    Area::Sub,
                    "subscription {}: withheld {count} unavailable protocol(s)",
                    sub.remarks
                );
            }
            SubWarning::ProviderSettingsOmitted { count, .. } => {
                ks_info!(
                    Area::Sub,
                    "subscription {}: omitted {count} client-owned provider setting(s)",
                    sub.remarks
                );
            }
            SubWarning::GroupMembersUnsupported { count } => {
                ks_info!(
                    Area::Sub,
                    "subscription {}: {count} unsupported group member(s)",
                    sub.remarks
                );
            }
            SubWarning::DuplicateGroupMembers { count } => {
                ks_info!(
                    Area::Sub,
                    "subscription {}: deduplicated {count} group member(s)",
                    sub.remarks
                );
            }
            SubWarning::NestedGroupsUnsupported { count } => {
                ks_info!(
                    Area::Sub,
                    "subscription {}: {count} nested group member(s) unsupported",
                    sub.remarks
                );
            }
        }
    }
}

fn same_fetch_settings(fetched: &Subscription, current: &Subscription) -> bool {
    fetched.id == current.id
        && fetched.remarks == current.remarks
        && fetched.url == current.url
        && fetched.enabled == current.enabled
        && fetched.allow_insecure == current.allow_insecure
        && fetched.user_agent == current.user_agent
        && fetched.update_mode == current.update_mode
        && fetched.request == current.request
        && fetched.client == current.client
        && fetched.fallback_url == current.fallback_url
        && fetched.request_timeout_secs == current.request_timeout_secs
        && fetched.allow_provider_configs == current.allow_provider_configs
        && fetched.decisions == current.decisions
        && fetched.last_updated == current.last_updated
        && fetched.body_encrypted == current.body_encrypted
        && fetched.count == current.count
        && fetched.provider == current.provider
}

#[cfg(test)]
async fn apply(
    platform: &dyn Platform,
    lifecycle: &dyn LifecycleControl,
    state_write: &Mutex<()>,
    sub: &Subscription,
    fetched: Fetched,
    require_enabled: bool,
) -> Option<AppState> {
    apply_outcome(
        platform,
        lifecycle,
        state_write,
        sub,
        fetched,
        require_enabled,
    )
    .await
    .into_applied()
}

async fn apply_outcome(
    platform: &dyn Platform,
    lifecycle: &dyn LifecycleControl,
    state_write: &Mutex<()>,
    sub: &Subscription,
    fetched: Fetched,
    require_enabled: bool,
) -> ApplyOutcome {
    let _sw = state_write.lock().await;
    if let Some(generation) = fetched.generation
        && !is_current_fetch_generation(&platform.paths().data_dir, &sub.id, generation)
    {
        ks_warn!(
            Area::Sub,
            "subscription {}: stale fetch generation; update aborted",
            sub.remarks
        );
        return ApplyOutcome::Aborted("subscription update aborted: stale fetch".into());
    }
    let Some(current) = read_app_state(platform).await else {
        return ApplyOutcome::Failed("no app state".into());
    };
    let Some(cur_sub) = current
        .subscriptions
        .iter()
        .find(|x| x.id == sub.id)
        .cloned()
    else {
        return ApplyOutcome::Aborted(format!("subscription not found: {}", sub.id));
    };
    if require_enabled && !cur_sub.enabled {
        return ApplyOutcome::Aborted("subscription update aborted: subscription disabled".into());
    }
    if !same_fetch_settings(sub, &cur_sub) || fetched.identity != current.settings.request_identity
    {
        ks_warn!(
            Area::Sub,
            "subscription {}: fetch settings changed; update aborted",
            sub.remarks
        );
        return ApplyOutcome::Aborted("subscription update aborted: fetch settings changed".into());
    }
    let filter = profile_filter_regex(&cur_sub.filter);
    if !cur_sub.filter.trim().is_empty() && filter.is_unfiltered() {
        ks_warn!(
            Area::Sub,
            "subscription {}: profile filter became invalid; update aborted",
            cur_sub.remarks
        );
        return ApplyOutcome::Aborted(
            "subscription update aborted: profile filter became invalid".into(),
        );
    }
    let mapped = map_fetched_subscription_profiles(&fetched.raw, &cur_sub, &filter);
    if mapped.is_empty() {
        let mut err_state = current.clone();
        if let Some(slot) = err_state.subscriptions.iter_mut().find(|x| x.id == sub.id) {
            slot.last_error = Some(IngestError::NoProfiles.to_string());
            slot.last_error_kind = Some(SubErrorKind::NoProfiles);
        }
        if let Err(e) =
            crate::commands::persist_with_chain(platform, &current, &mut err_state).await
        {
            let _ = rollback_app_state(platform, &current).await;
            return ApplyOutcome::Failed(format!("failed to persist subscription error: {e}"));
        }
        return ApplyOutcome::SoftError(err_state);
    }
    let Fetched {
        groups,
        used_legacy_parser,
        outcome,
        raw: _,
        identity: _,
        generation: _,
    } = fetched;

    let res = apply_subscription_profiles(
        &current.profiles,
        &current.subscriptions,
        current.active_profile_id(),
        &cur_sub,
        &mapped,
        &now_iso(),
    );
    let mut next = current.clone();
    repoint_profile_ids(&mut next, &|id| {
        refreshed_id_in_group(
            &current.profiles,
            id,
            &cur_sub.id,
            cur_sub.group_id.as_deref(),
            &mapped,
        )
    });
    next.profiles = res.profiles;
    next.subscriptions = res.subscriptions;

    let filtered_groups = filter_imported_groups_for_profiles(&groups, &mapped);
    let stamped_groups = stamp_imported_groups(&filtered_groups, &mapped, &cur_sub.id);
    next.proxy_groups = reconcile_subscription_proxy_groups_in_group(
        &current.proxy_groups,
        &stamped_groups,
        &cur_sub.id,
        cur_sub.group_id.as_deref(),
        !used_legacy_parser,
        &current.profiles,
        &mapped,
    );
    let truncated = bound_subscription_group_members(
        &mut next.proxy_groups,
        &cur_sub.id,
        current.settings.group_member_limit(),
    );
    if truncated > 0 {
        ks_warn!(
            Area::Sub,
            "subscription {}: truncated {truncated} imported group member(s) to limit",
            cur_sub.remarks
        );
    }

    next.active_target = match &current.active_target {
        Some(ActiveTarget::ProxyGroup { id }) => next
            .proxy_groups
            .iter()
            .any(|g| g.id == *id)
            .then(|| ActiveTarget::ProxyGroup { id: id.clone() }),
        Some(ActiveTarget::Profile { id }) => refreshed_id_in_group(
            &current.profiles,
            id,
            &cur_sub.id,
            cur_sub.group_id.as_deref(),
            &mapped,
        )
        .map(|id| ActiveTarget::Profile { id }),
        None => None,
    };

    if let o = &outcome
        && let Some(i) = next.subscriptions.iter().position(|x| x.id == sub.id)
    {
        let mut updated = next.subscriptions[i].clone();
        let first_import = o.imported && cur_sub.last_updated.is_empty();
        let disposition = o.record.content_disposition.as_deref();
        apply_auto(&mut updated, &o.record.meta, disposition, first_import);
        updated.warnings.clone_from(&o.warnings);
        updated.body_encrypted = o.record.encrypted;
        let now = now_iso();
        let offers = offer_changes(
            &next,
            &updated,
            o.previous.as_ref(),
            &o.record.meta,
            &o.routing,
            &now,
        );
        updated.pending_changes = offers.pending;
        push_audit(&mut updated, offers.audit);
        rename_owned_group(&mut next, &updated);
        next.subscriptions[i] = updated;
        if o.routing.contains(&RoutingAction::Off) && routing_off(&mut next, &sub.id) {
            let entry = AuditEntry {
                at: now,
                key: "routing".into(),
                outcome: AuditOutcome::AutoApplied,
                summary: "happ://routing/off".into(),
            };
            push_audit(&mut next.subscriptions[i], vec![entry]);
        }
    }
    if current.settings.dedup_on_update {
        let scope = cur_sub.group_id.as_deref().unwrap_or(BASE_GROUP_ID);
        let (kept, _, remap) = deduplicate_profiles_scoped_with_remap(
            &next.profiles,
            next.active_profile_id(),
            Some(scope),
        );
        next.profiles = kept;
        repoint_profile_ids(&mut next, &|id| {
            remap.get(id).cloned().or_else(|| Some(id.to_string()))
        });
    }

    crate::state_mw::default_chain().run(&current, &mut next);

    let host = platform.host_traits();
    let running = platform.service_state().await;
    let running = match running {
        Ok(s) => Some(s.engine.is_some()),
        Err(_) => None,
    };
    // Unknown runtime state: fail fast instead of silently skipping lifecycle control.
    if running.is_none() {
        return ApplyOutcome::Failed("service state unavailable".into());
    }
    let running = running.unwrap_or(false);
    if next.active_target.is_some()
        && (running || build_target_config_for_state(&current, host).is_some_and(|r| r.is_ok()))
        && let Some(Err(err)) = build_target_config_for_state(&next, host)
    {
        let msg = format!("subscription apply preflight failed: {err}");
        ks_warn!(Area::Sub, "subscription {}: {msg}", cur_sub.remarks);
        let mut err_state = current.clone();
        if let Some(slot) = err_state.subscriptions.iter_mut().find(|x| x.id == sub.id) {
            slot.last_error = Some(msg.clone());
            slot.last_error_kind = None;
        }
        let _ = crate::commands::persist_with_chain(platform, &current, &mut err_state).await;
        return ApplyOutcome::Failed(msg);
    }

    let prev_sub_meta_existed = platform.paths().sub_meta().exists();
    let prev_sub_meta = sub_meta::read_all(platform).await;

    if let Err(e) = crate::commands::persist_with_chain(platform, &current, &mut next).await {
        if let Err(rb) = rollback_app_state(platform, &current).await {
            ks_error!(Area::Sub, "subscription rollback app state failed: {rb}");
        }
        return ApplyOutcome::Failed(format!("failed to persist subscription update: {e}"));
    }
    let record = outcome.record;
    let live: Vec<&str> = next.subscriptions.iter().map(|s| s.id.as_str()).collect();
    if let Err(e) = sub_meta::write_entry(platform, &sub.id, Some(record), &live).await {
        if let Err(rb) = rollback_app_state(platform, &current).await {
            ks_error!(Area::Sub, "subscription rollback app state failed: {rb}");
        }
        return ApplyOutcome::Failed(format!("failed to persist subscription metadata: {e}"));
    }

    let mut restarted = false;
    if (current.active_target.is_some() || next.active_target.is_some()) && running {
        let needs_restart = next.active_target.is_none() || config_changed(&current, &next, host);
        if needs_restart {
            restarted = true;
            let res = match &next.active_target {
                Some(ActiveTarget::Profile { id }) => lifecycle.restart(Some(id.clone())).await,
                Some(ActiveTarget::ProxyGroup { .. }) => lifecycle.restart(None).await,
                None => lifecycle.stop().await,
            };
            if let Err(e) = res {
                let msg = format!("failed to apply runtime update: {e}");
                ks_error!(Area::Sub, "subscription {}: {msg}", cur_sub.remarks);
                let mut rolled_back = current.clone();
                if let Some(slot) = rolled_back
                    .subscriptions
                    .iter_mut()
                    .find(|x| x.id == sub.id)
                {
                    slot.last_error = Some(msg.clone());
                    slot.last_error_kind = None;
                }
                let rb_state = rollback_app_state(platform, &rolled_back).await;
                if let Err(ref e) = rb_state {
                    ks_error!(Area::Sub, "subscription rollback app state failed: {e}");
                }
                let rb_meta =
                    rollback_sub_meta(platform, prev_sub_meta_existed, &prev_sub_meta).await;
                if let Err(ref e) = rb_meta {
                    ks_error!(Area::Sub, "subscription rollback sub meta failed: {e}");
                }
                // Recover runtime only after a verified rollback.
                let rolled_back_ok = rb_state.is_ok() && rb_meta.is_ok();
                let still_running = platform
                    .service_state()
                    .await
                    .map(|s| s.engine.is_some())
                    .unwrap_or(false);
                if rolled_back_ok
                    && !still_running
                    && let Some(ref target) = rolled_back.active_target
                {
                    if let Err(e) = match target {
                        ActiveTarget::Profile { id } => lifecycle.restart(Some(id.clone())).await,
                        ActiveTarget::ProxyGroup { .. } => lifecycle.restart(None).await,
                    } {
                        ks_error!(Area::Sub, "subscription runtime recovery failed: {e}");
                    }
                } else {
                    lifecycle.note_state_saved(&rolled_back).await;
                }
                return ApplyOutcome::Failed(msg);
            }
        }
    }
    if !restarted {
        lifecycle.note_state_saved(&next).await;
    }
    ApplyOutcome::Applied(next)
}

async fn rollback_app_state(platform: &dyn Platform, state: &AppState) -> std::io::Result<()> {
    let paths = platform.paths();
    let _ = crate::fsjson::write_json_atomic(&paths.profiles, &state.profiles).await;
    crate::state::write_app_state(platform, state).await
}

async fn rollback_sub_meta(
    platform: &dyn Platform,
    existed: bool,
    prev: &std::collections::BTreeMap<String, StoredSubMeta>,
) -> std::io::Result<()> {
    let path = platform.paths().sub_meta();
    if existed {
        crate::fsjson::write_json_atomic(path, prev).await
    } else {
        match tokio::fs::remove_file(path).await {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
}

fn build_target_config_for_state(
    state: &AppState,
    host: HostTraits,
) -> Option<Result<kasumi_core::core_config::CoreConfig, String>> {
    let target = state.active_target.as_ref()?;
    let rules = resolve_route_for_target(state, target);
    Some(kasumi_core::core_config::build_target_config(
        CoreBuildInput {
            target: target.clone(),
            profiles: &state.profiles,
            proxy_groups: &state.proxy_groups,
            rules: &rules,
            settings: &state.settings,
            srs_dir: "",
            host,
        },
    ))
}

/// Rebuild the active target's config before/after the update and report whether
/// it differs — an unchanged re-fetch must not churn the connection. The target
/// is a profile or a proxy group; a group's config is independent of profile
/// UUIDs, so a refresh that only re-creates its members' profiles is no change.
fn config_changed(prev: &AppState, next: &AppState, host: HostTraits) -> bool {
    match (
        build_target_config_for_state(prev, host),
        build_target_config_for_state(next, host),
    ) {
        (Some(Ok(a)), Some(Ok(b))) => active_config_changed(&a, &b),
        _ => true, // can't compare, or a build failed → restart to be safe
    }
}

async fn record_error(
    platform: &dyn Platform,
    ctx: &FetchContext<'_>,
    e: &SubFetchError,
) -> Result<bool, String> {
    if let Some(generation) = ctx.generation
        && !is_current_fetch_generation(&platform.paths().data_dir, &ctx.sub.id, generation)
    {
        return Ok(false);
    }
    let Some(prev) = read_app_state(platform).await else {
        return Ok(false);
    };
    let Some(cur_sub) = prev.subscriptions.iter().find(|x| x.id == ctx.sub.id) else {
        return Ok(false);
    };
    if ctx.require_enabled && !cur_sub.enabled {
        return Ok(false);
    }
    if !same_fetch_settings(ctx.sub, cur_sub) || ctx.identity != &prev.settings.request_identity {
        return Ok(false);
    }
    let mut next = prev.clone();
    for x in next.subscriptions.iter_mut() {
        if x.id == ctx.sub.id {
            x.last_error = Some(e.message.clone());
            x.last_error_kind.clone_from(&e.kind);
            if e.needs_consent && offer_provider_configs(x, &now_iso()) {
                ks_info!(
                    Area::Sub,
                    "subscription {}: asked to allow its Xray configs",
                    x.remarks
                );
            }
        }
    }
    crate::commands::persist_with_chain(platform, &prev, &mut next)
        .await
        .map_err(|err| format!("failed to persist subscription error: {err}"))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::write_app_state;
    use crate::testutil::{TestPlatform, http_response, sample_vless, serve, serve_tls};
    use kasumi_core::state::{RouteTarget, default_app_state};
    use std::sync::Mutex as StdMutex;

    fn fetched(raw: Vec<Profile>) -> Fetched {
        Fetched {
            raw,
            groups: Vec::new(),
            used_legacy_parser: false,
            identity: Default::default(),
            generation: None,
            outcome: Outcome {
                record: StoredSubMeta::default(),
                previous: None,
                routing: Vec::new(),
                warnings: Vec::new(),
                imported: false,
            },
        }
    }

    async fn apply(
        platform: &dyn Platform,
        lifecycle: &dyn LifecycleControl,
        sub: &Subscription,
        mapped: Vec<Profile>,
        groups: Vec<ImportedGroup>,
        outcome: Option<Outcome>,
        require_enabled: bool,
    ) -> Option<AppState> {
        super::apply(
            platform,
            lifecycle,
            &Mutex::new(()),
            sub,
            Fetched {
                raw: mapped,
                groups,
                used_legacy_parser: false,
                outcome: outcome.unwrap_or(Outcome {
                    record: StoredSubMeta::default(),
                    previous: None,
                    routing: Vec::new(),
                    warnings: Vec::new(),
                    imported: false,
                }),
                identity: Default::default(),
                generation: None,
            },
            require_enabled,
        )
        .await
    }

    fn sub(id: &str, url: &str) -> Subscription {
        Subscription {
            id: id.into(),
            remarks: format!("sub-{id}"),
            url: url.into(),
            enabled: true,
            group_id: Some("g-main".into()),
            auto_update: true,
            interval: 60,
            allow_insecure: false,
            user_agent: String::new(),
            filter: String::new(),
            update_mode: Default::default(),
            last_updated: String::new(),
            count: 0,
            last_error: None,
            prev_profile: None,
            next_profile: None,
            ..Default::default()
        }
    }

    struct RecordingLifecycle {
        calls: StdMutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl LifecycleControl for RecordingLifecycle {
        async fn start(&self, id: Option<String>) -> Result<(), String> {
            self.calls.lock().unwrap().push(format!("start:{id:?}"));
            Ok(())
        }
        async fn stop(&self) -> Result<(), String> {
            self.calls.lock().unwrap().push("stop".into());
            Ok(())
        }
        async fn restart(&self, id: Option<String>) -> Result<(), String> {
            self.calls.lock().unwrap().push(format!("restart:{id:?}"));
            Ok(())
        }
        async fn reload_app_filter(&self) -> Result<(), String> {
            self.calls.lock().unwrap().push("reload".into());
            Ok(())
        }
        async fn note_state_saved(&self, state: &AppState) {
            let active = state.active_profile_id().unwrap_or("-");
            self.calls.lock().unwrap().push(format!("saved:{active}"));
        }
    }

    #[test]
    fn due_only_after_interval_and_backoff() {
        let mut s = sub("s", "u");
        s.interval = 1; // 1 minute
        let now = 10 * 60_000;
        // Never updated, never attempted → due.
        assert!(is_due(&s, None, now));
        // Just updated → not due.
        s.last_updated = now_iso_at(now);
        assert!(!is_due(&s, None, now));
        // Old update but attempted just now → backoff holds it.
        s.last_updated = now_iso_at(0);
        assert!(!is_due(&s, Some(now), now));
    }

    fn now_iso_at(ms: i64) -> String {
        chrono::DateTime::from_timestamp_millis(ms)
            .unwrap()
            .to_rfc3339_opts(SecondsFormat::Millis, true)
    }

    #[tokio::test]
    async fn fetch_failure_records_error() {
        let (p, _d) = TestPlatform::new();
        let mut state = default_app_state();
        // Port 1 refuses instantly → fetch fails → error recorded.
        state.subscriptions = vec![sub("s1", "http://127.0.0.1:1/")];
        write_app_state(&p, &state).await.unwrap();

        let lc = RecordingLifecycle {
            calls: StdMutex::new(vec![]),
        };
        let serialize = Mutex::new(());
        let mut last = HashMap::new();
        tick(
            &p,
            &lc,
            &serialize,
            &Mutex::new(()),
            &jar(),
            &mut last,
            &|_| {},
        )
        .await;

        let after = read_app_state(&p).await.unwrap();
        assert!(after.subscriptions[0].last_error.is_some());
        assert!(lc.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn apply_replaces_profiles_and_restarts_active() {
        let (p, _d) = TestPlatform::new();
        let mut old = sample_vless();
        old.meta_mut().id = "old".into();
        old.meta_mut().sub_id = Some("s1".into());
        old.meta_mut().group_id = "g-main".into();

        let mut state = default_app_state();
        state.subscriptions = vec![sub("s1", "u")];
        state.profiles = vec![old];
        state.set_active_profile(Some("old".into()));
        write_app_state(&p, &state).await.unwrap();

        // Same remarks (so the active selection follows it) but a different
        // endpoint (so the rebuilt config differs → a restart is warranted).
        let mut fresh = crate::testutil::vless_at(8443);
        fresh.meta_mut().id = "fresh".into();
        fresh.meta_mut().remarks = "Home".into();
        let lc = RecordingLifecycle {
            calls: StdMutex::new(vec![]),
        };
        let next = apply(
            &p,
            &lc,
            &state.subscriptions[0],
            vec![fresh],
            vec![],
            None,
            true,
        )
        .await
        .expect("apply returns the new state");
        assert_eq!(next.subscriptions[0].count, 1);

        let after = read_app_state(&p).await.unwrap();
        assert!(after.profiles.iter().any(|x| x.meta().id == "fresh"));
        assert!(!after.profiles.iter().any(|x| x.meta().id == "old"));
        // Active belonged to s1, follows the renamed endpoint, config differs, and
        // TestPlatform reports Running → a restart of the new active id fired.
        let calls = lc.calls.lock().unwrap();
        assert!(calls.iter().any(|c| c.starts_with("restart")));
        assert!(!calls.iter().any(|c| c.starts_with("saved")));
    }

    #[tokio::test]
    async fn a_refresh_that_recreates_the_running_profile_reports_its_new_id() {
        let (p, _d) = TestPlatform::new();
        let mut old = sample_vless();
        old.meta_mut().id = "old".into();
        old.meta_mut().sub_id = Some("s1".into());
        old.meta_mut().group_id = "g-main".into();
        let mut state = default_app_state();
        state.subscriptions = vec![sub("s1", "u")];
        state.profiles = vec![old.clone()];
        state.set_active_profile(Some("old".into()));
        write_app_state(&p, &state).await.unwrap();

        // The same server under a new id: no restart, but the service must hear
        // that the running core is now the profile with the new id.
        let mut fresh = old;
        fresh.meta_mut().id = "fresh".into();
        let lc = lifecycle();
        apply(
            &p,
            &lc,
            &state.subscriptions[0],
            vec![fresh],
            vec![],
            None,
            true,
        )
        .await
        .expect("apply returns the new state");
        assert_eq!(*lc.calls.lock().unwrap(), ["saved:fresh"]);
    }

    #[tokio::test]
    async fn refresh_that_replaces_profiles_drops_their_test_logs() {
        let (p, _d) = TestPlatform::new();
        let mut old = sample_vless();
        old.meta_mut().id = "old".into();
        old.meta_mut().sub_id = Some("s1".into());
        old.meta_mut().group_id = "g-main".into();
        let mut state = default_app_state();
        state.subscriptions = vec![sub("s1", "u")];
        state.profiles = vec![old];
        write_app_state(&p, &state).await.unwrap();
        let dir = p.paths().data_dir.clone();
        let stale = dir.join("test-last-realping-old.log");
        std::fs::write(&stale, "boom").unwrap();

        let mut fresh = crate::testutil::vless_at(8443);
        fresh.meta_mut().id = "fresh".into();
        let lc = RecordingLifecycle {
            calls: StdMutex::new(vec![]),
        };
        apply(
            &p,
            &lc,
            &state.subscriptions[0],
            vec![fresh],
            vec![],
            None,
            true,
        )
        .await
        .expect("apply returns the new state");
        assert!(!stale.exists());
    }

    #[tokio::test]
    async fn a_route_keeps_its_profile_through_a_refresh() {
        let (p, _d) = TestPlatform::new();
        let mut old = sample_vless();
        old.meta_mut().id = "old".into();
        old.meta_mut().sub_id = Some("s1".into());
        let mut state = default_app_state();
        state.subscriptions = vec![sub("s1", "u")];
        state.profiles = vec![old.clone()];
        state.routes.push(kasumi_core::route::Route {
            id: "work".into(),
            name: "Work".into(),
            profiles: vec!["old".into()],
            ..kasumi_core::route::default_route()
        });
        write_app_state(&p, &state).await.unwrap();

        let mut fresh = old;
        fresh.meta_mut().id = "fresh".into();
        let lc = RecordingLifecycle {
            calls: StdMutex::new(vec![]),
        };
        apply(
            &p,
            &lc,
            &state.subscriptions[0],
            vec![fresh],
            vec![],
            None,
            true,
        )
        .await
        .expect("apply returns the new state");

        let after = read_app_state(&p).await.unwrap();
        assert_eq!(after.routes[1].profiles, ["fresh"]);
    }

    #[tokio::test]
    async fn update_subscription_unknown_id_errors() {
        let (p, _d) = TestPlatform::new();
        write_app_state(&p, &default_app_state()).await.unwrap();
        let lc = RecordingLifecycle {
            calls: StdMutex::new(vec![]),
        };
        let serialize = Mutex::new(());
        let err = update_subscription(&p, &lc, &serialize, &Mutex::new(()), &jar(), "nope")
            .await
            .unwrap_err();
        assert!(err.contains("subscription not found"));
    }

    #[tokio::test]
    async fn update_subscription_fetch_failure_records_error_in_state() {
        let (p, _d) = TestPlatform::new();
        let mut state = default_app_state();
        // Port 1 refuses instantly → fetch fails → error recorded, state returned.
        state.subscriptions = vec![sub("s1", "http://127.0.0.1:1/")];
        write_app_state(&p, &state).await.unwrap();
        let lc = RecordingLifecycle {
            calls: StdMutex::new(vec![]),
        };
        let serialize = Mutex::new(());
        let returned = update_subscription(&p, &lc, &serialize, &Mutex::new(()), &jar(), "s1")
            .await
            .unwrap();
        assert!(returned.subscriptions[0].last_error.is_some());
        assert!(lc.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn update_subscription_empty_url_is_soft_error() {
        let (p, _d) = TestPlatform::new();
        let mut state = default_app_state();
        state.subscriptions = vec![sub("s1", "   ")];
        write_app_state(&p, &state).await.unwrap();
        let lc = RecordingLifecycle {
            calls: StdMutex::new(vec![]),
        };
        let serialize = Mutex::new(());
        let returned = update_subscription(&p, &lc, &serialize, &Mutex::new(()), &jar(), "s1")
            .await
            .unwrap();
        assert_eq!(
            returned.subscriptions[0].last_error.as_deref(),
            Some("subscription URL is required")
        );
    }

    #[test]
    fn display_fetch_error_drops_the_url_wrapper_but_keeps_the_cause() {
        // A wrapped error (reqwest-style): the outer layer repeats the URL, the
        // inner is the real cause — only the cause should survive.
        let wrapped = anyhow::anyhow!("operation timed out")
            .context("error sending request for url (https://example.com/sub)");
        assert_eq!(display_fetch_error(&wrapped), "operation timed out");

        // An error we raise ourselves has no inner cause — it passes through whole.
        let bare = anyhow::anyhow!("HTTP 403");
        assert_eq!(display_fetch_error(&bare), "HTTP 403");
    }

    fn lifecycle() -> RecordingLifecycle {
        RecordingLifecycle {
            calls: StdMutex::new(vec![]),
        }
    }

    fn jar() -> Arc<SubCookies> {
        Arc::default()
    }

    /// Lower-cased header lines of request `i`.
    fn sent(requests: &crate::testutil::Requests, i: usize) -> Vec<(String, String)> {
        requests.lock().unwrap()[i]
            .lines()
            .skip(1)
            .filter_map(|l| l.split_once(": "))
            .map(|(n, v)| (n.to_ascii_lowercase(), v.to_owned()))
            .collect()
    }

    fn sent_header(requests: &crate::testutil::Requests, i: usize, name: &str) -> Option<String> {
        sent(requests, i)
            .into_iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v)
    }

    fn phone(p: &TestPlatform) {
        p.identity(|i| {
            i.facts = kasumi_core::request_identity::DeviceFacts {
                os: "Android".into(),
                os_version: "16".into(),
                model: "Pixel 9".into(),
                locale: "ru-RU".into(),
                ..Default::default()
            };
            i.user_key =
                Some("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F".into());
        });
    }

    #[tokio::test]
    async fn default_fetch_sends_happ_identity() {
        let (p, _d) = TestPlatform::new();
        phone(&p);
        let (base, requests) = serve(vec![http_response(200, &[], LINK)]).await;
        with_old_profile(&p, &format!("{base}/s")).await;
        update(&p).await;

        let names: Vec<String> = sent(&requests, 0).into_iter().map(|(n, _)| n).collect();
        let at = |n: &str| names.iter().position(|x| x == n).unwrap();
        let order = [
            "connection",
            "user-agent",
            "x-device-locale",
            "x-hwid",
            "x-device-os",
            "x-ver-os",
            "x-device-model",
        ];
        assert!(order.windows(2).all(|w| at(w[0]) < at(w[1])), "{names:?}");
        let ua = sent_header(&requests, 0, "user-agent").unwrap();
        assert!(ua.starts_with("Happ/4."), "{ua}");
        // The SSAID happ-sub computes for the synthetic key 00..1f.
        assert_eq!(
            sent_header(&requests, 0, "x-hwid").as_deref(),
            Some("013b86e99e8dce53")
        );
        assert_eq!(
            sent_header(&requests, 0, "x-device-locale").as_deref(),
            Some("ru")
        );
        assert_eq!(
            sent_header(&requests, 0, "accept-encoding").as_deref(),
            Some("gzip")
        );
    }

    #[tokio::test]
    async fn subscription_fetch_agrees_http2_over_tls() {
        let (p, _d) = TestPlatform::new();
        let (base, requests) = serve_tls(LINK).await;
        with_old_profile(&p, &format!("{base}/s")).await;
        let mut state = read_app_state(&p).await.unwrap();
        // The test server's certificate is self-signed.
        state.subscriptions[0].allow_insecure = true;
        write_app_state(&p, &state).await.unwrap();
        let state = update(&p).await;

        let seen = requests.lock().unwrap()[0].clone();
        assert_eq!(seen.alpn.as_deref(), Some("h2"));
        assert_eq!(seen.version, "HTTP/2");
        assert!(
            seen.headers.contains(&"x-device-locale".to_string()),
            "{seen:?}"
        );
        assert_eq!(state.subscriptions[0].last_error, None);
    }

    #[tokio::test]
    async fn subscription_request_head_on_the_wire() {
        let (p, _d) = TestPlatform::new();
        phone(&p);
        let (base, requests) = serve(vec![http_response(200, &[], LINK)]).await;
        with_old_profile(&p, &format!("{base}/s")).await;
        update(&p).await;

        let head = requests.lock().unwrap()[0].clone();
        let mut lines = head.split("\r\n");
        assert_eq!(lines.next(), Some("GET /s HTTP/1.1"));
        let sent: Vec<(&str, &str)> = lines.filter_map(|l| l.split_once(": ")).collect();
        let names: Vec<&str> = sent.iter().map(|(n, _)| *n).collect();
        // Happ writes `User-agent`, `X-HWID`, `X-Device-OS`, `X-Ver-OS` and
        // `X-Device-model`, then `Host` and `Accept-Encoding`, and no `Accept`.
        assert_eq!(
            names,
            [
                "Connection",
                "User-Agent",
                "X-Device-Locale",
                "X-Hwid",
                "X-Device-Os",
                "X-Ver-Os",
                "X-Device-Model",
                "Accept",
                "Accept-Encoding",
                "Host",
            ]
        );
        let value = |name: &str| sent.iter().find(|(n, _)| *n == name).unwrap().1;
        assert_eq!(value("Connection"), "close");
        assert_eq!(value("X-Device-Model"), "Pixel 9");
        assert_eq!(value("Accept"), "*/*");
        assert_eq!(value("Accept-Encoding"), "gzip");
        assert_eq!(value("Host"), base.trim_start_matches("http://"));
    }

    #[tokio::test]
    async fn incy_subscription_request_head_on_the_wire() {
        let (p, _d) = TestPlatform::new();
        phone(&p);
        let (base, requests) = serve(vec![http_response(200, &[], LINK)]).await;
        with_old_profile(&p, &format!("{base}/s")).await;
        let mut state = read_app_state(&p).await.unwrap();
        state.subscriptions[0].client = kasumi_core::request_identity::RequestClient::Incy;
        write_app_state(&p, &state).await.unwrap();
        let after = update(&p).await;
        assert_eq!(after.subscriptions[0].last_error, None);

        let head = requests.lock().unwrap()[0].clone();
        let sent: Vec<(&str, &str)> = head
            .split("\r\n")
            .skip(1)
            .filter_map(|l| l.split_once(": "))
            .collect();
        let names: Vec<&str> = sent.iter().map(|(n, _)| *n).collect();
        assert_eq!(
            names,
            [
                "user-agent",
                "accept",
                "accept-language",
                "x-hwid",
                "x-device-os",
                "x-ver-os",
                "x-device-model",
                "x-app-version",
                "x-device-locale",
                "x-client",
                "accept-encoding",
                "host",
            ]
        );
        let value = |name: &str| sent.iter().find(|(n, _)| *n == name).unwrap().1;
        let expected_ua = format!(
            "INCY/{}/android Dalvik/2.1.0",
            kasumi_core::request_identity::INCY_VERSION
        );
        assert_eq!(value("user-agent"), expected_ua.as_str());
        assert_eq!(value("x-client"), "INCY");
        assert_eq!(value("x-device-locale"), "ru_RU");
        assert_eq!(value("x-hwid").len(), 36);
    }

    #[tokio::test]
    async fn custom_user_agent_is_kept() {
        let (p, _d) = TestPlatform::new();
        let (base, requests) = serve(vec![http_response(200, &[], LINK)]).await;
        with_old_profile(&p, &format!("{base}/s")).await;
        let mut state = read_app_state(&p).await.unwrap();
        state.subscriptions[0].user_agent = "v2rayNG/1.10.16".into();
        state.subscriptions[0].request.send_hwid = Some(false);
        write_app_state(&p, &state).await.unwrap();
        update(&p).await;
        assert_eq!(
            sent_header(&requests, 0, "user-agent").as_deref(),
            Some("v2rayNG/1.10.16")
        );
        assert_eq!(sent_header(&requests, 0, "x-hwid"), None);
        assert_eq!(sent_header(&requests, 0, "x-device-os"), None);
    }

    #[tokio::test]
    async fn reset_is_retried_without_connection_close() {
        let (p, _d) = TestPlatform::new();
        let (base, requests) = serve(vec![
            crate::testutil::RESET.to_vec(),
            http_response(200, &[], LINK),
        ])
        .await;
        with_old_profile(&p, &format!("{base}/s")).await;
        let next = update(&p).await;
        assert_eq!(next.subscriptions[0].last_error, None);
        assert_eq!(requests.lock().unwrap().len(), 2);
        assert_eq!(
            sent_header(&requests, 0, "connection").as_deref(),
            Some("close")
        );
        assert_eq!(sent_header(&requests, 1, "connection"), None);
    }

    #[tokio::test]
    async fn other_failures_are_retried_once_with_the_same_headers() {
        let (p, _d) = TestPlatform::new();
        // Closing without a reply is an I/O error, not a reset.
        let (base, requests) = serve(vec![Vec::new(), Vec::new(), Vec::new()]).await;
        with_old_profile(&p, &format!("{base}/s")).await;
        let next = update(&p).await;
        assert!(next.subscriptions[0].last_error.is_some());
        assert_eq!(requests.lock().unwrap().len(), 2, "one retry");
        assert_eq!(sent(&requests, 0), sent(&requests, 1));

        let (p, _d) = TestPlatform::new();
        let (base, requests) = serve(vec![http_response(503, &[], b"busy")]).await;
        with_old_profile(&p, &format!("{base}/s")).await;
        update(&p).await;
        assert_eq!(requests.lock().unwrap().len(), 1, "a reply is final");
    }

    #[tokio::test]
    async fn subscriptions_share_one_cookie_jar() {
        for enabled in [true, false] {
            let (p, _d) = TestPlatform::new();
            let set = [("set-cookie", "cf=1; Path=/")];
            let (base, requests) = serve(vec![
                http_response(200, &set, LINK),
                http_response(200, &[], LINK),
            ])
            .await;
            let mut state = default_app_state();
            state.settings.request_identity.cookie_jar = enabled;
            state.subscriptions = vec![
                sub("s1", &format!("{base}/a")),
                sub("s2", &format!("{base}/b")),
            ];
            write_app_state(&p, &state).await.unwrap();
            let cookies = jar();
            for id in ["s1", "s2"] {
                update_subscription(
                    &p,
                    &lifecycle(),
                    &Mutex::new(()),
                    &Mutex::new(()),
                    &cookies,
                    id,
                )
                .await
                .unwrap();
            }
            let expect = enabled.then(|| "cf=1".to_owned());
            assert_eq!(sent_header(&requests, 1, "cookie"), expect);
        }
    }

    #[tokio::test]
    async fn cookies_are_never_written_to_disk() {
        const VALUE: &str = "kasumi-cookie-sentinel";
        let (p, dir) = TestPlatform::new();
        let cookie = format!("id={VALUE}; Path=/; Max-Age=86400");
        let (base, requests) = serve(vec![
            http_response(200, &[("set-cookie", &cookie)], LINK),
            http_response(200, &[], LINK),
        ])
        .await;
        let mut state = default_app_state();
        state.subscriptions = vec![sub("s1", &format!("{base}/a"))];
        write_app_state(&p, &state).await.unwrap();
        let cookies = jar();
        for _ in 0..2 {
            update_subscription(
                &p,
                &lifecycle(),
                &Mutex::new(()),
                &Mutex::new(()),
                &cookies,
                "s1",
            )
            .await
            .unwrap();
        }
        assert_eq!(
            sent_header(&requests, 1, "cookie"),
            Some(format!("id={VALUE}"))
        );
        let mut dirs = vec![dir.path().to_path_buf()];
        while let Some(d) = dirs.pop() {
            for entry in std::fs::read_dir(&d).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    dirs.push(path);
                } else {
                    let text = String::from_utf8_lossy(&std::fs::read(&path).unwrap()).into_owned();
                    assert!(!text.contains(VALUE), "{} holds a cookie", path.display());
                }
            }
        }
    }

    /// State with subscription `s1` at `url` that already owns profile `old`.
    async fn with_old_profile(p: &TestPlatform, url: &str) {
        let mut old = sample_vless();
        old.meta_mut().id = "old".into();
        old.meta_mut().sub_id = Some("s1".into());
        let mut state = default_app_state();
        state.subscriptions = vec![sub("s1", url)];
        state.profiles = vec![old];
        write_app_state(p, &state).await.unwrap();
    }

    async fn update(p: &TestPlatform) -> AppState {
        update_subscription(
            p,
            &lifecycle(),
            &Mutex::new(()),
            &Mutex::new(()),
            &jar(),
            "s1",
        )
        .await
        .unwrap()
    }

    async fn assert_kept(p: &TestPlatform, error: &str) {
        let after = read_app_state(p).await.unwrap();
        let ids: Vec<&str> = after
            .profiles
            .iter()
            .map(|x| x.meta().id.as_str())
            .collect();
        assert_eq!(ids, ["old"]);
        let last_error = after.subscriptions[0].last_error.as_deref().unwrap_or("");
        assert!(last_error.contains(error), "{last_error}");
        assert!(sub_meta::read_all(p).await.is_empty());
    }

    const LINK: &[u8] =
        b"vless://11111111-1111-1111-1111-111111111111@e.example:443?type=tcp#Fresh\n";

    #[tokio::test]
    async fn decrypt_failure_keeps_profiles_and_records_error() {
        let (p, _d) = TestPlatform::new();
        // A tag with `?key=` makes the body ciphertext; plain links fail to decrypt.
        let tag = [("Encrypt-Tag", "AAAAAAAAAAAAAAAAAAAAAA==")];
        let (base, _) = serve(vec![http_response(200, &tag, LINK)]).await;
        with_old_profile(&p, &format!("{base}/s?key=key02")).await;
        update(&p).await;
        assert_kept(&p, "could not be decrypted").await;
    }

    #[tokio::test]
    async fn stored_crypt_link_is_decrypted_at_fetch() {
        let (p, _d) = TestPlatform::new();
        let (base, requests) = serve(vec![http_response(200, &[], LINK)]).await;
        let link = crate::testutil::crypt1_link(&format!("{base}/s?t=1#N?profile-title=Hidden"));
        with_old_profile(&p, &link).await;
        let after = update(&p).await;

        assert!(requests.lock().unwrap()[0].starts_with("GET /s?t=1 HTTP/1.1"));
        let s = &after.subscriptions[0];
        assert_eq!(s.url, link, "the link stays encrypted");
        assert_eq!(s.last_error, None);
        assert_eq!(after.profiles[0].meta().remarks, "Fresh");
        // The fragment of the decrypted URL is read; the meta is keyed by the link.
        assert_eq!(s.remarks, "Hidden");
        let stored = sub_meta::read_all(&p).await.remove("s1").unwrap();
        assert_eq!(stored.source_url, link);
    }

    #[tokio::test]
    async fn stored_incy_link_is_decrypted_at_fetch() {
        let (p, _d) = TestPlatform::new();
        let (base, requests) = serve(vec![http_response(200, &[], LINK)]).await;
        let link = crate::testutil::incy_link(&format!("{base}/s?t=1"), Some("Example VPN"));
        with_old_profile(&p, &link).await;
        let after = update(&p).await;

        assert!(requests.lock().unwrap()[0].starts_with("GET /s?t=1 HTTP/1.1"));
        let s = &after.subscriptions[0];
        assert_eq!(s.url, link, "the link stays encrypted");
        assert_eq!(s.last_error, None);
        assert_eq!(after.profiles[0].meta().remarks, "Fresh");
    }

    #[tokio::test]
    async fn undecryptable_link_keeps_profiles() {
        let (p, _d) = TestPlatform::new();
        with_old_profile(&p, "happ://crypt5/zzzzAAAAAAAAAAAAAAAAAAAAAAAA").await;
        update(&p).await;
        assert_kept(&p, "could not be decrypted").await;
        assert_eq!(
            sub_after(&p).await.last_error_kind,
            Some(SubErrorKind::UrlDecrypt)
        );
    }

    #[tokio::test]
    async fn zero_profile_body_keeps_profiles() {
        let (p, _d) = TestPlatform::new();
        let body = b"#profile-title: Empty\nunknown://not-a-proxy\n";
        let (base, _) = serve(vec![http_response(200, &[], body)]).await;
        with_old_profile(&p, &format!("{base}/s")).await;
        update(&p).await;
        assert_kept(&p, "no profiles in subscription body").await;
    }

    #[tokio::test]
    async fn error_page_html_keeps_profiles() {
        let (p, _d) = TestPlatform::new();
        let page = b"<html><body><h1>502 Bad Gateway</h1></body></html>";
        let html = [("content-type", "text/html; charset=utf-8")];
        let (base, _) = serve(vec![http_response(200, &html, page)]).await;
        with_old_profile(&p, &format!("{base}/s")).await;
        update(&p).await;
        assert_kept(&p, "web page").await;
    }

    #[tokio::test]
    async fn fragment_never_sent() {
        let (p, _d) = TestPlatform::new();
        let (base, requests) = serve(vec![http_response(200, &[], LINK)]).await;
        let url = format!("{base}/s?token=1#Name?profile-title=FromFragment");
        with_old_profile(&p, &url).await;
        let next = update(&p).await;

        let request_line = requests.lock().unwrap()[0]
            .lines()
            .next()
            .unwrap()
            .to_owned();
        assert_eq!(request_line, "GET /s?token=1 HTTP/1.1");
        assert_eq!(next.subscriptions[0].url, url, "the URL is kept as typed");
        assert_eq!(next.subscriptions[0].last_error, None);
        let stored = sub_meta::read_all(&p).await.remove("s1").unwrap();
        assert_eq!(stored.source_url, url);
        assert_eq!(stored.meta.profile_title(), Some("FromFragment"));
    }

    async fn stored_announce(p: &TestPlatform) -> Option<String> {
        let stored = sub_meta::read_all(p).await.remove("s1").unwrap();
        stored.meta.announce().map(str::to_owned)
    }

    #[tokio::test]
    async fn manual_update_drops_absent_keys_tick_keeps_them() {
        let a = http_response(200, &[("profile-title", "T"), ("announce", "Hi")], LINK);
        let b = http_response(200, &[("profile-title", "T")], LINK);

        // Manual refresh: a key the provider stopped sending is dropped.
        let (p, _d) = TestPlatform::new();
        let (base, _) = serve(vec![a.clone(), b.clone()]).await;
        with_old_profile(&p, &format!("{base}/s")).await;
        update(&p).await;
        assert_eq!(stored_announce(&p).await.as_deref(), Some("Hi"));
        update(&p).await;
        assert_eq!(stored_announce(&p).await, None);

        // Background update: the same response keeps it.
        let (p, _d) = TestPlatform::new();
        let (base, _) = serve(vec![a, b]).await;
        with_old_profile(&p, &format!("{base}/s")).await;
        update(&p).await;
        let mut state = read_app_state(&p).await.unwrap();
        state.subscriptions[0].last_updated.clear(); // due again
        write_app_state(&p, &state).await.unwrap();
        tick(
            &p,
            &lifecycle(),
            &Mutex::new(()),
            &Mutex::new(()),
            &jar(),
            &mut HashMap::new(),
            &|_| {},
        )
        .await;
        let after = read_app_state(&p).await.unwrap();
        assert!(
            !after.subscriptions[0].last_updated.is_empty(),
            "tick applied"
        );
        assert_eq!(stored_announce(&p).await.as_deref(), Some("Hi"));
    }

    #[tokio::test]
    async fn sub_meta_entry_removed_when_subscription_gone() {
        let (p, _d) = TestPlatform::new();
        let (base, _) = serve(vec![http_response(200, &[("profile-title", "T")], LINK)]).await;
        with_old_profile(&p, &format!("{base}/s")).await;
        sub_meta::write_entry(&p, "gone", Some(StoredSubMeta::default()), &["gone"])
            .await
            .unwrap();
        update(&p).await;
        let all = sub_meta::read_all(&p).await;
        assert_eq!(all.keys().collect::<Vec<_>>(), ["s1"]);
    }

    async fn sub_after(p: &TestPlatform) -> Subscription {
        read_app_state(p).await.unwrap().subscriptions.remove(0)
    }

    #[tokio::test]
    async fn live_fixture_fills_provider_info() {
        let (p, _d) = TestPlatform::new();
        let (base, _) = serve(vec![crate::testutil::fixture_response("01-happ-full")]).await;
        let mut state = default_app_state();
        let mut s = sub("s1", &format!("{base}/s"));
        s.auto_update = false;
        state.subscriptions = vec![s];
        write_app_state(&p, &state).await.unwrap();
        update(&p).await;

        let s = sub_after(&p).await;
        assert_eq!(s.remarks, "Example VPN 🗽");
        assert_eq!(s.provider_interval_hours, Some(1));
        assert!(s.auto_update, "first import with a provider interval");
        let info = s.provider.unwrap();
        assert_eq!(info.traffic.unwrap().expire, Some(1_796_256_000));
        assert!(info.announce.is_some() && info.support_url.is_some());
    }

    #[tokio::test]
    async fn apply_renames_owned_group_on_provider_title() {
        let titled = || http_response(200, &[("profile-title", "Provider")], LINK);
        for manual in [false, true] {
            let (p, _d) = TestPlatform::new();
            let (base, _) = serve(vec![titled()]).await;
            let mut state = default_app_state();
            let mut s = sub("s1", &format!("{base}/s"));
            s.group_id = Some("g-s1".into());
            s.manual_title = manual;
            state.subscriptions = vec![s];
            state.groups.push(kasumi_core::state::Group {
                id: "g-s1".into(),
                name: "sub-s1".into(),
                sub_id: Some("s1".into()),
            });
            write_app_state(&p, &state).await.unwrap();
            let next = update(&p).await;

            let expect = if manual { "sub-s1" } else { "Provider" };
            assert_eq!(next.subscriptions[0].remarks, expect);
            let group = next.groups.iter().find(|g| g.id == "g-s1").unwrap();
            assert_eq!(group.name, expect);
        }
    }

    #[tokio::test]
    async fn refresh_does_not_switch_auto_update_back_on() {
        let headers = [("profile-update-interval", "6")];
        let (p, _d) = TestPlatform::new();
        let (base, _) = serve(vec![
            http_response(200, &headers, LINK),
            http_response(200, &headers, LINK),
        ])
        .await;
        let mut state = default_app_state();
        let mut s = sub("s1", &format!("{base}/s"));
        // Fetched before sub-meta.json existed, as after an upgrade.
        s.last_updated = "2026-01-01T00:00:00.000Z".into();
        s.auto_update = false;
        state.subscriptions = vec![s];
        write_app_state(&p, &state).await.unwrap();
        update(&p).await;
        assert!(!sub_after(&p).await.auto_update);
        update(&p).await;
        let s = sub_after(&p).await;
        assert!(!s.auto_update);
        assert_eq!(s.provider_interval_hours, Some(6));
    }

    #[test]
    fn tick_uses_provider_interval() {
        let mut s = sub("s", "u");
        s.interval = 60;
        s.provider_interval_hours = Some(24);
        let now = 3 * 3_600_000;
        s.last_updated = now_iso_at(0);
        assert!(!is_due(&s, None, now), "the provider asks for a day");
        s.interval_override = true;
        assert!(is_due(&s, None, now), "the user's hour wins");
    }

    #[tokio::test]
    async fn request_timeout_from_provider() {
        let mut s = sub("s", "u");
        assert_eq!(fetch_timeout(&s), FETCH_TIMEOUT);
        s.request_timeout_secs = Some(7);
        assert_eq!(fetch_timeout(&s), Duration::from_secs(7));

        let (p, _d) = TestPlatform::new();
        let headers = [("subscription-request-timeout", "60")];
        let (base, _) = serve(vec![http_response(200, &headers, LINK)]).await;
        with_old_profile(&p, &format!("{base}/s")).await;
        update(&p).await;
        assert_eq!(sub_after(&p).await.request_timeout_secs, Some(15));
    }

    #[tokio::test]
    async fn error_kind_recorded_for_http_and_decrypt() {
        let (p, _d) = TestPlatform::new();
        let (base, _) = serve(vec![http_response(403, &[], b"no")]).await;
        with_old_profile(&p, &format!("{base}/s")).await;
        update(&p).await;
        let s = sub_after(&p).await;
        assert_eq!(s.last_error_kind, Some(SubErrorKind::Http { status: 403 }));
        assert_eq!(s.last_error.as_deref(), Some("HTTP 403"));

        let (p, _d) = TestPlatform::new();
        let tag = [("Encrypt-Tag", "AAAAAAAAAAAAAAAAAAAAAA==")];
        let (base, _) = serve(vec![
            http_response(200, &tag, LINK),
            http_response(200, &[], LINK),
        ])
        .await;
        with_old_profile(&p, &format!("{base}/s?key=key02")).await;
        update(&p).await;
        assert_eq!(
            sub_after(&p).await.last_error_kind,
            Some(SubErrorKind::Decrypt {
                key_id: Some("key02".into())
            })
        );
        // A later success clears both.
        update(&p).await;
        let s = sub_after(&p).await;
        assert_eq!((s.last_error, s.last_error_kind), (None, None));
    }

    #[tokio::test]
    async fn plain_errors_have_no_kind() {
        let (p, _d) = TestPlatform::new();
        let mut state = default_app_state();
        state.subscriptions = vec![sub("s1", "   ")];
        write_app_state(&p, &state).await.unwrap();
        let returned = update(&p).await;
        assert_eq!(returned.subscriptions[0].last_error_kind, None);
    }

    fn reality(sni: &str, sid: &str, port: u16) -> Vec<u8> {
        let link = format!(
            "vless://11111111-1111-1111-1111-111111111111@r.example.org:{port}?type=tcp\
             &security=reality&pbk=PK&fp=firefox&sni={sni}&sid={sid}#Node\n"
        );
        http_response(200, &[], link.as_bytes())
    }

    fn reality_config(sni: &str, sid: &str, port: u16) -> Vec<u8> {
        let config = serde_json::json!({ "remarks": "Node", "outbounds": [
            { "tag": "proxy", "protocol": "vless",
              "settings": { "vnext": [{ "address": "r.example.org", "port": port,
                  "users": [{ "id": "11111111-1111-1111-1111-111111111111", "encryption": "none" }] }] },
              "streamSettings": { "network": "tcp", "security": "reality",
                  "realitySettings": { "serverName": sni, "shortId": sid, "publicKey": "PK",
                      "fingerprint": "firefox" } } },
        ]});
        http_response(200, &[], config.to_string().as_bytes())
    }

    /// Fetch `first`, make its profile active, then fetch `second` and report the
    /// starts, stops and restarts the second apply made.
    async fn refresh_calls(first: Vec<u8>, second: Vec<u8>) -> Vec<String> {
        refresh_calls_with(false, first, second).await
    }

    async fn refresh_calls_with(
        allow_provider_configs: bool,
        first: Vec<u8>,
        second: Vec<u8>,
    ) -> Vec<String> {
        let (p, _d) = TestPlatform::new();
        let (base, _) = serve(vec![first, second]).await;
        let mut state = default_app_state();
        state.subscriptions = vec![Subscription {
            allow_provider_configs,
            ..sub("s1", &format!("{base}/s"))
        }];
        write_app_state(&p, &state).await.unwrap();
        let mut state = update(&p).await;
        state.set_active_profile(Some(state.profiles[0].meta().id.clone()));
        write_app_state(&p, &state).await.unwrap();

        let lc = lifecycle();
        update_subscription(&p, &lc, &Mutex::new(()), &Mutex::new(()), &jar(), "s1")
            .await
            .unwrap();
        let mut calls = lc.calls.lock().unwrap().clone();
        calls.retain(|c| !c.starts_with("saved"));
        calls
    }

    #[tokio::test]
    async fn reality_sni_and_sid_rotation_does_not_restart() {
        let calls = refresh_calls(
            reality("a1.sni.example.com", "aaaa", 443),
            reality("b2.sni.example.com", "bbbb", 443),
        )
        .await;
        assert_eq!(calls, Vec::<String>::new());
    }

    #[tokio::test]
    async fn a_port_change_still_restarts() {
        let calls = refresh_calls(
            reality("a1.sni.example.com", "aaaa", 443),
            reality("b2.sni.example.com", "bbbb", 8443),
        )
        .await;
        assert!(calls.iter().any(|c| c.starts_with("restart")), "{calls:?}");
    }

    #[tokio::test]
    async fn provider_config_reality_rotation_does_not_restart() {
        let calls = refresh_calls_with(
            true,
            reality_config("a1.sni.example.com", "aaaa", 443),
            reality_config("b2.sni.example.com", "bbbb", 443),
        )
        .await;
        assert_eq!(calls, Vec::<String>::new());
    }

    #[tokio::test]
    async fn a_provider_config_port_change_still_restarts() {
        let calls = refresh_calls_with(
            true,
            reality_config("a1.sni.example.com", "aaaa", 443),
            reality_config("b2.sni.example.com", "bbbb", 8443),
        )
        .await;
        assert!(calls.iter().any(|c| c.starts_with("restart")), "{calls:?}");
    }

    fn request_paths(requests: &crate::testutil::Requests) -> Vec<String> {
        requests
            .lock()
            .unwrap()
            .iter()
            .map(|r| r.split(' ').nth(1).unwrap_or_default().to_owned())
            .collect()
    }

    #[tokio::test]
    async fn fallback_used_only_after_consent() {
        let (p, _d) = TestPlatform::new();
        let offered = [("fallback-url", "https://backup.example.net/s")];
        let (base, requests) = serve(vec![
            http_response(200, &offered, LINK),
            http_response(500, &[], b"down"),
        ])
        .await;
        with_old_profile(&p, &format!("{base}/s")).await;
        update(&p).await;
        let s = sub_after(&p).await;
        assert_eq!(s.fallback_url, None, "offered, not applied");
        assert_eq!(s.pending_changes[0].key, "fallback-url");

        let s = update(&p).await.subscriptions.remove(0);
        assert!(s.last_error.is_some());
        assert_eq!(request_paths(&requests), ["/s", "/s"], "no fallback fetch");

        // Accepted: the next failure falls back to it.
        let (fb, fb_requests) = serve(vec![http_response(200, &[], LINK)]).await;
        let mut state = read_app_state(&p).await.unwrap();
        state.subscriptions[0].fallback_url = Some(format!("{fb}/backup"));
        write_app_state(&p, &state).await.unwrap();
        let s = update(&p).await.subscriptions.remove(0);
        assert_eq!(s.last_error, None);
        assert_eq!(request_paths(&fb_requests), ["/backup"]);
        assert_eq!(
            s.warnings[0],
            SubWarning::UsedFallback {
                host: "127.0.0.1".into()
            }
        );
    }

    #[tokio::test]
    async fn fallback_redirect_to_private_refused() {
        let (p, _d) = TestPlatform::new();
        let (target, target_requests) = serve(vec![http_response(200, &[], LINK)]).await;
        let location = format!("{target}/internal");
        let (fb, _) = serve(vec![http_response(
            302,
            &[("location", location.as_str())],
            b"",
        )])
        .await;
        let (base, _) = serve(vec![http_response(503, &[], b"down")]).await;
        with_old_profile(&p, &format!("{base}/s")).await;
        let mut state = read_app_state(&p).await.unwrap();
        state.subscriptions[0].fallback_url = Some(format!("{fb}/backup"));
        write_app_state(&p, &state).await.unwrap();

        update(&p).await;
        assert_kept(&p, "HTTP 503").await;
        assert!(target_requests.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn live_fixture_with_an_empty_routing_offers_none() {
        let (p, _d) = TestPlatform::new();
        let (base, _) = serve(vec![crate::testutil::fixture_response("01-happ-full")]).await;
        let mut state = default_app_state();
        state.subscriptions = vec![sub("s1", &format!("{base}/s"))];
        write_app_state(&p, &state).await.unwrap();
        let next = update(&p).await;

        let s = &next.subscriptions[0];
        assert!(s.pending_changes.is_empty());
        assert_eq!(next.routes, state.routes, "no routing applied");
        assert_eq!(next.rule_blocks, state.rule_blocks);
        assert!(s.audit.is_empty());
    }

    #[tokio::test]
    async fn routing_off_switches_the_provider_route_off() {
        let (p, _d) = TestPlatform::new();
        let body = [LINK, b"happ://routing/off\n"].concat();
        let (base, _) = serve(vec![http_response(200, &[], &body)]).await;
        with_old_profile(&p, &format!("{base}/s")).await;
        let mut state = read_app_state(&p).await.unwrap();
        state.routes.push(kasumi_core::route::Route {
            id: "sub-route-s1".into(),
            name: "Provider".into(),
            source_sub_id: Some("s1".into()),
            ..kasumi_core::route::default_route()
        });
        write_app_state(&p, &state).await.unwrap();
        let next = update(&p).await;
        let route = next.routes.iter().find(|r| r.id == "sub-route-s1").unwrap();
        assert!(!route.enabled);
        assert_eq!(
            next.subscriptions[0].audit[0].outcome,
            AuditOutcome::AutoApplied
        );
    }

    fn xray_array(tag: &str, names: [&str; 2]) -> Vec<u8> {
        let config = |name: &str, host: &str| {
            serde_json::json!({
                "remarks": name,
                "log": { "access": "/data/adb/kasumi-proxy/a.log" },
                "outbounds": [{ "tag": tag, "protocol": "trojan",
                    "settings": { "servers": [{ "address": host, "port": 443, "password": "pw" }] } }],
            })
        };
        serde_json::json!([config(names[0], "a.example"), config(names[1], "b.example")])
            .to_string()
            .into_bytes()
    }

    #[tokio::test]
    async fn json_configs_wait_for_consent_then_import() {
        let (p, _d) = TestPlatform::new();
        let (base, _) = serve(vec![
            http_response(200, &[], &xray_array("proxy", ["A", "B"])),
            http_response(200, &[], &xray_array("proxy", ["A", "B"])),
            http_response(200, &[], &xray_array("proxy", ["A", "B"])),
            http_response(200, &[], &xray_array("renamed", ["A1", "B1"])),
        ])
        .await;
        with_old_profile(&p, &format!("{base}/s")).await;
        update(&p).await;
        update(&p).await;
        assert_kept(&p, "not allowed").await;
        let s = sub_after(&p).await;
        assert_eq!(
            s.last_error_kind,
            Some(SubErrorKind::UnsupportedPayload {
                payload: kasumi_core::state::PayloadKind::JsonArray
            })
        );
        // Asked once, however many refused fetches.
        assert_eq!(s.pending_changes.len(), 1);
        assert_eq!(
            s.pending_changes[0].action,
            kasumi_core::state::ChangeAction::AllowProviderConfigs
        );
        assert_eq!(s.audit.len(), 1);

        let mut state = read_app_state(&p).await.unwrap();
        let digest = s.pending_changes[0].digest.clone();
        kasumi_core::sub_changes::resolve_changes(&mut state, "s1", &[digest], true, None, "t");
        write_app_state(&p, &state).await.unwrap();
        let next = update(&p).await;
        let s = &next.subscriptions[0];
        assert!(s.allow_provider_configs && s.last_error.is_none());
        assert!(s.pending_changes.is_empty());
        let names: Vec<&str> = next
            .profiles
            .iter()
            .map(|x| x.meta().remarks.as_str())
            .collect();
        assert_eq!(names, ["A", "B"]);
        assert!(
            next.profiles
                .iter()
                .all(|x| matches!(x, Profile::Custom(c) if !c.raw.contains("/data/adb")))
        );

        // A refresh that renames the configs and their tags keeps the selection.
        let mut state = next.clone();
        let picked = state.profiles[1].meta().id.clone();
        state.set_active_profile(Some(picked));
        write_app_state(&p, &state).await.unwrap();
        let next = update(&p).await;
        let active = next
            .profiles
            .iter()
            .find(|x| Some(x.meta().id.as_str()) == next.active_profile_id())
            .unwrap();
        assert_eq!(active.meta().remarks, "B1");
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_provider_fails_within_one_fetch_budget() {
        let (p, _d) = TestPlatform::new();
        let (base, requests) = serve(vec![crate::testutil::STALL.to_vec()]).await;
        let (fb, fb_requests) = serve(vec![http_response(200, &[], LINK)]).await;
        with_old_profile(&p, &format!("{base}/s")).await;
        let mut state = read_app_state(&p).await.unwrap();
        state.subscriptions[0].request_timeout_secs = Some(50);
        state.subscriptions[0].fallback_url = Some(format!("{fb}/backup"));
        write_app_state(&p, &state).await.unwrap();

        let start = tokio::time::Instant::now();
        let s = update(&p).await.subscriptions.remove(0);
        // The retry gets what the first attempt left; the fallback gets nothing.
        assert_eq!(start.elapsed(), crate::net::FETCH_BUDGET);
        assert_eq!(requests.lock().unwrap().len(), 2);
        assert!(fb_requests.lock().unwrap().is_empty());
        assert_eq!(s.last_error_kind, Some(SubErrorKind::Network));
    }

    #[tokio::test]
    async fn incompatible_provider_config_retains_previous_profiles_and_metadata_atomically() {
        let (p, _d) = TestPlatform::new();
        // A batch with one valid config and one requiring unsupported semantics (certificateFile).
        let valid = serde_json::json!({
            "remarks": "Valid Node",
            "outbounds": [{ "tag": "proxy", "protocol": "trojan",
                "settings": { "servers": [{ "address": "v.example", "port": 443, "password": "pw" }] } }],
        });
        let incompatible = serde_json::json!({
            "remarks": "Bad Node",
            "outbounds": [{
                "tag": "proxy2", "protocol": "trojan",
                "settings": { "servers": [{ "address": "b.example", "port": 443, "password": "pw" }] },
                "streamSettings": { "security": "tls", "tlsSettings": { "certificateFile": "/etc/ssl/cert.pem" } }
            }],
        });
        let body = serde_json::json!([valid, incompatible])
            .to_string()
            .into_bytes();

        let (base, _) = serve(vec![http_response(200, &[], &body)]).await;
        let url = format!("{base}/s");
        with_old_profile(&p, &url).await;

        let mut state = read_app_state(&p).await.unwrap();
        state.subscriptions[0].allow_provider_configs = true;
        write_app_state(&p, &state).await.unwrap();

        let meta_entry = StoredSubMeta {
            source_url: url.clone(),
            encrypted: false,
            meta: MetaMap::default(),
            content_disposition: Some("prev.yaml".into()),
        };
        sub_meta::write_entry(&p, "s1", Some(meta_entry), &["s1"])
            .await
            .unwrap();

        let after = update(&p).await;
        let ids: Vec<&str> = after
            .profiles
            .iter()
            .map(|x| x.meta().id.as_str())
            .collect();
        // Atomic retention: existing profile is kept, valid node from the bad batch is NOT applied
        assert_eq!(ids, ["old"]);

        let s = &after.subscriptions[0];
        let err = s.last_error.as_deref().unwrap_or("");
        assert!(err.contains("unsupported features"), "{err}");
        assert!(
            matches!(&s.last_error_kind, Some(SubErrorKind::IncompatibleProviderConfig { detail }) if detail.contains("certificateFile")),
            "{:?}",
            s.last_error_kind
        );

        // Previous metadata is retained
        let stored_after = sub_meta::read_all(&p).await;
        assert_eq!(
            stored_after
                .get("s1")
                .and_then(|m| m.content_disposition.as_deref()),
            Some("prev.yaml")
        );
    }

    #[tokio::test]
    async fn client_owned_omissions_record_bounded_warning_and_persist_validated_graph() {
        let (p, _d) = TestPlatform::new();
        let config = serde_json::json!({
            "remarks": "Clean Node",
            "log": { "loglevel": "debug", "access": "/data/adb/kasumi-proxy/test.log" },
            "inbounds": [{ "tag": "entry", "protocol": "socks", "listen": "127.0.0.1", "port": 1080 }],
            "outbounds": [{ "tag": "proxy", "protocol": "trojan",
                "settings": { "servers": [{ "address": "c.example", "port": 443, "password": "pw" }] } }],
        });
        let body = serde_json::json!([config]).to_string().into_bytes();

        let (base, _) = serve(vec![http_response(200, &[], &body)]).await;
        let url = format!("{base}/s");
        with_old_profile(&p, &url).await;

        let mut state = read_app_state(&p).await.unwrap();
        state.subscriptions[0].allow_provider_configs = true;
        write_app_state(&p, &state).await.unwrap();

        let after = update(&p).await;
        let s = &after.subscriptions[0];
        assert_eq!(s.last_error, None);
        assert_eq!(after.profiles.len(), 1);
        assert_eq!(after.profiles[0].meta().remarks, "Clean Node");

        let Profile::Custom(c) = &after.profiles[0] else {
            panic!("expected custom profile");
        };
        let raw: serde_json::Value = serde_json::from_str(&c.raw).unwrap();
        assert_eq!(raw["inbounds"], serde_json::json!([{"tag": "entry"}]));
        assert!(raw.get("log").is_none());
        assert!(!c.raw.contains("/data/adb"));

        assert_eq!(
            s.warnings,
            vec![SubWarning::ProviderSettingsOmitted {
                count: 2,
                paths: vec!["log".into(), "inbounds".into()],
            }]
        );
    }

    #[tokio::test]
    async fn active_group_membership_change_restarts_core() {
        let (p, _d) = TestPlatform::new();
        let mut p1 = sample_vless();
        p1.meta_mut().id = "old-p1".into();
        p1.meta_mut().remarks = "Node 1".into();
        p1.meta_mut().sub_id = Some("s1".into());

        let mut p2 = crate::testutil::vless_at(8443);
        p2.meta_mut().id = "old-p2".into();
        p2.meta_mut().remarks = "Node 2".into();
        p2.meta_mut().sub_id = Some("s1".into());

        let mut state = default_app_state();
        state.subscriptions = vec![sub("s1", "u")];
        state.profiles = vec![p1.clone(), p2.clone()];

        let group = kasumi_core::proxy_group::ProxyGroup {
            id: "pg-s1-sel".into(),
            name: "Selector".into(),
            engine: kasumi_core::enums::CoreEngine::SingBox,
            origin: kasumi_core::proxy_group::ProxyGroupOrigin::Subscription {
                sub_id: "s1".into(),
                source_tag: "sel".into(),
            },
            mode: kasumi_core::proxy_group::ProxyGroupMode::Manual,
            membership: kasumi_core::proxy_group::ProxyGroupMembership::Explicit,
            members: vec![kasumi_core::proxy_group::ProxyGroupMember {
                key: "node-1".into(),
                profile_id: Some("old-p1".into()),
                identity: kasumi_core::proxy_group::ProfileIdentity::from_profile(&p1).unwrap(),
                source_tag: Some("node-1".into()),
            }],
            selected_member_key: Some("node-1".into()),
            singbox_options: None,
        };
        state.proxy_groups = vec![group];
        state.active_target = Some(ActiveTarget::ProxyGroup {
            id: "pg-s1-sel".into(),
        });
        write_app_state(&p, &state).await.unwrap();

        // Fresh update adds node-2 to the group (membership changed)
        let fresh_imported = vec![ImportedGroup {
            source_tag: "sel".into(),
            name: "Selector".into(),
            mode: kasumi_core::proxy_group::ProxyGroupMode::Manual,
            members: vec![
                kasumi_core::singbox_import::ImportedGroupMember {
                    source_tag: "node-1".into(),
                    profile_id: Some("old-p1".into()),
                    identity: kasumi_core::proxy_group::ProfileIdentity::from_profile(&p1),
                    status: kasumi_core::singbox_import::ImportedMemberStatus::Available,
                },
                kasumi_core::singbox_import::ImportedGroupMember {
                    source_tag: "node-2".into(),
                    profile_id: Some("old-p2".into()),
                    identity: kasumi_core::proxy_group::ProfileIdentity::from_profile(&p2),
                    status: kasumi_core::singbox_import::ImportedMemberStatus::Available,
                },
            ],
            selector_default: Some("node-1".into()),
            options: None,
        }];

        let lc = RecordingLifecycle {
            calls: StdMutex::new(vec![]),
        };
        apply(
            &p,
            &lc,
            &state.subscriptions[0],
            vec![p1, p2],
            fresh_imported,
            None,
            true,
        )
        .await
        .expect("apply returns new state");

        let calls = lc.calls.lock().unwrap();
        assert!(
            calls.iter().any(|c| c == "restart:None"),
            "expected restart:None in {calls:?}"
        );
    }

    #[tokio::test]
    async fn unchanged_group_refresh_with_new_uuids_does_not_restart_core() {
        let (p, _d) = TestPlatform::new();
        let mut p1 = sample_vless();
        p1.meta_mut().id = "old-p1".into();
        p1.meta_mut().remarks = "Node 1".into();
        p1.meta_mut().sub_id = Some("s1".into());

        let mut state = default_app_state();
        state.subscriptions = vec![sub("s1", "u")];
        state.profiles = vec![p1.clone()];

        let group = kasumi_core::proxy_group::ProxyGroup {
            id: "pg-s1-sel".into(),
            name: "Selector".into(),
            engine: kasumi_core::enums::CoreEngine::SingBox,
            origin: kasumi_core::proxy_group::ProxyGroupOrigin::Subscription {
                sub_id: "s1".into(),
                source_tag: "sel".into(),
            },
            mode: kasumi_core::proxy_group::ProxyGroupMode::Manual,
            membership: kasumi_core::proxy_group::ProxyGroupMembership::Explicit,
            members: vec![kasumi_core::proxy_group::ProxyGroupMember {
                key: "node-1".into(),
                profile_id: Some("old-p1".into()),
                identity: kasumi_core::proxy_group::ProfileIdentity::from_profile(&p1).unwrap(),
                source_tag: Some("node-1".into()),
            }],
            selected_member_key: Some("node-1".into()),
            singbox_options: None,
        };
        state.proxy_groups = vec![group];
        state.active_target = Some(ActiveTarget::ProxyGroup {
            id: "pg-s1-sel".into(),
        });
        write_app_state(&p, &state).await.unwrap();

        // Fresh profile has same endpoint/identity but a fresh UUID
        let mut fresh_p1 = p1.clone();
        fresh_p1.meta_mut().id = "fresh-p1".into();

        let fresh_imported = vec![ImportedGroup {
            source_tag: "sel".into(),
            name: "Selector".into(),
            mode: kasumi_core::proxy_group::ProxyGroupMode::Manual,
            members: vec![kasumi_core::singbox_import::ImportedGroupMember {
                source_tag: "node-1".into(),
                profile_id: Some("fresh-p1".into()),
                identity: kasumi_core::proxy_group::ProfileIdentity::from_profile(&fresh_p1),
                status: kasumi_core::singbox_import::ImportedMemberStatus::Available,
            }],
            selector_default: Some("node-1".into()),
            options: None,
        }];

        let lc = RecordingLifecycle {
            calls: StdMutex::new(vec![]),
        };
        apply(
            &p,
            &lc,
            &state.subscriptions[0],
            vec![fresh_p1],
            fresh_imported,
            None,
            true,
        )
        .await
        .expect("apply returns new state");

        let calls = lc.calls.lock().unwrap();
        // Since semantic tags and outbounds are identical, no restart occurs
        assert!(
            !calls.iter().any(|c| c.starts_with("restart")),
            "did not expect restart in {calls:?}"
        );
        assert!(
            calls.iter().any(|c| c.starts_with("saved")),
            "expected saved in {calls:?}"
        );
    }

    #[tokio::test]
    async fn active_route_referenced_group_change_restarts_core() {
        let (p, _d) = TestPlatform::new();
        let mut p_active = sample_vless();
        p_active.meta_mut().id = "p-active".into();
        p_active.meta_mut().core_type = Some(kasumi_core::enums::CoreEngine::SingBox);

        let mut p_sub = crate::testutil::vless_at(8443);
        p_sub.meta_mut().id = "old-sub".into();
        p_sub.meta_mut().sub_id = Some("s1".into());

        let mut state = default_app_state();
        state.settings.routing_mode = kasumi_core::state::RoutingMode::Rules;
        state.subscriptions = vec![sub("s1", "u")];
        state.profiles = vec![p_active.clone(), p_sub.clone()];
        state.active_target = Some(ActiveTarget::Profile {
            id: "p-active".into(),
        });

        let group = kasumi_core::proxy_group::ProxyGroup {
            id: "pg-s1-route".into(),
            name: "Route Group".into(),
            engine: kasumi_core::enums::CoreEngine::SingBox,
            origin: kasumi_core::proxy_group::ProxyGroupOrigin::Subscription {
                sub_id: "s1".into(),
                source_tag: "route".into(),
            },
            mode: kasumi_core::proxy_group::ProxyGroupMode::Manual,
            membership: kasumi_core::proxy_group::ProxyGroupMembership::Explicit,
            members: vec![kasumi_core::proxy_group::ProxyGroupMember {
                key: "node-sub".into(),
                profile_id: Some("old-sub".into()),
                identity: kasumi_core::proxy_group::ProfileIdentity::from_profile(&p_sub).unwrap(),
                source_tag: Some("node-sub".into()),
            }],
            selected_member_key: Some("node-sub".into()),
            singbox_options: None,
        };
        state.proxy_groups = vec![group];

        // Active route has a rule pointing to the group
        state.rule_blocks.push(kasumi_core::route::RuleBlock {
            id: "b1".into(),
            name: "Block 1".into(),
            source_sub_id: None,
            rules: vec![kasumi_core::state::RoutingRule {
                id: "r1".into(),
                remarks: "Rule 1".into(),
                enabled: true,
                target: RouteTarget::ProxyGroup {
                    id: "pg-s1-route".into(),
                },
                domain: Some(vec!["example.com".into()]),
                ip: None,
                port: None,
                network: None,
                protocol: None,
                process: None,
                package_name: None,
                source_ip: None,
            }],
        });
        state.routes[0]
            .blocks
            .push(kasumi_core::route::RouteBlockRef {
                block_id: "b1".into(),
                enabled: true,
            });
        write_app_state(&p, &state).await.unwrap();

        // Fresh update changes the group by adding a new member
        let mut fresh_sub = p_sub.clone();
        fresh_sub.meta_mut().id = "fresh-sub".into();

        let mut fresh_sub2 = crate::testutil::vless_at(9443);
        fresh_sub2.meta_mut().id = "fresh-sub2".into();
        fresh_sub2.meta_mut().sub_id = Some("s1".into());

        let fresh_imported = vec![ImportedGroup {
            source_tag: "route".into(),
            name: "Route Group".into(),
            mode: kasumi_core::proxy_group::ProxyGroupMode::Manual,
            members: vec![
                kasumi_core::singbox_import::ImportedGroupMember {
                    source_tag: "node-sub".into(),
                    profile_id: Some("fresh-sub".into()),
                    identity: kasumi_core::proxy_group::ProfileIdentity::from_profile(&fresh_sub),
                    status: kasumi_core::singbox_import::ImportedMemberStatus::Available,
                },
                kasumi_core::singbox_import::ImportedGroupMember {
                    source_tag: "node-sub2".into(),
                    profile_id: Some("fresh-sub2".into()),
                    identity: kasumi_core::proxy_group::ProfileIdentity::from_profile(&fresh_sub2),
                    status: kasumi_core::singbox_import::ImportedMemberStatus::Available,
                },
            ],
            selector_default: Some("node-sub".into()),
            options: None,
        }];

        let lc = RecordingLifecycle {
            calls: StdMutex::new(vec![]),
        };
        apply(
            &p,
            &lc,
            &state.subscriptions[0],
            vec![fresh_sub, fresh_sub2],
            fresh_imported,
            None,
            true,
        )
        .await
        .expect("apply returns new state");

        let calls = lc.calls.lock().unwrap();
        assert!(
            calls.iter().any(|c| c == "restart:Some(\"p-active\")"),
            "expected restart of p-active in {calls:?}"
        );
    }

    #[tokio::test]
    async fn failed_fetch_leaves_groups_and_profiles_unchanged() {
        let (p, _d) = TestPlatform::new();
        let mut state = default_app_state();
        let mut p1 = sample_vless();
        p1.meta_mut().id = "p1".into();
        p1.meta_mut().sub_id = Some("s1".into());
        state.profiles = vec![p1.clone()];

        let group = kasumi_core::proxy_group::ProxyGroup {
            id: "pg-s1-auto".into(),
            name: "Auto".into(),
            engine: kasumi_core::enums::CoreEngine::SingBox,
            origin: kasumi_core::proxy_group::ProxyGroupOrigin::Subscription {
                sub_id: "s1".into(),
                source_tag: "auto".into(),
            },
            mode: kasumi_core::proxy_group::ProxyGroupMode::AutoLatency,
            membership: kasumi_core::proxy_group::ProxyGroupMembership::Explicit,
            members: vec![],
            selected_member_key: None,
            singbox_options: None,
        };
        state.proxy_groups = vec![group];
        // Port 1 refuses connection -> fetch fails
        state.subscriptions = vec![sub("s1", "http://127.0.0.1:1/")];
        write_app_state(&p, &state).await.unwrap();

        let lc = RecordingLifecycle {
            calls: StdMutex::new(vec![]),
        };
        let serialize = Mutex::new(());
        let mut last = HashMap::new();
        tick(
            &p,
            &lc,
            &serialize,
            &Mutex::new(()),
            &jar(),
            &mut last,
            &|_| {},
        )
        .await;

        let after = read_app_state(&p).await.unwrap();
        // Failed fetch preserved existing profiles and groups completely
        assert_eq!(after.profiles.len(), 1);
        assert_eq!(after.profiles[0].meta().id, "p1");
        assert_eq!(after.proxy_groups.len(), 1);
        assert_eq!(after.proxy_groups[0].id, "pg-s1-auto");
        assert!(after.subscriptions[0].last_error.is_some());
        assert!(lc.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn apply_waits_for_concurrent_state_mutation() {
        use std::sync::Arc;

        let (platform, _d) = TestPlatform::new();
        let platform = Arc::new(platform);
        let mut old = sample_vless();
        old.meta_mut().id = "old".into();
        old.meta_mut().sub_id = Some("s1".into());
        let mut state = default_app_state();
        state.subscriptions = vec![sub("s1", "u")];
        state.profiles = vec![old];
        write_app_state(&*platform, &state).await.unwrap();

        let mut fresh = crate::testutil::vless_at(8443);
        fresh.meta_mut().id = "fresh".into();
        let state_write = Arc::new(Mutex::new(()));
        let guard = state_write.lock().await;
        let lifecycle = Arc::new(RecordingLifecycle {
            calls: StdMutex::new(Vec::new()),
        });
        let apply_platform = Arc::clone(&platform);
        let apply_lock = Arc::clone(&state_write);
        let apply_lifecycle = Arc::clone(&lifecycle);
        let handle = tokio::spawn(async move {
            super::apply(
                &*apply_platform,
                &*apply_lifecycle,
                &apply_lock,
                &sub("s1", "u"),
                fetched(vec![fresh]),
                true,
            )
            .await
        });
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        assert!(!handle.is_finished(), "apply must wait for state_write");

        let mut manual = sample_vless();
        manual.meta_mut().id = "manual".into();
        manual.meta_mut().remarks = "Manual edit".into();
        state.profiles.push(manual);
        write_app_state(&*platform, &state).await.unwrap();
        drop(guard);

        handle.await.unwrap().expect("apply succeeds");
        let after = read_app_state(&*platform).await.unwrap();
        assert!(after.profiles.iter().any(|p| p.meta().id == "fresh"));
        assert!(after.profiles.iter().any(|p| p.meta().id == "manual"));
    }

    #[tokio::test]
    async fn apply_remaps_raw_profiles_with_filter_and_folder_changed_during_fetch() {
        let (p, _d) = TestPlatform::new();
        let mut old = sample_vless();
        old.meta_mut().id = "old".into();
        old.meta_mut().sub_id = Some("s1".into());
        let mut state = default_app_state();
        let mut current = sub("s1", "u");
        current.filter = "(?i)Keep".into();
        state.subscriptions = vec![current.clone()];
        state.profiles = vec![old];
        write_app_state(&p, &state).await.unwrap();

        let mut keep = sample_vless();
        keep.meta_mut().id = "keep".into();
        keep.meta_mut().remarks = "Keep".into();
        let mut drop = sample_vless();
        drop.meta_mut().id = "drop".into();
        drop.meta_mut().remarks = "Drop".into();

        let mut edited = read_app_state(&p).await.unwrap();
        edited.subscriptions[0].filter = "(?i)Drop".into();
        edited.subscriptions[0].group_id = Some("g-new".into());
        edited.profiles[0].meta_mut().group_id = "g-new".into();
        edited.groups.push(kasumi_core::state::Group {
            id: "g-new".into(),
            name: "New".into(),
            sub_id: None,
        });
        write_app_state(&p, &edited).await.unwrap();

        let next = super::apply(
            &p,
            &lifecycle(),
            &Mutex::new(()),
            &current,
            fetched(vec![keep, drop]),
            true,
        )
        .await
        .expect("current filter is reapplied");
        assert_eq!(next.profiles.len(), 1);
        assert_eq!(next.profiles[0].meta().id, "drop");
        assert_eq!(next.profiles[0].meta().group_id, "g-new");
        assert_eq!(next.subscriptions[0].count, 1);
    }

    #[tokio::test]
    async fn apply_aborts_without_writes_when_fetch_identity_changes() {
        let (p, _d) = TestPlatform::new();
        let mut old = sample_vless();
        old.meta_mut().id = "old".into();
        old.meta_mut().sub_id = Some("s1".into());
        let mut state = default_app_state();
        let current = sub("s1", "u");
        state.subscriptions = vec![current.clone()];
        state.profiles = vec![old];
        write_app_state(&p, &state).await.unwrap();

        let mut edited = read_app_state(&p).await.unwrap();
        edited.subscriptions[0].url = "https://new.example/sub".into();
        write_app_state(&p, &edited).await.unwrap();
        let before = edited;
        let mut fresh = crate::testutil::vless_at(8443);
        fresh.meta_mut().id = "fresh".into();
        let result = super::apply(
            &p,
            &lifecycle(),
            &Mutex::new(()),
            &current,
            fetched(vec![fresh]),
            true,
        )
        .await;
        assert!(result.is_none());
        assert_eq!(read_app_state(&p).await.unwrap(), before);
    }

    #[tokio::test]
    async fn active_profile_restarts_when_its_subscription_via_hop_changes() {
        let (p, _d) = TestPlatform::new();
        let mut active = sample_vless();
        active.meta_mut().id = "active".into();
        active.meta_mut().via = Some("old-hop".into());
        let mut hop = sample_vless();
        hop.meta_mut().id = "old-hop".into();
        hop.meta_mut().remarks = "Hop".into();
        hop.meta_mut().sub_id = Some("s1".into());
        let mut state = default_app_state();
        state.subscriptions = vec![sub("s1", "u")];
        state.profiles = vec![active, hop.clone()];
        state.set_active_profile(Some("active".into()));
        write_app_state(&p, &state).await.unwrap();

        let mut fresh_hop = crate::testutil::vless_at(8443);
        fresh_hop.meta_mut().id = "new-hop".into();
        fresh_hop.meta_mut().remarks = "Hop".into();
        let lc = RecordingLifecycle {
            calls: StdMutex::new(Vec::new()),
        };
        let next = super::apply(
            &p,
            &lc,
            &Mutex::new(()),
            &state.subscriptions[0],
            fetched(vec![fresh_hop]),
            true,
        )
        .await
        .unwrap();
        assert_eq!(next.profiles[0].meta().via.as_deref(), Some("new-hop"));
        assert!(
            lc.calls
                .lock()
                .unwrap()
                .iter()
                .any(|call| call == "restart:Some(\"active\")"),
            "via-hop config change must restart the active profile"
        );
    }

    #[tokio::test]
    async fn active_group_restarts_when_an_unavailable_member_recovers() {
        let (p, _d) = TestPlatform::new();
        let profile = sample_vless();
        let mut state = default_app_state();
        state.subscriptions = vec![sub("s1", "u")];
        state
            .proxy_groups
            .push(kasumi_core::proxy_group::ProxyGroup {
                id: "pg".into(),
                name: "Group".into(),
                engine: kasumi_core::enums::CoreEngine::SingBox,
                origin: kasumi_core::proxy_group::ProxyGroupOrigin::User,
                mode: kasumi_core::proxy_group::ProxyGroupMode::Manual,
                membership: kasumi_core::proxy_group::ProxyGroupMembership::Explicit,
                members: vec![kasumi_core::proxy_group::ProxyGroupMember {
                    key: "member".into(),
                    profile_id: None,
                    identity: kasumi_core::proxy_group::ProfileIdentity::from_profile(&profile)
                        .unwrap(),
                    source_tag: None,
                }],
                selected_member_key: Some("member".into()),
                singbox_options: None,
            });
        state.active_target = Some(ActiveTarget::ProxyGroup { id: "pg".into() });
        write_app_state(&p, &state).await.unwrap();

        let mut fresh = profile;
        fresh.meta_mut().id = "recovered".into();
        let lc = RecordingLifecycle {
            calls: StdMutex::new(Vec::new()),
        };
        let next = super::apply(
            &p,
            &lc,
            &Mutex::new(()),
            &state.subscriptions[0],
            fetched(vec![fresh]),
            true,
        )
        .await
        .unwrap();
        assert_eq!(
            next.proxy_groups[0].members[0].profile_id.as_deref(),
            Some("recovered")
        );
        assert!(
            lc.calls
                .lock()
                .unwrap()
                .iter()
                .any(|call| call == "restart:None")
        );
    }

    #[tokio::test]
    async fn apply_holds_state_write_across_lifecycle_control() {
        use std::sync::Arc;

        struct Lifecycle {
            state_write: Arc<Mutex<()>>,
            calls: StdMutex<Vec<&'static str>>,
        }

        #[async_trait::async_trait]
        impl LifecycleControl for Lifecycle {
            async fn start(&self, _id: Option<String>) -> Result<(), String> {
                assert!(self.state_write.try_lock().is_err());
                Ok(())
            }
            async fn stop(&self) -> Result<(), String> {
                assert!(self.state_write.try_lock().is_err());
                Ok(())
            }
            async fn restart(&self, _id: Option<String>) -> Result<(), String> {
                assert!(self.state_write.try_lock().is_err());
                self.calls.lock().unwrap().push("restart");
                Ok(())
            }
            async fn reload_app_filter(&self) -> Result<(), String> {
                assert!(self.state_write.try_lock().is_err());
                Ok(())
            }
            async fn note_state_saved(&self, _state: &AppState) {
                assert!(self.state_write.try_lock().is_err());
                self.calls.lock().unwrap().push("saved");
            }
        }

        let (p, _d) = TestPlatform::new();
        let mut old = sample_vless();
        old.meta_mut().id = "old".into();
        old.meta_mut().sub_id = Some("s1".into());
        let mut state = default_app_state();
        state.subscriptions = vec![sub("s1", "u")];
        state.profiles = vec![old];
        state.set_active_profile(Some("old".into()));
        write_app_state(&p, &state).await.unwrap();

        let mut fresh = crate::testutil::vless_at(8443);
        fresh.meta_mut().id = "fresh".into();
        fresh.meta_mut().remarks = "Home".into();
        let state_write = Arc::new(Mutex::new(()));
        let lifecycle = Lifecycle {
            state_write: Arc::clone(&state_write),
            calls: StdMutex::new(Vec::new()),
        };
        super::apply(
            &p,
            &lifecycle,
            &state_write,
            &state.subscriptions[0],
            fetched(vec![fresh]),
            true,
        )
        .await
        .unwrap();
        assert_eq!(*lifecycle.calls.lock().unwrap(), ["restart"]);
    }

    #[tokio::test]
    async fn preflight_failure_keeps_previous_state_and_runtime_and_returns_error() {
        let (p, _d) = TestPlatform::new();
        let mut p1 = sample_vless();
        p1.meta_mut().id = "old-p1".into();
        p1.meta_mut().remarks = "Node 1".into();
        p1.meta_mut().sub_id = Some("s1".into());

        let mut state = default_app_state();
        state.subscriptions = vec![sub("s1", "u")];
        state.profiles = vec![p1.clone()];
        let group_id = kasumi_core::proxy_group::deterministic_sub_group_id("s1", "sel");
        state.proxy_groups = vec![kasumi_core::proxy_group::ProxyGroup {
            id: group_id.clone(),
            name: "Selector".into(),
            engine: kasumi_core::enums::CoreEngine::SingBox,
            origin: kasumi_core::proxy_group::ProxyGroupOrigin::Subscription {
                sub_id: "s1".into(),
                source_tag: "sel".into(),
            },
            mode: kasumi_core::proxy_group::ProxyGroupMode::Manual,
            membership: kasumi_core::proxy_group::ProxyGroupMembership::Explicit,
            members: vec![kasumi_core::proxy_group::ProxyGroupMember {
                key: "node-1".into(),
                profile_id: Some("old-p1".into()),
                identity: kasumi_core::proxy_group::ProfileIdentity::from_profile(&p1).unwrap(),
                source_tag: Some("node-1".into()),
            }],
            selected_member_key: Some("node-1".into()),
            singbox_options: None,
        }];
        state.active_target = Some(ActiveTarget::ProxyGroup { id: group_id });
        write_app_state(&p, &state).await.unwrap();

        let prev_meta = StoredSubMeta {
            source_url: "u".into(),
            encrypted: false,
            meta: MetaMap::default(),
            content_disposition: Some("prev.txt".into()),
        };
        sub_meta::write_entry(&p, "s1", Some(prev_meta), &["s1"])
            .await
            .unwrap();

        // Fresh group drops node-1 while node-1 is selected -> preflight fails before persist/restart.
        let mut p2 = crate::testutil::vless_at(8443);
        p2.meta_mut().id = "fresh-p2".into();
        p2.meta_mut().remarks = "Node 2".into();
        let fresh_groups = vec![ImportedGroup {
            source_tag: "sel".into(),
            name: "Selector".into(),
            mode: kasumi_core::proxy_group::ProxyGroupMode::Manual,
            members: vec![kasumi_core::singbox_import::ImportedGroupMember {
                source_tag: "node-2".into(),
                profile_id: Some("fresh-p2".into()),
                identity: kasumi_core::proxy_group::ProfileIdentity::from_profile(&p2),
                status: kasumi_core::singbox_import::ImportedMemberStatus::Available,
            }],
            selector_default: Some("node-2".into()),
            options: None,
        }];

        let lc = lifecycle();
        let outcome = super::apply_outcome(
            &p,
            &lc,
            &Mutex::new(()),
            &state.subscriptions[0],
            Fetched {
                raw: vec![p2],
                groups: fresh_groups,
                used_legacy_parser: false,
                identity: Default::default(),
                generation: None,
                outcome: Outcome {
                    record: StoredSubMeta {
                        source_url: "u".into(),
                        encrypted: false,
                        meta: MetaMap::default(),
                        content_disposition: Some("next.txt".into()),
                    },
                    previous: None,
                    routing: Vec::new(),
                    warnings: Vec::new(),
                    imported: false,
                },
            },
            false,
        )
        .await;
        assert!(matches!(outcome, ApplyOutcome::Failed(_)));
        assert!(lc.calls.lock().unwrap().is_empty());

        let after = read_app_state(&p).await.unwrap();
        assert_eq!(after.profiles.len(), 1);
        assert_eq!(after.profiles[0].meta().id, "old-p1");
        assert!(
            after.subscriptions[0]
                .last_error
                .as_deref()
                .is_some_and(|e| e.contains("preflight"))
        );
        let meta_after = sub_meta::read_all(&p).await;
        assert_eq!(
            meta_after
                .get("s1")
                .and_then(|m| m.content_disposition.as_deref()),
            Some("prev.txt")
        );
    }

    #[tokio::test]
    async fn restart_failure_rolls_back_state_and_sub_meta_and_returns_error() {
        struct FailingLifecycle;

        #[async_trait::async_trait]
        impl LifecycleControl for FailingLifecycle {
            async fn start(&self, _id: Option<String>) -> Result<(), String> {
                Err("start failed".into())
            }
            async fn stop(&self) -> Result<(), String> {
                Err("stop failed".into())
            }
            async fn restart(&self, _id: Option<String>) -> Result<(), String> {
                Err("restart failed".into())
            }
            async fn reload_app_filter(&self) -> Result<(), String> {
                Ok(())
            }
        }

        let (p, _d) = TestPlatform::new();
        let body = b"vless://11111111-1111-1111-1111-111111111111@e.example:8443?type=tcp#Home\n";
        let (base, _) = serve(vec![http_response(200, &[], body)]).await;
        let url = format!("{base}/s");
        let mut old = sample_vless();
        old.meta_mut().id = "old".into();
        old.meta_mut().sub_id = Some("s1".into());
        let mut state = default_app_state();
        state.subscriptions = vec![sub("s1", &url)];
        state.profiles = vec![old];
        state.set_active_profile(Some("old".into()));
        write_app_state(&p, &state).await.unwrap();

        let prev_meta = StoredSubMeta {
            source_url: url.clone(),
            encrypted: false,
            meta: MetaMap::default(),
            content_disposition: Some("prev.txt".into()),
        };
        sub_meta::write_entry(&p, "s1", Some(prev_meta), &["s1"])
            .await
            .unwrap();

        let err = update_subscription(
            &p,
            &FailingLifecycle,
            &Mutex::new(()),
            &Mutex::new(()),
            &jar(),
            "s1",
        )
        .await
        .unwrap_err();
        assert!(err.contains("restart failed"), "{err}");

        let after = read_app_state(&p).await.unwrap();
        assert_eq!(after.profiles.len(), 1);
        assert_eq!(after.profiles[0].meta().id, "old");
        assert_eq!(after.active_profile_id(), Some("old"));
        assert!(
            after.subscriptions[0]
                .last_error
                .as_deref()
                .is_some_and(|e| e.contains("restart failed"))
        );
        let meta_after = sub_meta::read_all(&p).await;
        assert_eq!(
            meta_after
                .get("s1")
                .and_then(|m| m.content_disposition.as_deref()),
            Some("prev.txt")
        );
    }

    #[tokio::test]
    async fn persist_failure_does_not_report_success_or_restart_core() {
        let (p, _d) = TestPlatform::new();
        let (base, _) = serve(vec![http_response(200, &[], LINK)]).await;
        let url = format!("{base}/s");
        let mut old = sample_vless();
        old.meta_mut().id = "old".into();
        old.meta_mut().sub_id = Some("s1".into());
        let mut state = default_app_state();
        state.subscriptions = vec![sub("s1", &url)];
        state.profiles = vec![old];
        state.set_active_profile(Some("old".into()));
        write_app_state(&p, &state).await.unwrap();

        // Make sub-meta.json a non-empty directory so atomic rename over it fails.
        let sub_meta_path = p.paths().sub_meta();
        std::fs::create_dir_all(&sub_meta_path).unwrap();
        std::fs::write(sub_meta_path.join("keep"), b"x").unwrap();

        let lc = lifecycle();
        let err = update_subscription(&p, &lc, &Mutex::new(()), &Mutex::new(()), &jar(), "s1")
            .await
            .unwrap_err();
        assert!(err.contains("metadata"), "{err}");
        assert!(lc.calls.lock().unwrap().is_empty());

        let after = read_app_state(&p).await.unwrap();
        assert_eq!(after.profiles.len(), 1);
        assert_eq!(after.profiles[0].meta().id, "old");
    }

    #[tokio::test]
    async fn encrypted_fetch_error_redacts_decrypted_url_and_host_in_last_error() {
        let secret_url = "http://127.0.0.1:1/secret-sub-path?token=supersecret";
        let encrypted_link = crate::testutil::crypt1_link(secret_url);
        let (p, _d) = TestPlatform::new();
        with_old_profile(&p, &encrypted_link).await;

        let after = update(&p).await;
        let err = after.subscriptions[0].last_error.as_deref().unwrap_or("");
        assert!(!err.contains("supersecret"), "{err}");
        assert!(!err.contains("secret-sub-path"), "{err}");
        assert!(!err.contains("127.0.0.1"), "{err}");

        let direct = redact_fetch_text(
            "error following redirect for url (https://secret.example/feed?k=1)",
            true,
            &["https://secret.example/feed?k=1"],
        );
        assert!(!direct.contains("secret.example"), "{direct}");
        assert!(direct.contains("[redacted]"), "{direct}");
        assert_eq!(
            redact_urls_completely("failed at http://"),
            "failed at [redacted]"
        );
    }

    #[tokio::test]
    async fn empty_post_withhold_and_post_filter_batches_preserve_old_profiles_as_no_profiles() {
        // Post-withhold empty batch
        let (p, _d) = TestPlatform::new();
        p.set_unavailable(&[kasumi_core::profile::Protocol::Vless]);
        let (base, _) = serve(vec![http_response(200, &[], LINK)]).await;
        with_old_profile(&p, &format!("{base}/s")).await;
        let after = update(&p).await;
        assert_eq!(after.profiles.len(), 1);
        assert_eq!(after.profiles[0].meta().id, "old");
        assert_eq!(
            after.subscriptions[0].last_error_kind,
            Some(SubErrorKind::NoProfiles)
        );

        // Post-filter empty batch
        let (p, _d) = TestPlatform::new();
        let (base, _) = serve(vec![http_response(200, &[], LINK)]).await;
        with_old_profile(&p, &format!("{base}/s")).await;
        let mut state = read_app_state(&p).await.unwrap();
        state.subscriptions[0].filter = "^DoesNotMatchAnything$".into();
        write_app_state(&p, &state).await.unwrap();
        let after = update(&p).await;
        assert_eq!(after.profiles.len(), 1);
        assert_eq!(after.profiles[0].meta().id, "old");
        assert_eq!(
            after.subscriptions[0].last_error_kind,
            Some(SubErrorKind::NoProfiles)
        );
    }

    #[tokio::test]
    async fn filtered_and_unavailable_members_do_not_crowd_out_valid_or_selected_members() {
        let (p, _d) = TestPlatform::new();
        let body = serde_json::json!({
            "outbounds": [
                { "type": "vless", "tag": "drop-1", "server": "d1.example", "server_port": 443,
                  "uuid": "11111111-1111-1111-1111-111111111111" },
                { "type": "vless", "tag": "drop-2", "server": "d2.example", "server_port": 443,
                  "uuid": "22222222-2222-2222-2222-222222222222" },
                { "type": "vless", "tag": "keep-1", "server": "k1.example", "server_port": 443,
                  "uuid": "33333333-3333-3333-3333-333333333333" },
                { "type": "vless", "tag": "keep-2", "server": "k2.example", "server_port": 443,
                  "uuid": "44444444-4444-4444-4444-444444444444" },
                {
                    "type": "selector",
                    "tag": "sel",
                    "outbounds": ["drop-1", "unknown-1", "drop-2", "keep-1", "keep-2"],
                    "default": "keep-2"
                }
            ]
        })
        .to_string()
        .into_bytes();
        let (base, _) = serve(vec![http_response(200, &[], &body)]).await;
        let mut state = default_app_state();
        state.settings.group_member_limit = 2;
        let mut s = sub("s1", &format!("{base}/s"));
        s.filter = "keep-".into();
        state.subscriptions = vec![s];
        write_app_state(&p, &state).await.unwrap();

        let after = update(&p).await;
        assert_eq!(after.proxy_groups.len(), 1);
        let members = &after.proxy_groups[0].members;
        assert_eq!(members.len(), 2);
        assert!(members.iter().all(|m| m.profile_id.is_some()));
        assert_eq!(
            after.proxy_groups[0].selected_member_key.as_deref(),
            Some("keep-2")
        );
    }

    #[tokio::test]
    async fn manual_update_aborted_by_url_or_identity_change_returns_error() {
        let (p, _d) = TestPlatform::new();
        let mut state = default_app_state();
        let fetched_sub = sub("s1", "https://old.example/sub");
        state.subscriptions = vec![sub("s1", "https://new.example/sub")];
        write_app_state(&p, &state).await.unwrap();

        let outcome = super::apply_outcome(
            &p,
            &lifecycle(),
            &Mutex::new(()),
            &fetched_sub,
            fetched(vec![sample_vless()]),
            false,
        )
        .await;
        assert!(matches!(outcome, ApplyOutcome::Aborted(_)));

        // Also verify record_and_reload returns Err when subscription changed mid-fetch.
        let ctx = FetchContext {
            sub: &fetched_sub,
            identity: &Default::default(),
            generation: None,
            require_enabled: false,
        };
        let err = record_and_reload(
            &p,
            &Mutex::new(()),
            &Mutex::new(()),
            &ctx,
            SubFetchError::plain("network error"),
        )
        .await
        .unwrap_err();
        assert!(err.contains("aborted"), "{err}");
    }

    #[tokio::test]
    async fn stale_fetch_generation_and_edited_sub_do_not_attach_error_or_consent_offer() {
        let (p, _d) = TestPlatform::new();
        let mut state = default_app_state();
        let old_sub = sub("s1", "https://old.example/sub");
        state.subscriptions = vec![old_sub.clone()];
        write_app_state(&p, &state).await.unwrap();

        let stale_gen = next_fetch_generation(&p.paths().data_dir, "s1");
        let _newer_gen = next_fetch_generation(&p.paths().data_dir, "s1");

        let consent_err = SubFetchError {
            message: "Xray JSON configs are not allowed".into(),
            kind: Some(SubErrorKind::UnsupportedPayload {
                payload: kasumi_core::state::PayloadKind::XrayJson,
            }),
            needs_consent: true,
        };
        let stale_ctx = FetchContext {
            sub: &old_sub,
            identity: &Default::default(),
            generation: Some(stale_gen),
            require_enabled: false,
        };
        assert!(!record_error(&p, &stale_ctx, &consent_err).await.unwrap());
        let after = read_app_state(&p).await.unwrap();
        assert_eq!(after.subscriptions[0].last_error, None);
        assert!(after.subscriptions[0].pending_changes.is_empty());

        // Edited URL also rejects error/consent attachment even with current generation.
        let current_gen = next_fetch_generation(&p.paths().data_dir, "s1");
        let mut edited = after.clone();
        edited.subscriptions[0].url = "https://edited.example/sub".into();
        write_app_state(&p, &edited).await.unwrap();
        let edited_ctx = FetchContext {
            sub: &old_sub,
            identity: &Default::default(),
            generation: Some(current_gen),
            require_enabled: false,
        };
        assert!(!record_error(&p, &edited_ctx, &consent_err).await.unwrap());
        let after_edit = read_app_state(&p).await.unwrap();
        assert_eq!(after_edit.subscriptions[0].last_error, None);
        assert!(after_edit.subscriptions[0].pending_changes.is_empty());
    }

    #[tokio::test]
    async fn concurrent_fetches_for_same_subscription_serialize_and_apply_latest_state() {
        use std::sync::Arc;

        let (p, _d) = TestPlatform::new();
        let p = Arc::new(p);
        let first = b"vless://11111111-1111-1111-1111-111111111111@e1.example:443?type=tcp#First\n";
        let second =
            b"vless://22222222-2222-2222-2222-222222222222@e2.example:443?type=tcp#Second\n";
        let (base, _) = serve(vec![
            http_response(200, &[], first),
            http_response(200, &[], second),
        ])
        .await;
        with_old_profile(&p, &format!("{base}/s")).await;

        let serialize = Arc::new(Mutex::new(()));
        let state_write = Arc::new(Mutex::new(()));
        let cookies = jar();
        let lc = Arc::new(lifecycle());

        let (r1, r2) = tokio::join!(
            update_subscription(&*p, &*lc, &serialize, &state_write, &cookies, "s1"),
            update_subscription(&*p, &*lc, &serialize, &state_write, &cookies, "s1"),
        );
        r1.unwrap();
        r2.unwrap();

        let after = read_app_state(&*p).await.unwrap();
        assert_eq!(after.profiles.len(), 1);
        assert_eq!(after.profiles[0].meta().remarks, "Second");
    }

    #[tokio::test]
    async fn legacy_fallback_update_preserves_existing_imported_groups() {
        let (p, _d) = TestPlatform::new();
        let mut old = sample_vless();
        old.meta_mut().id = "old-p1".into();
        old.meta_mut().remarks = "Node 1".into();
        old.meta_mut().sub_id = Some("s1".into());

        let prose_body =
            b"Nodes: vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?type=tcp#Node%201";
        let (base, _) = serve(vec![http_response(200, &[], prose_body)]).await;

        let mut state = default_app_state();
        state.subscriptions = vec![sub("s1", &format!("{base}/s"))];
        state.profiles = vec![old.clone()];
        state.proxy_groups = vec![kasumi_core::proxy_group::ProxyGroup {
            id: kasumi_core::proxy_group::deterministic_sub_group_id("s1", "sel"),
            name: "Selector".into(),
            engine: kasumi_core::enums::CoreEngine::SingBox,
            origin: kasumi_core::proxy_group::ProxyGroupOrigin::Subscription {
                sub_id: "s1".into(),
                source_tag: "sel".into(),
            },
            mode: kasumi_core::proxy_group::ProxyGroupMode::Manual,
            membership: kasumi_core::proxy_group::ProxyGroupMembership::Explicit,
            members: vec![kasumi_core::proxy_group::ProxyGroupMember {
                key: "node-1".into(),
                profile_id: Some("old-p1".into()),
                identity: kasumi_core::proxy_group::ProfileIdentity::from_profile(&old).unwrap(),
                source_tag: Some("node-1".into()),
            }],
            selected_member_key: Some("node-1".into()),
            singbox_options: None,
        }];
        state
            .proxy_groups
            .push(kasumi_core::proxy_group::ProxyGroup {
                id: kasumi_core::proxy_group::deterministic_sub_group_id("s1", "absent"),
                name: "Removed".into(),
                engine: kasumi_core::enums::CoreEngine::SingBox,
                origin: kasumi_core::proxy_group::ProxyGroupOrigin::Subscription {
                    sub_id: "s1".into(),
                    source_tag: "absent".into(),
                },
                mode: kasumi_core::proxy_group::ProxyGroupMode::Manual,
                membership: kasumi_core::proxy_group::ProxyGroupMembership::Explicit,
                members: vec![],
                selected_member_key: None,
                singbox_options: None,
            });
        write_app_state(&p, &state).await.unwrap();

        let after = update(&p).await;
        assert_eq!(after.proxy_groups.len(), 2);
        assert_eq!(
            after.proxy_groups[0].members[0].profile_id.as_deref(),
            Some(after.profiles[0].meta().id.as_str())
        );
        assert!(
            after.subscriptions[0]
                .warnings
                .contains(&SubWarning::LegacyParser)
        );
    }
}
