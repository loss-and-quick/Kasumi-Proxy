//! Headless subscription auto-update. The daemon fetches every enabled
//! auto-update subscription on its own interval, applies the parsed profiles
//! through the shared core logic, and restarts the core only when the active
//! profile's rebuilt config actually changed. No UI is involved — an open one gets
//! a `subApplied` push and reloads.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use chrono::{SecondsFormat, Utc};
use happ_sub::happ_request::{RequestProfile, RetryCause};
use happ_sub::{MergeMode, MetaMap, RoutingAction};
use tokio::sync::Mutex;

use kasumi_core::contract::SubAppliedEvent;
use kasumi_core::core_config::active_config_changed;
use kasumi_core::import_input::{is_encrypted_url, subscription_fetch_url};
use kasumi_core::mutate::rename_owned_group;
use kasumi_core::profile::Profile;
use kasumi_core::proxy_group::ActiveTarget;
use kasumi_core::request_identity::{
    IdentityInput, RequestClient, RequestIdentityDefaults, is_valid_hwid,
};
#[cfg(test)]
use kasumi_core::state::BASE_GROUP_ID;
use kasumi_core::state::{
    AppState, AuditEntry, AuditOutcome, SubErrorKind, SubWarning, Subscription,
};
#[cfg(test)]
use kasumi_core::sub_apply::profile_filter_regex;
use kasumi_core::sub_apply::{
    DedupScope, ProfileFilter, compile_subscription_filter, map_fetched_subscription_profiles,
};
use kasumi_core::sub_apply_pipeline::{SubApplyOptions, run_subscription_apply_pipeline};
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
use crate::state::{StateWriteLock, try_read_app_state};

use crate::commands::{CommandError, CommandErrorCode, err, state_error};
use crate::sub_cookies::SubCookies;
use crate::sub_meta;
use crate::targets::SUB as AREA;
use crate::updater::{self, LifecycleControl, now_ms};
use kasumi_log::{ks_error, ks_info, ks_warn};

/// One warning per outage while the saved state cannot be read.
static STATE_READ_WARN: crate::state::OutageWarn = crate::state::OutageWarn::new();

/// Used unless the provider sends `subscription-request-timeout`. Longer than
/// Happ's 7 s: a fetch through the proxy can be slow.
const FETCH_TIMEOUT: Duration = Duration::from_secs(30);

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
pub(crate) async fn tick(
    platform: &dyn Platform,
    lifecycle: &dyn LifecycleControl,
    serialize: &Mutex<()>,
    state_write: &StateWriteLock,
    cookies: &Arc<SubCookies>,
    last_attempt: &mut HashMap<String, i64>,
    on_applied: &(dyn Fn(SubAppliedEvent) + Send + Sync),
) {
    let state = match crate::state::try_read_app_state_locked(platform, state_write).await {
        Ok(Some(state)) => {
            STATE_READ_WARN.clear();
            state
        }
        Ok(None) => return,
        Err(e) => {
            // One warning per outage: this tick repeats every interval while the
            // document stays broken.
            if STATE_READ_WARN.report() {
                ks_warn!(AREA, "sub-update: could not read state: {e}");
            }
            return;
        }
    };
    let now = now_ms();
    let due: Vec<Subscription> = state
        .subscriptions
        .iter()
        .filter(|s| s.enabled && s.auto_update && !s.url.trim().is_empty())
        .filter(|s| is_due(s, last_attempt.get(&s.id).copied(), now))
        .cloned()
        .collect();

    for sub in due {
        last_attempt.insert(sub.id.clone(), now);
        // A non-empty filter that didn't compile would match everything; skip it
        // rather than import the whole subscription. The UI surfaces it on edit.
        let filter = match compile_subscription_filter(&sub.filter) {
            Ok(f) => f,
            Err(_) => continue,
        };
        ks_info!(AREA, "sub-update {}: fetching", sub.remarks);
        // Happ's background update keeps meta keys a response omits.
        let identity = &state.settings.request_identity;
        match fetch_and_map(
            platform,
            identity,
            cookies,
            &sub,
            &filter,
            MergeMode::Partial,
        )
        .await
        {
            Ok(fetched) => {
                let count = fetched.mapped.len() as u32;
                let _g = serialize.lock().await;
                // Headless: a user toggling the subscription off mid-fetch must
                // abort the apply, so re-check `enabled` against the live state.
                match apply(
                    platform,
                    lifecycle,
                    state_write,
                    &sub,
                    fetched.mapped,
                    Some(fetched.outcome),
                    true,
                )
                .await
                {
                    Ok(Some(out)) => {
                        ks_info!(AREA, "sub-update {}: applied {count} profiles", sub.remarks);
                        if let Some(failure) = &out.restart_failure {
                            ks_warn!(
                                AREA,
                                "sub-update {}: restart onto the refreshed build failed: {failure}",
                                sub.remarks
                            );
                        }
                        if out.restart_attempted {
                            let revision = out.committed.revision;
                            lifecycle
                                .report_refresh_restart(out.restart_failure.clone().map(|f| {
                                    (
                                        format!("subscription refresh restart failed: {f}"),
                                        revision,
                                    )
                                }))
                                .await;
                        }
                        // The provider may have renamed it.
                        let remarks = out
                            .committed
                            .state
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
                    Ok(None) => {}
                    Err(e) => {
                        ks_warn!(AREA, "sub-update {}: apply failed: {}", sub.remarks, e);
                    }
                }
            }
            Err(e) => {
                ks_warn!(AREA, "sub-update {}: failed: {}", sub.remarks, e.message);
                let _g = serialize.lock().await;
                if let Err(err) = record_error(
                    platform,
                    lifecycle,
                    state_write,
                    &sub.id,
                    &FetchSource::for_sub(identity, &sub, None),
                    &e,
                )
                .await
                {
                    ks_warn!(AREA, "sub-update {}: {}", sub.remarks, err.message);
                }
            }
        }
    }
}

/// What a manual subscription update hands back: either the generation this
/// call actually committed, or — when the apply found nothing to commit (the
/// subscription vanished or was disabled mid-fetch) — the current unchanged
/// snapshot, paired with its revision without claiming a commit (or any
/// post-commit reconciliation) for it.
#[derive(Debug)]
pub(crate) enum SubscriptionOutcome {
    Committed(crate::state::CommittedState),
    Current { revision: u64, state: AppState },
}

impl SubscriptionOutcome {
    #[cfg(test)]
    pub(crate) fn state(self) -> AppState {
        match self {
            SubscriptionOutcome::Committed(committed) => committed.state,
            SubscriptionOutcome::Current { state, .. } => state,
        }
    }
}

/// Manually update one subscription (the UI's "update now"): fetch its URL and apply
/// the parsed profiles through the same path the headless updater uses, returning the
/// new merged state. Soft failures (empty URL, broken filter, fetch error) are
/// recorded as the subscription's `last_error` in the returned state rather than
/// thrown, so the UI surfaces them by reloading; a missing subscription is a hard
/// error. The fetch runs outside the serializer (it takes seconds); only the apply
/// holds the lock, exactly like the headless tick.
pub(crate) async fn update_subscription(
    platform: &dyn Platform,
    lifecycle: &dyn LifecycleControl,
    serialize: &Mutex<()>,
    state_write: &StateWriteLock,
    cookies: &Arc<SubCookies>,
    sub_id: &str,
) -> Result<SubscriptionOutcome, CommandError> {
    let state = try_read_app_state(platform)
        .await
        .map_err(state_error)?
        .ok_or_else(|| err("no app state"))?;
    let Some(sub) = state.subscriptions.iter().find(|s| s.id == sub_id).cloned() else {
        return Err(err(format!("subscription not found: {sub_id}")));
    };

    if sub.url.trim().is_empty() {
        let e = SubFetchError::plain("subscription URL is required");
        return record_and_reload(
            platform,
            lifecycle,
            serialize,
            state_write,
            sub_id,
            FetchSource::for_sub(&state.settings.request_identity, &sub, None),
            e,
        )
        .await;
    }
    let filter = match compile_subscription_filter(&sub.filter) {
        Ok(f) => f,
        Err(msg) => {
            let e = SubFetchError::plain(&msg);
            return record_and_reload(
                platform,
                lifecycle,
                serialize,
                state_write,
                sub_id,
                FetchSource::for_sub(
                    &state.settings.request_identity,
                    &sub,
                    Some(sub.filter.as_str()),
                ),
                e,
            )
            .await;
        }
    };

    let identity = &state.settings.request_identity;
    match fetch_and_map(platform, identity, cookies, &sub, &filter, MergeMode::Full).await {
        Ok(fetched) => {
            let _g = serialize.lock().await;
            // The user explicitly triggered this, so apply even to a disabled sub.
            let applied = apply(
                platform,
                lifecycle,
                state_write,
                &sub,
                fetched.mapped,
                Some(fetched.outcome),
                false,
            )
            .await;
            // Publish the restart outcome while still holding `serialize`:
            // a concurrent successful judged restart clears the published
            // failure under the same lock, so this older report can never
            // overwrite that newer success after the lock is released.
            if let Ok(Some(out)) = &applied
                && out.restart_attempted
            {
                if let Some(failure) = &out.restart_failure {
                    ks_warn!(AREA, "subscription refresh restart failed: {failure}");
                }
                let revision = out.committed.revision;
                lifecycle
                    .report_refresh_restart(out.restart_failure.clone().map(|f| {
                        (
                            format!("subscription refresh restart failed: {f}"),
                            revision,
                        )
                    }))
                    .await;
            }
            drop(_g);
            match applied {
                // A failed automatic restart still returns the committed
                // snapshot: the refreshed state is on disk, the retry marker
                // is recorded, and the lifecycle status reports the failure
                // — never a fetch failure.
                Ok(Some(out)) => Ok(SubscriptionOutcome::Committed(out.committed)),
                Ok(None) => {
                    // Nothing was committed by this call: report the current
                    // snapshot as-is, under the write lock so the revision
                    // pairs with exactly this state.
                    let _write = state_write.lock().await;
                    let snapshot = crate::state::try_read_state_snapshot(platform)
                        .await
                        .map_err(state_error)?
                        .ok_or_else(|| err("state unavailable after apply"))?;
                    Ok(SubscriptionOutcome::Current {
                        revision: snapshot.revision,
                        state: snapshot.state,
                    })
                }
                Err(e) => Err(e),
            }
        }
        Err(e) => {
            record_and_reload(
                platform,
                lifecycle,
                serialize,
                state_write,
                sub_id,
                FetchSource::for_sub(identity, &sub, None),
                e,
            )
            .await
        }
    }
}

/// The source a fetch was made from: what a recorded error may be attached to, and
/// nothing else. `rejected_filter` is set only when the error is the filter that
/// failed to compile.
struct FetchSource<'a> {
    url: &'a str,
    fallback_url: Option<&'a str>,
    rejected_filter: Option<&'a str>,
    /// The effective request identity the failed request was made with, with
    /// per-subscription overrides applied over the settings defaults. Owned:
    /// callers snapshot it at fetch time, and the record path compares against
    /// a fresh snapshot.
    identity: EffectiveIdentity,
}

impl<'a> FetchSource<'a> {
    fn for_sub(
        identity: &RequestIdentityDefaults,
        sub: &'a Subscription,
        rejected_filter: Option<&'a str>,
    ) -> Self {
        Self {
            url: &sub.url,
            fallback_url: sub.fallback_url.as_deref(),
            rejected_filter,
            identity: EffectiveIdentity::from_input(&IdentityInput::stored(identity, Some(sub))),
        }
    }

    /// The effective identity the stored subscription + settings resolve to now.
    fn current_identity(
        defaults: &RequestIdentityDefaults,
        cur: &Subscription,
    ) -> EffectiveIdentity {
        EffectiveIdentity::from_input(&IdentityInput::stored(defaults, Some(cur)))
    }
}

/// The request identity a fetch actually used, with the override precedence of
/// `happ_identity`/`resolve` applied: a value the subscription overrides masks
/// the settings default, so changing an overridden default does not supersede
/// the fetch, while changing a default the subscription inherits does.
#[derive(Debug, Clone, PartialEq)]
struct EffectiveIdentity {
    client: RequestClient,
    user_agent: String,
    hwid: Option<String>,
    android_user: u32,
    send_hwid: Option<bool>,
    hwid_in_cookie: Option<bool>,
    cookie_jar: bool,
    device_os: Option<String>,
    os_version: Option<String>,
    device_model: Option<String>,
    locale: Option<String>,
}

impl EffectiveIdentity {
    fn from_input(input: &IdentityInput) -> Self {
        let given = |v: Option<&String>| v.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
        let pick =
            |sub: Option<&String>, global: Option<&String>| given(sub).or_else(|| given(global));
        let typed_hwid = |v: Option<&String>| given(v).filter(|h| is_valid_hwid(h));
        let (defaults, request) = (&input.defaults, &input.request);
        // The typed HWID that wins; the auto HWID (and with it `android_user`)
        // only matters when neither layer types a valid one. Incy never reads
        // the Settings HWID, so it cannot supersede an Incy fetch.
        let hwid = match input.client {
            RequestClient::Happ => {
                typed_hwid(request.hwid.as_ref()).or_else(|| typed_hwid(defaults.hwid.as_ref()))
            }
            RequestClient::Incy => typed_hwid(request.hwid.as_ref()),
        };
        let android_user = if hwid.is_none() {
            defaults.android_user
        } else {
            0
        };
        // Happ reads the subscription's User-Agent first, then Settings;
        // Incy's User-Agent is the subscription's own (trimmed, possibly empty).
        let user_agent = match input.client {
            RequestClient::Happ => {
                let own = input.user_agent.trim();
                if !own.is_empty() {
                    own.to_owned()
                } else {
                    defaults.user_agent.trim().to_owned()
                }
            }
            RequestClient::Incy => input.user_agent.trim().to_owned(),
        };
        let (send_hwid, hwid_in_cookie, cookie_jar, device_os) = match input.client {
            RequestClient::Happ => (
                request.send_hwid.or((!defaults.send_hwid).then_some(false)),
                request
                    .hwid_in_cookie
                    .or(defaults.hwid_in_cookie.then_some(true)),
                defaults.cookie_jar,
                pick(request.device_os.as_ref(), defaults.device_os.as_ref()),
            ),
            RequestClient::Incy => (
                Some(request.send_hwid.unwrap_or(defaults.send_hwid)),
                None,
                false,
                None,
            ),
        };
        Self {
            client: input.client,
            user_agent,
            hwid,
            android_user,
            send_hwid,
            hwid_in_cookie,
            cookie_jar,
            device_os,
            os_version: pick(request.os_version.as_ref(), defaults.os_version.as_ref()),
            device_model: pick(
                request.device_model.as_ref(),
                defaults.device_model.as_ref(),
            ),
            locale: pick(request.locale.as_ref(), defaults.locale.as_ref()),
        }
    }
}

/// Record a soft failure on the subscription and return the persisted state.
async fn record_and_reload(
    platform: &dyn Platform,
    lifecycle: &dyn LifecycleControl,
    serialize: &Mutex<()>,
    state_write: &StateWriteLock,
    sub_id: &str,
    source: FetchSource<'_>,
    e: SubFetchError,
) -> Result<SubscriptionOutcome, CommandError> {
    let committed = {
        let _g = serialize.lock().await;
        record_error(platform, lifecycle, state_write, sub_id, &source, &e).await?
    };
    committed
        .ok_or_else(|| err(e.message))
        .map(SubscriptionOutcome::Committed)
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

struct Fetched {
    mapped: Vec<Profile>,
    outcome: Outcome,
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
    /// The provider proxy groups this fetch offered. Empty is authoritative
    /// (the fetch offered none), unlike a missing outcome.
    provider_groups: Vec<kasumi_core::singbox_import::ImportedProxyGroup>,
}

/// Fetch and ingest a subscription. Any error leaves its profiles and sub-meta as
/// they were: an error page, a failed decryption or an empty list must never wipe
/// a subscription (possibly stopping the tunnel).
async fn fetch_and_map(
    platform: &dyn Platform,
    identity: &RequestIdentityDefaults,
    cookies: &Arc<SubCookies>,
    sub: &Subscription,
    filter: &ProfileFilter,
    merge: MergeMode,
) -> Result<Fetched, SubFetchError> {
    let url = subscription_fetch_url(&sub.url).map_err(|e| {
        ks_warn!(AREA, "subscription {}: {e}", sub.remarks);
        SubFetchError {
            message: format!("the encrypted link could not be decrypted: {e}"),
            kind: Some(SubErrorKind::UrlDecrypt),
            needs_consent: false,
        }
    })?;
    let encrypted = is_encrypted_url(&sub.url);
    let proxy = platform
        .proxy_status()
        .await
        .map_err(|e| SubFetchError::plain(&e.to_string()))?;
    let stored = match sub_meta::read_all(platform).await {
        Ok(all) => stored_for_url(all.get(&sub.id), &sub.url).cloned(),
        Err(e) => {
            ks_warn!(
                AREA,
                "subscription {}: cannot read sub-meta.json: {e}",
                sub.remarks
            );
            None
        }
    };
    let stored = stored.as_ref();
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
            // nowhere else; the UI gets just the cause. A decrypted URL is
            // already secret-free, a plain one is the credential itself and
            // arrives inside the chain in whatever form the client normalised
            // it to, so the chain is redacted by shape.
            let chain = kasumi_log::redact::in_text(&format!("{e:#}"));
            if encrypted {
                let cause = display_fetch_error(&e);
                ks_warn!(AREA, "subscription {}: fetch failed: {cause}", sub.remarks);
            } else {
                ks_warn!(AREA, "subscription {}: fetch failed: {chain}", sub.remarks);
            }
            let failed = SubFetchError {
                message: display_fetch_error(&e),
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
                    ks_info!(AREA, "subscription {}: used the fallback URL", sub.remarks);
                    used_fallback = Some(host_of(fallback));
                    // Happ merges a fallback response like a background update.
                    merge = MergeMode::Partial;
                    res
                }
                Err(e) => {
                    let chain = kasumi_log::redact::in_text(&format!("{e:#}"));
                    ks_warn!(
                        AREA,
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
        ks_warn!(AREA, "subscription {}: {e}", sub.remarks);
        SubFetchError {
            message: e.to_string(),
            kind: Some(e.kind()),
            needs_consent: matches!(e, IngestError::UnsupportedPayload(_)),
        }
    })?;
    withhold_unavailable_profiles(&mut ingested, platform.unavailable_protocols());
    let mut warnings = ingested.warnings.clone();
    if let Some(host) = used_fallback {
        warnings.insert(0, SubWarning::UsedFallback { host });
    }
    log_warnings(sub, &warnings);
    Ok(Fetched {
        mapped: map_fetched_subscription_profiles(&ingested.profiles, sub, filter),
        outcome: Outcome {
            record: record_after(&sub.url, &ingested),
            previous: stored.map(|s| s.meta.clone()),
            routing: ingested.routing,
            warnings,
            imported: stored.is_none(),
            provider_groups: ingested.provider_groups,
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
        ks_info!(AREA, "subscription fetch failed ({cause:?}), retrying");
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

/// Test seam: hold `apply` right after it read the state, so a test can observe that a
/// concurrent edit waits for the state-write lock instead of landing inside the
/// read-modify-write window. Armed only for one subscription id; unarmed elsewhere.
#[cfg(test)]
pub(crate) struct ApplyPause {
    pub sub_id: String,
    pub reached: tokio::sync::oneshot::Sender<()>,
    pub release: tokio::sync::oneshot::Receiver<()>,
}

#[cfg(test)]
pub(crate) static APPLY_PAUSE: std::sync::Mutex<Option<ApplyPause>> = std::sync::Mutex::new(None);

/// Serializes the tests that arm [`APPLY_PAUSE`]: two armers at once would replace
/// each other's channels, and one would wait for a signal the other holds.
#[cfg(test)]
pub(crate) static APPLY_PAUSE_TESTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(test)]
async fn pause_after_state_read(sub_id: &str) {
    let pause = {
        let mut armed = APPLY_PAUSE.lock().unwrap();
        match armed.as_ref() {
            // Another subscription's apply must leave the seam for the armed one.
            Some(p) if p.sub_id == sub_id => armed.take(),
            _ => None,
        }
    };
    let Some(pause) = pause else {
        return;
    };
    let _ = pause.reached.send(());
    let _ = pause.release.await;
}

fn log_warnings(sub: &Subscription, warnings: &[SubWarning]) {
    for w in warnings {
        ks_info!(AREA, "subscription {}: {w:?}", sub.remarks);
    }
}

fn with_reconciliation_warnings(
    mut fresh_warnings: Vec<SubWarning>,
    reconciliation_skipped_outbounds: u32,
) -> Vec<SubWarning> {
    if reconciliation_skipped_outbounds == 0 {
        return fresh_warnings;
    }
    if let Some(SubWarning::SkippedOutbounds { count }) = fresh_warnings
        .iter_mut()
        .find(|warning| matches!(warning, SubWarning::SkippedOutbounds { .. }))
    {
        *count += reconciliation_skipped_outbounds;
    } else {
        fresh_warnings.push(SubWarning::SkippedOutbounds {
            count: reconciliation_skipped_outbounds,
        });
    }
    fresh_warnings
}

/// Whether `current` still describes the subscription whose fields the fetch used:
/// the URL (and its fallback), the name filter, the fetch client/mode and the
/// TLS/provider-config consent the mapping was computed with. A batch fetched from
/// one source must never land on another subscription saved under the same id.
/// The subscription was repointed while its update was in flight. Distinct from a
/// genuine failure: the caller must not record this against the replacement source.
fn superseded_err() -> CommandError {
    CommandError {
        code: CommandErrorCode::Superseded,
        message: "subscription changed while it was being updated; please retry".into(),
    }
}

fn same_fetch_source(current: &Subscription, fetched: &Subscription) -> bool {
    current.url == fetched.url
        && current.filter == fetched.filter
        && current.fallback_url == fetched.fallback_url
        && current.allow_insecure == fetched.allow_insecure
        && current.update_mode == fetched.update_mode
        && current.client == fetched.client
        && current.user_agent == fetched.user_agent
        && current.request == fetched.request
        && current.allow_provider_configs == fetched.allow_provider_configs
}

/// Apply a fetched-and-mapped body to the current state, persisting it and — when the
/// active profile is affected and its rebuilt config changed — restarting the
/// data-path. Returns the new persisted state (`Ok(None)` if the subscription vanished, or
/// was disabled mid-fetch while `require_enabled`; `Err` if reading or writing the state
/// failed, in which case nothing else is committed). Runs inside the serializer: the fetch took
/// seconds, so re-read the state the UI may have rewritten meanwhile.
/// `outcome` carries the provider meta to apply and the sub-meta entry to store.
async fn apply(
    platform: &dyn Platform,
    lifecycle: &dyn LifecycleControl,
    state_write: &StateWriteLock,
    sub: &Subscription,
    mapped: Vec<Profile>,
    outcome: Option<Outcome>,
    require_enabled: bool,
) -> Result<Option<ApplyOutcome>, CommandError> {
    // The read-modify-write below runs under the state-write lock `Mutate` holds, so a
    // concurrent edit (a revocation mid-fetch) cannot land between the read and the
    // write and be silently overwritten. `serialize` is already held: the same
    // lifecycle-first order `run_lifecycle` takes them in.
    let write = state_write.lock().await;
    // The commit is checked against the revision read here: a writer in
    // another process may commit while the already-fetched update is being
    // applied. On a stale revision the pipeline re-runs on the newer state
    // with the same fetched profiles — nothing is downloaded again.
    let mut committed_state = None;
    for _ in 0..16 {
        let snapshot = match crate::state::try_read_state_snapshot(platform).await {
            Ok(Some(snapshot)) => snapshot,
            Ok(None) => return Ok(None),
            Err(e) => return Err(state_error(e)),
        };
        #[cfg(test)]
        pause_after_state_read(&sub.id).await;
        let crate::state::StateSnapshot {
            revision,
            state: current,
        } = snapshot;
        let Some(cur_sub) = current
            .subscriptions
            .iter()
            .find(|x| x.id == sub.id)
            .cloned()
        else {
            // Deleted mid-fetch: a manual refresh must not report a completed
            // update; the background path stays silent.
            return if require_enabled {
                Ok(None)
            } else {
                Err(superseded_err())
            };
        };
        if require_enabled && !cur_sub.enabled {
            return Ok(None);
        }
        // The batch was fetched from `sub`'s source: if another process saved a
        // different source under this id meanwhile, committing would store the old
        // source's profiles under the new URL and report a successful refresh.
        // (Refetching is the caller's next update, not this commit's job.)
        if !same_fetch_source(&cur_sub, sub) {
            return Err(superseded_err());
        }

        let outcome_ref = outcome.as_ref();
        let out = run_subscription_apply_pipeline(
            &current,
            &sub.id,
            &mapped,
            &now_iso(),
            SubApplyOptions {
                dedup_scope: DedupScope::for_subscription_group(cur_sub.group_id.as_deref()),
                unavailable_protocols: platform.unavailable_protocols(),
                withhold_unavailable: true,
                allow_provider_configs: cur_sub.allow_provider_configs,
                dedup_on_update: current.settings.dedup_on_update,
                provider_groups: outcome_ref.map(|o| o.provider_groups.as_slice()),
            },
            |next, _changed_sub| {
                if let Some(o) = outcome_ref
                    && let Some(i) = next.subscriptions.iter().position(|x| x.id == sub.id)
                {
                    let mut updated = next.subscriptions[i].clone();
                    // Only a subscription's very first fetch may switch auto-update on, not
                    // the first one after an upgrade or a lost sub-meta.json.
                    let first_import = o.imported && cur_sub.last_updated.is_empty();
                    let disposition = o.record.content_disposition.as_deref();
                    apply_auto(&mut updated, &o.record.meta, disposition, first_import);
                    updated.warnings = o.warnings.clone();
                    updated.body_encrypted = o.record.encrypted;
                    let now = now_iso();
                    let offers = offer_changes(
                        next,
                        &updated,
                        o.previous.as_ref(),
                        &o.record.meta,
                        &o.routing,
                        &now,
                    );
                    updated.pending_changes = offers.pending;
                    push_audit(&mut updated, offers.audit);
                    rename_owned_group(next, &updated);
                    next.subscriptions[i] = updated;
                    // `happ://routing/off` needs no consent: it only switches off what this
                    // subscription's own routing turned on.
                    if o.routing.contains(&RoutingAction::Off) && routing_off(next, &sub.id) {
                        let entry = AuditEntry {
                            at: now,
                            key: "routing".into(),
                            outcome: AuditOutcome::AutoApplied,
                            summary: "happ://routing/off".into(),
                        };
                        push_audit(&mut next.subscriptions[i], vec![entry]);
                    }
                }
            },
        );
        let Some(out) = out.ok() else {
            return Ok(None);
        };
        let reconciliation_skipped_outbounds = out.reconciliation_skipped_outbounds;
        let mut next = out.state;
        if let Some(o) = outcome_ref
            && let Some(updated) = next.subscriptions.iter_mut().find(|x| x.id == sub.id)
        {
            updated.warnings =
                with_reconciliation_warnings(o.warnings.clone(), reconciliation_skipped_outbounds);
        }
        let refreshed = out.refreshed_ids;
        // Same write tail as the intent path: run the write-side chain (invariants) then
        // persist at the revision read above, so a concurrent generation is
        // re-derived from instead of overwritten.
        match crate::commands::persist_with_chain(platform, &current, &mut next, &write, revision)
            .await
        {
            Ok(outcome) => {
                let committed = crate::state::CommittedState::from_outcome(
                    &outcome,
                    next.clone(),
                    crate::state::CommitOrigin::SubscriptionApply,
                );
                committed_state = Some((current, next, refreshed, committed));
                break;
            }
            Err(crate::state::StateCommitError::StaleRevision { .. }) => continue,
            Err(crate::state::StateCommitError::PreCommit(e)) => {
                ks_warn!(
                    AREA,
                    "sub-update {}: persisting state failed: {e}",
                    sub.remarks
                );
                return Err(err(format!("persisting subscription state failed: {e}")));
            }
        }
    }
    let Some((current, next, refreshed, committed)) = committed_state else {
        return Err(err(
            "state changed concurrently too many times; please retry",
        ));
    };
    if let Some(Outcome { record, .. }) = outcome {
        let live: Vec<&str> = next.subscriptions.iter().map(|s| s.id.as_str()).collect();
        if let Err(e) = sub_meta::write_entry(platform, &sub.id, Some(record), &live, &write).await
        {
            ks_warn!(
                AREA,
                "subscription {}: writing sub-meta failed: {e}",
                sub.remarks
            );
        }
    }
    // The restart verdict is judged while the write guard still proves `next`
    // is the persisted state, and it binds an exact artifact to the committed
    // revision. Acting on it (install/stop) waits for the release — the
    // lifecycle path takes its own locks and must not be entered holding this
    // one. The generic runtime reconciliation runs after the release through
    // the one committed-state path, whose revision guard keeps a stale
    // completion from clearing a decision a newer save took in the gap.
    //
    // The restart is about the core, not about the selection: a switch the user
    // saved but has not started stays theirs, and a refresh that leaves the
    // running profile as it was must not interrupt it.
    let verdict = judge_refresh(
        platform,
        lifecycle,
        &current,
        &next,
        &refreshed,
        committed.revision,
    )
    .await;
    #[cfg(test)]
    pause_after_verdict(&sub.id).await;
    drop(write);
    lifecycle.reconcile_committed(&committed).await;
    let mut restart_failure = None;
    // A Nothing verdict attempted no restart: publishing None for it would
    // clear an earlier unresolved failure from status without resolving it.
    let restart_attempted = !matches!(verdict, RefreshVerdict::Nothing);
    match verdict {
        RefreshVerdict::Nothing => {}
        RefreshVerdict::Invalid(message) => {
            // The replacement never built: the working core and OS proxy stay
            // untouched and `pending_restart` (from reconciliation) keeps the
            // restart owed. Surfaced, never reported as a clean refresh.
            restart_failure = Some(format!(
                "the refreshed build is invalid and the running core was kept: {message}"
            ));
        }
        RefreshVerdict::Stop => {
            if let Err(e) = lifecycle.teardown().await {
                restart_failure = Some(format!(
                    "stopping the core whose profile the refresh removed failed: {e}"
                ));
            }
        }
        RefreshVerdict::Install(artifact) => {
            if let Err(e) = lifecycle.install_judged(*artifact).await {
                ks_error!(AREA, "subscription refresh restart failed: {e}");
                restart_failure = Some(format!("restarting onto the refreshed build failed: {e}"));
            }
        }
    }
    Ok(Some(ApplyOutcome {
        committed,
        restart_failure,
        restart_attempted,
    }))
}

/// What one committed refresh decided about the running core.
#[derive(Debug)]
enum RefreshVerdict {
    Nothing,
    /// The replacement does not build; keep the running core and pend the restart.
    Invalid(String),
    /// The running profile is gone from the refreshed state; stop the core.
    Stop,
    /// Install exactly this judged artifact.
    Install(Box<crate::lifecycle::JudgedArtifact>),
}

/// Where a recorded judged root points in the refreshed state: through the
/// refresh map by runtime id first, then by stable profile identity (the id
/// may have been re-created). `None` when neither resolves to a profile the
/// refreshed state still holds.
fn recorded_successor_id(
    prev: &AppState,
    record: &crate::lifecycle::JudgedRecord,
    refreshed: &HashMap<String, Option<String>>,
    next: &AppState,
) -> Option<String> {
    let rid = record.root.profile_id()?;
    match refreshed.get(rid) {
        // An explicit removal mapping is authoritative: never substitute a
        // look-alike profile from the refreshed state for it.
        Some(None) => None,
        Some(Some(new_id)) => next
            .profiles
            .iter()
            .find(|p| p.meta().id == *new_id)
            .map(|p| p.meta().id.clone()),
        None => {
            // No mapping evidence: only accept a fallback that matches the
            // recorded stable identity AND belongs to the recorded profile's
            // subscription source (identity alone ignores ownership).
            let prev_profile = prev.profiles.iter().find(|p| p.meta().id == rid);
            next.profiles
                .iter()
                .find(|p| {
                    let identity_ok = record
                        .stable_profile
                        .as_ref()
                        .is_none_or(|stable| stable.matches_profile(p));
                    let source_ok =
                        prev_profile.is_none_or(|pp| pp.meta().sub_id == p.meta().sub_id);
                    identity_ok && source_ok
                })
                .map(|p| p.meta().id.clone())
        }
    }
}

/// The typed successor of a recorded root in the refreshed state. A profile
/// root resolves through the refresh map / stable identity
/// (`recorded_successor_id`); a proxy-group root resolves by its stable
/// group id, which a profile refresh never re-creates, so it either still
/// names a group in the refreshed state or it does not resolve at all.
fn recorded_successor_root(
    prev: &AppState,
    record: &crate::lifecycle::JudgedRecord,
    refreshed: &HashMap<String, Option<String>>,
    next: &AppState,
) -> Option<ActiveTarget> {
    match &record.root {
        ActiveTarget::Profile { .. } => {
            recorded_successor_id(prev, record, refreshed, next).map(ActiveTarget::profile)
        }
        ActiveTarget::ProxyGroup { id } => next
            .proxy_groups
            .iter()
            .any(|g| g.id == *id)
            .then(|| ActiveTarget::proxy_group(id.clone())),
    }
}

/// Judge a committed refresh against the build that actually runs.
///
/// The candidate replacement is built from the committed `next` snapshot and
/// bound to its revision, but geo preflight runs only when a restart is
/// actually decided — an unchanged running build is `Nothing` even if a geo
/// asset vanished since it started. A durable judged record is consulted
/// first and independently of the running baseline: when root (or stable
/// profile identity), hash and revision all match the candidate, the
/// recorded artifact is owed a retry even if the core already runs it
/// (OS-proxy failure) or nothing runs at all (start failure). Otherwise the
/// candidate installs only when it differs from the running baseline *and*
/// this fetch introduced the difference, so a fetch-only difference that
/// already runs restarts nothing. When a restart is decided, the candidate
/// is persisted durably *before* preflight: a preflight or staging failure
/// leaves that exact artifact on record, and the next verdict retries its
/// preflight and install instead of losing the restart.
async fn judge_refresh(
    platform: &dyn Platform,
    lifecycle: &dyn LifecycleControl,
    prev: &AppState,
    next: &AppState,
    refreshed: &HashMap<String, Option<String>>,
    revision: u64,
) -> RefreshVerdict {
    let record = crate::lifecycle::read_judged_record(platform)
        .await
        .ok()
        .flatten()
        .filter(|record| !record.invalidated);
    // A record whose root disagrees with its own plan must never select a
    // successor (the load paths already fail closed on it; the refresh path
    // must too, before the record can redirect the candidate root).
    if let Some(record) = &record
        && let Err(e) = record.check_root_binding()
    {
        return RefreshVerdict::Invalid(format!(
            "judged refresh record root binding mismatch; refusing to use it: {}",
            e.message
        ));
    }
    // The running root comes from the exact baseline this process started
    // (typed: a profile or a proxy group), falling back to the recorded
    // running profile id for a lifecycle that knows no baseline. A group
    // root names no profile id, so the baseline is the only source for it.
    let running_baseline = lifecycle.running_baseline().await;
    let running_root = match &running_baseline {
        Some(baseline) => Some(baseline.root.clone()),
        None => lifecycle
            .running_profile_id()
            .await
            .map(ActiveTarget::profile),
    };
    // The candidate root: where the running root points after the refresh
    // (the same map that renames re-created profiles), or — with nothing
    // running — the root the durable record names, if that root is still
    // in the refreshed state. `prev_root` is the same root in the previous
    // saved state, for the fetch-changed comparison.
    let (candidate_root, moved, prev_root) = match &running_root {
        Some(ActiveTarget::Profile { id: running_id }) => {
            let mut next_id = refreshed
                .get(running_id)
                .cloned()
                .unwrap_or_else(|| Some(running_id.clone()))
                .filter(|id| next.profiles.iter().any(|p| p.meta().id == *id));
            if next_id.is_none() {
                // The running profile is gone from the refreshed state — but
                // a recorded replacement may have been re-created under a new
                // id by this very fetch. Resolve the recorded root first and
                // take its successor as the candidate root: whether the retry
                // is still owed (same hash) or the fetch changed the endpoint
                // (hash differs), the successor goes through the ordinary
                // moved/fetch-changed verdict below — never a Stop of the
                // working core while a recorded successor exists, and never
                // the stale recorded artifact itself.
                if let Some(successor_id) = record
                    .as_ref()
                    .and_then(|record| recorded_successor_id(prev, record, refreshed, next))
                {
                    next_id = Some(successor_id);
                }
            }
            let Some(next_id) = next_id else {
                return RefreshVerdict::Stop;
            };
            // A replacement under a new id is a restart even when the build
            // is identical — the core has to be started from the profile
            // that now stands for it — unless that profile is the selection,
            // which the status hands the running core to without a reconnect.
            let moved =
                next_id != *running_id && prev.active_id.as_deref() != Some(running_id.as_str());
            (
                ActiveTarget::profile(next_id),
                moved,
                Some(ActiveTarget::profile(running_id.clone())),
            )
        }
        Some(group_root @ ActiveTarget::ProxyGroup { .. }) => {
            // The candidate is the running group itself in the refreshed
            // state: same stable id, never "moved". If the group no longer
            // exists or no longer builds, the candidate build below fails
            // and the verdict is Invalid — the working core is kept and the
            // restart stays pending, never a Stop for a bad replacement.
            (group_root.clone(), false, Some(group_root.clone()))
        }
        None => {
            let Some(record) = &record else {
                return RefreshVerdict::Nothing;
            };
            let Some(root) = recorded_successor_root(prev, record, refreshed, next) else {
                return RefreshVerdict::Nothing;
            };
            (root, false, None)
        }
    };
    let candidate = match crate::lifecycle::build_judged_candidate(
        platform,
        next,
        candidate_root.clone(),
        revision,
    ) {
        Ok(candidate) => candidate,
        Err(e) => {
            // A build failure matters only when this fetch introduced it: if
            // the previous saved build fails the same way, nothing the fetch
            // did needs a restart decision.
            let prev_also_fails = prev_root.as_ref().is_some_and(|root| {
                crate::commands::build_root_config(platform, prev, root).is_err()
            });
            return if prev_also_fails {
                RefreshVerdict::Nothing
            } else {
                RefreshVerdict::Invalid(e.message)
            };
        }
    };
    let candidate_hash = match candidate.config_hash() {
        Ok(hash) => hash,
        Err(e) => return RefreshVerdict::Invalid(e.message),
    };
    let retry_owed = record
        .as_ref()
        .is_some_and(|record| record.retries(&candidate, &candidate_hash));
    let fetch_changed = match &prev_root {
        Some(root) => {
            match crate::commands::build_root_config(platform, prev, root) {
                Ok(prev_cfg) => active_config_changed(&prev_cfg, &candidate.config),
                // The previous saved build no longer builds: treat as changed
                // so the verdict follows the running comparison instead of stalling.
                Err(_) => true,
            }
        }
        None => false,
    };
    let running_differs = match &running_baseline {
        Some(baseline) => active_config_changed(&baseline.config, &candidate.config),
        None => fetch_changed,
    };
    // A validated record whose confirmed successor changed endpoint is a new
    // candidate at this revision, even with nothing running: judge it like a
    // fetch change. An unchanged successor keeps the exact-hash retry.
    let successor_changed = prev_root.is_none()
        && record
            .as_ref()
            .is_some_and(|record| record.config_hash != candidate_hash);
    // Authorization is a separate axis from the verdict, computed *before*
    // persisting: a candidate carrying a still-unstarted ports edit (its
    // ports differ from the running core's but already match the previous
    // saved build's) is deferred — recorded, never installed by a refresh.
    // With a known baseline the current ports decide (reverting them to the
    // baseline's authorizes again); with no baseline the recorded deferral
    // is sticky and a dead core can never turn deferred into authorized.
    let ports_pending_now = running_baseline.as_ref().is_some_and(|baseline| {
        candidate.config.plan.ports != baseline.config.plan.ports
            && match &prev_root {
                // Previous build fails (e.g. an unresolved member from a bad
                // refresh): previous ports cannot be established, so retain
                // deferral rather than inferring authorization from the
                // failure and installing the unstarted ports edit.
                Some(root) => crate::commands::build_root_config(platform, prev, root)
                    .map(|prev_cfg| prev_cfg.plan.ports == candidate.config.plan.ports)
                    .unwrap_or(true),
                None => true,
            }
    });
    let defer = match &running_baseline {
        Some(_) => ports_pending_now,
        None => record.as_ref().is_some_and(|r| r.deferred_ports),
    };
    // Both retry gates (exact-hash owed retry and the changed successor)
    // require authorization; deferral persists the candidate and stops here.
    // A deferred successor still replaces the record's hash/revision, so a
    // later authorized verdict never installs a stale config by accident.
    let wants_install =
        moved || successor_changed || retry_owed || (running_differs && fetch_changed);
    if !wants_install {
        return RefreshVerdict::Nothing;
    }
    // Persist the candidate durably before preflight: a preflight (or
    // staging) failure below then leaves a retryable record for exactly
    // this artifact, and the next verdict retries it — an identical fetch
    // must not degrade to `Nothing` and strand the old endpoint forever.
    if let Err(e) = crate::lifecycle::persist_judged_candidate(platform, &candidate, defer).await {
        return RefreshVerdict::Invalid(format!(
            "staging the judged artifact failed; it is recorded for retry where possible: {}",
            e.message
        ));
    }
    if defer {
        return RefreshVerdict::Nothing;
    }
    // A restart is really needed: only now does preflight get a say.
    match crate::lifecycle::preflight_judged_artifact(platform, &candidate).await {
        Ok(()) => RefreshVerdict::Install(Box::new(candidate)),
        Err(e) => RefreshVerdict::Invalid(e.message),
    }
}

/// What an apply committed, plus the automatic restart's outcome: a failed
/// restart is a distinct runtime failure alongside the committed snapshot
/// (the refreshed state is on disk either way), never a fetch failure.
#[derive(Debug)]
pub(crate) struct ApplyOutcome {
    pub(crate) committed: crate::state::CommittedState,
    restart_failure: Option<String>,
    /// Whether the verdict attempted a restart/install/stop at all.
    restart_attempted: bool,
}

impl std::ops::Deref for ApplyOutcome {
    type Target = crate::state::CommittedState;

    fn deref(&self) -> &Self::Target {
        &self.committed
    }
}

/// Test seam: hold an apply right after its verdict, so a test can commit a
/// concurrent edit in the verdict→execution gap and observe the install
/// refuse the stale artifact instead of starting it.
#[cfg(test)]
pub(crate) struct VerdictPause {
    pub sub_id: String,
    pub reached: tokio::sync::oneshot::Sender<()>,
    pub release: tokio::sync::oneshot::Receiver<()>,
}

#[cfg(test)]
pub(crate) static VERDICT_PAUSE: std::sync::Mutex<Option<VerdictPause>> =
    std::sync::Mutex::new(None);

/// Serializes the tests that arm [`VERDICT_PAUSE`], as with the other seams.
#[cfg(test)]
pub(crate) static VERDICT_PAUSE_TESTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(test)]
async fn pause_after_verdict(sub_id: &str) {
    let pause = {
        let mut armed = VERDICT_PAUSE.lock().unwrap();
        match armed.as_ref() {
            Some(p) if p.sub_id == sub_id => armed.take(),
            _ => None,
        }
    };
    let Some(pause) = pause else {
        return;
    };
    let _ = pause.reached.send(());
    let _ = pause.release.await;
}

async fn record_error(
    platform: &dyn Platform,
    lifecycle: &dyn LifecycleControl,
    state_write: &StateWriteLock,
    sub_id: &str,
    source: &FetchSource<'_>,
    e: &SubFetchError,
) -> Result<Option<crate::state::CommittedState>, CommandError> {
    // Same read-modify-write window as `apply`: a concurrent edit must not be lost.
    // The error fields are re-applied to a fresh snapshot on every attempt, so a
    // stale revision only costs a re-read — the fetch itself already happened.
    let write = state_write.lock().await;
    let mut committed = None;
    for _ in 0..16 {
        let snapshot = match crate::state::try_read_state_snapshot(platform).await {
            Ok(Some(snapshot)) => snapshot,
            Ok(None) => return Ok(None),
            Err(read_err) => {
                ks_warn!(
                    AREA,
                    "sub-update: could not read state to record error: {read_err}"
                );
                // The unreadable document outranks the fetch failure: it is the reason the
                // error could not be recorded, and the caller must not mistake it for "no
                // state yet".
                return Err(state_error(read_err));
            }
        };
        let crate::state::StateSnapshot {
            revision,
            state: prev,
        } = snapshot;
        #[cfg(test)]
        pause_after_state_read(sub_id).await;
        let Some(cur) = prev.subscriptions.iter().find(|x| x.id == sub_id) else {
            // Deleted mid-fetch: the manual caller must not report a completed
            // refresh (the background tick ignores the error either way).
            return Err(superseded_err());
        };
        // The error belongs to the request this caller made: if the source (URL,
        // fallback or the rejected filter) was since saved differently, attaching
        // it would blame (and offer provider configs for) a subscription that
        // never produced it. The distinct superseded outcome keeps a manual
        // refresh from reporting the replacement's unchanged state as a success.
        if cur.url != source.url
            || cur.fallback_url.as_deref() != source.fallback_url
            || source.rejected_filter.is_some_and(|f| cur.filter != f)
            || FetchSource::current_identity(&prev.settings.request_identity, cur)
                != source.identity
        {
            return Err(superseded_err());
        }
        let mut next = prev.clone();
        // The offer decision is recomputed per attempt, but its log line is a
        // side effect of the committed outcome only: a stale retry must not
        // repeat it, and an uncommitted attempt must not claim it happened.
        let mut offered: Option<String> = None;
        // Only the exact row whose URL/fallback passed the source check above:
        // a whole-state replacement can hold another row with the same id.
        if let Some(x) = next
            .subscriptions
            .iter_mut()
            .find(|x| x.id == sub_id && x.url == cur.url && x.fallback_url == cur.fallback_url)
        {
            x.last_error = Some(e.message.clone());
            x.last_error_kind.clone_from(&e.kind);
            if e.needs_consent && offer_provider_configs(x, &now_iso()) {
                offered = Some(x.remarks.clone());
            }
        }
        match crate::commands::persist_with_chain(platform, &prev, &mut next, &write, revision)
            .await
        {
            Ok(outcome) => {
                if let Some(remarks) = &offered {
                    ks_info!(
                        AREA,
                        "subscription {}: asked to allow its Xray configs",
                        remarks
                    );
                }
                committed = Some(crate::state::CommittedState::from_outcome(
                    &outcome,
                    next,
                    crate::state::CommitOrigin::SubscriptionError,
                ));
                break;
            }
            Err(crate::state::StateCommitError::StaleRevision { .. }) => continue,
            Err(crate::state::StateCommitError::PreCommit(e)) => {
                // The error could not be saved: reloading the unchanged state and
                // returning it as success would announce an update that never
                // recorded the failure. Distinct from Superseded: the fetch did
                // fail, the caller shows that — but must not record it by id.
                ks_warn!(
                    AREA,
                    "sub-update: could not save the subscription error: {e}"
                );
                return Err(CommandError {
                    code: CommandErrorCode::ErrorSaveFailed,
                    message: format!("could not save the subscription error: {e}"),
                });
            }
        }
    }
    let Some(committed) = committed else {
        return Err(err(
            "state changed concurrently too many times; please retry",
        ));
    };
    drop(write);
    lifecycle.reconcile_committed(&committed).await;
    Ok(Some(committed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{read_app_state_or_skip, seed_app_state};
    use crate::testutil::{TestPlatform, http_response, sample_vless, serve, serve_tls};
    use kasumi_core::state::default_app_state;
    use std::sync::Mutex as StdMutex;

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

    fn imported_group(source_tag: &str) -> kasumi_core::singbox_import::ImportedProxyGroup {
        kasumi_core::singbox_import::ImportedProxyGroup {
            source_tag: source_tag.into(),
            name: source_tag.into(),
            mode: kasumi_core::proxy_group::ProxyGroupMode::Manual,
            members: vec![],
            default_source_tag: None,
            probe_url: None,
            probe_interval_secs: None,
        }
    }

    fn outcome(
        warnings: Vec<SubWarning>,
        provider_groups: Vec<kasumi_core::singbox_import::ImportedProxyGroup>,
    ) -> Outcome {
        Outcome {
            record: StoredSubMeta::default(),
            previous: None,
            routing: vec![],
            warnings,
            imported: false,
            provider_groups,
        }
    }

    struct RecordingLifecycle {
        calls: StdMutex<Vec<String>>,
        /// The profile the core is dialing, as the real service knows it.
        running: Option<String>,
        /// The exact build that core was started with, when a test sets one.
        baseline: Option<crate::lifecycle::RunningBaseline>,
        /// A platform (usually a sibling over the same dir) for the revision
        /// guard a real judged install runs.
        platform: Option<TestPlatform>,
        /// `(revision, config hash)` of every artifact actually installed.
        installed: StdMutex<Vec<(u64, String)>>,
        fail_install: bool,
        /// Every `report_refresh_restart` payload, in order.
        refresh_reports: StdMutex<Vec<Option<(String, u64)>>>,
    }

    impl RecordingLifecycle {
        fn new() -> Self {
            Self {
                calls: StdMutex::new(vec![]),
                running: None,
                baseline: None,
                platform: None,
                installed: StdMutex::new(vec![]),
                fail_install: false,
                refresh_reports: StdMutex::new(vec![]),
            }
        }

        /// A lifecycle over a core dialing `id`.
        fn running(id: &str) -> Self {
            Self {
                running: Some(id.into()),
                ..Self::new()
            }
        }

        fn with_baseline(mut self, baseline: crate::lifecycle::RunningBaseline) -> Self {
            self.baseline = Some(baseline);
            self
        }

        fn with_platform(mut self, platform: TestPlatform) -> Self {
            self.platform = Some(platform);
            self
        }
    }

    #[async_trait::async_trait]
    impl LifecycleControl for RecordingLifecycle {
        async fn report_refresh_restart(&self, failure: Option<(String, u64)>) {
            self.refresh_reports.lock().unwrap().push(failure);
        }
        async fn start(&self, id: Option<String>) -> Result<(), String> {
            self.calls.lock().unwrap().push(format!("start:{id:?}"));
            Ok(())
        }
        async fn teardown(&self) -> Result<(), String> {
            self.calls.lock().unwrap().push("teardown".into());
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
        async fn running_profile_id(&self) -> Option<String> {
            self.running.clone()
        }
        async fn running_baseline(&self) -> Option<crate::lifecycle::RunningBaseline> {
            self.baseline.clone()
        }
        async fn install_judged(
            &self,
            artifact: crate::lifecycle::JudgedArtifact,
        ) -> Result<(), String> {
            if let Some(platform) = &self.platform {
                let snapshot = crate::state::try_read_state_snapshot(platform)
                    .await
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| "app-state not found".to_string())?;
                if snapshot.revision != artifact.revision {
                    self.calls.lock().unwrap().push(format!(
                        "install-stale:{}!={}",
                        snapshot.revision, artifact.revision
                    ));
                    return Err(format!(
                        "saved state advanced to revision {} past the judged revision {}",
                        snapshot.revision, artifact.revision
                    ));
                }
            }
            if self.fail_install {
                // A real install records the artifact durably before it can
                // fail; mirror that so retry verdicts see the same record.
                if let Some(platform) = &self.platform {
                    crate::lifecycle::write_judged_record(platform, &artifact)
                        .await
                        .map_err(|e| e.message)?;
                }
                return Err("install failed".into());
            }
            self.installed
                .lock()
                .unwrap()
                .push((artifact.revision, artifact.config_hash().unwrap()));
            let id = artifact.profile_id().map(str::to_owned);
            self.calls.lock().unwrap().push(format!("restart:{id:?}"));
            Ok(())
        }
        async fn reconcile_committed(&self, committed: &crate::state::CommittedState) {
            let active = committed.state.active_id.as_deref().unwrap_or("-");
            self.calls
                .lock()
                .unwrap()
                .push(format!("reconciled:{:?}:{active}", committed.origin));
        }
    }

    /// Records whether reconciliation ran while the caller still held the
    /// state-write guard: external effects must wait for the release, and the
    /// revision guard in the real service keeps a stale completion from
    /// clearing a decision a newer save took in the gap.
    struct GuardAssertingLifecycle {
        state_write: Arc<StateWriteLock>,
        reconciled_under_guard: StdMutex<Vec<bool>>,
    }

    #[async_trait::async_trait]
    impl LifecycleControl for GuardAssertingLifecycle {
        async fn start(&self, _id: Option<String>) -> Result<(), String> {
            Ok(())
        }
        async fn teardown(&self) -> Result<(), String> {
            Ok(())
        }
        async fn restart(&self, _id: Option<String>) -> Result<(), String> {
            Ok(())
        }
        async fn reload_app_filter(&self) -> Result<(), String> {
            Ok(())
        }
        async fn reconcile_committed(&self, _committed: &crate::state::CommittedState) {
            self.reconciled_under_guard
                .lock()
                .unwrap()
                .push(self.state_write.is_locked());
        }
    }

    #[tokio::test]
    async fn the_saved_refresh_is_reconciled_after_the_write_guard() {
        let (p, _d) = TestPlatform::new();
        let mut state = default_app_state();
        state.subscriptions = vec![sub("s1", "u")];
        seed_app_state(&p, &state).await.unwrap();

        let mut profile = sample_vless();
        profile.meta_mut().id = "fresh".into();
        profile.meta_mut().sub_id = Some("s1".into());

        let state_write = Arc::new(StateWriteLock::new());
        let lc = GuardAssertingLifecycle {
            state_write: Arc::clone(&state_write),
            reconciled_under_guard: StdMutex::new(vec![]),
        };
        // Nothing runs, so the refresh takes the reconciliation path.
        apply(
            &p,
            &lc,
            &state_write,
            &sub("s1", "u"),
            vec![profile],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("apply succeeds");

        assert_eq!(*lc.reconciled_under_guard.lock().unwrap(), vec![false]);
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
        seed_app_state(&p, &state).await.unwrap();

        let lc = RecordingLifecycle::new();
        let serialize = Mutex::new(());
        let mut last = HashMap::new();
        tick(
            &p,
            &lc,
            &serialize,
            &StateWriteLock::new(),
            &jar(),
            &mut last,
            &|_| {},
        )
        .await;

        let after = read_app_state_or_skip(&p).await.unwrap();
        assert!(after.subscriptions[0].last_error.is_some());
        // Recording the error is a commit like any other: it reconciles, without
        // restarting or stopping anything.
        assert_eq!(
            *lc.calls.lock().unwrap(),
            ["reconciled:SubscriptionError:-"]
        );
    }

    #[tokio::test]
    async fn a_refresh_of_a_saved_profiles_hop_leaves_the_running_core_alone() {
        let (p, _d) = TestPlatform::new();
        // The user saved `manual` (its chain dials the sub's hop) but started
        // `running`; the hop's port changes under the refresh.
        let mut hop = sample_vless();
        hop.meta_mut().id = "hop".into();
        hop.meta_mut().remarks = "Hop".into();
        hop.meta_mut().sub_id = Some("s1".into());
        hop.meta_mut().group_id = BASE_GROUP_ID.into();

        let mut manual = crate::testutil::vless_at(8443);
        manual.meta_mut().id = "manual".into();
        manual.meta_mut().remarks = "Exit".into();
        manual.meta_mut().via = Some("hop".into());

        let mut running = crate::testutil::vless_at(9443);
        running.meta_mut().id = "running".into();
        running.meta_mut().remarks = "Running".into();

        let mut state = default_app_state();
        let stored = sub("s1", "u");
        state.subscriptions = vec![stored.clone()];
        state.profiles = vec![hop, manual, running];
        state.active_id = Some("manual".into());
        seed_app_state(&p, &state).await.unwrap();

        let mut hop_changed = crate::testutil::vless_at(9555);
        hop_changed.meta_mut().id = "hop".into();
        hop_changed.meta_mut().remarks = "Hop".into();
        let lc = RecordingLifecycle::running("running");
        let next = apply(
            &p,
            &lc,
            &StateWriteLock::new(),
            &stored,
            vec![hop_changed],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("apply succeeds")
        .committed
        .state;

        // The core keeps dialing `running`: the saved switch stays the user's.
        assert_eq!(
            *lc.calls.lock().unwrap(),
            ["reconciled:SubscriptionApply:manual"]
        );
        assert_eq!(next.active_id.as_deref(), Some("manual"));
        let manual = next
            .profiles
            .iter()
            .find(|x| x.meta().id == "manual")
            .unwrap();
        assert_eq!(manual.meta().via.as_deref(), Some("hop"));
    }

    #[tokio::test]
    async fn a_refresh_of_the_running_profiles_hop_restarts_that_profile() {
        let (p, _d) = TestPlatform::new();
        // The core dials `exit-a`, whose chain goes through the sub's hop; the saved
        // selection names another profile the refresh changes too.
        let mut hop = sample_vless();
        hop.meta_mut().id = "hop".into();
        hop.meta_mut().remarks = "Hop".into();
        hop.meta_mut().sub_id = Some("s1".into());
        hop.meta_mut().group_id = BASE_GROUP_ID.into();

        let mut exit = crate::testutil::vless_at(8443);
        exit.meta_mut().id = "exit-a".into();
        exit.meta_mut().remarks = "Exit A".into();
        exit.meta_mut().via = Some("hop".into());

        let mut saved = crate::testutil::vless_at(9443);
        saved.meta_mut().id = "saved".into();
        saved.meta_mut().remarks = "Saved".into();
        saved.meta_mut().via = Some("hop".into());

        let mut state = default_app_state();
        let stored = sub("s1", "u");
        state.subscriptions = vec![stored.clone()];
        state.profiles = vec![hop, exit, saved];
        state.active_id = Some("saved".into());
        seed_app_state(&p, &state).await.unwrap();

        let mut hop_changed = crate::testutil::vless_at(9555);
        hop_changed.meta_mut().id = "hop".into();
        hop_changed.meta_mut().remarks = "Hop".into();
        let lc = RecordingLifecycle::running("exit-a");
        let next = apply(
            &p,
            &lc,
            &StateWriteLock::new(),
            &stored,
            vec![hop_changed],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("apply succeeds")
        .committed
        .state;

        // The restart names the profile the core dials, not the saved one.
        assert_eq!(
            *lc.calls.lock().unwrap(),
            [
                "reconciled:SubscriptionApply:saved",
                "restart:Some(\"exit-a\")"
            ]
        );
        assert_eq!(next.active_id.as_deref(), Some("saved"));
    }

    #[tokio::test]
    async fn a_refresh_without_a_known_running_profile_never_restarts() {
        let (p, _d) = TestPlatform::new();
        // A core this process did not start: it knows neither the profile nor the build
        // it runs, so the refresh saves the state and leaves the tunnel untouched.
        let mut hop = sample_vless();
        hop.meta_mut().id = "hop".into();
        hop.meta_mut().remarks = "Hop".into();
        hop.meta_mut().sub_id = Some("s1".into());
        hop.meta_mut().group_id = BASE_GROUP_ID.into();

        let mut state = default_app_state();
        let stored = sub("s1", "u");
        state.subscriptions = vec![stored.clone()];
        state.profiles = vec![hop];
        state.active_id = Some("hop".into());
        seed_app_state(&p, &state).await.unwrap();

        let mut hop_changed = crate::testutil::vless_at(9555);
        hop_changed.meta_mut().id = "hop-next".into();
        hop_changed.meta_mut().remarks = "Hop".into();
        let lc = RecordingLifecycle::new();
        apply(
            &p,
            &lc,
            &StateWriteLock::new(),
            &stored,
            vec![hop_changed],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("apply succeeds");

        assert_eq!(
            *lc.calls.lock().unwrap(),
            ["reconciled:SubscriptionApply:hop-next"]
        );
    }

    #[tokio::test]
    async fn a_refresh_restarts_the_replacement_of_the_running_profile() {
        let (p, _d) = TestPlatform::new();
        // The core dials `old`, a profile of the subscription; the saved selection is
        // another profile. The refresh re-creates `old` as `fresh`.
        let mut old = sample_vless();
        old.meta_mut().id = "old".into();
        old.meta_mut().sub_id = Some("s1".into());
        old.meta_mut().group_id = BASE_GROUP_ID.into();

        let mut selected = crate::testutil::vless_at(8443);
        selected.meta_mut().id = "selected".into();
        selected.meta_mut().remarks = "Selected".into();

        let mut state = default_app_state();
        let stored = sub("s1", "u");
        state.subscriptions = vec![stored.clone()];
        state.profiles = vec![old, selected];
        state.active_id = Some("selected".into());
        seed_app_state(&p, &state).await.unwrap();

        let mut fresh = sample_vless();
        fresh.meta_mut().id = "fresh".into();
        let lc = RecordingLifecycle::running("old");
        let next = apply(
            &p,
            &lc,
            &StateWriteLock::new(),
            &stored,
            vec![fresh],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("apply succeeds")
        .committed
        .state;

        // The running profile's replacement is started, not stopped.
        assert_eq!(
            *lc.calls.lock().unwrap(),
            [
                "reconciled:SubscriptionApply:selected",
                "restart:Some(\"fresh\")"
            ]
        );
        assert_eq!(next.active_id.as_deref(), Some("selected"));
        let ids: Vec<&str> = next.profiles.iter().map(|x| x.meta().id.as_str()).collect();
        assert!(ids.contains(&"fresh"), "{ids:?}");
        assert!(!ids.contains(&"old"), "{ids:?}");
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
        state.active_id = Some("old".into());
        seed_app_state(&p, &state).await.unwrap();

        // Same remarks (so the active selection follows it) but a different
        // endpoint (so the rebuilt config differs → a restart is warranted).
        let mut fresh = crate::testutil::vless_at(8443);
        fresh.meta_mut().id = "fresh".into();
        fresh.meta_mut().remarks = "Home".into();
        let lc = RecordingLifecycle::running("old");
        let next = apply(
            &p,
            &lc,
            &StateWriteLock::new(),
            &state.subscriptions[0],
            vec![fresh],
            None,
            true,
        )
        .await
        .unwrap()
        .expect("apply returns the new state")
        .committed
        .state;
        assert_eq!(next.subscriptions[0].count, 1);

        let after = read_app_state_or_skip(&p).await.unwrap();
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
        state.active_id = Some("old".into());
        seed_app_state(&p, &state).await.unwrap();

        // The same server under a new id: no restart, but the service must hear
        // that the running core is now the profile with the new id.
        let mut fresh = old;
        fresh.meta_mut().id = "fresh".into();
        let lc = lifecycle();
        apply(
            &p,
            &lc,
            &StateWriteLock::new(),
            &state.subscriptions[0],
            vec![fresh],
            None,
            true,
        )
        .await
        .unwrap()
        .expect("apply returns the new state");
        assert_eq!(
            *lc.calls.lock().unwrap(),
            ["reconciled:SubscriptionApply:fresh"]
        );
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
        seed_app_state(&p, &state).await.unwrap();
        let dir = p.paths().data_dir.clone();
        let stale = dir.join("test-last-realping-old.log");
        std::fs::write(&stale, "boom").unwrap();

        let mut fresh = crate::testutil::vless_at(8443);
        fresh.meta_mut().id = "fresh".into();
        let lc = RecordingLifecycle::new();
        apply(
            &p,
            &lc,
            &StateWriteLock::new(),
            &state.subscriptions[0],
            vec![fresh],
            None,
            true,
        )
        .await
        .unwrap()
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
        seed_app_state(&p, &state).await.unwrap();

        let mut fresh = old;
        fresh.meta_mut().id = "fresh".into();
        let lc = RecordingLifecycle::new();
        apply(
            &p,
            &lc,
            &StateWriteLock::new(),
            &state.subscriptions[0],
            vec![fresh],
            None,
            true,
        )
        .await
        .unwrap()
        .expect("apply returns the new state");

        let after = read_app_state_or_skip(&p).await.unwrap();
        assert_eq!(after.routes[1].profiles, ["fresh"]);
    }

    #[tokio::test]
    async fn update_subscription_unknown_id_errors() {
        let (p, _d) = TestPlatform::new();
        seed_app_state(&p, &default_app_state()).await.unwrap();
        let lc = RecordingLifecycle::new();
        let serialize = Mutex::new(());
        let err = update_subscription(&p, &lc, &serialize, &StateWriteLock::new(), &jar(), "nope")
            .await
            .unwrap_err();
        assert!(err.message.contains("subscription not found"));
    }

    #[tokio::test]
    async fn update_subscription_surfaces_corrupt_state() {
        let (p, _d) = TestPlatform::new();
        crate::fs::write_text(&p, &p.paths().app_state, "{ not valid json")
            .await
            .unwrap();
        let lc = RecordingLifecycle::new();
        let serialize = Mutex::new(());
        let err = update_subscription(&p, &lc, &serialize, &StateWriteLock::new(), &jar(), "s1")
            .await
            .unwrap_err();
        assert!(err.message.contains("not valid JSON"), "{err}");
        assert!(!err.message.contains("no app state"), "{err}");
    }

    #[tokio::test]
    async fn update_subscription_fetch_failure_records_error_in_state() {
        let (p, _d) = TestPlatform::new();
        let mut state = default_app_state();
        // Port 1 refuses instantly → fetch fails → error recorded, state returned.
        state.subscriptions = vec![sub("s1", "http://127.0.0.1:1/")];
        seed_app_state(&p, &state).await.unwrap();
        let lc = RecordingLifecycle::new();
        let serialize = Mutex::new(());
        let returned =
            update_subscription(&p, &lc, &serialize, &StateWriteLock::new(), &jar(), "s1")
                .await
                .unwrap()
                .state();
        assert!(returned.subscriptions[0].last_error.is_some());
        assert_eq!(
            *lc.calls.lock().unwrap(),
            ["reconciled:SubscriptionError:-"]
        );
    }

    #[tokio::test]
    async fn update_subscription_empty_url_is_soft_error() {
        let (p, _d) = TestPlatform::new();
        let mut state = default_app_state();
        state.subscriptions = vec![sub("s1", "   ")];
        seed_app_state(&p, &state).await.unwrap();
        let lc = RecordingLifecycle::new();
        let serialize = Mutex::new(());
        let returned =
            update_subscription(&p, &lc, &serialize, &StateWriteLock::new(), &jar(), "s1")
                .await
                .unwrap()
                .state();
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
        RecordingLifecycle::new()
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
        let mut state = read_app_state_or_skip(&p).await.unwrap();
        // The test server's certificate is self-signed.
        state.subscriptions[0].allow_insecure = true;
        seed_app_state(&p, &state).await.unwrap();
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
        let mut state = read_app_state_or_skip(&p).await.unwrap();
        state.subscriptions[0].client = kasumi_core::request_identity::RequestClient::Incy;
        seed_app_state(&p, &state).await.unwrap();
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
        let mut state = read_app_state_or_skip(&p).await.unwrap();
        state.subscriptions[0].user_agent = "v2rayNG/1.10.16".into();
        state.subscriptions[0].request.send_hwid = Some(false);
        seed_app_state(&p, &state).await.unwrap();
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
            seed_app_state(&p, &state).await.unwrap();
            let cookies = jar();
            for id in ["s1", "s2"] {
                update_subscription(
                    &p,
                    &lifecycle(),
                    &Mutex::new(()),
                    &StateWriteLock::new(),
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
        seed_app_state(&p, &state).await.unwrap();
        let cookies = jar();
        for _ in 0..2 {
            update_subscription(
                &p,
                &lifecycle(),
                &Mutex::new(()),
                &StateWriteLock::new(),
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
        seed_app_state(p, &state).await.unwrap();
    }

    async fn update(p: &TestPlatform) -> AppState {
        update_subscription(
            p,
            &lifecycle(),
            &Mutex::new(()),
            &StateWriteLock::new(),
            &jar(),
            "s1",
        )
        .await
        .unwrap()
        .state()
    }

    async fn assert_kept(p: &TestPlatform, error: &str) {
        let after = read_app_state_or_skip(p).await.unwrap();
        let ids: Vec<&str> = after
            .profiles
            .iter()
            .map(|x| x.meta().id.as_str())
            .collect();
        assert_eq!(ids, ["old"]);
        let last_error = after.subscriptions[0].last_error.as_deref().unwrap_or("");
        assert!(last_error.contains(error), "{last_error}");
        assert!(sub_meta::read_all(p).await.unwrap().is_empty());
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
        let stored = sub_meta::read_all(&p).await.unwrap().remove("s1").unwrap();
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
        let stored = sub_meta::read_all(&p).await.unwrap().remove("s1").unwrap();
        assert_eq!(stored.source_url, url);
        assert_eq!(stored.meta.profile_title(), Some("FromFragment"));
    }

    async fn stored_announce(p: &TestPlatform) -> Option<String> {
        let stored = sub_meta::read_all(p).await.unwrap().remove("s1").unwrap();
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
        let mut state = read_app_state_or_skip(&p).await.unwrap();
        state.subscriptions[0].last_updated.clear(); // due again
        seed_app_state(&p, &state).await.unwrap();
        tick(
            &p,
            &lifecycle(),
            &Mutex::new(()),
            &StateWriteLock::new(),
            &jar(),
            &mut HashMap::new(),
            &|_| {},
        )
        .await;
        let after = read_app_state_or_skip(&p).await.unwrap();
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
        sub_meta::seed_entry(&p, "gone", Some(StoredSubMeta::default()), &["gone"])
            .await
            .unwrap();
        update(&p).await;
        let all = sub_meta::read_all(&p).await.unwrap();
        assert_eq!(all.keys().collect::<Vec<_>>(), ["s1"]);
    }

    async fn sub_after(p: &TestPlatform) -> Subscription {
        read_app_state_or_skip(p)
            .await
            .unwrap()
            .subscriptions
            .remove(0)
    }

    #[tokio::test]
    async fn live_fixture_fills_provider_info() {
        let (p, _d) = TestPlatform::new();
        let (base, _) = serve(vec![crate::testutil::fixture_response("01-happ-full")]).await;
        let mut state = default_app_state();
        let mut s = sub("s1", &format!("{base}/s"));
        s.auto_update = false;
        state.subscriptions = vec![s];
        seed_app_state(&p, &state).await.unwrap();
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
            seed_app_state(&p, &state).await.unwrap();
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
        seed_app_state(&p, &state).await.unwrap();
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
        seed_app_state(&p, &state).await.unwrap();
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
        seed_app_state(&p, &state).await.unwrap();
        let mut state = update(&p).await;
        let running = state.profiles[0].meta().id.clone();
        state.active_id = Some(running.clone());
        seed_app_state(&p, &state).await.unwrap();

        // The core dials the first fetched profile, as a started service would.
        let lc = RecordingLifecycle::running(&running);
        update_subscription(
            &p,
            &lc,
            &Mutex::new(()),
            &StateWriteLock::new(),
            &jar(),
            "s1",
        )
        .await
        .unwrap();
        let mut calls = lc.calls.lock().unwrap().clone();
        calls.retain(|c| !c.starts_with("reconciled"));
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
        let mut state = read_app_state_or_skip(&p).await.unwrap();
        state.subscriptions[0].fallback_url = Some(format!("{fb}/backup"));
        seed_app_state(&p, &state).await.unwrap();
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
        let mut state = read_app_state_or_skip(&p).await.unwrap();
        state.subscriptions[0].fallback_url = Some(format!("{fb}/backup"));
        seed_app_state(&p, &state).await.unwrap();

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
        seed_app_state(&p, &state).await.unwrap();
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
        let mut state = read_app_state_or_skip(&p).await.unwrap();
        state.routes.push(kasumi_core::route::Route {
            id: "sub-route-s1".into(),
            name: "Provider".into(),
            source_sub_id: Some("s1".into()),
            ..kasumi_core::route::default_route()
        });
        seed_app_state(&p, &state).await.unwrap();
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

        let mut state = read_app_state_or_skip(&p).await.unwrap();
        let digest = s.pending_changes[0].digest.clone();
        kasumi_core::sub_changes::resolve_changes(&mut state, "s1", &[digest], true, None, "t");
        seed_app_state(&p, &state).await.unwrap();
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
        state.active_id = Some(picked);
        seed_app_state(&p, &state).await.unwrap();
        let next = update(&p).await;
        let active = next
            .profiles
            .iter()
            .find(|x| Some(&x.meta().id) == next.active_id.as_ref())
            .unwrap();
        assert_eq!(active.meta().remarks, "B1");
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_provider_fails_within_one_fetch_budget() {
        let (p, _d) = TestPlatform::new();
        let (base, requests) = serve(vec![crate::testutil::STALL.to_vec()]).await;
        let (fb, fb_requests) = serve(vec![http_response(200, &[], LINK)]).await;
        with_old_profile(&p, &format!("{base}/s")).await;
        let mut state = read_app_state_or_skip(&p).await.unwrap();
        state.subscriptions[0].request_timeout_secs = Some(50);
        state.subscriptions[0].fallback_url = Some(format!("{fb}/backup"));
        seed_app_state(&p, &state).await.unwrap();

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

        let mut state = read_app_state_or_skip(&p).await.unwrap();
        state.subscriptions[0].allow_provider_configs = true;
        seed_app_state(&p, &state).await.unwrap();

        let meta_entry = StoredSubMeta {
            source_url: url.clone(),
            encrypted: false,
            meta: MetaMap::default(),
            content_disposition: Some("prev.yaml".into()),
        };
        sub_meta::seed_entry(&p, "s1", Some(meta_entry), &["s1"])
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
        let stored_after = sub_meta::read_all(&p).await.unwrap();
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

        let mut state = read_app_state_or_skip(&p).await.unwrap();
        state.subscriptions[0].allow_provider_configs = true;
        seed_app_state(&p, &state).await.unwrap();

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
    async fn apply_restamps_profiles_when_sub_group_changed_mid_fetch() {
        let (p, _d) = TestPlatform::new();
        let mut state = default_app_state();
        state.groups.push(kasumi_core::state::Group {
            id: "g-new".into(),
            name: "New".into(),
            sub_id: Some("s1".into()),
        });
        let mut sub_before = sub("s1", "u");
        sub_before.group_id = Some("g-main".into());
        let mut sub_after = sub_before.clone();
        sub_after.group_id = Some("g-new".into());
        state.subscriptions = vec![sub_after.clone()];
        seed_app_state(&p, &state).await.unwrap();

        let mut first = sample_vless();
        first.meta_mut().id = "first".into();
        first.meta_mut().remarks = "First".into();
        let mapped_first =
            map_fetched_subscription_profiles(&[first], &sub_before, &profile_filter_regex(""));
        assert_eq!(mapped_first[0].meta().group_id, "g-main");

        let lc = RecordingLifecycle::new();
        let after_first = apply(
            &p,
            &lc,
            &StateWriteLock::new(),
            &sub_before,
            mapped_first,
            None,
            false,
        )
        .await
        .unwrap()
        .expect("first apply succeeds")
        .committed
        .state;
        assert_eq!(after_first.profiles.len(), 1);
        assert_eq!(after_first.profiles[0].meta().group_id, "g-new");
        assert_eq!(after_first.profiles[0].meta().sub_id.as_deref(), Some("s1"));

        let mut second = crate::testutil::vless_at(8443);
        second.meta_mut().id = "second".into();
        second.meta_mut().remarks = "Second".into();
        let mapped_second =
            map_fetched_subscription_profiles(&[second], &sub_after, &profile_filter_regex(""));
        let after_second = apply(
            &p,
            &lc,
            &StateWriteLock::new(),
            &sub_after,
            mapped_second,
            None,
            false,
        )
        .await
        .unwrap()
        .expect("second apply succeeds")
        .committed
        .state;
        assert_eq!(after_second.profiles.len(), 1);
        assert_eq!(after_second.profiles[0].meta().remarks, "Second");
        assert_eq!(after_second.profiles[0].meta().group_id, "g-new");
    }

    #[tokio::test]
    async fn a_mid_fetch_revocation_keeps_provider_configs_out() {
        let (p, _d) = TestPlatform::new();
        let mut state = default_app_state();
        let mut stored = sub("s1", "u");
        stored.allow_provider_configs = false;
        let stored_sub = stored.clone();
        state.subscriptions = vec![stored];
        seed_app_state(&p, &state).await.unwrap();

        let provider: Profile = serde_json::from_value(serde_json::json!({
            "protocol": "custom",
            "meta": { "id": "cfg", "remarks": "Config", "groupId": "g-main", "subId": "s1" },
            "raw": "{}",
            "origin": "provider",
        }))
        .unwrap();
        let mut node = sample_vless();
        node.meta_mut().id = "node".into();
        node.meta_mut().remarks = "Node".into();
        let mapped = map_fetched_subscription_profiles(
            &[provider, node],
            &stored_sub,
            &profile_filter_regex(""),
        );

        let lc = RecordingLifecycle::new();
        let after = apply(
            &p,
            &lc,
            &StateWriteLock::new(),
            &stored_sub,
            mapped,
            None,
            false,
        )
        .await
        .unwrap()
        .expect("apply succeeds")
        .committed
        .state;
        assert_eq!(
            after
                .profiles
                .iter()
                .map(|x| x.meta().id.as_str())
                .collect::<Vec<_>>(),
            ["node"],
            "the revoked provider config never lands"
        );
    }

    #[tokio::test]
    async fn the_pause_seam_waits_for_its_own_subscription() {
        // The seam is global: a test arming it must not race another one.
        let _seam = APPLY_PAUSE_TESTS.lock().await;
        let (p, _d) = TestPlatform::new();
        // An id no other test ever applies, so a parallel apply cannot consume it.
        let armed_id = "pause-seam-sub";
        let mut state = default_app_state();
        state.subscriptions = vec![sub("s1", "u"), sub(armed_id, "u")];
        seed_app_state(&p, &state).await.unwrap();

        let (reached, reached_rx) = tokio::sync::oneshot::channel();
        let (release, release_rx) = tokio::sync::oneshot::channel();
        *APPLY_PAUSE.lock().unwrap() = Some(ApplyPause {
            sub_id: armed_id.into(),
            reached,
            release: release_rx,
        });

        let lc = || RecordingLifecycle::new();
        // Another subscription's apply leaves the seam armed for `armed_id`.
        let mut node = sample_vless();
        node.meta_mut().id = "node-1".into();
        let other = sub("s1", "u");
        let mapped = map_fetched_subscription_profiles(&[node], &other, &profile_filter_regex(""));
        assert!(
            apply(
                &p,
                &lc(),
                &StateWriteLock::new(),
                &other,
                mapped,
                None,
                false,
            )
            .await
            .unwrap()
            .is_some()
        );
        assert!(
            APPLY_PAUSE.lock().unwrap().is_some(),
            "the seam stays armed"
        );

        // The armed subscription does pause, and only its release lets it through.
        let armed = sub(armed_id, "u");
        let mut node2 = sample_vless();
        node2.meta_mut().id = "node-2".into();
        let mapped2 =
            map_fetched_subscription_profiles(&[node2], &armed, &profile_filter_regex(""));
        let applying = async {
            let lc = lc();
            apply(
                &p,
                &lc,
                &StateWriteLock::new(),
                &armed,
                mapped2,
                None,
                false,
            )
            .await
        };
        let releasing = async {
            tokio::time::timeout(std::time::Duration::from_secs(5), reached_rx)
                .await
                .expect("the armed apply reaches the seam")
                .unwrap();
            drop(release);
        };
        let (applied, ()) = tokio::join!(applying, releasing);
        assert!(applied.unwrap().is_some());
    }

    /// Commit a disjoint edit from a sibling platform — its own in-process
    /// lock, so only the file lock and the revision check serialize it with
    /// the writer under test, as another process would.
    async fn sibling_edit(platform: &TestPlatform) {
        let sibling = platform.sibling();
        let lock = StateWriteLock::new();
        let write = lock.lock().await;
        let snapshot = crate::state::try_read_state_snapshot(&sibling)
            .await
            .unwrap()
            .unwrap();
        let mut edited = snapshot.state.clone();
        edited.settings.app_log_level = Some(kasumi_core::state::LogLevel::Debug);
        crate::state::StateStore::commit_if_revision(&sibling, &edited, &write, snapshot.revision)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn apply_rederives_onto_a_newer_generation_without_losing_it() {
        let _seam = APPLY_PAUSE_TESTS.lock().await;
        let (p, _d) = TestPlatform::new();
        let p = std::sync::Arc::new(p);
        // A subscription id no other test applies: the pause seam is global
        // and keyed by id, so a shared id would let a stranger consume it.
        let stored = sub("pause-apply-sub", "u");
        let mut state = default_app_state();
        state.subscriptions = vec![stored.clone()];
        seed_app_state(&*p, &state).await.unwrap();

        let (reached, reached_rx) = tokio::sync::oneshot::channel();
        let (release, release_rx) = tokio::sync::oneshot::channel();
        *APPLY_PAUSE.lock().unwrap() = Some(ApplyPause {
            sub_id: "pause-apply-sub".into(),
            reached,
            release: release_rx,
        });

        let mut node = sample_vless();
        node.meta_mut().id = "node-1".into();
        let mapped = map_fetched_subscription_profiles(&[node], &stored, &profile_filter_regex(""));
        let applying = {
            let p = p.clone();
            let stored = stored.clone();
            tokio::spawn(async move {
                let lc = RecordingLifecycle::new();
                apply(
                    &*p,
                    &lc,
                    &StateWriteLock::new(),
                    &stored,
                    mapped,
                    None,
                    false,
                )
                .await
            })
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), reached_rx)
            .await
            .expect("apply reaches the seam")
            .unwrap();

        // Another process commits a disjoint edit while apply is paused
        // between its read and its write: apply must re-derive onto the newer
        // generation (without fetching again), not overwrite it.
        sibling_edit(&p).await;
        drop(release);

        let applied = applying
            .await
            .unwrap()
            .unwrap()
            .expect("apply succeeds")
            .committed
            .state;
        assert_eq!(
            applied.settings.app_log_level,
            Some(kasumi_core::state::LogLevel::Debug),
            "the concurrent edit survives the apply"
        );
        assert!(
            applied.profiles.iter().any(|pr| pr.meta().id == "node-1"),
            "the fetched profiles still land"
        );
        let stored_after = read_app_state_or_skip(&*p).await.unwrap();
        assert_eq!(
            stored_after.settings.app_log_level,
            Some(kasumi_core::state::LogLevel::Debug)
        );
        assert!(
            stored_after
                .profiles
                .iter()
                .any(|pr| pr.meta().id == "node-1"),
            "the fetched profiles were committed to disk, not only returned"
        );
    }

    /// Commit a changed subscription source from a sibling platform while an
    /// apply is paused between its read and its write.
    async fn sibling_source_edit(platform: &TestPlatform) {
        let sibling = platform.sibling();
        let lock = StateWriteLock::new();
        let write = lock.lock().await;
        let snapshot = crate::state::try_read_state_snapshot(&sibling)
            .await
            .unwrap()
            .unwrap();
        let mut edited = snapshot.state.clone();
        edited.subscriptions[0].url = "other-url".into();
        crate::state::StateStore::commit_if_revision(&sibling, &edited, &write, snapshot.revision)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn apply_refuses_a_batch_fetched_from_a_superseded_source() {
        let _seam = APPLY_PAUSE_TESTS.lock().await;
        let (p, _d) = TestPlatform::new();
        let p = std::sync::Arc::new(p);
        let stored = sub("pause-apply-source-sub", "u");
        let mut state = default_app_state();
        state.subscriptions = vec![stored.clone()];
        seed_app_state(&*p, &state).await.unwrap();

        let (reached, reached_rx) = tokio::sync::oneshot::channel();
        let (release, release_rx) = tokio::sync::oneshot::channel();
        *APPLY_PAUSE.lock().unwrap() = Some(ApplyPause {
            sub_id: "pause-apply-source-sub".into(),
            reached,
            release: release_rx,
        });

        let mut node = sample_vless();
        node.meta_mut().id = "node-1".into();
        let mapped = map_fetched_subscription_profiles(&[node], &stored, &profile_filter_regex(""));
        let applying = {
            let p = p.clone();
            let stored = stored.clone();
            tokio::spawn(async move {
                let lc = RecordingLifecycle::new();
                apply(
                    &*p,
                    &lc,
                    &StateWriteLock::new(),
                    &stored,
                    mapped,
                    None,
                    false,
                )
                .await
            })
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), reached_rx)
            .await
            .expect("apply reaches the seam")
            .unwrap();

        // Another process repoints the subscription while apply is paused: the
        // fetched batch belongs to the old source and must not land on the new one.
        sibling_source_edit(&p).await;
        drop(release);

        let err = applying.await.unwrap().unwrap_err();
        assert_eq!(err.code, CommandErrorCode::Superseded, "{err}");
        assert!(
            err.message.contains("changed while it was being updated"),
            "{err}"
        );
        let stored_after = read_app_state_or_skip(&*p).await.unwrap();
        assert_eq!(stored_after.subscriptions[0].url, "other-url");
        assert!(
            stored_after.profiles.is_empty(),
            "the superseded batch must not be committed"
        );
    }

    #[tokio::test]
    async fn record_error_reapplies_onto_a_newer_generation() {
        let _seam = APPLY_PAUSE_TESTS.lock().await;
        let (p, _d) = TestPlatform::new();
        let p = std::sync::Arc::new(p);
        let mut state = default_app_state();
        state.subscriptions = vec![sub("pause-record-sub", "u")];
        seed_app_state(&*p, &state).await.unwrap();

        let (reached, reached_rx) = tokio::sync::oneshot::channel();
        let (release, release_rx) = tokio::sync::oneshot::channel();
        *APPLY_PAUSE.lock().unwrap() = Some(ApplyPause {
            sub_id: "pause-record-sub".into(),
            reached,
            release: release_rx,
        });

        let recording = {
            let p = p.clone();
            let lc = Arc::new(RecordingLifecycle::new());
            tokio::spawn(async move {
                record_error(
                    &*p,
                    &*lc,
                    &StateWriteLock::new(),
                    "pause-record-sub",
                    &FetchSource {
                        url: "u",
                        fallback_url: None,
                        rejected_filter: None,
                        identity: EffectiveIdentity::from_input(&IdentityInput::default()),
                    },
                    &SubFetchError::plain("boom"),
                )
                .await
            })
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), reached_rx)
            .await
            .expect("record_error reaches the seam")
            .unwrap();

        sibling_edit(&p).await;
        drop(release);

        let recorded = recording
            .await
            .unwrap()
            .unwrap()
            .expect("record succeeds")
            .state;
        assert_eq!(
            recorded.settings.app_log_level,
            Some(kasumi_core::state::LogLevel::Debug),
            "the concurrent edit survives the error recording"
        );
        let sub = recorded
            .subscriptions
            .iter()
            .find(|s| s.id == "pause-record-sub")
            .expect("subscription still stored");
        assert_eq!(sub.last_error.as_deref(), Some("boom"));
        let stored_after = read_app_state_or_skip(&*p).await.unwrap();
        assert_eq!(
            stored_after.settings.app_log_level,
            Some(kasumi_core::state::LogLevel::Debug)
        );
        let stored_sub = stored_after
            .subscriptions
            .iter()
            .find(|s| s.id == "pause-record-sub")
            .expect("subscription still stored on disk");
        assert_eq!(
            stored_sub.last_error.as_deref(),
            Some("boom"),
            "the recorded error was committed to disk, not only returned"
        );
    }

    #[test]
    fn effective_identity_masks_defaults_the_subscription_overrides() {
        let mut stored = sub("s1", "u");
        stored.user_agent = "mine".into();
        let mut defaults = RequestIdentityDefaults {
            user_agent: "agent-a".into(),
            ..Default::default()
        };
        let before =
            EffectiveIdentity::from_input(&IdentityInput::stored(&defaults, Some(&stored)));
        // The subscription's own User-Agent masks the Settings one: changing
        // the default cannot supersede its fetch.
        defaults.user_agent = "agent-b".into();
        let after = EffectiveIdentity::from_input(&IdentityInput::stored(&defaults, Some(&stored)));
        assert_eq!(before, after);

        // Without the override the same Settings change is effective.
        stored.user_agent.clear();
        let before =
            EffectiveIdentity::from_input(&IdentityInput::stored(&defaults, Some(&stored)));
        defaults.user_agent = "agent-a".into();
        let after = EffectiveIdentity::from_input(&IdentityInput::stored(&defaults, Some(&stored)));
        assert_ne!(before, after);

        // A per-subscription device override masks the Settings device field
        // the same way, while an inherited field still tracks the default.
        stored.request.device_model = Some("Pixel".into());
        defaults.device_model = Some("Galaxy".into());
        let before =
            EffectiveIdentity::from_input(&IdentityInput::stored(&defaults, Some(&stored)));
        defaults.device_model = Some("Other".into());
        let after = EffectiveIdentity::from_input(&IdentityInput::stored(&defaults, Some(&stored)));
        assert_eq!(before, after);
        assert_eq!(before.device_model.as_deref(), Some("Pixel"));
    }

    #[tokio::test]
    async fn record_error_refuses_an_error_from_superseded_request_settings() {
        let _seam = APPLY_PAUSE_TESTS.lock().await;
        let (p, _d) = TestPlatform::new();
        let p = std::sync::Arc::new(p);
        let mut state = default_app_state();
        state.subscriptions = vec![sub("pause-record-identity-sub", "u")];
        seed_app_state(&*p, &state).await.unwrap();

        let (reached, reached_rx) = tokio::sync::oneshot::channel();
        let (release, release_rx) = tokio::sync::oneshot::channel();
        *APPLY_PAUSE.lock().unwrap() = Some(ApplyPause {
            sub_id: "pause-record-identity-sub".into(),
            reached,
            release: release_rx,
        });

        let stored = state.subscriptions[0].clone();
        let defaults = state.settings.request_identity.clone();
        let recording = {
            let p = p.clone();
            let lc = Arc::new(RecordingLifecycle::new());
            tokio::spawn(async move {
                record_error(
                    &*p,
                    &*lc,
                    &StateWriteLock::new(),
                    "pause-record-identity-sub",
                    &FetchSource {
                        url: "u",
                        fallback_url: None,
                        rejected_filter: None,
                        identity: EffectiveIdentity::from_input(&IdentityInput::stored(
                            &defaults,
                            Some(&stored),
                        )),
                    },
                    &SubFetchError::plain("boom"),
                )
                .await
            })
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), reached_rx)
            .await
            .expect("record_error reaches the seam")
            .unwrap();

        // Another process changes the request settings the failed fetch used
        // while recording is paused: the error belongs to the old settings.
        {
            let sibling = p.sibling();
            let lock = StateWriteLock::new();
            let write = lock.lock().await;
            let snapshot = crate::state::try_read_state_snapshot(&sibling)
                .await
                .unwrap()
                .unwrap();
            let mut edited = snapshot.state.clone();
            edited.settings.request_identity.user_agent = "other-agent".into();
            crate::state::StateStore::commit_if_revision(
                &sibling,
                &edited,
                &write,
                snapshot.revision,
            )
            .await
            .unwrap();
        }
        drop(release);

        let err = recording.await.unwrap().unwrap_err();
        assert_eq!(err.code, CommandErrorCode::Superseded, "{err}");
        let stored_after = read_app_state_or_skip(&*p).await.unwrap();
        let stored_sub = stored_after
            .subscriptions
            .iter()
            .find(|s| s.id == "pause-record-identity-sub")
            .expect("subscription still stored on disk");
        assert_eq!(
            stored_sub.last_error, None,
            "the superseded error must not be recorded"
        );
    }

    #[tokio::test]
    async fn dedup_on_update_repoints_a_chain_onto_the_surviving_hop() {
        let (p, _d) = TestPlatform::new();
        let mut state = default_app_state();
        state.settings.dedup_on_update = true;
        let stored = sub("s1", "u");
        state.subscriptions = vec![stored.clone()];

        // The two copies differ in remarks only: no identity or name heuristic could
        // pair them up, so the chain must follow the dedup's own map.
        let hop = |id: &str, remarks: &str, sub_id: Option<&str>| {
            let mut p = kasumi_core::share::parse_share_link(
                &format!("trojan://pw@hop.example:443#{remarks}"),
                None,
            )
            .unwrap();
            p.meta_mut().id = id.into();
            p.meta_mut().sub_id = sub_id.map(str::to_owned);
            p
        };
        let mut chained =
            kasumi_core::share::parse_share_link("vless://u@exit.example:443?type=tcp#Exit", None)
                .unwrap();
        chained.meta_mut().id = "chained".into();
        chained.meta_mut().via = Some("sub-hop".into());
        state.profiles = vec![
            hop("manual-hop", "B manual", None),
            hop("sub-hop", "A sub", Some("s1")),
            chained,
        ];
        seed_app_state(&p, &state).await.unwrap();

        // The fetch re-creates the hop under a new id; dedup keeps the manual copy.
        let fresh = kasumi_core::share::parse_share_link("trojan://pw@hop.example:443#A sub", None)
            .unwrap();
        let mapped =
            map_fetched_subscription_profiles(&[fresh], &stored, &profile_filter_regex(""));
        let lc = RecordingLifecycle::new();
        let after = apply(
            &p,
            &lc,
            &StateWriteLock::new(),
            &stored,
            mapped,
            None,
            false,
        )
        .await
        .unwrap()
        .expect("apply succeeds")
        .committed
        .state;
        let chained = after
            .profiles
            .iter()
            .find(|x| x.meta().id == "chained")
            .unwrap();
        assert_eq!(chained.meta().via.as_deref(), Some("manual-hop"));
    }

    #[tokio::test]
    async fn backend_apply_matches_wasm_shell_for_the_same_profiles() {
        let (p, _d) = TestPlatform::new();
        let mut state = default_app_state();
        state.settings.dedup_on_update = true;
        let mut stored = sub("s1", "u");
        stored.group_id = None;
        state.subscriptions = vec![stored.clone()];
        state.groups.push(kasumi_core::state::Group {
            id: "g2".into(),
            name: "Two".into(),
            sub_id: None,
        });
        let mut other = sample_vless();
        other.meta_mut().id = "other".into();
        other.meta_mut().group_id = "g2".into();
        state.profiles = vec![other];
        seed_app_state(&p, &state).await.unwrap();

        let fresh = sample_vless();
        let mapped = map_fetched_subscription_profiles(
            std::slice::from_ref(&fresh),
            &stored,
            &profile_filter_regex(""),
        );
        let lc = RecordingLifecycle::new();
        let mut backend = apply(
            &p,
            &lc,
            &StateWriteLock::new(),
            &stored,
            mapped,
            None,
            false,
        )
        .await
        .unwrap()
        .expect("apply succeeds")
        .committed
        .state;

        let wasm = kasumi_wasm::dispatch_json_str(
            &serde_json::json!({
                "op": "applySubscriptionProfiles",
                "state": state,
                "subId": "s1",
                "freshRaw": [fresh],
                "fetchedAt": "2026-06-14T00:00:00Z"
            })
            .to_string(),
        );
        let wasm: serde_json::Value = serde_json::from_str(&wasm).unwrap();
        assert_eq!(wasm["ok"], true);
        let wasm: AppState = serde_json::from_value(wasm["value"].clone()).unwrap();

        // The shells have different clocks; the pure pipeline is otherwise the
        // same state transition for identical input.
        backend
            .subscriptions
            .iter_mut()
            .find(|s| s.id == "s1")
            .unwrap()
            .last_updated = wasm
            .subscriptions
            .iter()
            .find(|s| s.id == "s1")
            .unwrap()
            .last_updated
            .clone();
        assert_eq!(backend, wasm);
    }

    #[tokio::test]
    async fn fetch_and_map_counts_unavailable_before_profile_filter() {
        let (p, _d) = TestPlatform::new();
        p.set_unavailable(&[kasumi_core::profile::Protocol::Naive]);
        let mut stored = sub("s1", "http://127.0.0.1:9/");
        stored.filter = "(?i)keep".into();
        // Naive would be filtered out by name, but unavailable counting happens before filter.
        let body = "naive+https://user:pass@n.example:443#Drop\nvless://11111111-1111-1111-1111-111111111111@e.example:443?security=tls&type=tcp#Keep\n";
        let (base, _requests) = serve(vec![http_response(200, &[], body.as_bytes())]).await;
        stored.url = base;
        let cookies = jar();
        let filter = compile_subscription_filter(&stored.filter).unwrap();
        let fetched = fetch_and_map(
            &p,
            &RequestIdentityDefaults::default(),
            &cookies,
            &stored,
            &filter,
            MergeMode::Full,
        )
        .await
        .unwrap_or_else(|e| panic!("{}", e.message));
        assert_eq!(fetched.mapped.len(), 1);
        assert_eq!(fetched.mapped[0].meta().remarks, "Keep");
        assert!(
            fetched
                .outcome
                .warnings
                .contains(&SubWarning::UnavailableProtocols { count: 1 })
        );
    }

    #[tokio::test]
    async fn fetch_and_apply_imports_provider_groups_in_one_commit() {
        let (p, _d) = TestPlatform::new();
        let body = serde_json::json!({ "outbounds": [
            { "type": "selector", "tag": "Proxy", "outbounds": ["A", "B"], "default": "B" },
            { "type": "urltest", "tag": "Auto", "outbounds": ["A"],
              "url": "https://probe.example/check", "interval": "30s" },
            { "type": "vless", "tag": "A", "server": "a.example", "server_port": 443,
              "uuid": "11111111-1111-1111-1111-111111111111" },
            { "type": "trojan", "tag": "B", "server": "b.example", "server_port": 443,
              "password": "pw" },
        ]})
        .to_string();
        let (base, _requests) = serve(vec![http_response(200, &[], body.as_bytes())]).await;
        let stored = sub("s1", &base);
        let mut state = default_app_state();
        state.subscriptions = vec![stored.clone()];
        seed_app_state(&p, &state).await.unwrap();

        let cookies = jar();
        let filter = compile_subscription_filter(&stored.filter).unwrap();
        let fetched = fetch_and_map(
            &p,
            &RequestIdentityDefaults::default(),
            &cookies,
            &stored,
            &filter,
            MergeMode::Full,
        )
        .await
        .unwrap_or_else(|e| panic!("{}", e.message));
        assert_eq!(fetched.outcome.provider_groups.len(), 2);
        assert_eq!(fetched.mapped.len(), 2);

        let lc = RecordingLifecycle::new();
        let committed = apply(
            &p,
            &lc,
            &StateWriteLock::new(),
            &stored,
            fetched.mapped,
            Some(fetched.outcome),
            false,
        )
        .await
        .unwrap()
        .expect("apply succeeds")
        .committed;
        // Profiles and provider groups land in the same commit: the
        // committed revision's state is exactly what persisted.
        assert!(committed.revision >= 1);
        let persisted = read_app_state_or_skip(&p).await.unwrap();
        assert_eq!(persisted.profiles.len(), 2);
        assert_eq!(persisted.proxy_groups.len(), 2);
        assert!(persisted.proxy_groups.iter().all(|g| {
            matches!(&g.origin, kasumi_core::proxy_group::ProxyGroupOrigin::Subscription { sub_id, .. } if sub_id == "s1")
        }));
        assert_eq!(persisted.profiles.len(), committed.state.profiles.len());
        assert_eq!(
            persisted.proxy_groups.len(),
            committed.state.proxy_groups.len()
        );
    }

    #[tokio::test]
    async fn backend_persists_fresh_parse_and_group_cap_warnings_without_stale_count() {
        use kasumi_core::proxy_group::{
            MAX_PROXY_GROUPS, ProxyGroup, ProxyGroupMembership, ProxyGroupMode, ProxyGroupOrigin,
        };

        let (p, _d) = TestPlatform::new();
        let stored = sub("s1", "u");
        let mut state = default_app_state();
        state.subscriptions = vec![stored.clone()];
        state.subscriptions[0].warnings = vec![SubWarning::SkippedOutbounds { count: 9 }];
        state.proxy_groups = (0..MAX_PROXY_GROUPS)
            .map(|i| ProxyGroup {
                id: format!("pg-{i}"),
                name: format!("Group {i}"),
                engine: kasumi_core::enums::CoreEngine::SingBox,
                origin: ProxyGroupOrigin::User,
                mode: ProxyGroupMode::Manual,
                membership: ProxyGroupMembership::Explicit,
                members: vec![],
                selected_member_key: None,
                probe_url: None,
                probe_interval_secs: None,
            })
            .collect();
        seed_app_state(&p, &state).await.unwrap();

        let next = apply(
            &p,
            &RecordingLifecycle::new(),
            &StateWriteLock::new(),
            &stored,
            map_fetched_subscription_profiles(
                &[sample_vless()],
                &stored,
                &profile_filter_regex(""),
            ),
            Some(outcome(
                vec![SubWarning::SkippedOutbounds { count: 1 }],
                vec![imported_group("Provider")],
            )),
            false,
        )
        .await
        .unwrap()
        .expect("apply succeeds")
        .committed
        .state;

        assert_eq!(
            next.subscriptions[0].warnings,
            vec![SubWarning::SkippedOutbounds { count: 2 }]
        );
    }

    #[tokio::test]
    async fn backend_does_not_count_intentional_provider_group_removal_as_a_cap_warning() {
        use kasumi_core::proxy_group::{
            ProxyGroup, ProxyGroupMembership, ProxyGroupMode, ProxyGroupOrigin,
        };

        let (p, _d) = TestPlatform::new();
        let stored = sub("s1", "u");
        let mut state = default_app_state();
        state.subscriptions = vec![stored.clone()];
        state.subscriptions[0].warnings = vec![SubWarning::SkippedOutbounds { count: 9 }];
        state.proxy_groups = vec![ProxyGroup {
            id: "provider".into(),
            name: "Provider".into(),
            engine: kasumi_core::enums::CoreEngine::SingBox,
            origin: ProxyGroupOrigin::Subscription {
                sub_id: "s1".into(),
                source_tag: Some("Provider".into()),
            },
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![],
            selected_member_key: None,
            probe_url: None,
            probe_interval_secs: None,
        }];
        seed_app_state(&p, &state).await.unwrap();

        let next = apply(
            &p,
            &RecordingLifecycle::new(),
            &StateWriteLock::new(),
            &stored,
            map_fetched_subscription_profiles(
                &[sample_vless()],
                &stored,
                &profile_filter_regex(""),
            ),
            Some(outcome(vec![], vec![])),
            false,
        )
        .await
        .unwrap()
        .expect("apply succeeds")
        .committed
        .state;

        assert!(next.subscriptions[0].warnings.is_empty());
        assert!(next.proxy_groups.is_empty());
    }

    #[tokio::test]
    async fn failed_fetch_keeps_profiles_and_provider_groups() {
        let (p, _d) = TestPlatform::new();
        // Seed through a successful refresh first: a saved provider group
        // with a selection exists before the bad response arrives.
        let good = serde_json::json!({ "outbounds": [
            { "type": "selector", "tag": "Proxy", "outbounds": ["A", "B"], "default": "B" },
            { "type": "vless", "tag": "A", "server": "a.example", "server_port": 443,
              "uuid": "11111111-1111-1111-1111-111111111111" },
            { "type": "trojan", "tag": "B", "server": "b.example", "server_port": 443,
              "password": "pw" },
        ]})
        .to_string();
        let (good_base, _good_requests) =
            serve(vec![http_response(200, &[], good.as_bytes())]).await;
        let mut state = default_app_state();
        state.subscriptions = vec![sub("s1", &good_base)];
        seed_app_state(&p, &state).await.unwrap();

        let lc = RecordingLifecycle::new();
        let serialize = Mutex::new(());
        update_subscription(&p, &lc, &serialize, &StateWriteLock::new(), &jar(), "s1")
            .await
            .unwrap();
        let seeded = read_app_state_or_skip(&p).await.unwrap();
        assert_eq!(
            seeded.proxy_groups.len(),
            1,
            "provider group saved: {seeded:?}"
        );
        let seeded_profile_ids: Vec<String> = seeded
            .profiles
            .iter()
            .map(|profile| profile.meta().id.clone())
            .collect();
        let seeded_selected = seeded.proxy_groups[0].selected_member_key.clone();
        let seeded_last_updated = seeded.subscriptions[0].last_updated.clone();
        assert!(!seeded_last_updated.is_empty());

        // The same subscription now serves a body with groups but no
        // importable server: the fetch fails, the error is recorded, and
        // nothing else changes. Point the saved subscription at it.
        let bad = serde_json::json!({ "outbounds": [
            { "type": "selector", "tag": "Proxy", "outbounds": ["direct"] },
            { "type": "direct", "tag": "direct" },
        ]})
        .to_string();
        let (bad_base, _bad_requests) = serve(vec![http_response(200, &[], bad.as_bytes())]).await;
        let mut pointed = seeded.clone();
        pointed.subscriptions[0].url = bad_base;
        seed_app_state(&p, &pointed).await.unwrap();

        let returned =
            update_subscription(&p, &lc, &serialize, &StateWriteLock::new(), &jar(), "s1")
                .await
                .unwrap()
                .state();
        assert!(
            returned.subscriptions[0].last_error.is_some(),
            "the fetch failure is recorded against the subscription"
        );
        let persisted = read_app_state_or_skip(&p).await.unwrap();
        assert_eq!(
            persisted
                .profiles
                .iter()
                .map(|profile| profile.meta().id.clone())
                .collect::<Vec<_>>(),
            seeded_profile_ids,
            "profiles unchanged by the failed refresh"
        );
        assert_eq!(persisted.proxy_groups.len(), 1);
        assert_eq!(
            persisted.proxy_groups[0].selected_member_key, seeded_selected,
            "the saved provider group's selection is unchanged"
        );
        assert_eq!(
            persisted.subscriptions[0].last_updated, seeded_last_updated,
            "last_updated is unchanged by the failed refresh"
        );
    }

    #[tokio::test]
    async fn backend_apply_withholds_unavailable_profiles() {
        let (p, _d) = TestPlatform::new();
        p.set_unavailable(&[kasumi_core::profile::Protocol::Naive]);
        let mut state = default_app_state();
        let stored = sub("s1", "u");
        state.subscriptions = vec![stored.clone()];
        seed_app_state(&p, &state).await.unwrap();
        let naive = kasumi_core::share::parse_share_link(
            "naive+https://user:pass@n.example:443#Naive",
            None,
        )
        .unwrap();
        let mapped = map_fetched_subscription_profiles(
            &[naive, sample_vless()],
            &stored,
            &profile_filter_regex(""),
        );

        let lc = RecordingLifecycle::new();
        let next = apply(
            &p,
            &lc,
            &StateWriteLock::new(),
            &stored,
            mapped,
            None,
            false,
        )
        .await
        .unwrap()
        .expect("apply succeeds")
        .committed
        .state;
        assert_eq!(next.profiles.len(), 1);
        assert_eq!(next.profiles[0].meta().remarks, "Home");
    }

    #[tokio::test]
    async fn dedup_on_update_scopes_a_groupless_subscription_to_the_base_group() {
        let (p, _d) = TestPlatform::new();
        let mut state = default_app_state();
        state.settings.dedup_on_update = true;
        state.groups.push(kasumi_core::state::Group {
            id: "g2".into(),
            name: "Two".into(),
            sub_id: None,
        });
        let mut stored = sub("s1", "u");
        stored.group_id = None;
        state.subscriptions = vec![stored.clone()];
        // The user moved a copy of the node out of the subscription's group: the
        // refresh fetches the same endpoint into g-main and dedup must not eat either.
        let mut moved = sample_vless();
        moved.meta_mut().id = "moved".into();
        moved.meta_mut().remarks = "Moved".into();
        moved.meta_mut().sub_id = Some("s1".into());
        moved.meta_mut().group_id = "g2".into();
        state.profiles = vec![moved];
        seed_app_state(&p, &state).await.unwrap();

        let mut fresh = sample_vless();
        fresh.meta_mut().id = "fresh".into();
        fresh.meta_mut().remarks = "Fresh".into();
        let mapped =
            map_fetched_subscription_profiles(&[fresh], &stored, &profile_filter_regex(""));
        let lc = RecordingLifecycle::new();
        let after = apply(
            &p,
            &lc,
            &StateWriteLock::new(),
            &stored,
            mapped,
            None,
            false,
        )
        .await
        .unwrap()
        .expect("apply succeeds")
        .committed
        .state;
        let ids: Vec<&str> = after
            .profiles
            .iter()
            .map(|x| x.meta().id.as_str())
            .collect();
        assert!(ids.contains(&"moved"), "{ids:?}");
        assert!(ids.contains(&"fresh"), "{ids:?}");
    }

    #[tokio::test]
    async fn active_manual_profile_chaining_through_a_sub_hop_restarts_only_on_change() {
        let (p, _d) = TestPlatform::new();
        let mut hop = sample_vless();
        hop.meta_mut().id = "hop-old".into();
        hop.meta_mut().remarks = "Hop".into();
        hop.meta_mut().sub_id = Some("s1".into());
        hop.meta_mut().group_id = BASE_GROUP_ID.into();

        let mut manual = crate::testutil::vless_at(8443);
        manual.meta_mut().id = "manual".into();
        manual.meta_mut().remarks = "Exit".into();
        manual.meta_mut().via = Some("hop-old".into());

        let mut state = default_app_state();
        let stored = sub("s1", "u");
        state.subscriptions = vec![stored.clone()];
        state.profiles = vec![hop.clone(), manual];
        state.active_id = Some("manual".into());
        seed_app_state(&p, &state).await.unwrap();

        // 1. The hop unchanged under the same id: the chain is untouched, no restart.
        let lc0 = RecordingLifecycle::running("manual");
        let next0 = apply(
            &p,
            &lc0,
            &StateWriteLock::new(),
            &stored,
            vec![hop.clone()],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("apply succeeds")
        .committed
        .state;
        let manual0 = next0
            .profiles
            .iter()
            .find(|x| x.meta().id == "manual")
            .unwrap();
        assert_eq!(manual0.meta().via.as_deref(), Some("hop-old"));
        assert_eq!(
            *lc0.calls.lock().unwrap(),
            ["reconciled:SubscriptionApply:manual"]
        );

        // 2. Re-created under a new id: the chain follows it, so the core restarts.
        let mut hop_same = hop.clone();
        hop_same.meta_mut().id = "hop-same".into();
        let lc1 = RecordingLifecycle::running("manual");
        let next1 = apply(
            &p,
            &lc1,
            &StateWriteLock::new(),
            &stored,
            vec![hop_same],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("apply succeeds")
        .committed
        .state;
        let manual1 = next1
            .profiles
            .iter()
            .find(|x| x.meta().id == "manual")
            .unwrap();
        assert_eq!(manual1.meta().via.as_deref(), Some("hop-same"));
        assert_eq!(
            *lc1.calls.lock().unwrap(),
            [
                "reconciled:SubscriptionApply:manual",
                "restart:Some(\"manual\")"
            ]
        );

        // 3. A changed port on the hop: restarts the profile whose chain dials it.
        let mut hop_changed = crate::testutil::vless_at(9443);
        hop_changed.meta_mut().id = "hop-changed".into();
        hop_changed.meta_mut().remarks = "Hop".into();
        let lc2 = RecordingLifecycle::running("manual");
        let next2 = apply(
            &p,
            &lc2,
            &StateWriteLock::new(),
            &stored,
            vec![hop_changed],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("apply succeeds")
        .committed
        .state;
        let manual2 = next2
            .profiles
            .iter()
            .find(|x| x.meta().id == "manual")
            .unwrap();
        assert_eq!(manual2.meta().via.as_deref(), Some("hop-changed"));
        assert_eq!(
            *lc2.calls.lock().unwrap(),
            [
                "reconciled:SubscriptionApply:manual",
                "restart:Some(\"manual\")"
            ]
        );

        // 4. The hop gone: the chain is cleared and the core restarts direct.
        let mut other = crate::testutil::vless_at(9555);
        other.meta_mut().id = "other".into();
        other.meta_mut().remarks = "Other".into();
        let lc3 = RecordingLifecycle::running("manual");
        let next3 = apply(
            &p,
            &lc3,
            &StateWriteLock::new(),
            &stored,
            vec![other],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("apply succeeds")
        .committed
        .state;
        let manual3 = next3
            .profiles
            .iter()
            .find(|x| x.meta().id == "manual")
            .unwrap();
        assert_eq!(manual3.meta().via, None);
        assert_eq!(
            *lc3.calls.lock().unwrap(),
            [
                "reconciled:SubscriptionApply:manual",
                "restart:Some(\"manual\")"
            ]
        );
    }

    #[tokio::test]
    async fn failed_state_write_leaves_state_and_meta_untouched() {
        let (p, _d) = TestPlatform::new();
        let mut old = sample_vless();
        old.meta_mut().id = "old".into();
        old.meta_mut().sub_id = Some("s1".into());
        old.meta_mut().group_id = "g-main".into();

        let mut state = default_app_state();
        let stored = sub("s1", "u");
        state.subscriptions = vec![stored.clone()];
        state.profiles = vec![old.clone()];
        state.active_id = Some("old".into());
        seed_app_state(&p, &state).await.unwrap();

        let mut fresh = crate::testutil::vless_at(8443);
        fresh.meta_mut().id = "fresh".into();
        fresh.meta_mut().remarks = "Fresh".into();

        // ENOSPC staging the single document must surface and persist nothing.
        p.fail_write_on("app-state.json", std::io::ErrorKind::StorageFull);
        let lc = RecordingLifecycle::running("old");
        let err = apply(
            &p,
            &lc,
            &StateWriteLock::new(),
            &stored,
            vec![fresh],
            None,
            true,
        )
        .await
        .unwrap_err();
        assert!(
            !err.message.is_empty(),
            "persist failure must be reported: {err}"
        );

        let after = read_app_state_or_skip(&p).await.unwrap();
        let ids: Vec<&str> = after
            .profiles
            .iter()
            .map(|x| x.meta().id.as_str())
            .collect();
        assert_eq!(ids, ["old"]);
        assert_eq!(after.active_id.as_deref(), Some("old"));

        let meta = crate::sub_meta::read_all(&p).await.unwrap();
        assert!(
            !meta.contains_key("s1"),
            "sub-meta must not be written: {meta:?}"
        );
        assert!(lc.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn update_subscription_surfaces_state_write_failure() {
        let (p, _d) = TestPlatform::new();
        let (base, _requests) = serve(vec![http_response(200, &[], LINK)]).await;
        let mut state = default_app_state();
        state.subscriptions = vec![sub("s1", &base)];
        seed_app_state(&p, &state).await.unwrap();

        p.fail_write_on("app-state.json", std::io::ErrorKind::StorageFull);
        let err = update_subscription(
            &p,
            &lifecycle(),
            &Mutex::new(()),
            &StateWriteLock::new(),
            &jar(),
            "s1",
        )
        .await
        .unwrap_err();
        assert!(
            !err.message.is_empty(),
            "write failure must be surfaced: {err}"
        );

        let after = read_app_state_or_skip(&p).await.unwrap();
        assert!(after.profiles.is_empty());
        assert_eq!(after.subscriptions[0].count, 0);
        assert!(after.subscriptions[0].last_updated.is_empty());

        let meta = crate::sub_meta::read_all(&p).await.unwrap();
        assert!(
            !meta.contains_key("s1"),
            "sub-meta must not be written: {meta:?}"
        );
    }

    /// Seed one subscription with one active profile dialing at `port`, and
    /// return the profile id.
    async fn seed_running_profile(p: &TestPlatform, port: u16) -> String {
        let mut profile = crate::testutil::vless_at(port);
        profile.meta_mut().id = "p1".into();
        profile.meta_mut().sub_id = Some("s1".into());
        let mut state = default_app_state();
        state.subscriptions = vec![sub("s1", "u")];
        state.profiles = vec![profile];
        state.active_id = Some("p1".into());
        seed_app_state(p, &state).await.unwrap();
        "p1".into()
    }

    /// The baseline a core started from `state`'s profile `id` would carry.
    async fn baseline_for(
        p: &TestPlatform,
        state: &AppState,
        id: &str,
    ) -> crate::lifecycle::RunningBaseline {
        let artifact =
            crate::lifecycle::build_judged_artifact(p, state, ActiveTarget::profile(id), 0)
                .await
                .unwrap();
        crate::lifecycle::RunningBaseline {
            config: artifact.config,
            root: ActiveTarget::profile(id),
        }
    }

    /// Seed one subscription whose member profile `m1` dials at `port` and
    /// is the selected member of Manual group `pg1`, also the active target.
    /// Returns the state as read back from disk.
    async fn seed_running_group(p: &TestPlatform, port: u16) -> AppState {
        use kasumi_core::proxy_group::{
            ActiveTarget, ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership,
            ProxyGroupMode, ProxyGroupOrigin,
        };
        let mut profile = crate::testutil::vless_at(port);
        profile.meta_mut().id = "m1".into();
        profile.meta_mut().sub_id = Some("s1".into());
        let mut state = default_app_state();
        state.subscriptions = vec![sub("s1", "u")];
        state.proxy_groups = vec![ProxyGroup {
            id: "pg1".into(),
            name: "Group".into(),
            engine: kasumi_core::enums::CoreEngine::Xray,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![ProxyGroupMember {
                key: "k1".into(),
                profile_id: Some("m1".into()),
                identity: ProfileIdentity::from_profile(&profile),
                source_tag: None,
                withdrawn: false,
                source_sub_id: None,
                preserved: false,
            }],
            selected_member_key: Some("k1".into()),
            probe_url: None,
            probe_interval_secs: None,
        }];
        state.active_target = Some(ActiveTarget::proxy_group("pg1"));
        state.profiles = vec![profile];
        seed_app_state(p, &state).await.unwrap();
        read_app_state_or_skip(p).await.unwrap()
    }

    /// The baseline a core started from `state`'s group root would carry.
    async fn baseline_group_for(
        p: &TestPlatform,
        state: &AppState,
    ) -> crate::lifecycle::RunningBaseline {
        let root = ActiveTarget::proxy_group("pg1");
        let artifact = crate::lifecycle::build_judged_artifact(p, state, root.clone(), 0)
            .await
            .unwrap();
        crate::lifecycle::RunningBaseline {
            config: artifact.config,
            root,
        }
    }

    #[tokio::test]
    async fn a_refresh_that_leaves_the_running_group_unchanged_restarts_nothing() {
        let (p, _d) = TestPlatform::new();
        let seeded = seed_running_group(&p, 443).await;
        let stored = sub("s1", "u");
        let baseline = baseline_group_for(&p, &seeded).await;

        let lc = RecordingLifecycle::new()
            .with_baseline(baseline)
            .with_platform(p.sibling());
        let mut fetched = crate::testutil::vless_at(443);
        // Fresh replacement id for the unchanged member: subscription
        // ingestion re-creates ids on every fetch; an unchanged endpoint
        // must still compare unchanged (stable member tags).
        fetched.meta_mut().id = "m2".into();
        fetched.meta_mut().sub_id = Some("s1".into());
        let out = apply(
            &p,
            &lc,
            &StateWriteLock::new(),
            &stored,
            vec![fetched],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("apply succeeds");
        assert!(out.restart_failure.is_none(), "{:?}", out.restart_failure);
        assert!(lc.installed.lock().unwrap().is_empty());
        assert!(
            !lc.calls
                .lock()
                .unwrap()
                .iter()
                .any(|c| c.starts_with("restart:") || c == "teardown"),
            "{:?}",
            lc.calls.lock().unwrap()
        );
    }

    #[tokio::test]
    async fn pending_ports_stay_deferred_when_the_previous_group_cannot_build() {
        let (p, _d) = TestPlatform::new();
        let seeded = seed_running_group(&p, 443).await;
        let baseline = baseline_group_for(&p, &seeded).await;
        let lc = RecordingLifecycle::new()
            .with_baseline(baseline)
            .with_platform(p.sibling());

        // Previous saved state: an unstarted SOCKS edit (21080) plus an
        // unresolved member (a prior bad refresh dropped its profile), so
        // the previous group build fails. Next state restores the member.
        let mut prev = seeded.clone();
        prev.settings.local_socks_port = Some(21080);
        // Unresolved member: dangling id AND an identity matching nothing,
        // so the previous group build fails (a dangling id alone would be
        // re-resolved from the stored identity snapshot).
        let mut bogus = crate::testutil::vless_at(9999);
        bogus.meta_mut().id = "ghost".into();
        bogus.meta_mut().sub_id = Some("s1".into());
        prev.proxy_groups[0].members[0].profile_id = Some("ghost".into());
        prev.proxy_groups[0].members[0].identity =
            kasumi_core::proxy_group::ProfileIdentity::from_profile(&bogus);
        let mut next = prev.clone();
        next.proxy_groups[0].members[0].profile_id = Some("m1".into());
        next.proxy_groups[0].members[0].identity =
            seeded.proxy_groups[0].members[0].identity.clone();

        let candidate = crate::lifecycle::build_judged_candidate(
            &p,
            &next,
            ActiveTarget::proxy_group("pg1"),
            9,
        );
        assert!(candidate.is_ok(), "candidate builds: {candidate:?}");
        let prev_build =
            crate::commands::build_root_config(&p, &prev, &ActiveTarget::proxy_group("pg1"));
        assert!(
            prev_build.is_err(),
            "previous group build fails: {prev_build:?}"
        );
        let verdict = judge_refresh(&p, &lc, &prev, &next, &Default::default(), 9).await;
        assert!(
            matches!(verdict, RefreshVerdict::Nothing),
            "deferred, not installed: {verdict:?}"
        );
        assert!(
            lc.installed.lock().unwrap().is_empty(),
            "nothing installs while the ports edit is unproven"
        );
        let record = crate::lifecycle::read_judged_record(&p)
            .await
            .unwrap()
            .expect("candidate recorded for the deferred verdict");
        assert!(
            record.deferred_ports,
            "the unstarted ports edit stays deferred when the previous build fails"
        );
    }

    #[tokio::test]
    async fn a_tampered_judged_record_root_is_refused_and_left_unchanged() {
        let (p, _d) = TestPlatform::new();
        let seeded = seed_running_group(&p, 443).await;
        let stored = sub("s1", "u");
        // A valid judged record for pg1, then tamper its root to another
        // group while the plan still names pg1's activeTarget.
        let revision = crate::state::try_read_state_snapshot(&p)
            .await
            .unwrap()
            .unwrap()
            .revision;
        let artifact = crate::lifecycle::build_judged_artifact(
            &p,
            &seeded,
            ActiveTarget::proxy_group("pg1"),
            revision,
        )
        .await
        .unwrap();
        crate::lifecycle::persist_judged_candidate(&p, &artifact, false)
            .await
            .unwrap();
        let mut tampered = crate::lifecycle::read_judged_record(&p)
            .await
            .unwrap()
            .unwrap();
        tampered.root = ActiveTarget::proxy_group("pg2");
        let record_path = p.paths().judged_refresh_record();
        std::fs::write(&record_path, serde_json::to_vec(&tampered).unwrap()).unwrap();

        // Nothing is running (no baseline): the record alone would select
        // the successor root — the binding check must refuse first.
        let lc = RecordingLifecycle::new().with_platform(p.sibling());
        let mut fetched = crate::testutil::vless_at(8443);
        fetched.meta_mut().id = "m2".into();
        fetched.meta_mut().sub_id = Some("s1".into());
        let out = apply(
            &p,
            &lc,
            &StateWriteLock::new(),
            &stored,
            vec![fetched],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("apply succeeds");
        let failure = out
            .restart_failure
            .as_deref()
            .expect("the mismatch is reported as a restart failure");
        assert!(
            failure.contains("root binding mismatch"),
            "refusal names the mismatch: {failure}"
        );
        assert!(
            lc.installed.lock().unwrap().is_empty(),
            "a tampered record installs nothing"
        );
        let record = crate::lifecycle::read_judged_record(&p)
            .await
            .unwrap()
            .expect("record left in place");
        assert_eq!(
            record.root,
            ActiveTarget::proxy_group("pg2"),
            "the tampered record is neither overwritten nor consumed"
        );
    }

    #[tokio::test]
    async fn a_refresh_changing_a_group_member_restarts_the_group_target() {
        let (p, _d) = TestPlatform::new();
        let seeded = seed_running_group(&p, 443).await;
        let stored = sub("s1", "u");
        let baseline = baseline_group_for(&p, &seeded).await;

        let lc = RecordingLifecycle::new()
            .with_baseline(baseline)
            .with_platform(p.sibling());
        let mut fetched = crate::testutil::vless_at(8443);
        // Fresh replacement id: the authoritative refresh mapping, not
        // identity fallback (the port changed, so the identity did too),
        // must resolve the explicit group member to this successor.
        fetched.meta_mut().id = "m2".into();
        fetched.meta_mut().sub_id = Some("s1".into());
        let out = apply(
            &p,
            &lc,
            &StateWriteLock::new(),
            &stored,
            vec![fetched],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("apply succeeds");
        assert!(out.restart_failure.is_none(), "{:?}", out.restart_failure);

        // Exactly one judged install, target-specific to the group root:
        // never a stop of the working group core, never a profile restart.
        let installed = lc.installed.lock().unwrap().clone();
        assert_eq!(installed.len(), 1, "one judged install: {installed:?}");
        assert_eq!(installed[0].0, out.revision);
        assert!(
            lc.calls.lock().unwrap().iter().any(|c| c == "restart:None"),
            "{:?}",
            lc.calls.lock().unwrap()
        );
        assert!(
            !lc.calls.lock().unwrap().iter().any(|c| c == "teardown"),
            "{:?}",
            lc.calls.lock().unwrap()
        );
        let committed = crate::state::try_read_state_snapshot(&p)
            .await
            .unwrap()
            .unwrap();
        let expected = crate::lifecycle::build_judged_artifact(
            &p,
            &committed.state,
            ActiveTarget::proxy_group("pg1"),
            committed.revision,
        )
        .await
        .unwrap();
        assert_eq!(expected.root, ActiveTarget::proxy_group("pg1"));
        assert_eq!(installed[0].1, expected.config_hash().unwrap());
    }

    #[tokio::test]
    async fn a_refresh_making_the_running_group_unbuildable_keeps_the_core() {
        let (p, _d) = TestPlatform::new();
        let seeded = seed_running_group(&p, 443).await;
        let stored = sub("s1", "u");
        let baseline = baseline_group_for(&p, &seeded).await;

        let lc = RecordingLifecycle::new()
            .with_baseline(baseline)
            .with_platform(p.sibling());
        // The refreshed member is sing-box-only while the group runs on
        // Xray: the replacement group cannot build. The verdict must keep
        // the working core (pending restart) and never stop it.
        let mut fetched = kasumi_core::share::parse_share_link(
            "tuic://u:pw@t.example:443?sni=t.example#Member",
            None,
        )
        .unwrap();
        fetched.meta_mut().id = "m1".into();
        fetched.meta_mut().sub_id = Some("s1".into());
        let out = apply(
            &p,
            &lc,
            &StateWriteLock::new(),
            &stored,
            vec![fetched],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("apply still commits the refresh");
        let failure = out
            .restart_failure
            .expect("the invalid replacement is surfaced");
        assert!(failure.contains("invalid"), "{failure}");
        assert!(lc.installed.lock().unwrap().is_empty());
        assert!(
            !lc.calls
                .lock()
                .unwrap()
                .iter()
                .any(|c| c.starts_with("restart:") || c == "teardown"),
            "the working core is kept: {:?}",
            lc.calls.lock().unwrap()
        );
    }

    #[tokio::test]
    async fn a_group_candidate_with_unstarted_ports_is_deferred_not_installed() {
        let (p, _d) = TestPlatform::new();
        let seeded = seed_running_group(&p, 443).await;
        let stored = sub("s1", "u");
        // The saved ports edit (21080) was never started: the running group
        // baseline still dials the default ports.
        let mut saved = seeded.clone();
        saved.settings.local_socks_port = Some(21080);
        seed_app_state(&p, &saved).await.unwrap();
        let baseline = baseline_group_for(&p, &seeded).await;

        let lc = RecordingLifecycle::new()
            .with_baseline(baseline)
            .with_platform(p.sibling());
        let mut fetched = crate::testutil::vless_at(8443);
        fetched.meta_mut().id = "m1".into();
        fetched.meta_mut().sub_id = Some("s1".into());
        let out = apply(
            &p,
            &lc,
            &StateWriteLock::new(),
            &stored,
            vec![fetched],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("apply succeeds");
        assert!(out.restart_failure.is_none(), "{:?}", out.restart_failure);
        assert!(lc.installed.lock().unwrap().is_empty());
        let record = crate::lifecycle::read_judged_record(&p)
            .await
            .unwrap()
            .expect("the deferred candidate is recorded");
        assert!(record.deferred_ports, "the ports edit stays unstarted");
        assert_eq!(record.root, ActiveTarget::proxy_group("pg1"));
    }

    #[tokio::test]
    async fn a_ports_edit_in_the_verdict_gap_aborts_the_install() {
        let _serial = VERDICT_PAUSE_TESTS.lock().await;
        let (p, _d) = TestPlatform::new();
        // A subscription id no other test applies under: the verdict seam is
        // process-global, so a parallel apply must never consume this pause.
        let id = "p1".to_string();
        let mut profile = crate::testutil::vless_at(443);
        profile.meta_mut().id = id.clone();
        profile.meta_mut().sub_id = Some("gap-sub".into());
        let mut seed = default_app_state();
        seed.subscriptions = vec![sub("gap-sub", "u")];
        seed.profiles = vec![profile];
        seed.active_id = Some(id.clone());
        seed_app_state(&p, &seed).await.unwrap();
        let stored = sub("gap-sub", "u");
        let seeded = read_app_state_or_skip(&p).await.unwrap();
        let baseline = baseline_for(&p, &seeded, &id).await;

        let lc = Arc::new(
            RecordingLifecycle::running(&id)
                .with_baseline(baseline)
                .with_platform(p.sibling()),
        );
        let mut fetched = crate::testutil::vless_at(8443);
        fetched.meta_mut().id = id.clone();
        fetched.meta_mut().sub_id = Some("gap-sub".into());

        let (reached, reached_rx) = tokio::sync::oneshot::channel();
        let (release, release_rx) = tokio::sync::oneshot::channel();
        *VERDICT_PAUSE.lock().unwrap() = Some(VerdictPause {
            sub_id: "gap-sub".into(),
            reached,
            release: release_rx,
        });
        let task = {
            let platform = p.sibling();
            let state_write = Arc::new(StateWriteLock::new());
            let lc = Arc::clone(&lc);
            tokio::spawn(async move {
                apply(
                    &platform,
                    &*lc,
                    &state_write,
                    &stored,
                    vec![fetched],
                    None,
                    false,
                )
                .await
            })
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), reached_rx)
            .await
            .expect("apply reaches the verdict seam")
            .unwrap();

        // A concurrent settings edit lands after the verdict, before execution.
        let mut edited = read_app_state_or_skip(&p).await.unwrap();
        edited.settings.local_socks_port = Some(21080);
        seed_app_state(&p, &edited).await.unwrap();
        drop(release);

        let out = task
            .await
            .unwrap()
            .unwrap()
            .expect("apply still commits the refresh");
        let failure = out.restart_failure.expect("stale install is surfaced");
        assert!(
            failure.contains("advanced"),
            "revision mismatch must abort loudly: {failure}"
        );
        assert!(
            lc.installed.lock().unwrap().is_empty(),
            "the unjudged build must never install"
        );
        assert!(
            lc.calls
                .lock()
                .unwrap()
                .iter()
                .any(|c| c.starts_with("install-stale:")),
            "{:?}",
            lc.calls.lock().unwrap()
        );
    }

    #[tokio::test]
    async fn a_fetch_matching_the_running_build_restarts_nothing() {
        let (p, _d) = TestPlatform::new();
        let id = seed_running_profile(&p, 443).await;
        let stored = sub("s1", "u");

        // The core already runs the build this fetch produces (its port
        // change was saved and started earlier): saved-vs-saved differs,
        // running-vs-proposed does not, so there is no churn.
        let mut fetched = crate::testutil::vless_at(8443);
        fetched.meta_mut().id = id.clone();
        fetched.meta_mut().sub_id = Some("s1".into());
        let mut already = read_app_state_or_skip(&p).await.unwrap();
        already.profiles = vec![fetched.clone()];
        let baseline = baseline_for(&p, &already, &id).await;

        let lc = RecordingLifecycle::running(&id)
            .with_baseline(baseline)
            .with_platform(p.sibling());
        let out = apply(
            &p,
            &lc,
            &StateWriteLock::new(),
            &stored,
            vec![fetched],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("apply succeeds");
        assert!(out.restart_failure.is_none(), "{:?}", out.restart_failure);
        assert!(lc.installed.lock().unwrap().is_empty());
        assert!(
            !lc.calls
                .lock()
                .unwrap()
                .iter()
                .any(|c| c.starts_with("restart:")),
            "{:?}",
            lc.calls.lock().unwrap()
        );
    }

    #[tokio::test]
    async fn the_restart_installs_exactly_the_judged_artifact() {
        let (p, _d) = TestPlatform::new();
        let id = seed_running_profile(&p, 443).await;
        let stored = sub("s1", "u");
        let seeded = read_app_state_or_skip(&p).await.unwrap();
        let baseline = baseline_for(&p, &seeded, &id).await;

        let lc = RecordingLifecycle::running(&id)
            .with_baseline(baseline)
            .with_platform(p.sibling());
        let mut fetched = crate::testutil::vless_at(8443);
        fetched.meta_mut().id = id.clone();
        fetched.meta_mut().sub_id = Some("s1".into());
        let out = apply(
            &p,
            &lc,
            &StateWriteLock::new(),
            &stored,
            vec![fetched],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("apply succeeds");
        assert!(out.restart_failure.is_none(), "{:?}", out.restart_failure);

        let installed = lc.installed.lock().unwrap().clone();
        assert_eq!(installed.len(), 1, "one judged install: {installed:?}");
        assert_eq!(installed[0].0, out.revision);
        // The installed hash is the semantic hash of the build the committed
        // state produces — the exact artifact, not a later rebuild.
        let committed = crate::state::try_read_state_snapshot(&p)
            .await
            .unwrap()
            .unwrap();
        let expected = crate::lifecycle::build_judged_artifact(
            &p,
            &committed.state,
            ActiveTarget::profile(&id),
            committed.revision,
        )
        .await
        .unwrap();
        assert_eq!(installed[0].1, expected.config_hash().unwrap());
    }

    #[tokio::test]
    async fn an_invalid_replacement_keeps_the_running_core() {
        let (p, _d) = TestPlatform::new();
        // The refreshed build references a geo asset this host does not
        // have, so preflight rejects it before any teardown.
        let id = "p1".to_string();
        let mut profile = crate::testutil::vless_at(443);
        profile.meta_mut().id = id.clone();
        profile.meta_mut().sub_id = Some("s1".into());
        let mut state = default_app_state();
        state.subscriptions = vec![sub("s1", "u")];
        state.profiles = vec![profile];
        state.active_id = Some(id.clone());
        state.settings.routing_mode = kasumi_core::state::RoutingMode::Rules;
        let rule = kasumi_core::state::RoutingRule {
            id: "r1".into(),
            remarks: "geo rule".into(),
            enabled: true,
            outbound_tag: "direct".into(),
            target: None,
            domain: Some(vec!["geosite:ru".into()]),
            ip: None,
            port: None,
            network: None,
            protocol: None,
            process: None,
            package_name: None,
            source_ip: None,
        };
        state.rule_blocks = vec![kasumi_core::route::RuleBlock {
            id: "b1".into(),
            name: "block1".into(),
            rules: vec![rule],
            source_sub_id: None,
        }];
        state.routes[0].blocks = vec![kasumi_core::route::RouteBlockRef {
            block_id: "b1".into(),
            enabled: true,
        }];
        seed_app_state(&p, &state).await.unwrap();
        let stored = sub("s1", "u");

        let lc = RecordingLifecycle::running(&id).with_platform(p.sibling());
        let mut fetched = crate::testutil::vless_at(8443);
        fetched.meta_mut().id = id.clone();
        fetched.meta_mut().sub_id = Some("s1".into());
        let out = apply(
            &p,
            &lc,
            &StateWriteLock::new(),
            &stored,
            vec![fetched],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("the refresh itself commits");
        let failure = out.restart_failure.expect("invalid build is surfaced");
        assert!(failure.contains("invalid"), "{failure}");
        assert!(lc.installed.lock().unwrap().is_empty());
        assert!(
            !lc.calls
                .lock()
                .unwrap()
                .iter()
                .any(|c| c == "teardown" || c.starts_with("restart:")),
            "the old core is never touched: {:?}",
            lc.calls.lock().unwrap()
        );
    }

    #[tokio::test]
    async fn manual_refresh_restart_failure_returns_the_committed_state() {
        let (p, _d) = TestPlatform::new();
        let (base, _requests) = serve(vec![
            reality("a1.sni.example.com", "aaaa", 443),
            reality("a1.sni.example.com", "aaaa", 8443),
        ])
        .await;
        let mut state = default_app_state();
        state.subscriptions = vec![Subscription {
            allow_provider_configs: true,
            ..sub("s1", &format!("{base}/s"))
        }];
        seed_app_state(&p, &state).await.unwrap();
        let mut state = update(&p).await;
        let running = state.profiles[0].meta().id.clone();
        state.active_id = Some(running.clone());
        seed_app_state(&p, &state).await.unwrap();

        let mut lc = RecordingLifecycle::running(&running).with_platform(p.sibling());
        lc.fail_install = true;
        // The committed snapshot is returned alongside the restart failure
        // (recorded for retry, reported via status) — never a fetch-style
        // error, and the subscription's last_error stays clear.
        let outcome = update_subscription(
            &p,
            &lc,
            &Mutex::new(()),
            &StateWriteLock::new(),
            &jar(),
            "s1",
        )
        .await
        .unwrap();
        assert!(
            matches!(outcome, SubscriptionOutcome::Committed(_)),
            "{outcome:?}"
        );

        // The committed refresh is on disk and adoptable; nothing was
        // recorded against the subscription as a fetch failure.
        let after = read_app_state_or_skip(&p).await.unwrap();
        assert_ne!(after, state, "the refresh committed");
        let sub = after.subscriptions.iter().find(|s| s.id == "s1").unwrap();
        assert!(sub.last_error.is_none(), "{sub:?}");
        assert!(lc.installed.lock().unwrap().is_empty());
        // The failure reason is published for status, not dropped with the
        // committed-snapshot return.
        let reports = lc.refresh_reports.lock().unwrap();
        assert!(
            reports.iter().any(|r| r
                .as_ref()
                .is_some_and(|(f, _)| f.contains("restart failed"))),
            "restart failure published: {reports:?}"
        );
    }

    #[tokio::test]
    async fn an_unchanged_refresh_does_not_fail_on_missing_geo_assets() {
        let (p, _d) = TestPlatform::new();
        // Seed a geo-referencing rules state (asset absent on this host) with
        // the running profile; the baseline is its candidate build.
        let id = "p1".to_string();
        let mut profile = crate::testutil::vless_at(443);
        profile.meta_mut().id = id.clone();
        profile.meta_mut().sub_id = Some("s1".into());
        let mut state = default_app_state();
        state.subscriptions = vec![sub("s1", "u")];
        state.profiles = vec![profile];
        state.active_id = Some(id.clone());
        state.settings.routing_mode = kasumi_core::state::RoutingMode::Rules;
        let rule = kasumi_core::state::RoutingRule {
            id: "r1".into(),
            remarks: "geo rule".into(),
            enabled: true,
            outbound_tag: "direct".into(),
            target: None,
            domain: Some(vec!["geosite:ru".into()]),
            ip: None,
            port: None,
            network: None,
            protocol: None,
            process: None,
            package_name: None,
            source_ip: None,
        };
        state.rule_blocks = vec![kasumi_core::route::RuleBlock {
            id: "b1".into(),
            name: "block1".into(),
            rules: vec![rule],
            source_sub_id: None,
        }];
        state.routes[0].blocks = vec![kasumi_core::route::RouteBlockRef {
            block_id: "b1".into(),
            enabled: true,
        }];
        seed_app_state(&p, &state).await.unwrap();
        let candidate =
            crate::lifecycle::build_judged_candidate(&p, &state, ActiveTarget::profile(&id), 0)
                .unwrap();
        let baseline = crate::lifecycle::RunningBaseline {
            config: candidate.config,
            root: ActiveTarget::profile(&id),
        };

        let lc = RecordingLifecycle::running(&id)
            .with_baseline(baseline)
            .with_platform(p.sibling());
        let mut fetched = crate::testutil::vless_at(443);
        fetched.meta_mut().id = id.clone();
        fetched.meta_mut().sub_id = Some("s1".into());
        let out = apply(
            &p,
            &lc,
            &StateWriteLock::new(),
            &sub("s1", "u"),
            vec![fetched],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("apply succeeds");
        // Unchanged running build: Nothing — the missing geo asset is only
        // preflighted when a restart is actually needed.
        assert!(out.restart_failure.is_none(), "{:?}", out.restart_failure);
        assert!(lc.installed.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_recorded_artifact_retries_even_when_the_baseline_already_matches() {
        let (p, _d) = TestPlatform::new();
        let id = seed_running_profile(&p, 443).await;
        let stored = sub("s1", "u");
        let seeded = read_app_state_or_skip(&p).await.unwrap();
        let baseline443 = baseline_for(&p, &seeded, &id).await;

        let mut fetched = crate::testutil::vless_at(8443);
        fetched.meta_mut().id = id.clone();
        fetched.meta_mut().sub_id = Some("s1".into());

        // First refresh: the install fails after recording the artifact
        // (the OS-proxy/start failure analogue).
        let mut lc1 = RecordingLifecycle::running(&id)
            .with_baseline(baseline443.clone())
            .with_platform(p.sibling());
        lc1.fail_install = true;
        let out1 = apply(
            &p,
            &lc1,
            &StateWriteLock::new(),
            &stored,
            vec![fetched.clone()],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("first apply commits");
        assert!(out1.restart_failure.is_some(), "first install failed");

        // The core now runs the judged build but the install still owes a
        // retry (e.g. its OS-proxy apply failed): baseline == candidate.
        let committed = read_app_state_or_skip(&p).await.unwrap();
        let baseline8443 = baseline_for(&p, &committed, &id).await;
        let lc2 = RecordingLifecycle::running(&id)
            .with_baseline(baseline8443)
            .with_platform(p.sibling());
        let out2 = apply(
            &p,
            &lc2,
            &StateWriteLock::new(),
            &stored,
            vec![fetched],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("second apply commits");
        assert!(out2.restart_failure.is_none(), "{:?}", out2.restart_failure);
        assert_eq!(
            lc2.installed.lock().unwrap().len(),
            1,
            "durable record retries the same artifact without a fetch change"
        );
    }

    #[tokio::test]
    async fn a_recorded_artifact_retries_with_no_running_core() {
        let (p, _d) = TestPlatform::new();
        let id = seed_running_profile(&p, 443).await;
        let stored = sub("s1", "u");
        let seeded = read_app_state_or_skip(&p).await.unwrap();
        let baseline443 = baseline_for(&p, &seeded, &id).await;

        let mut fetched = crate::testutil::vless_at(8443);
        fetched.meta_mut().id = id.clone();
        fetched.meta_mut().sub_id = Some("s1".into());

        // First refresh: install fails (dead-core start failure analogue)
        // after recording the artifact; nothing ends up running.
        let mut lc1 = RecordingLifecycle::running(&id)
            .with_baseline(baseline443)
            .with_platform(p.sibling());
        lc1.fail_install = true;
        let out1 = apply(
            &p,
            &lc1,
            &StateWriteLock::new(),
            &stored,
            vec![fetched.clone()],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("first apply commits");
        assert!(out1.restart_failure.is_some(), "first install failed");

        // Next refresh with no running profile at all: the durable record
        // alone (root+hash+revision) drives the retry.
        let lc2 = RecordingLifecycle::new().with_platform(p.sibling());
        let out2 = apply(
            &p,
            &lc2,
            &StateWriteLock::new(),
            &stored,
            vec![fetched],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("second apply commits");
        assert!(out2.restart_failure.is_none(), "{:?}", out2.restart_failure);
        assert_eq!(lc2.installed.lock().unwrap().len(), 1);
    }
    #[tokio::test]
    async fn a_preflight_failure_leaves_a_retryable_record_for_the_same_artifact() {
        let (p, _d) = TestPlatform::new();
        // Geo-referencing rules state; the asset is absent until the test fixes it.
        let id = "p1".to_string();
        let mut profile = crate::testutil::vless_at(443);
        profile.meta_mut().id = id.clone();
        profile.meta_mut().sub_id = Some("s1".into());
        let mut state = default_app_state();
        state.subscriptions = vec![sub("s1", "u")];
        state.profiles = vec![profile];
        state.active_id = Some(id.clone());
        state.settings.routing_mode = kasumi_core::state::RoutingMode::Rules;
        let rule = kasumi_core::state::RoutingRule {
            id: "r1".into(),
            remarks: "geo rule".into(),
            enabled: true,
            outbound_tag: "direct".into(),
            target: None,
            domain: Some(vec!["geosite:ru".into()]),
            ip: None,
            port: None,
            network: None,
            protocol: None,
            process: None,
            package_name: None,
            source_ip: None,
        };
        state.rule_blocks = vec![kasumi_core::route::RuleBlock {
            id: "b1".into(),
            name: "block1".into(),
            rules: vec![rule],
            source_sub_id: None,
        }];
        state.routes[0].blocks = vec![kasumi_core::route::RouteBlockRef {
            block_id: "b1".into(),
            enabled: true,
        }];
        seed_app_state(&p, &state).await.unwrap();
        let candidate443 =
            crate::lifecycle::build_judged_candidate(&p, &state, ActiveTarget::profile(&id), 0)
                .unwrap();
        let baseline = crate::lifecycle::RunningBaseline {
            config: candidate443.config,
            root: ActiveTarget::profile(&id),
        };

        let mut fetched = crate::testutil::vless_at(8443);
        fetched.meta_mut().id = id.clone();
        fetched.meta_mut().sub_id = Some("s1".into());

        let lc1 = RecordingLifecycle::running(&id)
            .with_baseline(baseline.clone())
            .with_platform(p.sibling());
        let out1 = apply(
            &p,
            &lc1,
            &StateWriteLock::new(),
            &sub("s1", "u"),
            vec![fetched.clone()],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("refresh commits");
        let failure1 = out1.restart_failure.expect("preflight failure is explicit");
        assert!(failure1.contains("geosite"), "{failure1}");
        assert!(
            lc1.installed.lock().unwrap().is_empty(),
            "invalid artifact never installs"
        );
        // The candidate was persisted before preflight: the record is the retry signal.
        let record = crate::lifecycle::read_judged_record(&p)
            .await
            .unwrap()
            .expect("candidate recorded before preflight");
        assert!(
            !record.deferred_ports,
            "an authorized preflight failure stays authorized (deferred=false)"
        );

        // The environment is fixed; an identical fetch retries the same artifact.
        std::fs::write(p.paths().dat_dir.join("geosite.dat"), b"geo").unwrap();
        let lc2 = RecordingLifecycle::running(&id)
            .with_baseline(baseline)
            .with_platform(p.sibling());
        let out2 = apply(
            &p,
            &lc2,
            &StateWriteLock::new(),
            &sub("s1", "u"),
            vec![fetched],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("retry commits");
        assert!(out2.restart_failure.is_none(), "{:?}", out2.restart_failure);
        let installed = lc2.installed.lock().unwrap().clone();
        assert_eq!(installed.len(), 1, "retry installs: {installed:?}");
        assert_eq!(
            installed[0].1, record.config_hash,
            "same judged artifact hash"
        );
    }

    #[tokio::test]
    async fn a_staging_failure_is_explicit_and_retried_by_a_later_fetch() {
        let (p, _d) = TestPlatform::new();
        let id = seed_running_profile(&p, 443).await;
        let stored = sub("s1", "u");
        let seeded = read_app_state_or_skip(&p).await.unwrap();
        let baseline = baseline_for(&p, &seeded, &id).await;

        let mut fetched = crate::testutil::vless_at(8443);
        fetched.meta_mut().id = id.clone();
        fetched.meta_mut().sub_id = Some("s1".into());

        p.fail_write_on(
            "judged-refresh-config.json",
            std::io::ErrorKind::StorageFull,
        );
        let lc1 = RecordingLifecycle::running(&id)
            .with_baseline(baseline.clone())
            .with_platform(p.sibling());
        let out1 = apply(
            &p,
            &lc1,
            &StateWriteLock::new(),
            &stored,
            vec![fetched.clone()],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("refresh commits");
        let failure1 = out1.restart_failure.expect("staging failure is explicit");
        assert!(failure1.contains("staging"), "{failure1}");
        assert!(lc1.installed.lock().unwrap().is_empty());
        // The record (written first) survives the staging failure.
        assert!(
            crate::lifecycle::read_judged_record(&p)
                .await
                .unwrap()
                .is_some(),
            "record-first persistence keeps the retry signal"
        );

        p.fail_write(None);
        let lc2 = RecordingLifecycle::running(&id)
            .with_baseline(baseline)
            .with_platform(p.sibling());
        let out2 = apply(
            &p,
            &lc2,
            &StateWriteLock::new(),
            &stored,
            vec![fetched],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("retry commits");
        assert!(out2.restart_failure.is_none(), "{:?}", out2.restart_failure);
        assert_eq!(
            lc2.installed.lock().unwrap().len(),
            1,
            "identical fetch retries"
        );
    }

    #[tokio::test]
    async fn a_recorded_artifact_retries_across_profile_id_churn() {
        let (p, _d) = TestPlatform::new();
        let mut seeded = crate::testutil::vless_at(443);
        seeded.meta_mut().id = "old-id".into();
        seeded.meta_mut().sub_id = Some("s1".into());
        let mut state = default_app_state();
        state.subscriptions = vec![sub("s1", "u")];
        state.profiles = vec![seeded];
        state.active_id = Some("old-id".into());
        seed_app_state(&p, &state).await.unwrap();
        let stored = sub("s1", "u");
        let seeded_state = read_app_state_or_skip(&p).await.unwrap();
        let baseline443 = baseline_for(&p, &seeded_state, "old-id").await;

        // First refresh under the old id: install fails, artifact recorded.
        let mut fetched_old = crate::testutil::vless_at(8443);
        fetched_old.meta_mut().id = "old-id".into();
        fetched_old.meta_mut().sub_id = Some("s1".into());
        let mut lc1 = RecordingLifecycle::running("old-id")
            .with_baseline(baseline443)
            .with_platform(p.sibling());
        lc1.fail_install = true;
        let out1 = apply(
            &p,
            &lc1,
            &StateWriteLock::new(),
            &stored,
            vec![fetched_old],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("first apply commits");
        assert!(out1.restart_failure.is_some(), "first install failed");
        let record = crate::lifecycle::read_judged_record(&p)
            .await
            .unwrap()
            .expect("artifact recorded");
        assert_eq!(
            record.root,
            ActiveTarget::profile("old-id"),
            "record binds the runtime id it was judged under"
        );

        // The subscription re-creates the same profile under a fresh id (no
        // forced id equality): stable identity + semantic hash still bind
        // the retry, re-judged exactly at the new committed revision.
        let committed = read_app_state_or_skip(&p).await.unwrap();
        let baseline = baseline_for(&p, &committed, "old-id").await;
        let mut fetched_fresh = crate::testutil::vless_at(8443);
        fetched_fresh.meta_mut().id = "fresh-id".into();
        fetched_fresh.meta_mut().sub_id = Some("s1".into());
        let lc2 = RecordingLifecycle::running("old-id")
            .with_baseline(baseline)
            .with_platform(p.sibling());
        let out2 = apply(
            &p,
            &lc2,
            &StateWriteLock::new(),
            &stored,
            vec![fetched_fresh],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("retry commits");
        assert!(out2.restart_failure.is_none(), "{:?}", out2.restart_failure);
        let installed = lc2.installed.lock().unwrap().clone();
        assert_eq!(
            installed.len(),
            1,
            "stable-root retry installs: {installed:?}"
        );
        assert_eq!(
            installed[0].1, record.config_hash,
            "same semantic config hash"
        );
        assert_eq!(
            installed[0].0, out2.revision,
            "installed at the new judged revision"
        );
    }
    #[tokio::test]
    async fn an_owed_recorded_retry_wins_over_stopping_the_working_core() {
        let (p, _d) = TestPlatform::new();
        // A runs (sub-owned, port 443); B (port 8443) was judged and recorded
        // but its install failed, so the core still dials A.
        let mut a = crate::testutil::vless_at(443);
        a.meta_mut().id = "a".into();
        a.meta_mut().sub_id = Some("s1".into());
        let mut state = default_app_state();
        state.subscriptions = vec![sub("s1", "u")];
        state.profiles = vec![a];
        state.active_id = Some("a".into());
        seed_app_state(&p, &state).await.unwrap();
        let stored = sub("s1", "u");
        let seeded = read_app_state_or_skip(&p).await.unwrap();
        let baseline_a = baseline_for(&p, &seeded, "a").await;

        let mut fetched_b = crate::testutil::vless_at(8443);
        fetched_b.meta_mut().id = "b1".into();
        fetched_b.meta_mut().sub_id = Some("s1".into());
        let mut lc1 = RecordingLifecycle::running("a")
            .with_baseline(baseline_a)
            .with_platform(p.sibling());
        lc1.fail_install = true;
        let out1 = apply(
            &p,
            &lc1,
            &StateWriteLock::new(),
            &stored,
            vec![fetched_b],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("first apply commits");
        assert!(
            out1.restart_failure.is_some(),
            "B install failed and was recorded"
        );

        // Next fetch re-creates B as B-prime under a fresh id; A is gone from
        // the refreshed state entirely. The owed recorded retry must win over
        // stopping the still-working A core into nothing.
        let committed = read_app_state_or_skip(&p).await.unwrap();
        let baseline_b = baseline_for(&p, &committed, "b1").await;
        let mut fetched_b2 = crate::testutil::vless_at(8443);
        fetched_b2.meta_mut().id = "b2".into();
        fetched_b2.meta_mut().sub_id = Some("s1".into());
        let lc2 = RecordingLifecycle::running("a")
            .with_baseline(baseline_b)
            .with_platform(p.sibling());
        let out2 = apply(
            &p,
            &lc2,
            &StateWriteLock::new(),
            &stored,
            vec![fetched_b2],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("second apply commits");
        assert!(out2.restart_failure.is_none(), "{:?}", out2.restart_failure);
        assert_eq!(
            lc2.installed.lock().unwrap().len(),
            1,
            "owed retry installs"
        );
        assert!(
            !lc2.calls.lock().unwrap().iter().any(|c| c == "teardown"),
            "working core must not be stopped: {:?}",
            lc2.calls.lock().unwrap()
        );
    }
    #[tokio::test]
    async fn a_changed_successor_installs_instead_of_stopping_the_working_core() {
        let (p, _d) = TestPlatform::new();
        // A runs (port 443); B (port 8443) was judged and recorded but its
        // install failed, so the core still dials A.
        let mut a = crate::testutil::vless_at(443);
        a.meta_mut().id = "a".into();
        a.meta_mut().sub_id = Some("s1".into());
        let mut state = default_app_state();
        state.subscriptions = vec![sub("s1", "u")];
        state.profiles = vec![a];
        state.active_id = Some("a".into());
        seed_app_state(&p, &state).await.unwrap();
        let stored = sub("s1", "u");
        let seeded = read_app_state_or_skip(&p).await.unwrap();
        let baseline_a = baseline_for(&p, &seeded, "a").await;

        let mut fetched_b = crate::testutil::vless_at(8443);
        fetched_b.meta_mut().id = "b1".into();
        fetched_b.meta_mut().sub_id = Some("s1".into());
        let mut lc1 = RecordingLifecycle::running("a")
            .with_baseline(baseline_a)
            .with_platform(p.sibling());
        lc1.fail_install = true;
        let out1 = apply(
            &p,
            &lc1,
            &StateWriteLock::new(),
            &stored,
            vec![fetched_b],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("first apply commits");
        assert!(
            out1.restart_failure.is_some(),
            "B install failed and was recorded"
        );
        let record = crate::lifecycle::read_judged_record(&p)
            .await
            .unwrap()
            .expect("B recorded");

        // Next fetch re-creates B as B-prime under a fresh id AND changes the
        // endpoint (port 9443): the recorded hash no longer matches, so this
        // is not an owed retry of B — but A is gone and B-prime is the moved
        // candidate the ordinary verdict must install, never a Stop of A and
        // never the stale recorded B.
        let committed = read_app_state_or_skip(&p).await.unwrap();
        let baseline_b = baseline_for(&p, &committed, "b1").await;
        let mut fetched_b2 = crate::testutil::vless_at(9443);
        fetched_b2.meta_mut().id = "b2".into();
        fetched_b2.meta_mut().sub_id = Some("s1".into());
        let lc2 = RecordingLifecycle::running("a")
            .with_baseline(baseline_b)
            .with_platform(p.sibling());
        let out2 = apply(
            &p,
            &lc2,
            &StateWriteLock::new(),
            &stored,
            vec![fetched_b2],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("second apply commits");
        assert!(out2.restart_failure.is_none(), "{:?}", out2.restart_failure);
        assert!(
            !lc2.calls.lock().unwrap().iter().any(|c| c == "teardown"),
            "changed successor must not stop the working core: {:?}",
            lc2.calls.lock().unwrap()
        );
        let installed = lc2.installed.lock().unwrap().clone();
        assert_eq!(installed.len(), 1, "B-prime installs: {installed:?}");
        assert_ne!(
            installed[0].1, record.config_hash,
            "installed hash is B-prime's, not the stale recorded B hash"
        );
        let committed2 = crate::state::try_read_state_snapshot(&p)
            .await
            .unwrap()
            .unwrap();
        let expected = crate::lifecycle::build_judged_candidate(
            &p,
            &committed2.state,
            ActiveTarget::profile("b2"),
            committed2.revision,
        )
        .unwrap();
        assert_eq!(installed[0].1, expected.config_hash().unwrap());
        assert_eq!(installed[0].0, out2.revision);
    }
    #[tokio::test]
    async fn pending_ports_defer_the_candidate_and_stick_without_a_baseline() {
        let (p, _d) = TestPlatform::new();
        let id = seed_running_profile(&p, 443).await;
        let stored = sub("s1", "u");
        let seeded = read_app_state_or_skip(&p).await.unwrap();
        let baseline = baseline_for(&p, &seeded, &id).await;

        // The user saved a ports edit that was never restarted onto.
        let mut edited = seeded.clone();
        edited.settings.local_socks_port = Some(21080);
        seed_app_state(&p, &edited).await.unwrap();

        let mut fetched = crate::testutil::vless_at(8443);
        fetched.meta_mut().id = id.clone();
        fetched.meta_mut().sub_id = Some("s1".into());

        let lc1 = RecordingLifecycle::running(&id)
            .with_baseline(baseline.clone())
            .with_platform(p.sibling());
        let out1 = apply(
            &p,
            &lc1,
            &StateWriteLock::new(),
            &stored,
            vec![fetched.clone()],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("refresh commits");
        assert!(out1.restart_failure.is_none(), "{:?}", out1.restart_failure);
        assert!(
            lc1.installed.lock().unwrap().is_empty(),
            "deferred candidate must not install on refresh"
        );
        let record = crate::lifecycle::read_judged_record(&p)
            .await
            .unwrap()
            .expect("deferred candidate recorded");
        assert!(record.deferred_ports, "record carries the deferral");

        // Baseline lost (watchdog cleared it / core died): unknown baseline
        // never turns a deferred record authorized — identical fetch still
        // installs nothing.
        let lc2 = RecordingLifecycle::running(&id).with_platform(p.sibling());
        let out2 = apply(
            &p,
            &lc2,
            &StateWriteLock::new(),
            &stored,
            vec![fetched],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("second refresh commits");
        assert!(out2.restart_failure.is_none(), "{:?}", out2.restart_failure);
        assert!(
            lc2.installed.lock().unwrap().is_empty(),
            "sticky deferral survives baseline loss"
        );
    }

    #[tokio::test]
    async fn reverting_ports_to_the_baseline_authorizes_the_deferred_candidate() {
        let (p, _d) = TestPlatform::new();
        let id = seed_running_profile(&p, 443).await;
        let stored = sub("s1", "u");
        let seeded = read_app_state_or_skip(&p).await.unwrap();
        let baseline = baseline_for(&p, &seeded, &id).await;

        let mut edited = seeded.clone();
        edited.settings.local_socks_port = Some(21080);
        seed_app_state(&p, &edited).await.unwrap();

        let mut fetched = crate::testutil::vless_at(8443);
        fetched.meta_mut().id = id.clone();
        fetched.meta_mut().sub_id = Some("s1".into());
        let lc1 = RecordingLifecycle::running(&id)
            .with_baseline(baseline.clone())
            .with_platform(p.sibling());
        let out1 = apply(
            &p,
            &lc1,
            &StateWriteLock::new(),
            &stored,
            vec![fetched],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("first refresh commits");
        assert!(out1.restart_failure.is_none());
        let deferred = crate::lifecycle::read_judged_record(&p)
            .await
            .unwrap()
            .expect("deferred record");
        assert!(deferred.deferred_ports);

        // Ports reverted to the running baseline's; the next fetch changes
        // the profile endpoint, so the ordinary verdict authorizes again.
        let mut reverted = read_app_state_or_skip(&p).await.unwrap();
        reverted.settings.local_socks_port = None;
        seed_app_state(&p, &reverted).await.unwrap();

        let mut fetched2 = crate::testutil::vless_at(9443);
        fetched2.meta_mut().id = id.clone();
        fetched2.meta_mut().sub_id = Some("s1".into());
        let lc2 = RecordingLifecycle::running(&id)
            .with_baseline(baseline)
            .with_platform(p.sibling());
        let out2 = apply(
            &p,
            &lc2,
            &StateWriteLock::new(),
            &stored,
            vec![fetched2],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("second refresh commits");
        assert!(out2.restart_failure.is_none(), "{:?}", out2.restart_failure);
        assert_eq!(
            lc2.installed.lock().unwrap().len(),
            1,
            "reverted ports authorize the install"
        );
        let record = crate::lifecycle::read_judged_record(&p)
            .await
            .unwrap()
            .unwrap();
        assert!(!record.deferred_ports, "re-judged record is authorized");
    }

    #[tokio::test]
    async fn a_deferred_successor_while_dead_updates_the_record_and_stays_deferred() {
        let (p, _d) = TestPlatform::new();
        let mut a = crate::testutil::vless_at(443);
        a.meta_mut().id = "a".into();
        a.meta_mut().sub_id = Some("s1".into());
        let mut state = default_app_state();
        state.subscriptions = vec![sub("s1", "u")];
        state.profiles = vec![a];
        state.active_id = Some("a".into());
        seed_app_state(&p, &state).await.unwrap();
        let stored = sub("s1", "u");
        let seeded = read_app_state_or_skip(&p).await.unwrap();
        let baseline_a = baseline_for(&p, &seeded, "a").await;

        // Pending ports edit, then a refresh whose replacement defers.
        let mut edited = seeded.clone();
        edited.settings.local_socks_port = Some(21080);
        seed_app_state(&p, &edited).await.unwrap();
        let mut fetched_b = crate::testutil::vless_at(8443);
        fetched_b.meta_mut().id = "b1".into();
        fetched_b.meta_mut().sub_id = Some("s1".into());
        let lc1 = RecordingLifecycle::running("a")
            .with_baseline(baseline_a)
            .with_platform(p.sibling());
        let out1 = apply(
            &p,
            &lc1,
            &StateWriteLock::new(),
            &stored,
            vec![fetched_b],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("first refresh commits");
        assert!(out1.restart_failure.is_none(), "{:?}", out1.restart_failure);
        assert!(
            lc1.installed.lock().unwrap().is_empty(),
            "deferred: nothing installs"
        );
        let record1 = crate::lifecycle::read_judged_record(&p)
            .await
            .unwrap()
            .unwrap();
        assert!(record1.deferred_ports);

        // The core dies (nothing running, no baseline) and the next fetch
        // re-creates the replacement as B-prime with a changed endpoint:
        // the record must update to B-prime and stay deferred.
        let mut fetched_b2 = crate::testutil::vless_at(9443);
        fetched_b2.meta_mut().id = "b2".into();
        fetched_b2.meta_mut().sub_id = Some("s1".into());
        let lc2 = RecordingLifecycle::new().with_platform(p.sibling());
        let out2 = apply(
            &p,
            &lc2,
            &StateWriteLock::new(),
            &stored,
            vec![fetched_b2],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("second refresh commits");
        assert!(out2.restart_failure.is_none(), "{:?}", out2.restart_failure);
        assert!(
            lc2.installed.lock().unwrap().is_empty(),
            "dead-core deferred successor must not install"
        );
        let record2 = crate::lifecycle::read_judged_record(&p)
            .await
            .unwrap()
            .unwrap();
        assert!(
            record2.deferred_ports,
            "still deferred after successor update"
        );
        assert_ne!(
            record2.config_hash, record1.config_hash,
            "record updated to B-prime"
        );
        assert_eq!(record2.root, ActiveTarget::profile("b2"));
    }

    #[tokio::test]
    async fn a_missing_successor_without_a_record_still_stops() {
        let (p, _d) = TestPlatform::new();
        let id = seed_running_profile(&p, 443).await;
        let stored = sub("s1", "u");
        let seeded = read_app_state_or_skip(&p).await.unwrap();
        let baseline = baseline_for(&p, &seeded, &id).await;

        // The fetch replaces the sub profile with an unrelated identity; the
        // running profile has no successor and no record ever pointed at one.
        let mut other = crate::testutil::vless_at(9555);
        other.meta_mut().id = "other".into();
        other.meta_mut().remarks = "Elsewhere".into();
        other.meta_mut().sub_id = Some("s1".into());
        let lc = RecordingLifecycle::running(&id)
            .with_baseline(baseline)
            .with_platform(p.sibling());
        let out = apply(
            &p,
            &lc,
            &StateWriteLock::new(),
            &stored,
            vec![other],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("apply commits");
        assert!(out.restart_failure.is_none(), "{:?}", out.restart_failure);
        assert!(
            lc.calls.lock().unwrap().iter().any(|c| c == "teardown"),
            "no successor and no record: ordinary Stop"
        );
        assert!(lc.installed.lock().unwrap().is_empty());
    }
}
