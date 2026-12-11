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
use kasumi_core::core_config::{
    CoreConfig, active_config_changed, build_core_config_for_group, build_core_config_for_state,
};
use kasumi_core::data_path_plan::HostTraits;
use kasumi_core::import_input::{is_encrypted_url, subscription_fetch_url};
use kasumi_core::mutate::rename_owned_group;
use kasumi_core::profile::Profile;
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
                    Ok(Some(committed)) => {
                        ks_info!(AREA, "sub-update {}: applied {count} profiles", sub.remarks);
                        // The provider may have renamed it.
                        let remarks = committed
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
            drop(_g);
            match applied {
                Ok(Some(out)) => {
                    if let Some(failure) = out.restart_failure {
                        return Err(CommandError {
                            code: CommandErrorCode::RestartFailed,
                            message: format!("subscription refreshed, but {failure}"),
                        });
                    }
                    Ok(SubscriptionOutcome::Committed(out.committed))
                }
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
/// What an apply committed, plus the automatic restart's outcome: a failed
/// proxy-group restart is a distinct runtime failure alongside the committed
/// snapshot (the refreshed state is on disk either way), never a fetch failure.
#[derive(Debug)]
pub(crate) struct ApplyOutcome {
    committed: crate::state::CommittedState,
    restart_failure: Option<String>,
}

impl ApplyOutcome {
    pub(crate) fn into_committed(self) -> crate::state::CommittedState {
        self.committed
    }
}

impl std::ops::Deref for ApplyOutcome {
    type Target = crate::state::CommittedState;
    fn deref(&self) -> &Self::Target {
        &self.committed
    }
}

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
                    updated.warnings.clone_from(&o.warnings);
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
        let mut next = out.state;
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
    // is the persisted state. Acting on it (restart/stop) waits for the release
    // — the lifecycle path takes its own locks and must not be entered holding
    // this one. The generic runtime reconciliation runs after the release
    // through the one committed-state path, whose revision guard keeps a stale
    // completion from clearing a decision a newer save took in the gap.
    //
    // The restart is about the core, not about the selection: a switch the user
    // saved but has not started stays theirs, and a refresh that leaves the
    // running profile as it was must not interrupt it.
    enum RefreshAction {
        Nothing,
        RestartProfile(String),
        /// Restart this named proxy group as the root, whatever the saved
        /// selection is by the time the restart runs.
        RestartGroup(String),
        Stop,
    }
    let action = if let Some(group_id) = lifecycle.running_group_id().await {
        // A running group root names no profile, so the profile verdict below
        // must not read it as a vanished profile and stop the core. Compare
        // the running group's own build before/after instead, and restart
        // only while that group is still the active target — a saved switch
        // away from it stays the user's to start, as with profiles.
        let still_active = matches!(
            &next.active_target,
            Some(kasumi_core::proxy_group::ActiveTarget::ProxyGroup { id }) if *id == group_id
        );
        if !still_active {
            RefreshAction::Nothing
        } else {
            match group_refresh_verdict(
                &current,
                &next,
                &group_id,
                platform.host_traits(),
                &refreshed,
                lifecycle.running_config().await.as_ref(),
                lifecycle.group_refresh_retry_pending(&group_id).await,
            ) {
                GroupRefreshVerdict::Changed => RefreshAction::RestartGroup(group_id),
                GroupRefreshVerdict::Unchanged => RefreshAction::Nothing,
                GroupRefreshVerdict::ReplacementInvalid(error) => {
                    // The refreshed group no longer builds. Keep the working
                    // core running (the reconcile below flags the restart
                    // pending) instead of tearing it down into a failed
                    // start, and say so plainly.
                    ks_error!(
                        AREA,
                        "subscription refresh left the running proxy group \
                         \"{group_id}\" untouched: the refreshed config does \
                         not build: {error} (restart pending)"
                    );
                    RefreshAction::Nothing
                }
            }
        }
    } else {
        match lifecycle.running_profile_id().await {
            Some(running_id) => {
                // Where the profile the core dials points after the refresh: the same map
                // that renames this subscription's re-created profiles, so an equivalent
                // fetch moves the core to the replacement instead of leaving it on an id
                // that is gone.
                let next_id = refreshed
                    .get(&running_id)
                    .cloned()
                    .unwrap_or_else(|| Some(running_id.clone()))
                    .filter(|id| next.profiles.iter().any(|p| p.meta().id == *id));
                // A replacement under a new id is a restart even when the build is
                // identical — the core has to be started from the profile that now stands
                // for it — unless that profile is the selection, which the status hands
                // the running core to without a reconnect.
                let moved = next_id.as_deref() != Some(running_id.as_str())
                    && current.active_id.as_deref() != Some(running_id.as_str());
                // A lost required hop in any group the running profile's
                // rules reach must not restart — including when the profile
                // was replaced under a new id (`moved` skips config_changed):
                // the working core stays, reconciliation flags it pending.
                let lost_hop = current
                    .profiles
                    .iter()
                    .find(|p| p.meta().id == running_id)
                    .map(|running| {
                        profile_reachable_group_ids(&current, running)
                            .iter()
                            .any(|gid| {
                                lost_required_hop(&current, &next, gid, &refreshed)
                                    || has_dangling_hop(&next, gid)
                            })
                    })
                    .unwrap_or(false);
                if lost_hop {
                    ks_error!(
                        AREA,
                        "subscription refresh left the running profile untouched: \
                         a reachable proxy-group member lost a required chain hop \
                         (restart pending)"
                    );
                    RefreshAction::Nothing
                } else if moved
                    || config_changed(
                        &current,
                        &running_id,
                        &next,
                        next_id.as_deref(),
                        platform.host_traits(),
                        &refreshed,
                    )
                {
                    match next_id {
                        Some(id) => RefreshAction::RestartProfile(id),
                        None => RefreshAction::Stop,
                    }
                } else {
                    RefreshAction::Nothing
                }
            }
            None => {
                // Nothing runs (a previous group restart tore the old core
                // down, then failed): recover the interrupted group only when
                // its retry marker is still recorded and it remains the
                // selected target — ordinary stopped refreshes stay inactive.
                let selected_group = match &next.active_target {
                    Some(kasumi_core::proxy_group::ActiveTarget::ProxyGroup { id }) => {
                        Some(id.clone())
                    }
                    _ => None,
                };
                match selected_group {
                    Some(gid) if lifecycle.group_refresh_retry_pending(&gid).await => {
                        match group_refresh_verdict(
                            &current,
                            &next,
                            &gid,
                            platform.host_traits(),
                            &refreshed,
                            None,
                            true,
                        ) {
                            GroupRefreshVerdict::Changed => RefreshAction::RestartGroup(gid),
                            _ => RefreshAction::Nothing,
                        }
                    }
                    _ => RefreshAction::Nothing,
                }
            }
        }
    };
    drop(write);
    lifecycle.reconcile_committed(&committed).await;
    // Build-before-teardown in the lifecycle means a failed replacement
    // build leaves the working core running; surface the failure instead
    // of reporting the refresh as applied with no core behind it.
    let action_result = match &action {
        RefreshAction::Nothing => Ok(()),
        RefreshAction::RestartProfile(id) => lifecycle.restart(Some(id.clone())).await,
        RefreshAction::RestartGroup(group_id) => lifecycle.restart_group(group_id).await,
        RefreshAction::Stop => lifecycle.stop().await,
    };
    let mut restart_failure = None;
    if let Err(e) = &action_result {
        ks_error!(AREA, "subscription refresh restart failed: {e}");
        // A failed automatic group restart is a runtime outcome distinct
        // from the fetch/commit (which succeeded and is on disk): record the
        // retry marker so the next refresh retries it, and carry the failure
        // alongside the committed snapshot for the caller to report.
        if let RefreshAction::RestartGroup(group_id) = &action {
            lifecycle.mark_group_refresh_retry(group_id).await;
            restart_failure = Some(format!("restarting proxy group \"{group_id}\" failed: {e}"));
        }
    } else if let RefreshAction::RestartGroup(group_id) = &action {
        lifecycle.clear_group_refresh_retry(group_id).await;
    }
    Ok(Some(ApplyOutcome {
        committed,
        restart_failure,
    }))
}

/// Rebuild the active profile's config before/after the update and report whether
/// it differs — an unchanged re-fetch must not churn the connection.
fn config_changed(
    prev: &AppState,
    prev_id: &str,
    next: &AppState,
    next_id: Option<&str>,
    host: HostTraits,
    refreshed: &HashMap<String, Option<String>>,
) -> bool {
    let old = prev.profiles.iter().find(|p| p.meta().id == prev_id);
    let new = next_id.and_then(|id| next.profiles.iter().find(|p| p.meta().id == id));
    if old.is_none() || new.is_none() {
        return true; // can't compare → restart to be safe
    }
    // Same lost-hop protection as the group-root verdict, for groups this
    // profile's rules target: report unchanged (no restart; reconciliation
    // flags the replacement pending) instead of rebuilding without the hop.
    if let Some(old_profile) = old
        && profile_reachable_group_ids(prev, old_profile)
            .iter()
            .any(|gid| lost_required_hop(prev, next, gid, refreshed) || has_dangling_hop(next, gid))
    {
        return false;
    }
    // State-aware builds so reachable proxy groups compile the same way the
    // launch path builds them; an unchanged group config must not churn.
    let prev_cfg = build_core_config_for_state(prev, Some(prev_id), "", host);
    let next_cfg = build_core_config_for_state(next, next_id, "", host);
    match (prev_cfg, next_cfg) {
        (Ok(a), Ok(b)) => active_config_changed(&a, &b),
        _ => true, // a build failed → don't risk leaving a stale config
    }
}

/// How a refresh treats the running proxy group: its build changed and must
/// restart, it is unchanged, or the refreshed group no longer builds at all
/// (the working core stays up and the restart stays pending instead of
/// tearing it down into a failed start).
enum GroupRefreshVerdict {
    Changed,
    Unchanged,
    ReplacementInvalid(String),
}

/// Compare the running group's build before/after a refresh: the same group
/// built from each state, so an unchanged re-fetch must not churn the
/// connection and a changed member set must restart it.
/// Whether a refresh removed a `via` hop that a reachable group member (or
/// its chain) required, without rebinding it to an equivalent profile. The
/// apply pipeline clears such `via`s, so the refreshed config would happily
/// build with the member connecting directly — silently dropping the chain
/// the user configured. Detected by pairing each prev-reachable profile with
/// its next counterpart (same id, else same identity) and comparing `via`
/// presence; a member that vanished entirely is a legitimate change, not a
/// lost hop.
fn lost_required_hop(
    prev: &AppState,
    next: &AppState,
    group_id: &str,
    refreshed: &HashMap<String, Option<String>>,
) -> bool {
    let Some(group) = prev.proxy_groups.iter().find(|g| g.id == group_id) else {
        return false;
    };
    let Ok(resolved) = kasumi_core::proxy_group::resolve_proxy_group_members(prev, group) else {
        return false;
    };
    // Counterparts are located through the refresh mapping first (a member
    // re-created under a new id maps old -> new; a member the refresh dropped
    // maps to None and is a legitimate removal, not a lost hop). Only when
    // the mapping is silent does the same-id / identity search apply, and
    // identity matches are restricted to the group's own next members so an
    // unrelated standalone profile can never stand in as the counterpart.
    let next_group = next.proxy_groups.iter().find(|g| g.id == group_id);
    let next_member_ids: std::collections::HashSet<String> = next_group
        .and_then(|g| kasumi_core::proxy_group::resolve_proxy_group_members(next, g).ok())
        .map(|r| {
            r.members
                .iter()
                .filter_map(|m| m.profile_id.clone())
                .collect()
        })
        .unwrap_or_default();
    let counterpart_of = |p_prev: &Profile| -> Option<&Profile> {
        let pid = p_prev.meta().id.as_str();
        let by_identity_among_members = |p_prev: &Profile| {
            let wanted = kasumi_core::proxy_group::ProfileIdentity::from_profile(p_prev);
            next.profiles.iter().find(|p| {
                next_member_ids.contains(p.meta().id.as_str())
                    && kasumi_core::proxy_group::ProfileIdentity::from_profile(p) == wanted
            })
        };
        match refreshed.get(pid) {
            // Mapped to a replacement id: use it when it survived; when
            // deduplication folded it into another member, that survivor
            // (a next-group member with the same identity) is the counterpart
            // whose chain must be checked — a true removal maps to None.
            Some(Some(new_id)) => next
                .profiles
                .iter()
                .find(|p| p.meta().id == *new_id)
                .or_else(|| by_identity_among_members(p_prev)),
            Some(None) => None,
            None => next
                .profiles
                .iter()
                .find(|p| p.meta().id == pid)
                .or_else(|| by_identity_among_members(p_prev)),
        }
    };
    let mut reachable: Vec<String> = resolved
        .members
        .iter()
        .filter_map(|m| m.profile_id.clone())
        .collect();
    let mut i = 0;
    while i < reachable.len() {
        let id = reachable[i].clone();
        i += 1;
        if let Some(p) = prev.profiles.iter().find(|p| p.meta().id == id)
            && let Some(via) = &p.meta().via
            && !reachable.contains(via)
        {
            reachable.push(via.clone());
        }
    }
    for id in reachable {
        let Some(p_prev) = prev.profiles.iter().find(|p| p.meta().id == id) else {
            continue;
        };
        if p_prev.meta().via.is_none() {
            continue;
        }
        if let Some(n) = counterpart_of(p_prev)
            && n.meta().via.is_none()
        {
            return true;
        }
    }
    false
}

fn has_dangling_hop(state: &AppState, group_id: &str) -> bool {
    let Some(group) = state.proxy_groups.iter().find(|g| g.id == group_id) else {
        return false;
    };
    let Ok(resolved) = kasumi_core::proxy_group::resolve_proxy_group_members(state, group) else {
        return false;
    };
    let mut queue: Vec<String> = resolved
        .members
        .iter()
        .filter_map(|m| m.profile_id.clone())
        .collect();
    let mut seen: std::collections::HashSet<String> = queue.iter().cloned().collect();
    while let Some(id) = queue.pop() {
        let Some(p) = state.profiles.iter().find(|p| p.meta().id == id) else {
            continue;
        };
        if let Some(via) = &p.meta().via {
            if !state.profiles.iter().any(|q| &q.meta().id == via) {
                return true;
            }
            if seen.insert(via.clone()) {
                queue.push(via.clone());
            }
        }
    }
    false
}

/// Every group a refresh restart must not lose a required hop for: the group
/// root itself plus groups the default route's rules target (they compile
/// into the same launch).
fn refresh_guard_groups(next: &AppState, root_group_id: &str) -> Vec<String> {
    let mut ids = vec![root_group_id.to_string()];
    let Some(root_group) = next.proxy_groups.iter().find(|g| g.id == root_group_id) else {
        return ids;
    };
    let rules = if next.settings.routing_mode == kasumi_core::state::RoutingMode::Rules {
        kasumi_core::route::resolve_default_route(next)
    } else {
        Vec::new()
    };
    // The compiler's own reachability (active target + enabled renderable
    // rules for this engine), not flattened rules: disabled or unrenderable
    // rules must not extend the guard to groups the launch never compiles.
    if let Ok(plan) = kasumi_core::group_compile::compile_proxy_groups(
        next,
        root_group.engine,
        next.active_target.as_ref(),
        &rules,
    ) {
        for g in &plan.groups {
            if !ids.contains(&g.id) {
                ids.push(g.id.clone());
            }
        }
    } else {
        for rule in &rules {
            if rule.enabled
                && let Some(gid) = rule.route_target().group_id()
                && !ids.iter().any(|g| g == gid)
            {
                ids.push(gid.to_string());
            }
        }
    }
    ids
}

/// Groups reachable from `profile`'s route in `state`, by the compiler's own
/// calculation (falling back to enabled flattened rule targets if the plan
/// cannot compile against this state).
fn profile_reachable_group_ids(state: &AppState, profile: &Profile) -> Vec<String> {
    let rules = kasumi_core::route::resolve_route(state, profile);
    if let Ok(engine) = kasumi_core::core::resolve_core(profile, &state.settings, &state.profiles)
        && let Ok(plan) = kasumi_core::group_compile::compile_proxy_groups(
            state,
            engine,
            Some(&kasumi_core::proxy_group::ActiveTarget::profile(
                profile.meta().id.clone(),
            )),
            &rules,
        )
    {
        return plan.groups.iter().map(|g| g.id.clone()).collect();
    }
    let mut ids: Vec<String> = Vec::new();
    for rule in &rules {
        if rule.enabled
            && let Some(gid) = rule.route_target().group_id()
            && !ids.iter().any(|g| g == gid)
        {
            ids.push(gid.to_string());
        }
    }
    ids
}

fn group_refresh_verdict(
    prev: &AppState,
    next: &AppState,
    group_id: &str,
    host: HostTraits,
    refreshed: &HashMap<String, Option<String>>,
    running: Option<&CoreConfig>,
    retry_pending: bool,
) -> GroupRefreshVerdict {
    // The root group and every default-route group compiled into the same
    // launch must keep their required hops — whether this refresh removed
    // one (diff) or an earlier one already did (dangling in `next` itself).
    if refresh_guard_groups(next, group_id)
        .iter()
        .any(|gid| lost_required_hop(prev, next, gid, refreshed) || has_dangling_hop(next, gid))
    {
        return GroupRefreshVerdict::ReplacementInvalid(format!(
            "proxy group \"{group_id}\" member lost a required chain hop"
        ));
    }
    let next_cfg = match build_core_config_for_group(next, group_id, "", host) {
        Ok(cfg) => cfg,
        Err(e) => return GroupRefreshVerdict::ReplacementInvalid(e),
    };
    // A change this fetch introduced always restarts. A difference from the
    // running build alone does not: it can be an unrelated pending settings
    // edit the user has not started yet. It retries only a recorded refresh
    // restart that never applied (marker set when that restart failed), so
    // an identical re-fetch after a successful restart stays Unchanged.
    let changed_by_fetch = match build_core_config_for_group(prev, group_id, "", host) {
        Ok(prev_cfg) => active_config_changed(&prev_cfg, &next_cfg),
        Err(_) => true,
    };
    if changed_by_fetch {
        // The candidate is already running (a save moved the selection back
        // to what runs): restarting onto it would only churn the connection.
        if running.is_some_and(|running| !active_config_changed(running, &next_cfg)) {
            return GroupRefreshVerdict::Unchanged;
        }
        return GroupRefreshVerdict::Changed;
    }
    if retry_pending && running.is_none_or(|running| active_config_changed(running, &next_cfg)) {
        return GroupRefreshVerdict::Changed;
    }
    GroupRefreshVerdict::Unchanged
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

    struct RecordingLifecycle {
        calls: StdMutex<Vec<String>>,
        /// The profile the core is dialing, as the real service knows it.
        running: Option<String>,
        /// The proxy group the core is running from, when it runs a group root.
        running_group: Option<String>,
        /// When set, reconciliation first persists this state — a selection
        /// change landing in the gap between refresh verdict and restart.
        gap_platform: Option<std::sync::Arc<TestPlatform>>,
        gap_state: Option<AppState>,
    }

    impl RecordingLifecycle {
        fn new() -> Self {
            Self {
                calls: StdMutex::new(vec![]),
                running: None,
                running_group: None,
                gap_platform: None,
                gap_state: None,
            }
        }

        /// A lifecycle over a core dialing `id`.
        fn running(id: &str) -> Self {
            Self {
                running: Some(id.into()),
                ..Self::new()
            }
        }

        /// A lifecycle over a core running the proxy group `id`.
        fn running_group(id: &str) -> Self {
            Self {
                running_group: Some(id.into()),
                ..Self::new()
            }
        }

        /// A group-root lifecycle that, at reconciliation time (after the
        /// refresh verdict, before its restart runs), persists `gap_state`
        /// as the saved selection.
        fn running_group_with_gap(
            id: &str,
            platform: std::sync::Arc<TestPlatform>,
            gap_state: AppState,
        ) -> Self {
            Self {
                running_group: Some(id.into()),
                gap_platform: Some(platform),
                gap_state: Some(gap_state),
                ..Self::new()
            }
        }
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
        async fn restart_group(&self, group_id: &str) -> Result<(), String> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("restart-group:{group_id}"));
            Ok(())
        }
        async fn reload_app_filter(&self) -> Result<(), String> {
            self.calls.lock().unwrap().push("reload".into());
            Ok(())
        }
        async fn running_profile_id(&self) -> Option<String> {
            self.running.clone()
        }
        async fn running_group_id(&self) -> Option<String> {
            self.running_group.clone()
        }
        async fn reconcile_committed(&self, committed: &crate::state::CommittedState) {
            if let (Some(platform), Some(state)) = (&self.gap_platform, &self.gap_state) {
                crate::state::seed_app_state(platform.as_ref(), state)
                    .await
                    .unwrap();
            }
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
        async fn stop(&self) -> Result<(), String> {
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
        .into_committed()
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
        .into_committed()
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

    /// A state whose active target is a manual Xray proxy group with one
    /// subscription member (`m`) and one manual member, for the group-root
    /// refresh verdicts below.
    fn group_root_state() -> (AppState, Subscription) {
        use kasumi_core::proxy_group::{
            ActiveTarget, ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership,
            ProxyGroupMode, ProxyGroupOrigin,
        };
        let mut member = sample_vless();
        member.meta_mut().id = "m".into();
        member.meta_mut().remarks = "Member".into();
        member.meta_mut().sub_id = Some("s1".into());
        member.meta_mut().group_id = BASE_GROUP_ID.into();
        let mut other = sample_vless();
        other.meta_mut().id = "other".into();
        other.meta_mut().remarks = "Other".into();
        other.meta_mut().group_id = BASE_GROUP_ID.into();
        let member_of = |key: &str, p: &kasumi_core::profile::Profile| ProxyGroupMember {
            key: key.into(),
            profile_id: Some(p.meta().id.clone()),
            identity: ProfileIdentity::from_profile(p),
            source_tag: None,
        };
        let mut state = default_app_state();
        let stored = sub("s1", "u");
        state.subscriptions = vec![stored.clone()];
        state.profiles = vec![member.clone(), other.clone()];
        state.proxy_groups = vec![ProxyGroup {
            id: "pg1".into(),
            name: "Group".into(),
            engine: kasumi_core::enums::CoreEngine::Xray,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![member_of("k-m", &member), member_of("k-other", &other)],
            selected_member_key: Some("k-m".into()),
            probe_url: None,
            probe_interval_secs: None,
        }];
        state.active_target = Some(ActiveTarget::proxy_group("pg1"));
        (state, stored)
    }

    /// The subscription member as re-fetched: same endpoint identity, the
    /// given SNI (`s` in the stored copy).
    fn refreshed_member(sni: &str) -> kasumi_core::profile::Profile {
        let mut p = kasumi_core::share::parse_share_link(
        &format!(
            "vless://11111111-1111-1111-1111-111111111111@e.example:443?type=tcp&security=tls&sni={sni}#Member"
        ),
        None,
    )
    .unwrap();
        p.meta_mut().id = "m".into();
        p.meta_mut().group_id = BASE_GROUP_ID.into();
        p
    }

    #[tokio::test]
    async fn a_refresh_changing_a_running_group_member_restarts_the_group() {
        let (p, _d) = TestPlatform::new();
        let (mut state, stored) = group_root_state();
        state.active_id = None;
        seed_app_state(&p, &state).await.unwrap();

        // The core runs the group root: it names no profile. The refresh
        // changes a member's SNI, so the group's build changes.
        let lc = RecordingLifecycle::running_group("pg1");
        let next = apply(
            &p,
            &lc,
            &StateWriteLock::new(),
            &stored,
            vec![refreshed_member("other")],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("apply succeeds")
        .into_committed()
        .state;

        // Restarted as the active target — never stopped as a vanished profile.
        assert_eq!(
            *lc.calls.lock().unwrap(),
            ["reconciled:SubscriptionApply:-", "restart-group:pg1"]
        );
        assert!(matches!(
            next.active_target,
            Some(kasumi_core::proxy_group::ActiveTarget::ProxyGroup { id }) if id == "pg1"
        ));
    }

    #[tokio::test]
    async fn a_refresh_leaving_a_running_group_unchanged_never_restarts_or_stops() {
        let (p, _d) = TestPlatform::new();
        let (state, stored) = group_root_state();
        seed_app_state(&p, &state).await.unwrap();

        // Identical re-fetch of the group member: the build is unchanged.
        let lc = RecordingLifecycle::running_group("pg1");
        apply(
            &p,
            &lc,
            &StateWriteLock::new(),
            &stored,
            vec![refreshed_member("s")],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("apply succeeds");

        assert_eq!(
            *lc.calls.lock().unwrap(),
            ["reconciled:SubscriptionApply:-"]
        );
    }

    #[tokio::test]
    async fn a_refresh_breaking_a_running_group_keeps_the_working_core() {
        let (p, _d) = TestPlatform::new();
        let (state, stored) = group_root_state();
        seed_app_state(&p, &state).await.unwrap();

        // The refresh empties the subscription: the group's member is gone
        // and the refreshed group no longer builds. The working core must
        // not be torn down into that failed restart.
        let lc = RecordingLifecycle::running_group("pg1");
        apply(
            &p,
            &lc,
            &StateWriteLock::new(),
            &stored,
            vec![],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("apply succeeds");

        assert_eq!(
            *lc.calls.lock().unwrap(),
            ["reconciled:SubscriptionApply:-"]
        );
    }

    #[tokio::test]
    async fn a_selection_change_in_the_gap_does_not_retarget_the_group_restart() {
        let (p, _d) = TestPlatform::new();
        let (state, stored) = group_root_state();
        seed_app_state(&p, &state).await.unwrap();
        let platform = std::sync::Arc::new(p);
        // In the gap after the verdict, the saved selection switches to the
        // other profile: an active-target restart would start that instead
        // of the judged group.
        let mut gap_state = state.clone();
        gap_state.active_target = None;
        gap_state.active_id = Some("other".into());
        let lc = RecordingLifecycle::running_group_with_gap("pg1", platform.clone(), gap_state);
        apply(
            &*platform,
            &lc,
            &StateWriteLock::new(),
            &stored,
            vec![refreshed_member("other")],
            None,
            false,
        )
        .await
        .unwrap()
        .expect("apply succeeds");

        assert_eq!(
            *lc.calls.lock().unwrap(),
            ["reconciled:SubscriptionApply:-", "restart-group:pg1"]
        );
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
        .into_committed()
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
        .into_committed()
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
        .into_committed()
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
        .into_committed()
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
        .into_committed()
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
            .into_committed()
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
        .into_committed()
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
        .into_committed()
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
        .into_committed()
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
        .into_committed()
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
        .into_committed()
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
        .into_committed()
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
        .into_committed()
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
        .into_committed()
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

    /// A state whose group `pg1` has member `e` dialing through hop `h`.
    fn group_with_hop_state() -> AppState {
        use kasumi_core::enums::CoreEngine;
        use kasumi_core::proxy_group::{
            ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership, ProxyGroupMode,
            ProxyGroupOrigin,
        };
        let mut hop = sample_vless();
        hop.meta_mut().id = "h".into();
        let mut e = sample_vless();
        e.meta_mut().id = "e".into();
        e.meta_mut().via = Some("h".into());
        let member = |key: &str, p: &Profile| ProxyGroupMember {
            key: key.into(),
            profile_id: Some(p.meta().id.clone()),
            identity: ProfileIdentity::from_profile(p),
            source_tag: None,
        };
        let mut state = default_app_state();
        state.profiles = vec![e.clone(), hop];
        state.proxy_groups = vec![ProxyGroup {
            id: "pg1".into(),
            name: "Group".into(),
            engine: CoreEngine::SingBox,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![member("k-e", &e)],
            selected_member_key: Some("k-e".into()),
            probe_url: None,
            probe_interval_secs: None,
        }];
        state
    }

    #[test]
    fn refresh_verdict_refuses_restart_when_member_loses_required_hop() {
        let host = HostTraits {
            proxy_modes: false,
            app_routing: kasumi_core::data_path_plan::AppRouting::PerProcess,
        };
        let prev = group_with_hop_state();
        // The refresh removed hop `h`; the pipeline cleared e's via.
        let mut next = prev.clone();
        next.profiles.retain(|p| p.meta().id != "h");
        next.profiles[0].meta_mut().via = None;
        assert!(matches!(
            group_refresh_verdict(&prev, &next, "pg1", host, &HashMap::new(), None, false),
            GroupRefreshVerdict::ReplacementInvalid(_)
        ));
        // A later refresh compares against the already-cleared state: the
        // dangling condition must still refuse (via preserved by fixup).
        let mut dangling = prev.clone();
        dangling.profiles.retain(|p| p.meta().id != "h");
        assert!(has_dangling_hop(&dangling, "pg1"));
        assert!(matches!(
            group_refresh_verdict(
                &dangling,
                &dangling.clone(),
                "pg1",
                host,
                &HashMap::new(),
                None,
                false
            ),
            GroupRefreshVerdict::ReplacementInvalid(_)
        ));
        // Rebinding the hop (via points at a present profile) proceeds.
        let rebound = prev.clone();
        assert!(matches!(
            group_refresh_verdict(&prev, &rebound, "pg1", host, &HashMap::new(), None, false),
            GroupRefreshVerdict::Unchanged
        ));
        assert!(!has_dangling_hop(&rebound, "pg1"));
    }

    #[test]
    fn refresh_verdict_checks_default_route_groups_not_only_root() {
        let host = HostTraits {
            proxy_modes: false,
            app_routing: kasumi_core::data_path_plan::AppRouting::PerProcess,
        };
        // pg1's member e1 rides hop h1 (kept); pg2's member e2 rides hop h2
        // (removed by the refresh). Only pg2 loses its hop, so a verdict
        // invalid result can only come from checking the routed group.
        let mut prev = group_with_hop_state();
        let mut h2 = sample_vless();
        h2.meta_mut().id = "h2".into();
        let mut e2 = sample_vless();
        e2.meta_mut().id = "e2".into();
        e2.meta_mut().via = Some("h2".into());
        prev.profiles.push(h2);
        prev.profiles.push(e2.clone());
        let mut pg2 = prev.proxy_groups[0].clone();
        pg2.id = "pg2".into();
        pg2.members = vec![kasumi_core::proxy_group::ProxyGroupMember {
            key: "k-e2".into(),
            profile_id: Some("e2".into()),
            identity: kasumi_core::proxy_group::ProfileIdentity::from_profile(&e2),
            source_tag: None,
        }];
        pg2.selected_member_key = Some("k-e2".into());
        prev.proxy_groups.push(pg2);
        prev.settings.routing_mode = kasumi_core::state::RoutingMode::Rules;
        prev.active_target = Some(kasumi_core::proxy_group::ActiveTarget::proxy_group("pg1"));
        let routing_rule = kasumi_core::state::RoutingRule {
            id: "r1".into(),
            remarks: "to pg2".into(),
            enabled: true,
            outbound_tag: "group:pg2".into(),
            target: Some(kasumi_core::proxy_group::RouteTarget::proxy_group("pg2")),
            domain: Some(vec!["example.com".into()]),
            ip: None,
            port: None,
            network: None,
            protocol: None,
            process: None,
            package_name: None,
            source_ip: None,
        };
        let mut next = prev.clone();
        for state in [&mut prev, &mut next] {
            state.rule_blocks = vec![kasumi_core::route::RuleBlock {
                id: "b1".into(),
                name: "B".into(),
                rules: vec![routing_rule.clone()],
                source_sub_id: None,
            }];
            if let Some(def) = state
                .routes
                .iter_mut()
                .find(|r| r.id == kasumi_core::route::DEFAULT_ROUTE_ID)
            {
                def.blocks = vec![kasumi_core::route::RouteBlockRef {
                    block_id: "b1".into(),
                    enabled: true,
                }];
            }
        }
        // Control: with the rule disabled, pg2 is not reachable and the
        // (unchanged) root verdict is Unchanged.
        let mut no_rule = prev.clone();
        no_rule.rule_blocks[0].rules[0].enabled = false;
        assert!(matches!(
            group_refresh_verdict(
                &no_rule,
                &no_rule.clone(),
                "pg1",
                host,
                &HashMap::new(),
                None,
                false
            ),
            GroupRefreshVerdict::Unchanged
        ));
        // The refresh removes only h2 (pg2's hop) and clears e2's via.
        next.profiles.retain(|p| p.meta().id != "h2");
        if let Some(e2_next) = next.profiles.iter_mut().find(|p| p.meta().id == "e2") {
            e2_next.meta_mut().via = None;
        }
        assert!(
            refresh_guard_groups(&next, "pg1")
                .iter()
                .any(|g| g == "pg2")
        );
        assert!(matches!(
            group_refresh_verdict(&prev, &next, "pg1", host, &HashMap::new(), None, false),
            GroupRefreshVerdict::ReplacementInvalid(_)
        ));
    }
}
