use std::alloc::{Layout, alloc as std_alloc, dealloc as std_dealloc};
use std::ptr::NonNull;

use serde::{Deserialize, Serialize};

use kasumi_core::asset::{AssetDraftInput, validate_asset_draft};
use kasumi_core::chain::chain_candidates;
use kasumi_core::contract::{BackupRestored, HopConflict};
use kasumi_core::core::chain_conflicts;
use kasumi_core::core_config::resolve_core_resolutions;
use kasumi_core::data_path_plan::{AppRouting, HostTraits};
use kasumi_core::import_input::{resolve_import_text, withhold_unavailable};
use kasumi_core::mutate::{Backup, ImportMode, MutationIntent};
use kasumi_core::profile::{Profile, Protocol, switch_protocol, validate_profile};
use kasumi_core::request_identity::{AutoHwid, DeviceFacts, HwidSource, IdentityInput};
use kasumi_core::route::{
    Route, RuleBlock, analyze_rule_block, build_route_share, normalize_routes, parse_route_package,
    parse_routing_rules_json, resolve_route_assignments,
};
use kasumi_core::share::{export_share_link, extract_uris};
use kasumi_core::singbox_config::matches_every_connection;
use kasumi_core::state::{
    AdvancedSettings, AppState, Group, RoutingRule, Subscription, default_app_state,
};
use kasumi_core::sub_apply::{
    DedupScope, apply_profile_safety_filters, map_subscription_profiles, refreshed_ids,
};
use kasumi_core::sub_apply_pipeline::{SubApplyOptions, run_subscription_apply_pipeline};
use kasumi_core::sub_changes::routing_package;
use kasumi_core::sub_meta_types::RoutingImport;
use kasumi_core::sub_policy::check_subscription_url_security;

#[cfg(target_arch = "wasm32")]
mod wasm_random {
    use core::num::NonZeroU32;

    unsafe extern "C" {
        fn kasumi_wasm_random(ptr: *mut u8, len: usize) -> i32;
    }

    fn fill_random_ptr(ptr: *mut u8, len: usize) -> Result<(), i32> {
        if len == 0 {
            return Ok(());
        }
        // SAFETY: caller guarantees `ptr` is valid for `len` writable bytes.
        let rc = unsafe { kasumi_wasm_random(ptr, len) };
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    fn getrandom_02_custom(dest: &mut [u8]) -> Result<(), getrandom_02::Error> {
        fill_random_ptr(dest.as_mut_ptr(), dest.len()).map_err(|_| {
            let code = NonZeroU32::new(getrandom_02::Error::CUSTOM_START + 1)
                .expect("CUSTOM_START + 1 is non-zero");
            getrandom_02::Error::from(code)
        })
    }

    getrandom_02::register_custom_getrandom!(getrandom_02_custom);

    #[unsafe(no_mangle)]
    unsafe extern "Rust" fn __getrandom_v03_custom(
        dest: *mut u8,
        len: usize,
    ) -> Result<(), getrandom_04::Error> {
        fill_random_ptr(dest, len).map_err(|_| getrandom_04::Error::new_custom(1))
    }
}

#[derive(Debug, Deserialize, specta::Type)]
#[serde(tag = "op", rename_all = "camelCase")]
pub enum WasmRequest {
    ApplyMutation {
        state: Box<AppState>,
        intent: Box<MutationIntent>,
        #[serde(default, rename = "supportsProxyModes")]
        supports_proxy_modes: Option<bool>,
    },
    ImportBackup {
        state: Box<AppState>,
        #[specta(type = Box<AppState>)]
        backup: serde_json::Value,
        mode: ImportMode,
        #[serde(default, rename = "supportsProxyModes")]
        supports_proxy_modes: Option<bool>,
    },
    NormalizeRoutes {
        state: Box<AppState>,
    },
    NormalizeProfile {
        #[specta(type = Box<Profile>)]
        profile: serde_json::Value,
    },
    ResolveRouteAssignments {
        profiles: Vec<Profile>,
        routes: Vec<Route>,
    },
    SubOwnership {
        groups: Vec<Group>,
        profiles: Vec<Profile>,
        subscriptions: Vec<Subscription>,
        #[serde(rename = "subId")]
        sub_id: String,
    },
    ValidateProfile {
        profile: Box<Profile>,
    },
    SwitchProfileProtocol {
        profile: Box<Profile>,
        protocol: Protocol,
    },
    BuildRouteShare {
        route: Box<Route>,
        blocks: Vec<RuleBlock>,
        /// Stored profile ids of the exporting state, for the same
        /// stored-profile precedence as the backend command.
        #[serde(rename = "profileIds")]
        profile_ids: Vec<String>,
    },
    ParseRoutePackage {
        text: String,
    },
    RoutingPackage {
        routing: Box<RoutingImport>,
    },
    ValidateAssetDraft {
        draft: AssetDraftInput,
        #[serde(rename = "takenNames")]
        taken_names: Vec<String>,
    },
    AnalyzeRuleBlocks {
        blocks: Vec<RuleBlock>,
    },
    CatchAllRules {
        rules: Vec<RoutingRule>,
    },
    ParseRoutingRules {
        text: String,
    },
    ValidateFilterRegex {
        pattern: String,
    },
    CheckSubscriptionUrlSecurity {
        url: String,
    },
    ExtractShareUris {
        text: String,
    },
    ParseShareLinks {
        text: String,
        #[serde(default, rename = "groupId")]
        group_id: Option<String>,
    },
    BuildShareLink {
        profile: Box<Profile>,
    },
    ResolveImportInput {
        text: String,
        #[serde(default)]
        unavailable: Vec<Protocol>,
    },
    RevealSubscriptionUrl {
        url: String,
    },
    ResolveCores {
        profiles: Vec<Profile>,
        #[serde(rename = "storedProfiles")]
        stored_profiles: Vec<Profile>,
        settings: Box<AdvancedSettings>,
    },
    ChainCandidates {
        profile: Box<Profile>,
        #[serde(rename = "storedProfiles")]
        stored_profiles: Vec<Profile>,
    },
    ChainConflicts {
        profile: Box<Profile>,
        #[serde(rename = "storedProfiles")]
        stored_profiles: Vec<Profile>,
    },
    CheckLocalPorts {
        settings: Box<AdvancedSettings>,
        #[serde(default, rename = "supportsProxyModes")]
        supports_proxy_modes: bool,
    },
    ResolveRequestIdentity {
        state: Box<AppState>,
        #[serde(default, rename = "subId")]
        sub_id: Option<String>,
        #[serde(default)]
        input: Option<Box<IdentityInput>>,
        facts: Box<DeviceFacts>,
        #[serde(rename = "autoHwid")]
        auto_hwid: String,
        #[serde(rename = "autoHwidSource")]
        auto_hwid_source: HwidSource,
        #[serde(default, rename = "metaEntries")]
        meta_entries: Vec<(String, String)>,
        #[serde(default, rename = "unixSecs")]
        unix_secs: u64,
    },
    ApplySubscriptionProfiles {
        state: Box<AppState>,
        #[serde(rename = "subId")]
        sub_id: String,
        #[serde(rename = "freshRaw")]
        fresh_raw: Vec<Profile>,
        #[serde(rename = "fetchedAt")]
        fetched_at: String,
        /// Provider proxy groups the fetch imported. Absent on pre-group
        /// callers: their existing provider-owned groups stay untouched.
        #[serde(
            default,
            rename = "providerGroups",
            skip_serializing_if = "Option::is_none"
        )]
        provider_groups: Option<Vec<kasumi_core::singbox_import::ImportedProxyGroup>>,
    },
    /// Where each of the subscription's profile ids points in `fresh_raw`, by the
    /// same resolution a refresh applies (`sub_apply::refreshed_ids`).
    RefreshedProfileIds {
        state: Box<AppState>,
        #[serde(rename = "subId")]
        sub_id: String,
        #[serde(rename = "freshRaw")]
        fresh_raw: Vec<Profile>,
    },
    /// Resolve a proxy group's membership against the state (the same
    /// resolution the write fixups persist).
    ResolveProxyGroupMembers {
        state: Box<AppState>,
        #[serde(rename = "groupId")]
        group_id: String,
    },
    /// Every unresolved/invalid proxy-group reference in the state.
    ValidateProxyGroups {
        state: Box<AppState>,
    },
    /// The proxy groups a launch for the state's saved active root would
    /// materialize — the shared routing plan's reachable set only, so a
    /// group an inactive route names is not among them. Answers `[]` when
    /// nothing is selected or the plan materializes no group.
    MaterializedProxyGroups {
        state: Box<AppState>,
    },
    CheckReadiness {
        state: Box<AppState>,
        #[serde(default, rename = "profileId")]
        profile_id: Option<String>,
        #[serde(default, rename = "supportsProxyModes")]
        supports_proxy_modes: bool,
    },
}

#[derive(Serialize)]
struct WasmOk {
    ok: bool,
    value: serde_json::Value,
}

#[derive(Serialize)]
struct WasmErr {
    ok: bool,
    error: String,
}

fn run_mutation_in_memory(
    prev: &AppState,
    intent: &MutationIntent,
    supports_proxy_modes: Option<bool>,
) -> Result<AppState, String> {
    kasumi_core::mutate::run_mutation_in_memory(prev, intent, supports_proxy_modes.unwrap_or(false))
}

pub fn dispatch_request(req: WasmRequest) -> Result<serde_json::Value, String> {
    match req {
        WasmRequest::ApplyMutation {
            state,
            intent,
            supports_proxy_modes,
        } => {
            let next = run_mutation_in_memory(&state, &intent, supports_proxy_modes)?;
            serde_json::to_value(next).map_err(|e| e.to_string())
        }
        WasmRequest::ImportBackup {
            state,
            backup,
            mode,
            supports_proxy_modes,
        } => {
            let read = Backup::read(backup)?;
            let intent = MutationIntent::ImportBackup {
                incoming: Box::new(read.state),
                mode,
            };
            let next = run_mutation_in_memory(&state, &intent, supports_proxy_modes)?;
            serde_json::to_value(BackupRestored {
                state: next,
                skipped_profiles: read.skipped_profiles,
            })
            .map_err(|e| e.to_string())
        }
        WasmRequest::NormalizeRoutes { mut state } => {
            normalize_routes(&mut state);
            serde_json::to_value(*state).map_err(|e| e.to_string())
        }
        WasmRequest::NormalizeProfile { profile } => {
            let parsed: Profile = serde_json::from_value(profile).map_err(|e| e.to_string())?;
            serde_json::to_value(parsed).map_err(|e| e.to_string())
        }
        WasmRequest::ResolveRouteAssignments { profiles, routes } => {
            let state = AppState {
                profiles,
                routes,
                ..default_app_state()
            };
            serde_json::to_value(resolve_route_assignments(&state)).map_err(|e| e.to_string())
        }
        WasmRequest::SubOwnership {
            groups,
            profiles,
            subscriptions,
            sub_id,
        } => {
            let state = AppState {
                groups,
                profiles,
                subscriptions,
                ..default_app_state()
            };
            serde_json::to_value(kasumi_core::mutate::sub_ownership_info(&state, &sub_id))
                .map_err(|e| e.to_string())
        }
        WasmRequest::ValidateProfile { profile } => {
            serde_json::to_value(validate_profile(&profile)).map_err(|e| e.to_string())
        }
        WasmRequest::SwitchProfileProtocol { profile, protocol } => {
            serde_json::to_value(switch_protocol(&profile, protocol)).map_err(|e| e.to_string())
        }
        WasmRequest::BuildRouteShare {
            route,
            blocks,
            profile_ids,
        } => {
            let profile_ids: std::collections::HashSet<String> = profile_ids.into_iter().collect();
            serde_json::to_value(build_route_share(&route, &blocks, &profile_ids))
                .map_err(|e| e.to_string())
        }
        WasmRequest::ParseRoutePackage { text } => {
            serde_json::to_value(parse_route_package(&text)).map_err(|e| e.to_string())
        }
        WasmRequest::RoutingPackage { routing } => {
            serde_json::to_value(routing_package(&routing)).map_err(|e| e.to_string())
        }
        WasmRequest::ValidateAssetDraft { draft, taken_names } => {
            serde_json::to_value(validate_asset_draft(&draft, &taken_names))
                .map_err(|e| e.to_string())
        }
        WasmRequest::AnalyzeRuleBlocks { blocks } => {
            let reports: Vec<_> = blocks
                .iter()
                .map(|b| analyze_rule_block(&b.id, &b.rules))
                .collect();
            serde_json::to_value(reports).map_err(|e| e.to_string())
        }
        WasmRequest::CatchAllRules { rules } => {
            let flags: Vec<bool> = rules.iter().map(matches_every_connection).collect();
            serde_json::to_value(flags).map_err(|e| e.to_string())
        }
        WasmRequest::ParseRoutingRules { text } => {
            serde_json::to_value(parse_routing_rules_json(&text)).map_err(|e| e.to_string())
        }
        WasmRequest::ValidateFilterRegex { pattern } => {
            serde_json::to_value(kasumi_core::sub_apply::validate_filter_regex(&pattern))
                .map_err(|e| e.to_string())
        }
        WasmRequest::CheckSubscriptionUrlSecurity { url } => {
            serde_json::to_value(check_subscription_url_security(&url)).map_err(|e| e.to_string())
        }
        WasmRequest::ExtractShareUris { text } => {
            serde_json::to_value(extract_uris(&text)).map_err(|e| e.to_string())
        }
        WasmRequest::ParseShareLinks { text, group_id } => serde_json::to_value(
            kasumi_core::share::parse_share_links_available(&text, group_id.as_deref(), &[]),
        )
        .map_err(|e| e.to_string()),
        WasmRequest::BuildShareLink { profile } => {
            let link = export_share_link(&profile).map_err(|e| e.to_string())?;
            serde_json::to_value(link).map_err(|e| e.to_string())
        }
        WasmRequest::ResolveImportInput { text, unavailable } => {
            let mut resolved = resolve_import_text(&text);
            withhold_unavailable(&mut resolved, &unavailable);
            serde_json::to_value(resolved).map_err(|e| e.to_string())
        }
        WasmRequest::RevealSubscriptionUrl { url } => {
            let plain = kasumi_core::import_input::reveal_subscription_url(&url)?;
            serde_json::to_value(plain).map_err(|e| e.to_string())
        }
        WasmRequest::ResolveCores {
            profiles,
            stored_profiles,
            settings,
        } => serde_json::to_value(resolve_core_resolutions(
            &profiles,
            &stored_profiles,
            &settings,
        ))
        .map_err(|e| e.to_string()),
        WasmRequest::ChainCandidates {
            profile,
            stored_profiles,
        } => serde_json::to_value(chain_candidates(&profile, &stored_profiles))
            .map_err(|e| e.to_string()),
        WasmRequest::ChainConflicts {
            profile,
            stored_profiles,
        } => {
            let conflicts: Vec<HopConflict> = chain_conflicts(&profile, &stored_profiles);
            serde_json::to_value(conflicts).map_err(|e| e.to_string())
        }
        WasmRequest::CheckLocalPorts {
            settings,
            supports_proxy_modes,
        } => serde_json::to_value(settings.port_collision(supports_proxy_modes))
            .map_err(|e| e.to_string()),
        WasmRequest::ResolveRequestIdentity {
            state,
            sub_id,
            input,
            facts,
            auto_hwid,
            auto_hwid_source,
            meta_entries,
            unix_secs,
        } => {
            let meta = if meta_entries.is_empty() {
                None
            } else {
                let mut m = happ_sub::MetaMap::new();
                for (k, v) in meta_entries {
                    m.insert(&k, &v);
                }
                Some(m)
            };
            let plan = kasumi_core::request_identity::plan_request_identity(
                &state,
                sub_id.as_deref(),
                input.map(|i| *i),
                meta.as_ref(),
                None, // source URL unknown: the WebUI bridge does not carry it
            );
            let auto = AutoHwid {
                value: auto_hwid,
                source: auto_hwid_source,
            };
            let resolved = kasumi_core::request_identity::resolve(
                &plan.input,
                &facts,
                &auto,
                plan.meta,
                &plan.consented,
                unix_secs,
            );
            serde_json::to_value(resolved.view).map_err(|e| e.to_string())
        }
        WasmRequest::ApplySubscriptionProfiles {
            state,
            sub_id,
            fresh_raw,
            fetched_at,
            provider_groups,
        } => {
            let sub = state
                .subscriptions
                .iter()
                .find(|s| s.id == sub_id)
                .cloned()
                .ok_or_else(|| format!("subscription not found: {sub_id}"))?;
            let mapped = map_subscription_profiles(&sub, &fresh_raw)?;
            let out = run_subscription_apply_pipeline(
                &state,
                &sub_id,
                &mapped,
                &fetched_at,
                SubApplyOptions {
                    dedup_scope: DedupScope::for_subscription_group(sub.group_id.as_deref()),
                    // The WASM request has no unavailable-protocol inventory field;
                    // adding one would be a contract addition, not this refactor.
                    unavailable_protocols: &[],
                    withhold_unavailable: false,
                    allow_provider_configs: sub.allow_provider_configs,
                    dedup_on_update: state.settings.dedup_on_update,
                    provider_groups: provider_groups.as_deref(),
                },
                |_next, _changed| {},
            )?;
            serde_json::to_value(out.state).map_err(|e| e.to_string())
        }
        WasmRequest::RefreshedProfileIds {
            state,
            sub_id,
            fresh_raw,
        } => {
            let sub = state
                .subscriptions
                .iter()
                .find(|s| s.id == sub_id)
                .cloned()
                .ok_or_else(|| format!("subscription not found: {sub_id}"))?;
            let mut mapped = map_subscription_profiles(&sub, &fresh_raw)?;
            // The permission may have been withdrawn while the fetch was in flight:
            // the provider configs are dropped, the ordinary profiles still apply.
            // WASM has no unavailable-protocol inventory to supply.
            apply_profile_safety_filters(&mut mapped, &[], false, sub.allow_provider_configs);
            serde_json::to_value(refreshed_ids(
                &state.profiles,
                &sub.id,
                sub.group_id.as_deref(),
                &mapped,
            ))
            .map_err(|e| e.to_string())
        }
        WasmRequest::ResolveProxyGroupMembers { state, group_id } => {
            let group = state
                .proxy_groups
                .iter()
                .find(|g| g.id == group_id)
                .ok_or_else(|| format!("proxy group not found: {group_id}"))?
                .clone();
            serde_json::to_value(kasumi_core::proxy_group::resolve_proxy_group_members(
                &state, &group,
            )?)
            .map_err(|e| e.to_string())
        }
        WasmRequest::ValidateProxyGroups { state } => {
            serde_json::to_value(kasumi_core::proxy_group::proxy_group_target_errors(&state))
                .map_err(|e| e.to_string())
        }
        WasmRequest::MaterializedProxyGroups { state } => {
            let root = state.active_target.clone().or_else(|| {
                state
                    .active_id
                    .clone()
                    .map(kasumi_core::proxy_group::ActiveTarget::profile)
            });
            let ids = match root {
                Some(root) => {
                    kasumi_core::core_config::compiled_routing_plan_for_root(&state, &root)
                        .map(|plan| {
                            plan.map(|p| {
                                p.groups
                                    .groups
                                    .iter()
                                    .map(|g| g.id.clone())
                                    .collect::<Vec<_>>()
                            })
                            .unwrap_or_default()
                        })
                        .map_err(|e| e.to_string())?
                }
                None => Vec::new(),
            };
            serde_json::to_value(ids).map_err(|e| e.to_string())
        }
        WasmRequest::CheckReadiness {
            state,
            profile_id,
            supports_proxy_modes,
        } => {
            let report = kasumi_core::readiness::check_readiness_with(
                &state,
                profile_id.as_deref(),
                HostTraits {
                    proxy_modes: supports_proxy_modes,
                    app_routing: AppRouting::PerProcess,
                },
                &[],
                "",
                |_, _| {},
                // Asset presence cannot be verified here: the WebUI has no asset
                // inventory in the bridge. A follow-up should add that inventory
                // and report MissingGeoAssets like the backend does.
                None,
            )?;
            serde_json::to_value(report).map_err(|e| e.to_string())
        }
    }
}

pub fn dispatch_json_str(req_json: &str) -> String {
    let result = serde_json::from_str::<WasmRequest>(req_json)
        .map_err(|e| e.to_string())
        .and_then(dispatch_request);
    match result {
        Ok(value) => serde_json::to_string(&WasmOk { ok: true, value }).unwrap_or_else(|e| {
            serde_json::to_string(&WasmErr {
                ok: false,
                error: e.to_string(),
            })
            .expect("error serializes")
        }),
        Err(error) => {
            serde_json::to_string(&WasmErr { ok: false, error }).expect("error response serializes")
        }
    }
}

fn dispatch_bytes(input: &[u8]) -> Vec<u8> {
    match std::str::from_utf8(input) {
        Ok(s) => dispatch_json_str(s).into_bytes(),
        Err(e) => serde_json::to_vec(&WasmErr {
            ok: false,
            error: e.to_string(),
        })
        .expect("error response serializes"),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    if len == 0 {
        return NonNull::<u8>::dangling().as_ptr();
    }
    let Ok(layout) = Layout::from_size_align(len, 1) else {
        return std::ptr::null_mut();
    };
    // SAFETY: `len > 0` and `align == 1`.
    unsafe { std_alloc(layout) }
}

/// # Safety
/// `ptr` must have been returned by `alloc(len)` and not yet deallocated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dealloc(ptr: *mut u8, len: usize) {
    if len == 0 || ptr.is_null() {
        return;
    }
    if let Ok(layout) = Layout::from_size_align(len, 1) {
        // SAFETY: caller guarantees `ptr` was allocated with `alloc(len)`.
        unsafe { std_dealloc(ptr, layout) };
    }
}

/// A response the JS side must not read: the allocation for it failed, or it is
/// empty. `0` cannot be a valid packed response (`(len << 32) | ptr` needs
/// `ptr != null` for a non-empty body), so the loader can tell a failed call from
/// a short one instead of reading address 0 as if it held JSON.
const NO_RESPONSE: u64 = 0;

/// Pack a response for the JS side: the length in the high half, the address in the
/// low half, or [`NO_RESPONSE`] when there is nothing to hand over. The layout holds
/// a 32-bit address because `call` only ever runs as wasm32, where that is the whole
/// pointer; the mask keeps that contract from silently borrowing a host pointer's
/// high bits.
fn pack(ptr: *mut u8, len: usize) -> u64 {
    if len == 0 || ptr.is_null() {
        return NO_RESPONSE;
    }
    ((len as u64) << 32) | (ptr as usize as u64 & 0xffff_ffff)
}

/// Allocate a buffer for `response` and pack it; [`NO_RESPONSE`] when the
/// allocation fails.
fn pack_response(response: &[u8]) -> u64 {
    let len = response.len();
    if len == 0 {
        return NO_RESPONSE;
    }
    let ptr = alloc(len);
    if ptr.is_null() {
        return NO_RESPONSE;
    }
    // SAFETY: `ptr` was just allocated for `len` writable bytes.
    unsafe {
        std::ptr::copy_nonoverlapping(response.as_ptr(), ptr, len);
    }
    pack(ptr, len)
}

/// Dispatch one JSON request. Returns the packed response (see [`pack`]), or
/// [`NO_RESPONSE`] when its allocation failed — the JS side must treat that as an
/// error rather than read address 0.
///
/// # Safety
/// `ptr` must point to `len` readable UTF-8 bytes (or `len == 0`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn call(ptr: *const u8, len: usize) -> u64 {
    let input = if len == 0 || ptr.is_null() {
        &[]
    } else {
        // SAFETY: caller guarantees `ptr` points to `len` readable bytes.
        unsafe { std::slice::from_raw_parts(ptr, len) }
    };
    pack_response(&dispatch_bytes(input))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn call_json(req: serde_json::Value) -> serde_json::Value {
        let raw = dispatch_json_str(&req.to_string());
        serde_json::from_str(&raw).expect("valid JSON response")
    }

    #[test]
    fn apply_mutation_and_route_resolution_round_trip() {
        let state = serde_json::to_value(default_app_state()).unwrap();
        let res = call_json(json!({
            "op": "applyMutation",
            "state": state,
            "intent": {
                "kind": "ensureGroup",
                "id": "g-prov",
                "name": "  Provider  ",
                "subId": null
            }
        }));
        assert_eq!(res["ok"], true);
        let groups = res["value"]["groups"].as_array().unwrap();
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[1]["name"], "Provider");
    }

    #[test]
    fn duplicate_profile_id_returns_error_envelope() {
        let mut state = default_app_state();
        let p = kasumi_core::share::parse_share_link("trojan://pw@a.example:443#A", None).unwrap();
        let id = p.meta().id.clone();
        state.profiles.push(p.clone());
        let res = call_json(json!({
            "op": "applyMutation",
            "state": state,
            "intent": {
                "kind": "addProfiles",
                "profiles": [p]
            }
        }));
        assert_eq!(res["ok"], false);
        assert!(res["error"].as_str().unwrap().contains(&id));
    }

    #[test]
    fn import_backup_migrates_v0_and_counts_skipped_profiles() {
        let state = default_app_state();
        let v0 = json!({
            "profiles": [
                {
                    "protocol": "trojan",
                    "id": "t1",
                    "remarks": "Home",
                    "groupId": "g-main",
                    "address": "ex.com",
                    "port": 443,
                    "network": "tcp",
                    "security": "tls",
                    "sni": "ex.com",
                    "password": "pw"
                },
                {
                    "protocol": "vless",
                    "meta": { "id": "bad" }
                }
            ],
            "groups": [{ "id": "g-main", "name": "Main" }],
            "subscriptions": [],
            "settings": {},
            "activeId": null
        });
        let res = call_json(json!({
            "op": "importBackup",
            "state": state,
            "backup": v0,
            "mode": "merge"
        }));
        assert_eq!(res["ok"], true);
        // The pure restore result carries no backend revision: the backend
        // (or the mock bridge) adds the committed revision once, at its own
        // boundary — a fictional 0 here would read as a real generation.
        assert!(res["value"].get("revision").is_none());
        assert_eq!(res["value"]["skippedProfiles"], 1);
        assert_eq!(
            res["value"]["state"]["profiles"].as_array().unwrap().len(),
            1
        );
    }

    #[test]
    fn share_links_and_import_input_dispatch() {
        let parsed = call_json(json!({
            "op": "parseShareLinks",
            "text": "vless://11111111-1111-1111-1111-111111111111@e.example:443?security=tls#Node"
        }));
        assert_eq!(parsed["ok"], true);
        let profiles = parsed["value"].as_array().unwrap();
        assert_eq!(profiles.len(), 1);

        let exported = call_json(json!({
            "op": "buildShareLink",
            "profile": profiles[0]
        }));
        assert_eq!(exported["ok"], true);
        assert!(exported["value"].as_str().unwrap().starts_with("vless://"));

        let resolved = call_json(json!({
            "op": "resolveImportInput",
            "text": "happ://add/https://sub.example/s\nhapp://connect"
        }));
        assert_eq!(resolved["ok"], true);
        assert_eq!(
            resolved["value"]["subscriptions"][0]["url"],
            "https://sub.example/s"
        );
        assert_eq!(resolved["value"]["unsupported"][0]["kind"], "control");
    }

    #[test]
    fn invalid_json_returns_error_envelope() {
        let raw = dispatch_json_str("{not json");
        let res: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(res["ok"], false);
        assert!(!res["error"].as_str().unwrap().is_empty());
    }

    #[test]
    fn a_packed_response_carries_its_length() {
        let body = b"{\"ok\":true}";
        let packed = pack_response(body);
        assert_ne!(packed, NO_RESPONSE);
        // The length is what the loader slices the response with. The address half only
        // means anything on wasm32 (where `call` runs), so a host test cannot follow it
        // back to the allocation: a 64-bit pointer would not fit the low 32 bits.
        assert_eq!((packed >> 32) as usize, body.len());
    }

    #[test]
    fn packing_reports_an_unallocated_response_as_none() {
        // A failed or empty response is the only value the loader must reject: the
        // length and address of a real body never pack to zero.
        assert_eq!(pack(std::ptr::null_mut(), 11), NO_RESPONSE);
        assert_eq!(pack(NonNull::<u8>::dangling().as_ptr(), 0), NO_RESPONSE);
        assert_eq!(NO_RESPONSE, 0);
        assert_eq!(pack(0x1234 as *mut u8, 11), (11u64 << 32) | 0x1234);
        assert_eq!(pack_response(&[]), NO_RESPONSE);
    }

    #[test]
    fn apply_mutation_rejects_new_port_collision_even_when_another_already_exists() {
        let mut state = default_app_state();
        state.settings.local_socks_port = Some(10808);
        state.settings.local_http_port = Some(10808);
        state.settings.local_pac_port = Some(10811);

        let mut pac_clash = state.settings.clone();
        pac_clash.local_pac_port = Some(10808);

        // With PAC enabled, adding a PAC collision on top of an existing SOCKS/HTTP collision fails.
        let err = call_json(json!({
            "op": "applyMutation",
            "state": state,
            "intent": { "kind": "setSettings", "settings": pac_clash },
            "supportsProxyModes": true
        }));
        assert_eq!(err["ok"], false);
        assert!(err["error"].as_str().unwrap().contains("10808"));

        // With PAC disabled, changing localPacPort introduces no new collision.
        let ok = call_json(json!({
            "op": "applyMutation",
            "state": state,
            "intent": { "kind": "setSettings", "settings": pac_clash },
            "supportsProxyModes": false
        }));
        assert_eq!(ok["ok"], true);

        // Moving the SOCKS/HTTP collision to a new port is rejected even with PAC disabled.
        let mut moved_pair = state.settings.clone();
        moved_pair.local_socks_port = Some(10809);
        moved_pair.local_http_port = Some(10809);
        let moved_err = call_json(json!({
            "op": "applyMutation",
            "state": state,
            "intent": { "kind": "setSettings", "settings": moved_pair },
            "supportsProxyModes": false
        }));
        assert_eq!(moved_err["ok"], false);
        assert!(moved_err["error"].as_str().unwrap().contains("10809"));
    }

    #[test]
    fn apply_subscription_preserves_moved_out_profile_references_when_dropped() {
        let mut state = default_app_state();
        state.groups.push(Group {
            id: "g-sub".into(),
            name: "Sub".into(),
            sub_id: Some("s1".into()),
        });
        state.subscriptions.push(Subscription {
            id: "s1".into(),
            remarks: "Sub".into(),
            url: "https://sub.example/1".into(),
            enabled: true,
            group_id: Some("g-sub".into()),
            ..Default::default()
        });

        let mut moved =
            kasumi_core::share::parse_share_link("trojan://pw@moved.example:443#Moved", None)
                .unwrap();
        moved.meta_mut().id = "moved".into();
        moved.meta_mut().sub_id = Some("s1".into());
        moved.meta_mut().group_id = "g-main".into();

        let mut in_sub =
            kasumi_core::share::parse_share_link("trojan://pw@sub.example:443#InSub", None)
                .unwrap();
        in_sub.meta_mut().id = "in-sub".into();
        in_sub.meta_mut().sub_id = Some("s1".into());
        in_sub.meta_mut().group_id = "g-sub".into();

        let mut manual =
            kasumi_core::share::parse_share_link("trojan://pw@manual.example:443#Manual", None)
                .unwrap();
        manual.meta_mut().id = "manual".into();
        manual.meta_mut().group_id = "g-main".into();
        manual.meta_mut().via = Some("moved".into());

        state.profiles = vec![moved, in_sub, manual];
        state.active_id = Some("moved".into());
        state.rule_blocks.push(RuleBlock {
            id: "rb1".into(),
            name: "Block".into(),
            rules: vec![RoutingRule {
                id: "rule1".into(),
                remarks: "Rule".into(),
                enabled: true,
                outbound_tag: "moved".into(),
                target: None,
                domain: Some(vec!["example.com".into()]),
                ip: None,
                port: None,
                network: None,
                protocol: None,
                process: None,
                package_name: None,
                source_ip: None,
            }],
            source_sub_id: None,
        });
        state.routes.push(Route {
            id: "r1".into(),
            name: "Work".into(),
            enabled: true,
            profiles: vec!["moved".into()],
            groups: vec![],
            blocks: vec![],
            final_outbound: "moved".into(),
            final_target: None,
            source_sub_id: None,
        });

        let fresh =
            kasumi_core::share::parse_share_link("trojan://pw@fresh.example:443#Fresh", None)
                .unwrap();
        let res = call_json(json!({
            "op": "applySubscriptionProfiles",
            "state": state,
            "subId": "s1",
            "freshRaw": [fresh],
            "fetchedAt": "2026-06-14T00:00:00Z"
        }));
        assert_eq!(res["ok"], true);
        let next: AppState = serde_json::from_value(res["value"].clone()).unwrap();
        assert_eq!(next.active_id.as_deref(), Some("moved"));
        assert!(next.profiles.iter().any(|p| p.meta().id == "moved"));
        assert_eq!(
            next.profiles
                .iter()
                .find(|p| p.meta().id == "manual")
                .unwrap()
                .meta()
                .via
                .as_deref(),
            Some("moved")
        );
        let route = next.routes.iter().find(|r| r.id == "r1").unwrap();
        assert_eq!(route.profiles, vec!["moved"]);
        assert_eq!(route.final_outbound, "moved");
        let block = next.rule_blocks.iter().find(|b| b.id == "rb1").unwrap();
        assert_eq!(block.rules[0].outbound_tag, "moved");
    }

    #[test]
    fn apply_mutation_checks_non_pac_port_collisions_when_supports_proxy_modes_omitted() {
        let state = default_app_state();
        let mut socks_http_clash = state.settings.clone();
        socks_http_clash.local_socks_port = Some(10808);
        socks_http_clash.local_http_port = Some(10808);

        let err = call_json(json!({
            "op": "applyMutation",
            "state": state,
            "intent": { "kind": "setSettings", "settings": socks_http_clash }
        }));
        assert_eq!(err["ok"], false);
        assert!(err["error"].as_str().unwrap().contains("10808"));

        let mut pac_only_clash = state.settings.clone();
        pac_only_clash.local_pac_port = Some(10808);
        let ok = call_json(json!({
            "op": "applyMutation",
            "state": state,
            "intent": { "kind": "setSettings", "settings": pac_only_clash }
        }));
        assert_eq!(ok["ok"], true);

        let mut existing_state = default_app_state();
        existing_state.settings.local_socks_port = Some(10808);
        existing_state.settings.local_http_port = Some(10808);
        let mut unrelated = existing_state.settings.clone();
        unrelated.fragment = !unrelated.fragment;
        let ok_unrelated = call_json(json!({
            "op": "applyMutation",
            "state": existing_state,
            "intent": { "kind": "setSettings", "settings": unrelated }
        }));
        assert_eq!(ok_unrelated["ok"], true);
    }

    #[test]
    fn resolve_import_input_withholds_base64_encoded_unavailable_links() {
        let naive = "naive+https://user:pass@n.example:443#Naive";
        let vless = "vless://11111111-1111-1111-1111-111111111111@e.example:443?security=tls#Node";
        let encoded = "dmxlc3M6Ly8xMTExMTExMS0xMTExLTExMTEtMTExMS0xMTExMTExMTExMTFAZS5leGFtcGxlOjQ0Mz9zZWN1cml0eT10bHMjTm9kZQpuYWl2ZStodHRwczovL3VzZXI6cGFzc0BuLmV4YW1wbGU6NDQzI05haXZl";

        let res = call_json(json!({
            "op": "resolveImportInput",
            "text": encoded,
            "unavailable": ["naive"]
        }));
        assert_eq!(res["ok"], true);
        assert_eq!(res["value"]["shareText"], vless);
        assert_eq!(res["value"]["unsupported"][0]["text"], naive);
        assert_eq!(
            res["value"]["unsupported"][0]["kind"],
            "unavailableProtocol"
        );
    }

    #[test]
    fn apply_subscription_honors_dedup_on_update() {
        let mut state = default_app_state();
        state.subscriptions.push(Subscription {
            id: "s1".into(),
            remarks: "Sub".into(),
            url: "https://sub.example/1".into(),
            enabled: true,
            group_id: Some("g-main".into()),
            ..Default::default()
        });
        let dup_a =
            kasumi_core::share::parse_share_link("trojan://pw@dup.example:443#DupA", None).unwrap();
        let dup_b =
            kasumi_core::share::parse_share_link("trojan://pw@dup.example:443#DupB", None).unwrap();

        state.settings.dedup_on_update = true;
        let deduped = call_json(json!({
            "op": "applySubscriptionProfiles",
            "state": state,
            "subId": "s1",
            "freshRaw": [dup_a, dup_b],
            "fetchedAt": "2026-06-14T00:00:00Z"
        }));
        assert_eq!(deduped["ok"], true);
        let deduped_state: AppState = serde_json::from_value(deduped["value"].clone()).unwrap();
        assert_eq!(deduped_state.profiles.len(), 1);

        state.settings.dedup_on_update = false;
        let kept_both = call_json(json!({
            "op": "applySubscriptionProfiles",
            "state": state,
            "subId": "s1",
            "freshRaw": [dup_a, dup_b],
            "fetchedAt": "2026-06-14T00:00:00Z"
        }));
        assert_eq!(kept_both["ok"], true);
        let kept_state: AppState = serde_json::from_value(kept_both["value"].clone()).unwrap();
        assert_eq!(kept_state.profiles.len(), 2);
    }

    #[test]
    fn dedup_repoints_a_chain_onto_the_surviving_hop() {
        let mut state = default_app_state();
        state.subscriptions.push(Subscription {
            id: "s1".into(),
            remarks: "Sub".into(),
            url: "https://sub.example/1".into(),
            enabled: true,
            group_id: Some("g-main".into()),
            ..Default::default()
        });
        state.settings.dedup_on_update = true;
        // The two copies differ in remarks only: no identity or name heuristic could
        // pair them up, so the chain must follow the dedup's own map.
        let mut manual_hop =
            kasumi_core::share::parse_share_link("trojan://pw@hop.example:443#B manual", None)
                .unwrap();
        manual_hop.meta_mut().id = "manual-hop".into();
        let mut sub_hop =
            kasumi_core::share::parse_share_link("trojan://pw@hop.example:443#A sub", None)
                .unwrap();
        sub_hop.meta_mut().id = "sub-hop".into();
        sub_hop.meta_mut().sub_id = Some("s1".into());
        let mut chained =
            kasumi_core::share::parse_share_link("vless://u@exit.example:443?type=tcp#Exit", None)
                .unwrap();
        chained.meta_mut().id = "chained".into();
        chained.meta_mut().via = Some("sub-hop".into());
        state.profiles = vec![manual_hop, sub_hop, chained];

        // The fetch re-creates the hop under a new id; dedup keeps the manual copy.
        let fresh = kasumi_core::share::parse_share_link("trojan://pw@hop.example:443#A sub", None)
            .unwrap();
        let res = call_json(json!({
            "op": "applySubscriptionProfiles",
            "state": state,
            "subId": "s1",
            "freshRaw": [fresh],
            "fetchedAt": "2026-06-14T00:00:00Z"
        }));
        assert_eq!(res["ok"], true);
        let next: AppState = serde_json::from_value(res["value"].clone()).unwrap();
        let chained = next
            .profiles
            .iter()
            .find(|p| p.meta().id == "chained")
            .unwrap();
        assert_eq!(chained.meta().via.as_deref(), Some("manual-hop"));
    }

    #[test]
    fn refreshed_profile_ids_agree_with_apply_when_provider_configs_are_revoked() {
        let mut state = default_app_state();
        state.subscriptions.push(Subscription {
            id: "s1".into(),
            remarks: "Sub".into(),
            url: "https://sub.example/1".into(),
            enabled: true,
            group_id: Some("g-main".into()),
            allow_provider_configs: false,
            ..Default::default()
        });
        let mut stored: Profile = serde_json::from_value(json!({
            "protocol": "custom",
            "meta": { "id": "cfg-old", "remarks": "Config", "groupId": "g-main", "subId": "s1" },
            "raw": "{}",
            "origin": "provider",
        }))
        .unwrap();
        stored.meta_mut().id = "cfg-old".into();
        state.profiles = vec![stored];

        let fresh: Profile = serde_json::from_value(json!({
            "protocol": "custom",
            "meta": { "id": "cfg-new", "remarks": "Config", "groupId": "g-main", "subId": "s1" },
            "raw": "{}",
            "origin": "provider",
        }))
        .unwrap();
        let map = call_json(json!({
            "op": "refreshedProfileIds",
            "state": state,
            "subId": "s1",
            "freshRaw": [fresh]
        }));
        assert_eq!(map["ok"], true);
        // The dropped provider config has no replacement: apply deletes it too.
        assert!(map["value"]["cfg-old"].is_null());
    }

    #[test]
    fn apply_subscription_name_fallback_does_not_steal_exact_identity_route_pin() {
        let mut state = default_app_state();
        state.subscriptions.push(Subscription {
            id: "s1".into(),
            remarks: "Sub".into(),
            url: "https://sub.example/1".into(),
            enabled: true,
            group_id: Some("g-main".into()),
            ..Default::default()
        });
        let mut a =
            kasumi_core::share::parse_share_link("vless://u@ep1.example:443?type=tcp#Node", None)
                .unwrap();
        a.meta_mut().id = "a".into();
        a.meta_mut().sub_id = Some("s1".into());
        let mut b =
            kasumi_core::share::parse_share_link("vless://u@ep2.example:443?type=tcp#Node", None)
                .unwrap();
        b.meta_mut().id = "b".into();
        b.meta_mut().sub_id = Some("s1".into());
        state.profiles = vec![a, b];
        state.routes[0].profiles = vec!["a".into()];
        state.routes.push(Route {
            id: "work".into(),
            name: "Work".into(),
            enabled: true,
            profiles: vec!["b".into()],
            groups: vec![],
            blocks: vec![],
            final_outbound: "proxy".into(),
            final_target: None,
            source_sub_id: None,
        });

        let fresh_b =
            kasumi_core::share::parse_share_link("vless://u@ep2.example:443?type=tcp#Node", None)
                .unwrap();
        let res = call_json(json!({
            "op": "applySubscriptionProfiles",
            "state": state,
            "subId": "s1",
            "freshRaw": [fresh_b],
            "fetchedAt": "2026-06-14T00:00:00Z"
        }));
        assert_eq!(res["ok"], true);
        let next: AppState = serde_json::from_value(res["value"].clone()).unwrap();
        assert_eq!(next.profiles.len(), 1);
        let b_new_id = next.profiles[0].meta().id.clone();
        assert!(next.routes[0].profiles.is_empty());
        let work = next.routes.iter().find(|r| r.id == "work").unwrap();
        assert_eq!(work.profiles, vec![b_new_id]);
    }

    #[test]
    fn apply_subscription_rejects_invalid_filter() {
        let mut state = default_app_state();
        state.subscriptions.push(Subscription {
            id: "s1".into(),
            remarks: "Sub".into(),
            url: "https://sub.example/1".into(),
            enabled: true,
            group_id: Some("g-main".into()),
            filter: "[broken".into(),
            ..Default::default()
        });
        let fresh =
            kasumi_core::share::parse_share_link("vless://u@ex.com:443?type=tcp#Node", None)
                .unwrap();
        let res = call_json(json!({
            "op": "applySubscriptionProfiles",
            "state": state,
            "subId": "s1",
            "freshRaw": [fresh],
            "fetchedAt": "2026-06-14T00:00:00Z"
        }));
        assert_eq!(res["ok"], false);
        assert_eq!(res["error"], "invalid profile filter");
    }

    #[test]
    fn refreshed_profile_ids_rejects_invalid_filter() {
        let mut state = default_app_state();
        state.subscriptions.push(Subscription {
            id: "s1".into(),
            remarks: "Sub".into(),
            url: "https://sub.example/1".into(),
            enabled: true,
            group_id: Some("g-main".into()),
            filter: "[broken".into(),
            ..Default::default()
        });
        let fresh =
            kasumi_core::share::parse_share_link("vless://u@ex.com:443?type=tcp#Node", None)
                .unwrap();
        let res = call_json(json!({
            "op": "refreshedProfileIds",
            "state": state,
            "subId": "s1",
            "freshRaw": [fresh]
        }));
        assert_eq!(res["ok"], false);
        assert_eq!(res["error"], "invalid profile filter");
    }

    #[test]
    fn apply_subscription_matches_pipeline_output() {
        let mut state = default_app_state();
        state.subscriptions.push(Subscription {
            id: "s1".into(),
            remarks: "Sub".into(),
            url: "https://sub.example/1".into(),
            enabled: true,
            group_id: Some("g-main".into()),
            ..Default::default()
        });
        let fresh =
            kasumi_core::share::parse_share_link("trojan://pw@dup.example:443#Node", None).unwrap();

        let wasm_res = call_json(json!({
            "op": "applySubscriptionProfiles",
            "state": state.clone(),
            "subId": "s1",
            "freshRaw": [fresh.clone()],
            "fetchedAt": "2026-06-14T00:00:00Z"
        }));
        assert_eq!(wasm_res["ok"], true);
        let wasm_state: AppState = serde_json::from_value(wasm_res["value"].clone()).unwrap();

        let sub = state.subscriptions[0].clone();
        let mapped =
            kasumi_core::sub_apply::map_subscription_profiles(&sub, std::slice::from_ref(&fresh))
                .unwrap();
        let pipeline = kasumi_core::sub_apply_pipeline::run_subscription_apply_pipeline(
            &state,
            "s1",
            &mapped,
            "2026-06-14T00:00:00Z",
            kasumi_core::sub_apply_pipeline::SubApplyOptions {
                dedup_scope: kasumi_core::sub_apply::DedupScope::for_subscription_group(
                    sub.group_id.as_deref(),
                ),
                unavailable_protocols: &[],
                withhold_unavailable: false,
                allow_provider_configs: sub.allow_provider_configs,
                dedup_on_update: state.settings.dedup_on_update,
                provider_groups: None,
            },
            |_next, _changed| {},
        )
        .unwrap();

        assert_eq!(
            serde_json::to_value(&wasm_state).unwrap(),
            serde_json::to_value(&pipeline.state).unwrap()
        );
    }

    #[test]
    fn apply_subscription_with_provider_groups_matches_pipeline() {
        let mut state = default_app_state();
        state.subscriptions.push(Subscription {
            id: "s1".into(),
            remarks: "Sub".into(),
            url: "https://sub.example/1".into(),
            enabled: true,
            group_id: Some("g-main".into()),
            ..Default::default()
        });
        let config = serde_json::json!({ "outbounds": [
            { "type": "selector", "tag": "Proxy", "outbounds": ["A", "B"], "default": "B" },
            { "type": "vless", "tag": "A", "server": "a.example", "server_port": 443,
              "uuid": "11111111-1111-1111-1111-111111111111" },
            { "type": "vless", "tag": "B", "server": "b.example", "server_port": 443,
              "uuid": "22222222-2222-2222-2222-222222222222" },
        ]});
        let imported = kasumi_core::singbox_import::import_singbox(&config);
        assert_eq!(imported.groups.len(), 1);
        let fresh = imported.profiles.clone();

        let wasm_res = call_json(json!({
            "op": "applySubscriptionProfiles",
            "state": state.clone(),
            "subId": "s1",
            "freshRaw": fresh,
            "fetchedAt": "2026-06-14T00:00:00Z",
            "providerGroups": imported.groups,
        }));
        assert_eq!(wasm_res["ok"], true, "{wasm_res}");
        let wasm_state: AppState = serde_json::from_value(wasm_res["value"].clone()).unwrap();

        let sub = state.subscriptions[0].clone();
        let mapped =
            kasumi_core::sub_apply::map_subscription_profiles(&sub, &imported.profiles).unwrap();
        let pipeline = kasumi_core::sub_apply_pipeline::run_subscription_apply_pipeline(
            &state,
            "s1",
            &mapped,
            "2026-06-14T00:00:00Z",
            kasumi_core::sub_apply_pipeline::SubApplyOptions {
                dedup_scope: kasumi_core::sub_apply::DedupScope::for_subscription_group(
                    sub.group_id.as_deref(),
                ),
                unavailable_protocols: &[],
                withhold_unavailable: false,
                allow_provider_configs: sub.allow_provider_configs,
                dedup_on_update: state.settings.dedup_on_update,
                provider_groups: Some(&imported.groups),
            },
            |_next, _changed| {},
        )
        .unwrap();

        assert_eq!(
            serde_json::to_value(&wasm_state).unwrap(),
            serde_json::to_value(&pipeline.state).unwrap()
        );
        let group = wasm_state
            .proxy_groups
            .first()
            .expect("provider group imported");
        assert_eq!(group.name, "Proxy");
        assert!(matches!(
            &group.origin,
            kasumi_core::proxy_group::ProxyGroupOrigin::Subscription { sub_id, .. } if sub_id == "s1"
        ));
        let selected = group.selected_member().expect("selector default selected");
        assert_eq!(selected.source_tag.as_deref(), Some("B"));
    }

    #[test]
    fn apply_subscription_without_provider_groups_leaves_them_untouched() {
        // Pre-group callers send no providerGroups: an existing provider
        // group rides only the profile-id repointing, never a rebuild.
        let mut state = default_app_state();
        state.subscriptions.push(Subscription {
            id: "s1".into(),
            remarks: "Sub".into(),
            url: "https://sub.example/1".into(),
            enabled: true,
            group_id: Some("g-main".into()),
            ..Default::default()
        });
        let config = serde_json::json!({ "outbounds": [
            { "type": "selector", "tag": "Proxy", "outbounds": ["A"], "default": "A" },
            { "type": "vless", "tag": "A", "server": "a.example", "server_port": 443,
              "uuid": "11111111-1111-1111-1111-111111111111" },
        ]});
        let imported = kasumi_core::singbox_import::import_singbox(&config);
        // First apply through the pipeline creates the provider group.
        let sub = state.subscriptions[0].clone();
        let mapped =
            kasumi_core::sub_apply::map_subscription_profiles(&sub, &imported.profiles).unwrap();
        state = kasumi_core::sub_apply_pipeline::run_subscription_apply_pipeline(
            &state,
            "s1",
            &mapped,
            "2026-06-14T00:00:00Z",
            kasumi_core::sub_apply_pipeline::SubApplyOptions {
                dedup_scope: kasumi_core::sub_apply::DedupScope::for_subscription_group(
                    sub.group_id.as_deref(),
                ),
                unavailable_protocols: &[],
                withhold_unavailable: false,
                allow_provider_configs: sub.allow_provider_configs,
                dedup_on_update: state.settings.dedup_on_update,
                provider_groups: Some(&imported.groups),
            },
            |_next, _changed| {},
        )
        .unwrap()
        .state;
        assert_eq!(state.proxy_groups.len(), 1);

        let wasm_res = call_json(json!({
            "op": "applySubscriptionProfiles",
            "state": state.clone(),
            "subId": "s1",
            "freshRaw": imported.profiles.clone(),
            "fetchedAt": "2026-06-15T00:00:00Z"
        }));
        assert_eq!(wasm_res["ok"], true, "{wasm_res}");
        let after: AppState = serde_json::from_value(wasm_res["value"].clone()).unwrap();
        assert_eq!(after.proxy_groups.len(), 1);
        assert_eq!(after.proxy_groups[0].id, state.proxy_groups[0].id);
        assert_eq!(
            after.proxy_groups[0].selected_member_key,
            state.proxy_groups[0].selected_member_key
        );
    }
    #[test]
    fn apply_subscription_dedup_repoints_rule_final_outbound_and_pin() {
        let mut state = default_app_state();
        state.settings.dedup_on_update = true;
        state.groups.push(Group {
            id: "g-sub".into(),
            name: "Sub".into(),
            sub_id: Some("s1".into()),
        });
        state.subscriptions.push(Subscription {
            id: "s1".into(),
            remarks: "Sub".into(),
            url: "https://sub.example/1".into(),
            enabled: true,
            group_id: Some("g-sub".into()),
            ..Default::default()
        });

        // Manual survivor (different remarks, same config key as the refreshed copy).
        let mut manual =
            kasumi_core::share::parse_share_link("trojan://pw@hop.example:443#Manual%20Hop", None)
                .unwrap();
        manual.meta_mut().id = "manual-hop".into();
        manual.meta_mut().group_id = "g-sub".into();

        // Old sub-owned copy the refresh recreates under a new id.
        let mut old =
            kasumi_core::share::parse_share_link("trojan://pw@hop.example:443#Hop", None).unwrap();
        old.meta_mut().id = "old-hop".into();
        old.meta_mut().sub_id = Some("s1".into());
        old.meta_mut().group_id = "g-sub".into();

        state.profiles = vec![manual, old];
        state.rule_blocks.push(RuleBlock {
            id: "rb1".into(),
            name: "Block".into(),
            rules: vec![RoutingRule {
                id: "rule1".into(),
                remarks: "via hop".into(),
                enabled: true,
                outbound_tag: "old-hop".into(),
                target: None,
                domain: Some(vec!["example.com".into()]),
                ip: None,
                port: None,
                network: None,
                protocol: None,
                process: None,
                package_name: None,
                source_ip: None,
            }],
            source_sub_id: None,
        });
        state.routes[0].blocks = vec![kasumi_core::route::RouteBlockRef {
            block_id: "rb1".into(),
            enabled: true,
        }];
        state.routes.push(Route {
            id: "work".into(),
            name: "Work".into(),
            enabled: true,
            profiles: vec!["old-hop".into()],
            groups: vec![],
            blocks: vec![kasumi_core::route::RouteBlockRef {
                block_id: "rb1".into(),
                enabled: true,
            }],
            final_outbound: "old-hop".into(),
            final_target: None,
            source_sub_id: None,
        });

        let fresh =
            kasumi_core::share::parse_share_link("trojan://pw@hop.example:443#Hop", None).unwrap();
        let res = call_json(json!({
            "op": "applySubscriptionProfiles",
            "state": state,
            "subId": "s1",
            "freshRaw": [fresh],
            "fetchedAt": "2026-06-14T00:00:00Z"
        }));
        assert_eq!(res["ok"], true, "{}", res);
        let next: AppState = serde_json::from_value(res["value"].clone()).unwrap();

        assert_eq!(next.profiles.len(), 1);
        assert_eq!(next.profiles[0].meta().id, "manual-hop");

        let work = next.routes.iter().find(|r| r.id == "work").unwrap();
        assert_eq!(work.final_outbound, "manual-hop");
        assert_eq!(work.profiles, vec!["manual-hop".to_string()]);
        assert_eq!(next.rule_blocks[0].rules[0].outbound_tag, "manual-hop");

        let stale_ids = ["old-hop"];
        for stale in stale_ids {
            assert!(next.profiles.iter().all(|p| p.meta().id != stale));
            assert!(
                next.routes
                    .iter()
                    .all(|r| r.final_outbound != stale && !r.profiles.iter().any(|id| id == stale))
            );
            assert!(
                next.rule_blocks
                    .iter()
                    .flat_map(|b| b.rules.iter())
                    .all(|r| r.outbound_tag != stale)
            );
        }
        // The fresh recreated id must not survive either.
        assert!(
            next.routes
                .iter()
                .all(|r| r.final_outbound == "manual-hop" || r.final_outbound == "proxy")
        );
    }

    #[test]
    fn manual_dedup_repoints_rule_final_outbound_and_pin() {
        let mut state = default_app_state();
        let mut survivor =
            kasumi_core::share::parse_share_link("trojan://pw@hop.example:443#Manual%20Hop", None)
                .unwrap();
        survivor.meta_mut().id = "survivor".into();
        survivor.meta_mut().group_id = "g-main".into();
        let mut dup =
            kasumi_core::share::parse_share_link("trojan://pw@hop.example:443#Dup", None).unwrap();
        dup.meta_mut().id = "dup".into();
        dup.meta_mut().group_id = "g-main".into();

        state.profiles = vec![survivor, dup];
        state.rule_blocks.push(RuleBlock {
            id: "rb1".into(),
            name: "Block".into(),
            rules: vec![RoutingRule {
                id: "rule1".into(),
                remarks: String::new(),
                enabled: true,
                outbound_tag: "dup".into(),
                target: None,
                domain: None,
                ip: None,
                port: None,
                network: None,
                protocol: None,
                process: None,
                package_name: None,
                source_ip: None,
            }],
            source_sub_id: None,
        });
        state.routes.push(Route {
            id: "work".into(),
            name: "Work".into(),
            enabled: true,
            profiles: vec!["dup".into()],
            groups: vec![],
            blocks: vec![],
            final_outbound: "dup".into(),
            final_target: None,
            source_sub_id: None,
        });

        let res = call_json(json!({
            "op": "applyMutation",
            "state": state,
            "intent": { "kind": "deduplicateProfiles", "groupId": "g-main" }
        }));
        assert_eq!(res["ok"], true, "{}", res);
        let next: AppState = serde_json::from_value(res["value"].clone()).unwrap();

        assert_eq!(next.profiles.len(), 1);
        assert_eq!(next.profiles[0].meta().id, "survivor");
        let work = next.routes.iter().find(|r| r.id == "work").unwrap();
        assert_eq!(work.final_outbound, "survivor");
        assert_eq!(work.profiles, vec!["survivor".to_string()]);
        assert_eq!(next.rule_blocks[0].rules[0].outbound_tag, "survivor");
        assert!(next.profiles.iter().all(|p| p.meta().id != "dup"));
        assert!(next.routes.iter().all(|r| r.final_outbound != "dup"));
        assert!(
            next.rule_blocks
                .iter()
                .flat_map(|b| b.rules.iter())
                .all(|r| r.outbound_tag != "dup")
        );
    }

    #[test]
    fn check_readiness_clean_ok() {
        use kasumi_core::contract::ReadinessReport;
        use kasumi_core::enums::CoreEngine;
        use kasumi_core::route::RouteBlockRef;
        use kasumi_core::state::RoutingMode;

        let mut state = default_app_state();
        let prof = kasumi_core::share::parse_share_link(
            "vless://11111111-1111-1111-1111-111111111111@e.example:443?type=tcp&security=tls&sni=s#Node",
            None,
        )
        .unwrap();
        let id = prof.meta().id.clone();
        state.profiles.push(prof);
        state.active_id = Some(id.clone());

        let res = call_json(json!({
            "op": "checkReadiness",
            "state": state,
            "profileId": null,
            "supportsProxyModes": false
        }));
        assert_eq!(res["ok"], true, "{res}");
        let report: ReadinessReport = serde_json::from_value(res["value"].clone()).unwrap();
        assert!(report.ok);
        assert_eq!(report.profile_id.as_deref(), Some(id.as_str()));
        assert_eq!(report.engine, Some(CoreEngine::Xray));
        assert!(report.issues.is_empty());

        // Geo rules do not trigger MissingGeoAssets in WebUI because asset presence is skipped.
        state.settings.routing_mode = RoutingMode::Rules;
        state.rule_blocks.push(RuleBlock {
            id: "b1".into(),
            name: "block1".into(),
            rules: vec![RoutingRule {
                id: "r1".into(),
                remarks: "geo".into(),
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
            }],
            source_sub_id: None,
        });
        state.routes[0].blocks = vec![RouteBlockRef {
            block_id: "b1".into(),
            enabled: true,
        }];
        let res_geo = call_json(json!({
            "op": "checkReadiness",
            "state": state,
            "profileId": null,
            "supportsProxyModes": false
        }));
        assert_eq!(res_geo["ok"], true, "{res_geo}");
        let report_geo: ReadinessReport = serde_json::from_value(res_geo["value"].clone()).unwrap();
        assert!(report_geo.ok);
        assert!(report_geo.issues.is_empty());
    }

    #[test]
    fn check_readiness_no_active_profile() {
        use kasumi_core::contract::{ReadinessIssue, ReadinessReport};

        let state = default_app_state();
        let res = call_json(json!({
            "op": "checkReadiness",
            "state": state,
            "profileId": null,
            "supportsProxyModes": false
        }));
        assert_eq!(res["ok"], true, "{res}");
        let report: ReadinessReport = serde_json::from_value(res["value"].clone()).unwrap();
        assert!(!report.ok);
        assert_eq!(report.profile_id, None);
        assert_eq!(report.engine, None);
        assert_eq!(report.issues, vec![ReadinessIssue::NoActiveProfile]);

        let res_missing = call_json(json!({
            "op": "checkReadiness",
            "state": state,
            "profileId": "missing",
            "supportsProxyModes": false
        }));
        assert_eq!(res_missing["ok"], true, "{res_missing}");
        let report_missing: ReadinessReport =
            serde_json::from_value(res_missing["value"].clone()).unwrap();
        assert!(!report_missing.ok);
        assert_eq!(report_missing.profile_id.as_deref(), Some("missing"));
        assert_eq!(report_missing.engine, None);
        assert_eq!(report_missing.issues, vec![ReadinessIssue::NoActiveProfile]);
    }

    #[test]
    fn check_readiness_port_collision() {
        use kasumi_core::contract::{ReadinessIssue, ReadinessReport};
        use kasumi_core::state::DEFAULT_LOCAL_SOCKS_PORT;

        let mut state = default_app_state();
        let prof = kasumi_core::share::parse_share_link(
            "vless://11111111-1111-1111-1111-111111111111@e.example:443?type=tcp&security=tls&sni=s#Node",
            None,
        )
        .unwrap();
        let id = prof.meta().id.clone();
        state.profiles.push(prof);
        state.active_id = Some(id);
        state.settings.local_http_port = Some(DEFAULT_LOCAL_SOCKS_PORT);

        let res = call_json(json!({
            "op": "checkReadiness",
            "state": state,
            "profileId": null,
            "supportsProxyModes": false
        }));
        assert_eq!(res["ok"], true, "{res}");
        let report: ReadinessReport = serde_json::from_value(res["value"].clone()).unwrap();
        assert!(!report.ok);
        assert!(
            report
                .issues
                .iter()
                .any(|i| matches!(i, ReadinessIssue::PortCollision(_)))
        );

        // PAC port collision only applies when supportsProxyModes is true
        // and the launch mode actually runs PAC.
        state.settings.local_http_port = None;
        state.settings.local_pac_port = Some(DEFAULT_LOCAL_SOCKS_PORT);
        state.settings.proxy_mode = kasumi_core::state::ProxyMode::Pac;
        let res_no_pac = call_json(json!({
            "op": "checkReadiness",
            "state": state,
            "profileId": null,
            "supportsProxyModes": false
        }));
        let report_no_pac: ReadinessReport =
            serde_json::from_value(res_no_pac["value"].clone()).unwrap();
        assert!(report_no_pac.ok);

        let res_pac = call_json(json!({
            "op": "checkReadiness",
            "state": state,
            "profileId": null,
            "supportsProxyModes": true
        }));
        let report_pac: ReadinessReport = serde_json::from_value(res_pac["value"].clone()).unwrap();
        assert!(!report_pac.ok);
        assert!(
            report_pac
                .issues
                .iter()
                .any(|i| matches!(i, ReadinessIssue::PortCollision(_)))
        );
    }

    #[test]
    fn check_readiness_config_error() {
        use kasumi_core::contract::{ReadinessIssue, ReadinessReport};
        use kasumi_core::enums::CoreEngine;

        let mut state = default_app_state();
        let bad_custom: Profile = serde_json::from_value(json!({
            "protocol": "custom",
            "meta": { "id": "bad-custom", "remarks": "BadCustom", "groupId": "g-main" },
            "raw": "{not json",
        }))
        .unwrap();
        state.profiles.push(bad_custom);
        state.active_id = Some("bad-custom".into());

        let res = call_json(json!({
            "op": "checkReadiness",
            "state": state,
            "profileId": null,
            "supportsProxyModes": false
        }));
        assert_eq!(res["ok"], true, "{res}");
        let report: ReadinessReport = serde_json::from_value(res["value"].clone()).unwrap();
        assert!(!report.ok);
        assert_eq!(report.profile_id.as_deref(), Some("bad-custom"));
        assert_eq!(report.engine, Some(CoreEngine::Xray));
        assert!(matches!(
            report.issues.as_slice(),
            [ReadinessIssue::ConfigError { .. }]
        ));
    }

    #[test]
    fn import_backup_migrates_legacy_single_source_membership() {
        let state = default_app_state();
        let mut backup = serde_json::to_value(&state).unwrap();
        // A backup written at the previous schema, with the old single-source
        // membership encoding and a Manual selection.
        backup["schemaVersion"] = json!(6);
        backup["proxyGroups"] = json!([{
            "id": "pg1",
            "name": "G",
            "engine": "xray",
            "origin": { "kind": "user" },
            "mode": "manual",
            "membership": { "kind": "folder", "folderId": "g-main", "filter": null },
            "members": [],
            "selectedMemberKey": "k1"
        }]);
        let res = call_json(json!({
            "op": "importBackup",
            "state": state,
            "backup": backup,
            "mode": "merge"
        }));
        assert_eq!(res["ok"], true, "{res}");
        let restored: AppState = serde_json::from_value(res["value"]["state"].clone()).unwrap();
        assert_eq!(
            restored.proxy_groups[0].membership,
            kasumi_core::proxy_group::ProxyGroupMembership::Folder {
                folder_ids: vec!["g-main".into()],
                filter: None,
            }
        );
        assert_eq!(
            restored.proxy_groups[0].selected_member_key.as_deref(),
            Some("k1"),
            "the Manual selection survives the legacy decode"
        );
    }

    #[test]
    fn resolve_proxy_group_members_multi_source_matches_the_core() {
        let mut state = default_app_state();
        state.groups.push(Group {
            id: "g2".into(),
            name: "Two".into(),
            sub_id: None,
        });
        state.subscriptions.push(Subscription {
            id: "s1".into(),
            remarks: "Sub".into(),
            url: "https://sub.example/1".into(),
            enabled: true,
            group_id: Some("g-main".into()),
            ..Default::default()
        });
        let mut a =
            kasumi_core::share::parse_share_link("vless://u@a.example:443?type=tcp#NL one", None)
                .unwrap();
        a.meta_mut().id = "a".into();
        a.meta_mut().group_id = "g2".into();
        let mut b =
            kasumi_core::share::parse_share_link("vless://u@b.example:443?type=tcp#DE two", None)
                .unwrap();
        b.meta_mut().id = "b".into();
        b.meta_mut().group_id = "g-main".into();
        b.meta_mut().sub_id = Some("s1".into());
        state.profiles = vec![a, b];
        let group = kasumi_core::proxy_group::ProxyGroup {
            id: "pg1".into(),
            name: "G".into(),
            engine: kasumi_core::enums::CoreEngine::Xray,
            origin: kasumi_core::proxy_group::ProxyGroupOrigin::User,
            mode: kasumi_core::proxy_group::ProxyGroupMode::Manual,
            membership: kasumi_core::proxy_group::ProxyGroupMembership::Dynamic {
                folder_ids: vec!["g2".into(), "g-main".into()],
                sub_ids: vec!["s1".into()],
                filter: Some("(?i)^(NL|DE)".into()),
            },
            members: Vec::new(),
            selected_member_key: None,
            probe_url: None,
            probe_interval_secs: None,
        };
        state.proxy_groups = vec![group.clone()];
        let res = call_json(json!({
            "op": "resolveProxyGroupMembers",
            "state": state,
            "groupId": "pg1"
        }));
        assert_eq!(res["ok"], true, "{res}");
        let direct = serde_json::to_value(
            kasumi_core::proxy_group::resolve_proxy_group_members(&state, &group).unwrap(),
        )
        .unwrap();
        assert_eq!(res["value"], direct, "WASM and native resolution agree");
        assert_eq!(res["value"]["members"].as_array().unwrap().len(), 2);
    }
}
