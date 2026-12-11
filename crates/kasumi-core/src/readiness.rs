//! Readiness checks for starting a profile: pure decision logic shared by the
//! desktop/daemon backend and the WASM web shell.

use std::collections::HashSet;

use regex::Regex;

use crate::chain::chain_hops;
use crate::contract::{ReadinessIssue, ReadinessReport};
use crate::core::resolve_core;
use crate::core_config::build_core_config_for_state;
use crate::data_path_plan::HostTraits;
use crate::enums::{CoreEngine, wire_value};
use crate::profile::{Profile, Protocol};
use crate::state::AppState;

/// The geo asset `.dat` basenames a built core config requires to run.
pub fn required_geo_assets(engine: CoreEngine, cfg_text: &str) -> HashSet<&'static str> {
    let mut needed = HashSet::new();
    match engine {
        CoreEngine::SingBox => {
            let srs = referenced_srs(cfg_text);
            for name in srs {
                if name.starts_with("geosite-") {
                    needed.insert("geosite.dat");
                } else if name.starts_with("geoip-") {
                    needed.insert("geoip.dat");
                }
            }
        }
        CoreEngine::Xray => {
            if cfg_text.contains("\"geosite:")
                || cfg_text.contains("\"ext:geosite.dat:")
                || cfg_text.contains("\"geosite.dat\"")
            {
                needed.insert("geosite.dat");
            }
            if cfg_text.contains("\"geoip:")
                || cfg_text.contains("\"!geoip:")
                || cfg_text.contains("\"ext:geoip.dat:")
                || cfg_text.contains("\"geoip.dat\"")
            {
                needed.insert("geoip.dat");
            }
        }
    }
    needed
}

/// Matches a `"path": "…/foo.srs"` value in a config.
fn srs_path_re() -> Regex {
    Regex::new(r#""path":\s*"([^"]*\.srs)""#).unwrap()
}

/// The `.srs` basenames a sing-box config references (e.g. `geosite-ru.srs`).
pub fn referenced_srs(cfg_text: &str) -> HashSet<String> {
    let re = srs_path_re();
    re.captures_iter(cfg_text)
        .filter_map(|c| c.get(1))
        .filter_map(|m| m.as_str().rsplit(['/', '\\']).next())
        .map(str::to_owned)
        .collect()
}

/// In-progress readiness check. The caller fills in the platform-specific config
/// result (build error or missing geo assets) when [`Self::engine`] is present.
struct ReadinessCheck {
    profile_id: Option<String>,
    engine: Option<CoreEngine>,
    issues: Vec<ReadinessIssue>,
}

impl ReadinessCheck {
    /// The resolved engine, when the caller needs to build a config for it.
    fn engine(&self) -> Option<CoreEngine> {
        self.engine
    }

    /// Record a config build failure.
    fn set_config_error(&mut self, message: String) {
        self.issues.push(ReadinessIssue::ConfigError { message });
    }

    /// Record geo assets that are required but not available on the target.
    fn set_missing_geo_assets(&mut self, mut assets: Vec<String>) {
        if assets.is_empty() {
            return;
        }
        assets.sort();
        assets.dedup();
        self.issues
            .push(ReadinessIssue::MissingGeoAssets { assets });
    }

    /// Finish the report.
    fn finish(self) -> ReadinessReport {
        let ok = self.issues.is_empty();
        ReadinessReport {
            profile_id: self.profile_id,
            engine: self.engine,
            ok,
            issues: self.issues,
        }
    }
}

/// What a readiness check launches: one profile (plus the reachable group
/// members its rules compile in), or the active proxy group. Member lists
/// cover the unavailable-protocol check; `None` when compilation already
/// failed and recorded its error.
enum ReadinessRoot {
    None,
    Profile {
        profile: Box<Profile>,
        group_members: Option<Vec<Profile>>,
    },
    Group {
        members: Option<Vec<Profile>>,
    },
}

/// Resolve the launch root and collect readiness issues that do not need a
/// built config: missing root, port collision, and core conflict. A group
/// root resolves its engine from the group itself and compiles its reachable
/// groups here so a broken reachable group fails readiness with the
/// compiler's structured error; unreachable groups are never compiled.
fn begin_readiness(
    state: &AppState,
    profile_id: Option<&str>,
    supports_proxy_modes: bool,
    unavailable: &[Protocol],
) -> (ReadinessRoot, ReadinessCheck) {
    let mut issues = Vec::new();
    // Port collisions are checked against the resolved launch's listener set
    // below (sing-box mixes SOCKS+HTTP on one listener; Xray binds both).
    // A group active target is never silently read as "no active profile".
    if profile_id.is_none_or(|s| s.is_empty())
        && let Some(crate::proxy_group::ActiveTarget::ProxyGroup { id }) = &state.active_target
    {
        let Some(group) = state.proxy_groups.iter().find(|g| g.id == *id) else {
            issues.push(ReadinessIssue::ConfigError {
                message: format!("active proxy group not found: {id}"),
            });
            return (
                ReadinessRoot::None,
                ReadinessCheck {
                    profile_id: None,
                    engine: None,
                    issues,
                },
            );
        };
        let engine = group.engine;
        if let Some(c) = state.settings.port_collision_for(
            supports_proxy_modes,
            engine == crate::enums::CoreEngine::SingBox,
        ) {
            issues.push(ReadinessIssue::PortCollision(c));
        }
        let rules = if state.settings.routing_mode == crate::state::RoutingMode::Rules {
            crate::route::resolve_default_route(state)
        } else {
            Vec::new()
        };
        let root = match crate::group_compile::compile_proxy_groups(
            state,
            engine,
            state.active_target.as_ref(),
            &rules,
        ) {
            Ok(plan) => {
                let members = plan
                    .groups
                    .iter()
                    .flat_map(|g| g.members.iter())
                    .filter_map(|m| {
                        state
                            .profiles
                            .iter()
                            .find(|p| p.meta().id == m.profile_id)
                            .cloned()
                    })
                    .collect();
                ReadinessRoot::Group {
                    members: Some(members),
                }
            }
            Err(e) => {
                issues.push(ReadinessIssue::ConfigError {
                    message: e.to_string(),
                });
                ReadinessRoot::Group { members: None }
            }
        };
        return (
            root,
            ReadinessCheck {
                profile_id: None,
                engine: Some(engine),
                issues,
            },
        );
    }
    // Mirror the state builder's root selection: an explicit override wins,
    // then the typed active Profile target, then the legacy active_id.
    let id = profile_id
        .filter(|s| !s.is_empty())
        .or_else(|| state.active_target.as_ref().and_then(|t| t.profile_id()))
        .or(state.active_id.as_deref());
    let Some(id) = id else {
        return (
            ReadinessRoot::None,
            ReadinessCheck {
                profile_id: None,
                engine: None,
                issues: vec![ReadinessIssue::NoActiveProfile],
            },
        );
    };
    let Some(profile) = state.profiles.iter().find(|p| p.meta().id == id).cloned() else {
        return (
            ReadinessRoot::None,
            ReadinessCheck {
                profile_id: Some(id.to_string()),
                engine: None,
                issues: vec![ReadinessIssue::NoActiveProfile],
            },
        );
    };

    let engine = match resolve_core(&profile, &state.settings, &state.profiles) {
        Ok(engine) => Some(engine),
        Err(conflict) => {
            issues.push(ReadinessIssue::CoreConflict { conflict });
            None
        }
    };
    if let Some(c) = state.settings.port_collision_for(
        supports_proxy_modes,
        engine == Some(crate::enums::CoreEngine::SingBox),
    ) {
        issues.push(ReadinessIssue::PortCollision(c));
    }

    // Reachable group members join the unavailable-protocol check below:
    // a rule-referenced group dials through its members' protocols too.
    // Only compiled when an engine resolved (a core conflict already fails
    // the check without a build) and an availability pass will actually run;
    // with nothing unavailable the build below validates groups on its own.
    let group_members = if engine.is_some() && !unavailable.is_empty() {
        match crate::core_config::reachable_group_member_profiles(state, Some(id), None) {
            Ok(members) => Some(members),
            Err(e) => {
                issues.push(ReadinessIssue::ConfigError { message: e });
                None
            }
        }
    } else {
        Some(Vec::new())
    };
    (
        ReadinessRoot::Profile {
            profile: Box::new(profile),
            group_members,
        },
        ReadinessCheck {
            profile_id: Some(id.to_string()),
            engine,
            issues,
        },
    )
}

/// A profile, or a hop of its chain, whose protocol this platform's cores can't
/// run fails here with the reason rather than as a core that dies on startup.
pub fn refuse_unavailable(
    profile: &Profile,
    profiles: &[Profile],
    unavailable: &[Protocol],
) -> Result<(), String> {
    if unavailable.is_empty() {
        return Ok(());
    }
    let hops = chain_hops(profile, profiles).unwrap_or_default();
    match std::iter::once(profile)
        .chain(hops)
        .find(|p| unavailable.contains(&p.protocol()))
    {
        Some(p) => Err(unavailable_reason(p)),
        None => Ok(()),
    }
}

fn unavailable_reason(p: &Profile) -> String {
    let name = &p.meta().remarks;
    match p.protocol() {
        Protocol::Naive => format!(
            "\"{name}\" is a Naive profile, which can't run on this device: \
             Naive isn't available on Android, where the bundled sing-box is built without it"
        ),
        other => format!(
            "\"{name}\" uses {}, which this device's cores can't run",
            wire_value(&other)
        ),
    }
}

/// Geo asset `.dat` basenames required by `cfg_text` that `has_asset` reports absent, sorted.
pub fn missing_geo_assets(
    engine: CoreEngine,
    cfg_text: &str,
    mut has_asset: impl FnMut(&str) -> bool,
) -> Vec<String> {
    let needed = required_geo_assets(engine, cfg_text);
    if needed.is_empty() {
        return Vec::new();
    }
    let mut missing: Vec<String> = needed
        .into_iter()
        .filter(|filename| !has_asset(filename))
        .map(str::to_owned)
        .collect();
    missing.sort();
    missing
}

/// Whether a resolved root still needs its config built, and as which
/// state-builder override (`Some(id)` for a profile root, `None` for the
/// active group). Refuses unavailable protocols over everything the launch
/// runs — the profile, or every compiled group member — recording the
/// refusal on `check`. A group whose compilation already failed in
/// [`begin_readiness`] skips the build (its error is already recorded).
enum RootBuild {
    Skip,
    Build(Option<String>),
}

fn root_disposition(
    root: &ReadinessRoot,
    profiles: &[Profile],
    unavailable: &[Protocol],
    check: &mut ReadinessCheck,
) -> RootBuild {
    let refused = |check: &mut ReadinessCheck, msg: String| {
        check.set_config_error(msg);
        RootBuild::Skip
    };
    match root {
        ReadinessRoot::None => RootBuild::Skip,
        ReadinessRoot::Profile {
            profile: p,
            group_members: None,
        } => match refuse_unavailable(p, profiles, unavailable) {
            Err(msg) => refused(check, msg),
            // Compilation already failed and recorded its error.
            Ok(()) => RootBuild::Skip,
        },
        ReadinessRoot::Profile {
            profile: p,
            group_members: Some(members),
        } => {
            if let Err(msg) = refuse_unavailable(p, profiles, unavailable) {
                refused(check, msg)
            } else if let Some(msg) = members
                .iter()
                .find_map(|m| refuse_unavailable(m, profiles, unavailable).err())
            {
                refused(check, msg)
            } else {
                RootBuild::Build(Some(p.meta().id.clone()))
            }
        }
        ReadinessRoot::Group { members: None } => RootBuild::Skip,
        ReadinessRoot::Group {
            members: Some(members),
        } => match members
            .iter()
            .find_map(|m| refuse_unavailable(m, profiles, unavailable).err())
        {
            Some(msg) => refused(check, msg),
            None => RootBuild::Build(None),
        },
    }
}

/// Run the full startup readiness check for `profile_id` (or the state's
/// active target): root resolution, port collision, core conflict,
/// unavailable-protocol check, config build + platform tuning, and optional
/// geo-asset presence check.
pub fn check_readiness_with(
    state: &AppState,
    profile_id: Option<&str>,
    host: HostTraits,
    unavailable: &[Protocol],
    srs_dir: &str,
    tune: impl FnOnce(CoreEngine, &mut serde_json::Value),
    check_assets: Option<&mut dyn FnMut(&str) -> bool>,
) -> Result<ReadinessReport, String> {
    let (root, mut check) = begin_readiness(state, profile_id, host.proxy_modes, unavailable);
    if let Some(engine) = check.engine() {
        match root_disposition(&root, &state.profiles, unavailable, &mut check) {
            RootBuild::Skip => {}
            RootBuild::Build(override_id) => {
                match build_core_config_for_state(state, override_id.as_deref(), srs_dir, host) {
                    Ok(mut built) => {
                        tune(engine, &mut built.config);
                        if let Some(has_asset) = check_assets {
                            let cfg_text = serde_json::to_string_pretty(&built.config)
                                .map_err(|e| e.to_string())?;
                            check.set_missing_geo_assets(missing_geo_assets(
                                engine, &cfg_text, has_asset,
                            ));
                        }
                    }
                    Err(msg) => check.set_config_error(msg),
                }
            }
        }
    }
    Ok(check.finish())
}

/// Async counterpart to [`check_readiness_with`] for platforms that need to
/// check required geo assets through an async filesystem boundary.
pub async fn check_readiness_with_async<F, Fut>(
    state: &AppState,
    profile_id: Option<&str>,
    host: HostTraits,
    unavailable: &[Protocol],
    srs_dir: &str,
    tune: impl FnOnce(CoreEngine, &mut serde_json::Value),
    mut check_assets: Option<&mut F>,
) -> Result<ReadinessReport, String>
where
    F: FnMut(&'static str) -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let (root, mut check) = begin_readiness(state, profile_id, host.proxy_modes, unavailable);
    if let Some(engine) = check.engine() {
        match root_disposition(&root, &state.profiles, unavailable, &mut check) {
            RootBuild::Skip => {}
            RootBuild::Build(override_id) => {
                match build_core_config_for_state(state, override_id.as_deref(), srs_dir, host) {
                    Ok(mut built) => {
                        tune(engine, &mut built.config);
                        if let Some(has_asset) = check_assets.as_mut() {
                            let cfg_text = serde_json::to_string_pretty(&built.config)
                                .map_err(|e| e.to_string())?;
                            let mut missing: Vec<String> = Vec::new();
                            for asset in required_geo_assets(engine, &cfg_text) {
                                if !has_asset(asset).await {
                                    missing.push(asset.to_owned());
                                }
                            }
                            missing.sort();
                            check.set_missing_geo_assets(missing);
                        }
                    }
                    Err(msg) => check.set_config_error(msg),
                }
            }
        }
    }
    Ok(check.finish())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    use crate::contract::ReadinessIssue;

    #[test]
    fn referenced_srs_takes_basenames() {
        let cfg = r#"{"route":{"rule_set":[{"type":"local","format":"binary","path":"/data/geosite-ru.srs"}]}}"#;
        let got = referenced_srs(cfg);
        assert!(got.contains("geosite-ru.srs"));
        assert_eq!(got.len(), 1);
    }

    #[test]
    fn required_geo_assets_detects_singbox_and_xray() {
        let sb_cfg = r#"{"route":{"rule_set":[
            {"path":"/data/geosite-category-ru.srs"},
            {"path":"/data/geoip-ru.srs"}
        ]}}"#;
        let got_sb = required_geo_assets(CoreEngine::SingBox, sb_cfg);
        assert!(got_sb.contains("geosite.dat"));
        assert!(got_sb.contains("geoip.dat"));

        let sb_plain = r#"{"route":{"rules":[{"domain_suffix":["example.com"]}]}}"#;
        assert!(required_geo_assets(CoreEngine::SingBox, sb_plain).is_empty());

        let xray_geo = r#"{"routing":{"rules":[{"domain":["geosite:ru"]}]}}"#;
        let got_xray = required_geo_assets(CoreEngine::Xray, xray_geo);
        assert!(got_xray.contains("geosite.dat"));
        assert!(!got_xray.contains("geoip.dat"));

        let xray_negated = r#"{"routing":{"rules":[{"ip":["!geoip:private"]}]}}"#;
        assert_eq!(
            required_geo_assets(CoreEngine::Xray, xray_negated),
            HashSet::from(["geoip.dat"])
        );

        let xray_ext = r#"{"routing":{"rules":[{"domain":["ext:geosite.dat:google"]}]}}"#;
        assert_eq!(
            required_geo_assets(CoreEngine::Xray, xray_ext),
            HashSet::from(["geosite.dat"])
        );

        let xray_fakeip = r#"{"routing":{"rules":[{"ip":["geoip:private"],"outboundTag":"dns-out"}],
            "domainStrategy":"AsIs"},"dns":{"servers":[{"tag":"dns-remote","address":"fakeip"}],
            "fakeip":{"ipPool":"198.18.0.0/15","poolSize":65535}}}"#;
        let got_fakeip = required_geo_assets(CoreEngine::Xray, xray_fakeip);
        assert!(got_fakeip.contains("geoip.dat"));

        let xray_plain = r#"{"routing":{"rules":[{"domain":["example.com"]}]}}"#;
        assert!(required_geo_assets(CoreEngine::Xray, xray_plain).is_empty());

        let xray_domain_db = r#"{"dns":{"servers":[{"domains":["domain:geosite:cn"]}]}}"#;
        assert!(required_geo_assets(CoreEngine::Xray, xray_domain_db).is_empty());
    }

    #[test]
    fn begin_readiness_reports_no_active_profile() {
        let state = crate::state::default_app_state();
        let (root, check) = begin_readiness(&state, None, false, &[]);
        assert!(matches!(root, ReadinessRoot::None));
        let report = check.finish();
        assert!(!report.ok);
        assert_eq!(report.profile_id, None);
        assert!(matches!(
            report.issues.as_slice(),
            [ReadinessIssue::NoActiveProfile]
        ));
    }

    #[test]
    fn begin_readiness_collects_port_collision_and_missing_assets() {
        use crate::share::parse_share_link;

        let mut state = crate::state::default_app_state();
        let profile = parse_share_link(
            "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&type=tcp#p",
            Some("g-main"),
        )
        .unwrap();
        let id = profile.meta().id.clone();
        state.profiles.push(profile);
        state.active_id = Some(id.clone());
        state.settings.local_socks_port = Some(10808);
        state.settings.local_http_port = Some(10808);

        let (root, mut check) = begin_readiness(&state, Some(&id), false, &[]);
        assert!(matches!(root, ReadinessRoot::Profile { .. }));
        assert!(check.engine().is_some());
        check.set_missing_geo_assets(vec!["geosite.dat".into()]);
        let report = check.finish();
        assert!(!report.ok);
        assert_eq!(report.profile_id, Some(id));
        assert!(
            report
                .issues
                .iter()
                .any(|i| matches!(i, ReadinessIssue::PortCollision(_)))
        );
        assert!(report.issues.iter().any(|i| matches!(
            i,
            ReadinessIssue::MissingGeoAssets { assets } if assets == &vec!["geosite.dat".to_string()]
        )));
    }

    #[test]
    fn refuse_unavailable_checks_direct_profile_and_chain_hops() {
        use crate::share::parse_share_link;

        let naive = parse_share_link("naive+https://u:p@n.example:443#NaiveNode", None).unwrap();
        let tuic =
            parse_share_link("tuic://u:pw@t.example:443?sni=t.example#TuicNode", None).unwrap();
        let mut exit_via_naive = parse_share_link(
            "vless://11111111-1111-1111-1111-111111111111@e.example:443?type=tcp&security=tls#Exit",
            None,
        )
        .unwrap();
        exit_via_naive.meta_mut().via = Some(naive.meta().id.clone());

        let mut exit_via_tuic = exit_via_naive.clone();
        exit_via_tuic.meta_mut().id = "exit-tuic".into();
        exit_via_tuic.meta_mut().via = Some(tuic.meta().id.clone());

        let profiles = vec![
            naive.clone(),
            tuic.clone(),
            exit_via_naive.clone(),
            exit_via_tuic.clone(),
        ];

        assert!(refuse_unavailable(&naive, &profiles, &[]).is_ok());
        assert!(refuse_unavailable(&exit_via_naive, &profiles, &[Protocol::Tuic]).is_ok());

        let err_naive = refuse_unavailable(&naive, &profiles, &[Protocol::Naive]).unwrap_err();
        assert!(err_naive.contains("\"NaiveNode\""));
        assert!(err_naive.contains("Naive isn't available on Android"));

        let err_tuic = refuse_unavailable(&tuic, &profiles, &[Protocol::Tuic]).unwrap_err();
        assert_eq!(
            err_tuic,
            "\"TuicNode\" uses tuic, which this device's cores can't run"
        );

        let err_hop_naive =
            refuse_unavailable(&exit_via_naive, &profiles, &[Protocol::Naive]).unwrap_err();
        assert!(err_hop_naive.contains("\"NaiveNode\""));
        assert!(err_hop_naive.contains("Naive isn't available on Android"));

        let err_hop_tuic =
            refuse_unavailable(&exit_via_tuic, &profiles, &[Protocol::Tuic]).unwrap_err();
        assert_eq!(
            err_hop_tuic,
            "\"TuicNode\" uses tuic, which this device's cores can't run"
        );
    }

    #[test]
    fn missing_geo_assets_filters_and_sorts() {
        let xray_cfg = r#"{"routing":{"rules":[{"domain":["geosite:ru"]},{"ip":["geoip:cn"]}]}}"#;
        assert_eq!(
            missing_geo_assets(CoreEngine::Xray, xray_cfg, |_| false),
            vec!["geoip.dat".to_string(), "geosite.dat".to_string()]
        );
        assert_eq!(
            missing_geo_assets(CoreEngine::Xray, xray_cfg, |f| f == "geoip.dat"),
            vec!["geosite.dat".to_string()]
        );
        assert!(missing_geo_assets(CoreEngine::Xray, xray_cfg, |_| true).is_empty());

        let sb_cfg = r#"{"route":{"rule_set":[{"path":"/srs/geosite-ru.srs"},{"path":"/srs/geoip-ru.srs"}]}}"#;
        assert_eq!(
            missing_geo_assets(CoreEngine::SingBox, sb_cfg, |f| f == "geosite.dat"),
            vec!["geoip.dat".to_string()]
        );

        let plain_cfg = r#"{"routing":{"rules":[{"domain":["example.com"]}]}}"#;
        assert!(missing_geo_assets(CoreEngine::Xray, plain_cfg, |_| false).is_empty());
    }

    #[test]
    fn check_readiness_with_covers_all_outcomes() {
        use crate::data_path_plan::TEST_HOST;
        use crate::route::{RouteBlockRef, RuleBlock};
        use crate::share::parse_share_link;
        use crate::state::{RoutingMode, RoutingRule};

        let vless = parse_share_link(
            "vless://11111111-1111-1111-1111-111111111111@e.example:443?type=tcp&security=tls&sni=s#Vless",
            None,
        )
        .unwrap();
        let naive = parse_share_link("naive+https://u:p@n.example:443#Naive", None).unwrap();
        let bad_custom: Profile = serde_json::from_value(serde_json::json!({
            "protocol": "custom",
            "meta": { "id": "bad-custom", "remarks": "BadCustom", "groupId": "g-main" },
            "raw": "{not json",
        }))
        .unwrap();

        // 1. Unavailable protocol error skips config build and tune.
        let mut state = crate::state::default_app_state();
        state.profiles = vec![naive.clone()];
        state.active_id = Some(naive.meta().id.clone());
        let mut tuned = false;
        let mut has_asset = |_: &str| false;
        let report = check_readiness_with(
            &state,
            None,
            TEST_HOST,
            &[Protocol::Naive],
            "",
            |_, _| tuned = true,
            Some(&mut has_asset),
        )
        .unwrap();
        assert!(!tuned);
        assert!(!report.ok);
        assert_eq!(report.engine, Some(CoreEngine::SingBox));
        assert!(matches!(
            report.issues.as_slice(),
            [ReadinessIssue::ConfigError { message }] if message.contains("Naive isn't available on Android")
        ));

        // 2. Config build error skips tune and reports ConfigError.
        state.profiles = vec![bad_custom.clone()];
        state.active_id = Some(bad_custom.meta().id.clone());
        let mut tuned = false;
        let report = check_readiness_with(
            &state,
            None,
            TEST_HOST,
            &[],
            "",
            |_, _| tuned = true,
            Some(&mut has_asset),
        )
        .unwrap();
        assert!(!tuned);
        assert!(!report.ok);
        assert_eq!(report.engine, Some(CoreEngine::Xray));
        assert!(matches!(
            report.issues.as_slice(),
            [ReadinessIssue::ConfigError { .. }]
        ));

        // 3. Missing geo assets runs tune and reports MissingGeoAssets.
        let mut geo_state = crate::state::default_app_state();
        geo_state.profiles = vec![vless.clone()];
        geo_state.active_id = Some(vless.meta().id.clone());
        geo_state.settings.routing_mode = RoutingMode::Rules;
        geo_state.rule_blocks = vec![RuleBlock {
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
        }];
        geo_state.routes[0].blocks = vec![RouteBlockRef {
            block_id: "b1".into(),
            enabled: true,
        }];

        let mut tuned = false;
        let mut missing_all = |_: &str| false;
        let report = check_readiness_with(
            &geo_state,
            None,
            TEST_HOST,
            &[],
            "",
            |_, _| tuned = true,
            Some(&mut missing_all),
        )
        .unwrap();
        assert!(tuned);
        assert!(!report.ok);
        assert_eq!(
            report.issues,
            vec![ReadinessIssue::MissingGeoAssets {
                assets: vec!["geosite.dat".into()]
            }]
        );

        // 4. check_assets: None skips asset check even when geo rules are present.
        let mut tuned = false;
        let report = check_readiness_with(
            &geo_state,
            None,
            TEST_HOST,
            &[],
            "",
            |_, _| tuned = true,
            None,
        )
        .unwrap();
        assert!(tuned);
        assert!(report.ok);
        assert!(report.issues.is_empty());

        // 5. Clean ok when assets are present (or none needed).
        let mut clean_state = crate::state::default_app_state();
        clean_state.profiles = vec![vless.clone()];
        clean_state.active_id = Some(vless.meta().id.clone());
        let mut tuned_engine = None;
        let mut present_all = |_: &str| true;
        let report = check_readiness_with(
            &clean_state,
            None,
            TEST_HOST,
            &[],
            "",
            |engine, _| tuned_engine = Some(engine),
            Some(&mut present_all),
        )
        .unwrap();
        assert_eq!(tuned_engine, Some(CoreEngine::Xray));
        assert!(report.ok);
        assert!(report.issues.is_empty());
        assert_eq!(report.engine, Some(CoreEngine::Xray));
    }
}
