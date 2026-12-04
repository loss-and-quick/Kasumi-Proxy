//! Readiness checks for starting a profile: pure decision logic shared by the
//! desktop/daemon backend and the WASM web shell.

use std::collections::HashSet;

use regex::Regex;

use crate::contract::{ReadinessIssue, ReadinessReport};
use crate::core::resolve_core;
use crate::enums::CoreEngine;
use crate::profile::Profile;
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
pub struct ReadinessCheck {
    pub profile_id: Option<String>,
    pub engine: Option<CoreEngine>,
    issues: Vec<ReadinessIssue>,
}

impl ReadinessCheck {
    /// The resolved engine, when the caller needs to build a config for it.
    pub fn engine(&self) -> Option<CoreEngine> {
        self.engine
    }

    /// Record a config build failure.
    pub fn set_config_error(&mut self, message: String) {
        self.issues.push(ReadinessIssue::ConfigError { message });
    }

    /// Record geo assets that are required but not available on the target.
    pub fn set_missing_geo_assets(&mut self, mut assets: Vec<String>) {
        if assets.is_empty() {
            return;
        }
        assets.sort();
        assets.dedup();
        self.issues
            .push(ReadinessIssue::MissingGeoAssets { assets });
    }

    /// Finish the report.
    pub fn finish(self) -> ReadinessReport {
        let ok = self.issues.is_empty();
        ReadinessReport {
            profile_id: self.profile_id,
            engine: self.engine,
            ok,
            issues: self.issues,
        }
    }
}

/// Resolve the profile and collect readiness issues that do not need a built
/// config: missing profile, port collision, and core conflict.
pub fn begin_readiness(
    state: &AppState,
    profile_id: Option<&str>,
    supports_proxy_modes: bool,
) -> (Option<Profile>, ReadinessCheck) {
    let id = profile_id
        .filter(|s| !s.is_empty())
        .or(state.active_id.as_deref());
    let Some(id) = id else {
        return (
            None,
            ReadinessCheck {
                profile_id: None,
                engine: None,
                issues: vec![ReadinessIssue::NoActiveProfile],
            },
        );
    };
    let Some(profile) = state.profiles.iter().find(|p| p.meta().id == id).cloned() else {
        return (
            None,
            ReadinessCheck {
                profile_id: Some(id.to_string()),
                engine: None,
                issues: vec![ReadinessIssue::NoActiveProfile],
            },
        );
    };

    let mut issues = Vec::new();
    if let Some(c) = state.settings.port_collision(supports_proxy_modes) {
        issues.push(ReadinessIssue::PortCollision(c));
    }

    let engine = match resolve_core(&profile, &state.settings, &state.profiles) {
        Ok(engine) => Some(engine),
        Err(conflict) => {
            issues.push(ReadinessIssue::CoreConflict { conflict });
            None
        }
    };

    (
        Some(profile),
        ReadinessCheck {
            profile_id: Some(id.to_string()),
            engine,
            issues,
        },
    )
}

/// Convenience: a report for a missing active/selected profile.
pub fn no_active_profile_report(profile_id: Option<String>) -> ReadinessReport {
    ReadinessReport {
        profile_id,
        engine: None,
        ok: false,
        issues: vec![ReadinessIssue::NoActiveProfile],
    }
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
        let (profile, check) = begin_readiness(&state, None, false);
        assert!(profile.is_none());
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

        let (found, mut check) = begin_readiness(&state, Some(&id), false);
        assert!(found.is_some());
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
}
