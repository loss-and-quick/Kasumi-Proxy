use serde::{Deserialize, Serialize};

use crate::core::{core_conflict, resolve_core};
use crate::enums::{CoreEngine, Security};
use crate::mixins::Transport;
use crate::profile::Profile;
use crate::singbox_config::singbox_tls_server_name;
use crate::state::AdvancedSettings;
use crate::xray_config::xray_tls_server_name;

/// Resolved TLS probe descriptor for a profile: determines whether the profile
/// can be probed for certificate pinning, and what exact handshake identity
/// (SNI, ALPN, etc.) the core WILL use post-pin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct TlsProbeDescriptor {
    /// Whether the profile is eligible for a TLS certificate probe.
    pub eligible: bool,
    /// The destination host/IP to dial.
    pub host: String,
    /// The destination port to dial.
    pub port: u16,
    /// The effective server name (SNI) that will be sent post-pin.
    pub server_name: String,
    /// Effective ALPN protocols to advertise in ClientHello.
    pub alpn: Vec<String>,
    /// Whether SNI is disabled in ClientHello (sing-box only).
    pub disable_sni: bool,
    /// Whether the probe operates in insecure mode (trust all certs to read leaf fingerprint).
    pub insecure: bool,
    /// The core engine resolved for the profile *after* applying the certificate pin.
    #[serde(default)]
    pub post_pin_engine: Option<CoreEngine>,
    /// Why probing is not supported or rejected, if ineligible.
    #[serde(default)]
    pub reason: Option<String>,
}

impl TlsProbeDescriptor {
    pub fn ineligible(reason: impl Into<String>) -> Self {
        Self {
            eligible: false,
            host: String::new(),
            port: 0,
            server_name: String::new(),
            alpn: Vec::new(),
            disable_sni: false,
            insecure: true,
            post_pin_engine: None,
            reason: Some(reason.into()),
        }
    }
}

/// Build the TLS probe descriptor from profile/engine as it WILL be once a
/// certificate pin is applied.
pub fn resolve_tls_probe_descriptor(
    profile: &Profile,
    settings: &AdvancedSettings,
    profiles: &[Profile],
) -> TlsProbeDescriptor {
    let Some(tls) = profile.tls() else {
        return TlsProbeDescriptor::ineligible("Profile has no TLS configuration");
    };

    if tls.security != Security::Tls {
        return TlsProbeDescriptor::ineligible("Profile does not use standard TLS");
    }

    if matches!(profile, Profile::Hysteria2(_) | Profile::Tuic(_)) {
        return TlsProbeDescriptor::ineligible(
            "QUIC protocols (Hysteria2/Tuic) do not use TCP TLS probe",
        );
    }

    if matches!(profile, Profile::Naive(_)) {
        return TlsProbeDescriptor::ineligible("Naive handshake cannot be reproduced by TCP probe");
    }

    if matches!(profile, Profile::Custom(_)) {
        return TlsProbeDescriptor::ineligible("Custom profiles cannot be probed");
    }

    if profile.meta().via.is_some() {
        return TlsProbeDescriptor::ineligible("Chained proxy profiles cannot be probed directly");
    }

    if matches!(
        profile.transport(),
        Some(Transport::Quic(_) | Transport::Kcp(_))
    ) {
        return TlsProbeDescriptor::ineligible("UDP transport cannot be probed over TCP");
    }

    if !tls.ech.is_empty() {
        return TlsProbeDescriptor::ineligible("ECH handshakes cannot be probed");
    }

    if !tls.tls_min_version.is_empty()
        || !tls.tls_max_version.is_empty()
        || !tls.tls_cipher_suites.is_empty()
        || !tls.tls_curve_preferences.is_empty()
    {
        return TlsProbeDescriptor::ineligible(
            "The probe cannot reproduce custom TLS versions, cipher suites, or curve preferences",
        );
    }

    let Some(ep) = profile.endpoint() else {
        return TlsProbeDescriptor::ineligible("Profile has no endpoint");
    };
    let host = ep.address.trim().to_string();
    let port = ep.port;
    if host.is_empty() || port == 0 {
        return TlsProbeDescriptor::ineligible("Endpoint host or port is empty");
    }

    let mut post_pin = profile.clone();
    let pin = post_pin.tls_mut().unwrap();
    pin.pcs = "00".repeat(32);
    pin.pcs_kind = crate::mixins::PinKind::Cert;
    if let Some(conflict) = core_conflict(&post_pin) {
        return TlsProbeDescriptor::ineligible(conflict.to_string());
    }
    let post_pin_engine = match resolve_core(&post_pin, settings, profiles) {
        Ok(engine) => engine,
        Err(conflict) => {
            return TlsProbeDescriptor::ineligible(format!(
                "Post-pin configuration causes core conflict: {conflict:?}"
            ));
        }
    };

    if post_pin_engine == CoreEngine::Xray && tls.disable_sni {
        return TlsProbeDescriptor::ineligible("Xray engine does not support disabling SNI");
    }

    if post_pin_engine == CoreEngine::SingBox && !tls.cert.trim().is_empty() {
        return TlsProbeDescriptor::ineligible(
            "A certificate pin cannot be combined with a custom sing-box trust chain",
        );
    }

    if matches!(profile, Profile::Shadowsocks(_)) && post_pin_engine == CoreEngine::SingBox {
        return TlsProbeDescriptor::ineligible(
            "Shadowsocks plugin TLS on sing-box cannot enforce a certificate pin",
        );
    }

    let server_name = match post_pin_engine {
        CoreEngine::SingBox => singbox_tls_server_name(&post_pin),
        CoreEngine::Xray => xray_tls_server_name(&post_pin),
    };

    let disable_sni = post_pin_engine == CoreEngine::SingBox && tls.disable_sni;

    if tls
        .alpn
        .iter()
        .any(|p| p.is_empty() || p.len() > 255 || p == "h3")
        || matches!(profile.transport(), Some(Transport::Xhttp(_)))
    {
        return TlsProbeDescriptor::ineligible("The transport's ALPN cannot be probed over TCP");
    }
    let mut alpn = if !tls.alpn.is_empty() {
        tls.alpn.clone()
    } else {
        match (post_pin_engine, profile.transport()) {
            (_, Some(Transport::Ws(_) | Transport::Httpupgrade(_))) => vec!["http/1.1".into()],
            (CoreEngine::Xray, _) => vec!["h2".into(), "http/1.1".into()],
            (CoreEngine::SingBox, Some(Transport::Grpc(_) | Transport::H2(_))) => {
                vec!["h2".into()]
            }
            (CoreEngine::SingBox, _) => vec![],
        }
    };

    if post_pin_engine == CoreEngine::Xray
        && matches!(
            profile.transport(),
            Some(Transport::Ws(_) | Transport::Httpupgrade(_))
        )
        && alpn != ["h2", "http/1.1"]
    {
        alpn = vec!["http/1.1".into()];
    }

    TlsProbeDescriptor {
        eligible: true,
        host,
        port,
        server_name,
        alpn,
        disable_sni,
        insecure: true,
        post_pin_engine: Some(post_pin_engine),
        reason: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::share::parse_share_link;

    #[test]
    fn vless_grpc_insecure_resolves_post_pin_xray_server_name() {
        // Pre-pin: insecure VLESS with gRPC authority would force SingBox and use grpc.example as SNI.
        // Post-pin: with certificate pin, Xray is chosen, which does NOT use gRPC authority for SNI,
        // so it falls back to the endpoint address server.example.
        let uri = "vless://11111111-1111-1111-1111-111111111111@server.example:443?type=grpc&serviceName=test&security=tls&allowInsecure=1";
        let mut p = parse_share_link(uri, None).unwrap();
        {
            let Profile::Vless(v) = &mut p else {
                unreachable!()
            };
            let Transport::Grpc(g) = &mut v.transport else {
                unreachable!()
            };
            g.authority = "grpc.example".into();
        }
        let settings = AdvancedSettings::default();
        let desc = resolve_tls_probe_descriptor(&p, &settings, &[]);
        assert!(desc.eligible);
        assert_eq!(desc.post_pin_engine, Some(CoreEngine::Xray));
        assert_eq!(desc.host, "server.example");
        assert_eq!(desc.port, 443);
        assert_eq!(desc.server_name, "server.example");
        assert_eq!(desc.alpn, ["h2", "http/1.1"]);
        assert!(!desc.disable_sni);
    }

    #[test]
    fn vless_grpc_explicit_sni_and_alpn_are_preserved() {
        let uri = "vless://11111111-1111-1111-1111-111111111111@server.example:443?type=grpc&serviceName=test&security=tls&sni=custom.example&alpn=h2%2Chttp%2F1.1";
        let p = parse_share_link(uri, None).unwrap();
        let settings = AdvancedSettings::default();
        let desc = resolve_tls_probe_descriptor(&p, &settings, &[]);
        assert!(desc.eligible);
        assert_eq!(desc.server_name, "custom.example");
        assert_eq!(desc.alpn, vec!["h2", "http/1.1"]);
    }

    #[test]
    fn singbox_profile_uses_grpc_authority_when_sni_blank() {
        let uri = "vless://11111111-1111-1111-1111-111111111111@server.example:443?type=grpc&serviceName=test&security=tls";
        let mut p = parse_share_link(uri, None).unwrap();
        p.meta_mut().core_type = Some(CoreEngine::SingBox);
        {
            let Profile::Vless(v) = &mut p else {
                unreachable!()
            };
            let Transport::Grpc(g) = &mut v.transport else {
                unreachable!()
            };
            g.authority = "grpc.example".into();
            g.ping_timeout = 10; // pins sing-box
        }
        let settings = AdvancedSettings::default();
        let desc = resolve_tls_probe_descriptor(&p, &settings, &[]);
        assert!(desc.eligible);
        assert_eq!(desc.post_pin_engine, Some(CoreEngine::SingBox));
        assert_eq!(desc.server_name, "grpc.example");
    }

    #[test]
    fn xray_http11_upgrades_preserve_only_the_supported_alpn_lists() {
        for transport in ["ws", "httpupgrade"] {
            use crate::enums::Fingerprint;
            for fingerprint in [Fingerprint::Empty, Fingerprint::Chrome] {
                let mut p = parse_share_link(
                    &format!("vless://u@server.example:443?type={transport}&security=tls&alpn=h2"),
                    None,
                )
                .unwrap();
                p.tls_mut().unwrap().fingerprint = fingerprint;
                let desc = resolve_tls_probe_descriptor(&p, &AdvancedSettings::default(), &[]);
                assert!(desc.eligible);
                assert_eq!(desc.alpn, ["http/1.1"]);
            }
        }
    }

    #[test]
    fn singbox_custom_trust_chain_blocks_the_probe() {
        let mut p = parse_share_link("vless://u@server.example:443?security=tls", None).unwrap();
        p.meta_mut().core_type = Some(CoreEngine::SingBox);
        p.tls_mut().unwrap().cert = "custom certificate".into();
        assert!(!resolve_tls_probe_descriptor(&p, &AdvancedSettings::default(), &[]).eligible);
    }

    #[test]
    fn quic_and_naive_and_chained_are_ineligible() {
        let settings = AdvancedSettings::default();

        let hy = parse_share_link("hysteria2://pw@hy.example:443?sni=hy.example", None).unwrap();
        assert!(!resolve_tls_probe_descriptor(&hy, &settings, &[]).eligible);

        let tu = parse_share_link(
            "tuic://11111111-1111-1111-1111-111111111111:pw@t.example:443?sni=t.example",
            None,
        )
        .unwrap();
        assert!(!resolve_tls_probe_descriptor(&tu, &settings, &[]).eligible);

        let mut vless = parse_share_link(
            "vless://11111111-1111-1111-1111-111111111111@server.example:443?security=tls",
            None,
        )
        .unwrap();
        vless.meta_mut().via = Some("hop1".into());
        assert!(!resolve_tls_probe_descriptor(&vless, &settings, &[]).eligible);

        let mut ech_profile = parse_share_link(
            "vless://11111111-1111-1111-1111-111111111111@server.example:443?security=tls",
            None,
        )
        .unwrap();
        ech_profile.tls_mut().unwrap().ech = "AABB".into();
        assert!(!resolve_tls_probe_descriptor(&ech_profile, &settings, &[]).eligible);

        let kcp_profile = parse_share_link(
            "vless://11111111-1111-1111-1111-111111111111@server.example:443?type=kcp&security=tls",
            None,
        )
        .unwrap();
        assert!(!resolve_tls_probe_descriptor(&kcp_profile, &settings, &[]).eligible);
    }

    #[test]
    fn probe_resolution_replaces_imported_pin_kinds_with_certificate_pins() {
        for kind in [
            crate::mixins::PinKind::Spki,
            crate::mixins::PinKind::LeafCert,
        ] {
            let mut p = parse_share_link(
                "vless://u@server.example:443?type=ws&security=tls&pcs=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                None,
            )
            .unwrap();
            p.tls_mut().unwrap().pcs_kind = kind;
            let desc = resolve_tls_probe_descriptor(&p, &AdvancedSettings::default(), &[]);
            assert!(
                desc.eligible,
                "{kind:?}: {}",
                desc.reason.unwrap_or_default()
            );
            assert_eq!(desc.post_pin_engine, Some(CoreEngine::Xray));
        }
    }

    #[test]
    fn shadowsocks_plugin_tls_probe_requires_an_enforceable_pin() {
        let uri = "ss://YWVzLTI1Ni1nY206cHc=@ss.example:8388?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Bhost%3Dcdn.example%3Bpath%3D%2Fws%3Btls#ws-tls";
        let mut p = parse_share_link(uri, None).unwrap();
        p.meta_mut().core_type = Some(CoreEngine::SingBox);
        let desc = resolve_tls_probe_descriptor(&p, &AdvancedSettings::default(), &[]);
        assert!(!desc.eligible);
        assert!(
            desc.reason
                .unwrap()
                .contains("cannot enforce a certificate pin")
        );
    }

    #[test]
    fn custom_tls_handshake_constraints_are_ineligible() {
        let constraints: [fn(&mut crate::mixins::Tls); 4] = [
            |tls| tls.tls_min_version = "1.2".into(),
            |tls| tls.tls_max_version = "1.2".into(),
            |tls| tls.tls_cipher_suites = vec!["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".into()],
            |tls| tls.tls_curve_preferences = vec!["X25519".into()],
        ];
        for apply in constraints {
            let mut p =
                parse_share_link("vless://u@server.example:443?security=tls", None).unwrap();
            apply(p.tls_mut().unwrap());
            let desc = resolve_tls_probe_descriptor(&p, &AdvancedSettings::default(), &[]);
            assert!(!desc.eligible);
            assert!(desc.reason.unwrap().contains("cannot reproduce custom TLS"));
        }
    }

    #[test]
    fn xray_disable_sni_is_rejected_as_ineligible() {
        let uri =
            "vless://11111111-1111-1111-1111-111111111111@server.example:443?type=tcp&security=tls";
        let mut p = parse_share_link(uri, None).unwrap();
        p.tls_mut().unwrap().disable_sni = true;
        let settings = AdvancedSettings::default();
        let desc = resolve_tls_probe_descriptor(&p, &settings, &[]);
        assert!(!desc.eligible);
        assert!(desc.reason.unwrap().contains("disabling SNI"));
    }
}
