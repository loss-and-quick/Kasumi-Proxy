//! The automatic HWID and the request a subscription fetch sends.

use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use happ_sub::MetaMap;
use happ_sub::device::{HAPP_PACKAGE, HAPP_SIGNERS, decode_user_key, ssaid};
use happ_sub::incy_request::{self, derive_hwid, usable_android_id};
use happ_sub::incy_signers::{INCY_PACKAGE, INCY_SIGNERS};
use kasumi_core::request_identity::{
    AutoHwid, DeviceFacts, HwidSource, IdentityInput, RequestClient, Resolved, happ_desktop_hwid,
    is_happ_linux_desktop, resolve,
};

use crate::fs::read_text;
use crate::fsjson::write_text_atomic;
use crate::platform::Platform;
use kasumi_log::ks_warn;

use crate::targets::STATE as AREA;

/// The HWID sent when none is typed, most Happ-like first: the SSAID Android gave an
/// installed Happ, the one it would give Happ, the machine id (as it is on Linux, as
/// Happ desktop sends it; app-scoped elsewhere), a random id.
pub async fn auto_happ_hwid(
    platform: &dyn Platform,
    android_user: u32,
    facts: &DeviceFacts,
) -> AutoHwid {
    let valid = |s: String| Some(s.trim().to_owned()).filter(|s| is_hex16(s));
    if let Some(value) = platform
        .stored_ssaid(android_user, HAPP_PACKAGE)
        .await
        .and_then(valid)
    {
        return AutoHwid {
            value,
            source: HwidSource::HappStored,
        };
    }
    let computed = platform
        .ssaid_user_key(android_user)
        .await
        .and_then(|hex| decode_user_key(&hex).ok())
        .and_then(|key| ssaid(&key, &HAPP_SIGNERS).ok());
    if let Some(value) = computed {
        return AutoHwid {
            value,
            source: HwidSource::HappComputed,
        };
    }
    let desktop = is_happ_linux_desktop(&facts.os);
    let machine_id = platform
        .machine_id()
        .await
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    if desktop {
        if let Some(value) = happ_desktop_hwid(machine_id.as_deref()) {
            return AutoHwid {
                value,
                source: HwidSource::HappMachineId,
            };
        }
    } else if let Some(id) = machine_id {
        return AutoHwid {
            value: app_scoped(&id),
            source: HwidSource::HappMachineId,
        };
    }
    AutoHwid {
        value: happ_device_id(platform, desktop).await,
        source: HwidSource::HappDeviceId,
    }
}

/// Incy's HWID when none is typed. Incy hashes its `android_id`, which on Android 8+
/// is the SSAID Android gives Incy (stored once installed, else computed from the
/// user's SSAID key), with the build values; without a usable one it hashes a random
/// seed. The id an installed Incy keeps sits in keystore-encrypted preferences.
/// Incy desktop hashes the machine id, host name, OS, architecture and user name.
pub async fn auto_incy_hwid(
    platform: &dyn Platform,
    android_user: u32,
    facts: &DeviceFacts,
) -> AutoHwid {
    if let Some(host) = &facts.desktop {
        let machine_id = platform.machine_id().await;
        let seed = incy_seed(platform).await;
        let host = host.facts(&facts.os, machine_id.as_deref());
        return AutoHwid {
            value: derive_hwid(None, &incy_request::desktop_facts(&host), &seed),
            source: HwidSource::IncyDerived,
        };
    }
    let b = &facts.build;
    let device = |android_id| incy_request::DeviceFacts {
        android_id,
        manufacturer: &b.manufacturer,
        model: &facts.model,
        brand: &b.brand,
        device: &b.device,
        product: &b.product,
        board: &b.board,
        hardware: &b.hardware,
        ..Default::default()
    };
    let stored = platform
        .stored_ssaid(android_user, INCY_PACKAGE)
        .await
        .map(|s| s.trim().to_owned())
        .filter(|s| is_hex16(s));
    let android_id = match stored {
        Some(id) => Some(id),
        None => platform
            .ssaid_user_key(android_user)
            .await
            .and_then(|hex| decode_user_key(&hex).ok())
            .and_then(|key| ssaid(&key, &INCY_SIGNERS).ok()),
    };
    if let Some(id) = android_id.filter(|id| usable_android_id(id)) {
        return AutoHwid {
            value: derive_hwid(None, &device(Some(&id)), ""),
            source: HwidSource::IncyDerived,
        };
    }
    let seed = incy_seed(platform).await;
    AutoHwid {
        value: derive_hwid(Some(&seed), &device(None), &seed),
        source: HwidSource::IncySeed,
    }
}

/// The request a fetch with `input` sends, given the subscription's stored provider meta.
pub async fn resolve_request(
    platform: &dyn Platform,
    input: &IdentityInput,
    meta: Option<&MetaMap>,
    consented: &[String],
) -> Resolved {
    let facts = platform.device_facts().await;
    let user = input.defaults.android_user;
    let auto = match input.client {
        RequestClient::Happ => auto_happ_hwid(platform, user, &facts).await,
        RequestClient::Incy => auto_incy_hwid(platform, user, &facts).await,
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    resolve(input, &facts, &auto, meta, consented, now)
}

fn is_hex16(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// machine-id(5) asks applications not to expose the raw id, so send a keyed hash
/// where no Happ build to match sends it raw.
fn app_scoped(machine_id: &str) -> String {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(b"kasumi-proxy/hwid").expect("HMAC accepts any key length");
    mac.update(machine_id.as_bytes());
    hex(&mac.finalize().into_bytes()[..8])
}

fn identity_lock(path: &std::path::Path) -> Arc<tokio::sync::Mutex<()>> {
    static LOCKS: OnceLock<StdMutex<HashMap<std::path::PathBuf, Arc<tokio::sync::Mutex<()>>>>> =
        OnceLock::new();
    let mut map = LOCKS
        .get_or_init(|| StdMutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    map.entry(path.to_path_buf())
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}

async fn get_or_create_id(
    platform: &dyn Platform,
    path: &std::path::Path,
    fits: impl Fn(&str) -> bool,
    generate: impl FnOnce() -> String,
) -> String {
    let existing = read_text(platform, path).await.map(|s| s.trim().to_owned());
    if let Some(id) = existing.as_deref().filter(|s| fits(s)) {
        return id.to_owned();
    }

    let lock = identity_lock(path);
    let _guard = lock.lock().await;
    let existing = read_text(platform, path).await.map(|s| s.trim().to_owned());
    if let Some(id) = existing.as_deref().filter(|s| fits(s)) {
        return id.to_owned();
    }

    let id = generate();
    if existing.is_none() {
        match platform.write_file_if_absent(path, id.as_bytes()).await {
            Ok(true) => return id,
            Ok(false) => {
                // Another process created the file first; on the create_new
                // fallback path it may still be flushing the bytes.
                for attempt in 0..10 {
                    if let Some(s) = read_text(platform, path)
                        .await
                        .map(|s| s.trim().to_owned())
                        .filter(|s| fits(s))
                    {
                        return s;
                    }
                    if attempt < 9 {
                        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                    }
                }
                if let Err(e) = write_text_atomic(platform, path, &id).await {
                    ks_warn!(AREA, "writing {}: {e}", path.display());
                }
                return id;
            }
            Err(e) => {
                ks_warn!(AREA, "writing {}: {e}", path.display());
                return id;
            }
        }
    }

    // Corrupt/empty file: another process may be repairing it, or the create_new
    // fallback may have published an empty file before flushing. Reuse a valid value
    // if one appears; otherwise replace atomically.
    for attempt in 0..10 {
        if let Some(s) = read_text(platform, path)
            .await
            .map(|s| s.trim().to_owned())
            .filter(|s| fits(s))
        {
            return s;
        }
        if attempt < 9 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }
    if let Err(e) = write_text_atomic(platform, path, &id).await {
        ks_warn!(AREA, "writing {}: {e}", path.display());
    }
    id
}

/// A random id kept in `happ-device-id`, outside `app-state.json`, so restoring a backup on
/// another device does not clone it. On the Linux desktop it is a UUID, as the fallback
/// Happ desktop keeps when it has no machine id; elsewhere 16 hex digits, like an SSAID.
async fn happ_device_id(platform: &dyn Platform, desktop: bool) -> String {
    let path = platform.paths().happ_device_id();
    get_or_create_id(
        platform,
        &path,
        |s| {
            if desktop {
                s.len() == 36 && uuid::Uuid::parse_str(s).is_ok()
            } else {
                is_hex16(s)
            }
        },
        || {
            if desktop {
                uuid::Uuid::new_v4().hyphenated().to_string()
            } else {
                hex(&Sha256::digest(uuid::Uuid::new_v4().as_bytes())[..8])
            }
        },
    )
    .await
}

/// Incy's random seed, a UUID without dashes, kept in `incy-seed` like `happ-device-id`.
async fn incy_seed(platform: &dyn Platform) -> String {
    let path = platform.paths().incy_seed();
    get_or_create_id(
        platform,
        &path,
        |s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()),
        || uuid::Uuid::new_v4().simple().to_string(),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TestPlatform;

    // Synthetic 32-byte key 00..1f; happ-sub pins its SSAID for Happ's signer.
    const KEY: &str = "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F";
    const KEY_SSAID: &str = "013b86e99e8dce53";

    #[tokio::test]
    async fn happ_stored_ssaid_wins() {
        let (p, _d) = TestPlatform::new();
        p.identity(|i| {
            i.stored_ssaid = Some("00112233aabbccdd".into());
            i.user_key = Some(KEY.into());
            i.machine_id = Some("m".into());
        });
        let hwid = auto_happ_hwid(&p, 0, &DeviceFacts::default()).await;
        assert_eq!(hwid.value, "00112233aabbccdd");
        assert_eq!(hwid.source, HwidSource::HappStored);
        assert_eq!(p.identity_calls(), ["stored:0:su.happ.proxyutility"]);
    }

    #[tokio::test]
    async fn happ_computed_ssaid_when_not_installed() {
        let (p, _d) = TestPlatform::new();
        p.identity(|i| {
            i.stored_ssaid = Some("not an ssaid".into());
            i.user_key = Some(KEY.into());
        });
        let hwid = auto_happ_hwid(&p, 10, &DeviceFacts::default()).await;
        assert_eq!(hwid.value, KEY_SSAID);
        assert_eq!(hwid.source, HwidSource::HappComputed);
        assert_eq!(
            p.identity_calls(),
            ["stored:10:su.happ.proxyutility", "userkey:10"]
        );
    }

    #[tokio::test]
    async fn happ_machine_id_hashed_not_raw() {
        let (p, _d) = TestPlatform::new();
        let raw = "5f3c8a1e9b2d4c6f8e0a1b2c3d4e5f60";
        p.identity(|i| i.machine_id = Some(format!("{raw}\n")));
        let hwid = auto_happ_hwid(&p, 0, &DeviceFacts::default()).await;
        assert_eq!(hwid.source, HwidSource::HappMachineId);
        assert!(is_hex16(&hwid.value));
        assert!(!raw.contains(&hwid.value));
        assert_eq!(hwid.value, app_scoped(raw));
        assert_ne!(app_scoped(raw), app_scoped("another-host"));
    }

    #[tokio::test]
    async fn happ_persisted_random_is_stable_and_outside_app_state() {
        let (p, _d) = TestPlatform::new();
        let first = auto_happ_hwid(&p, 0, &DeviceFacts::default()).await;
        assert_eq!(first.source, HwidSource::HappDeviceId);
        assert!(is_hex16(&first.value));
        assert_eq!(auto_happ_hwid(&p, 0, &DeviceFacts::default()).await, first);
        let stored = std::fs::read_to_string(p.paths().happ_device_id()).unwrap();
        assert_eq!(stored, first.value);
        assert!(!p.paths().app_state.exists());

        let (other, _d2) = TestPlatform::new();
        assert_ne!(
            auto_happ_hwid(&other, 0, &DeviceFacts::default())
                .await
                .value,
            first.value
        );
    }

    fn linux() -> DeviceFacts {
        DeviceFacts::desktop(
            "Linux",
            kasumi_core::request_identity::DesktopHost {
                os_release_id: "nixos".into(),
                os_release_version: "26.05".into(),
                kernel_release: "6.17.8-cachyos".into(),
                hostname: "magicbook".into(),
                cpu_arch: "x86_64".into(),
                username: "minicx".into(),
                posix_locale: "ru_RU.UTF-8".into(),
            },
        )
    }

    /// Incy desktop hashes the machine id with the host, OS, architecture and user:
    /// the same machine always gets the same id, another machine another one.
    #[tokio::test]
    async fn incy_linux_desktop_derives_its_id_from_the_machine() {
        let (p, _d) = TestPlatform::new();
        p.identity(|i| i.machine_id = Some("5f3c8a1e9b2d4c6f8e0a1b2c3d4e5f60".into()));
        let first = auto_incy_hwid(&p, 0, &linux()).await;
        assert_eq!(first.source, HwidSource::IncyDerived);
        assert_eq!(first.value.len(), 36);
        assert_eq!(first.value, first.value.to_uppercase());
        assert_eq!(auto_incy_hwid(&p, 0, &linux()).await, first);

        let (other, _d2) = TestPlatform::new();
        other.identity(|i| i.machine_id = Some("00112233445566778899aabbccddeeff".into()));
        assert_ne!(auto_incy_hwid(&other, 0, &linux()).await.value, first.value);
    }

    #[tokio::test]
    async fn happ_linux_desktop_sends_the_machine_id_as_it_is() {
        let (p, _d) = TestPlatform::new();
        let raw = "5f3c8a1e9b2d4c6f8e0a1b2c3d4e5f60";
        p.identity(|i| i.machine_id = Some(format!("{raw}\n")));
        let hwid = auto_happ_hwid(&p, 0, &linux()).await;
        assert_eq!(hwid.value, raw);
        assert_eq!(hwid.source, HwidSource::HappMachineId);
    }

    #[tokio::test]
    async fn happ_linux_desktop_without_a_machine_id_keeps_a_random_uuid() {
        let (p, _d) = TestPlatform::new();
        // An id of zeros is no id to Happ desktop.
        p.identity(|i| i.machine_id = Some("00000000-0000-0000-0000-000000000000".into()));
        // A 16-digit id from before gives way to the UUID Happ desktop keeps.
        std::fs::write(p.paths().happ_device_id(), "00112233aabbccdd").unwrap();
        let first = auto_happ_hwid(&p, 0, &linux()).await;
        assert_eq!(first.source, HwidSource::HappDeviceId);
        assert!(
            uuid::Uuid::parse_str(&first.value).is_ok(),
            "{}",
            first.value
        );
        assert_eq!(first.value.len(), 36);
        assert_eq!(auto_happ_hwid(&p, 0, &linux()).await, first);
    }

    fn phone() -> DeviceFacts {
        DeviceFacts {
            model: "Pixel 9".into(),
            build: kasumi_core::request_identity::AndroidBuild {
                manufacturer: "Google".into(),
                brand: "google".into(),
                device: "tokay".into(),
                product: "tokay".into(),
                board: "tokay".into(),
                hardware: "tokay".into(),
            },
            ..Default::default()
        }
    }

    /// Incy's id for `android_id` on [`phone`], spelled out from happ-sub's documented
    /// steps: the seed hashes the id with the build values, the id hashes the seed.
    fn incy_id(android_id: &str) -> String {
        let material = format!("{android_id}|Google|Pixel 9|google|tokay|tokay|tokay|tokay");
        let seed = hex(&Sha256::digest(material.as_bytes()));
        let digest = hex(&Sha256::digest(format!("incy_hwid_{seed}").as_bytes())).to_uppercase();
        format!(
            "{}-{}-{}-{}-{}",
            &digest[..8],
            &digest[8..12],
            &digest[12..16],
            &digest[16..20],
            &digest[20..32]
        )
    }

    #[tokio::test]
    async fn incy_hashes_the_ssaid_android_gave_incy() {
        let (p, _d) = TestPlatform::new();
        p.identity(|i| {
            i.stored_ssaid = Some("00112233aabbccdd".into());
            i.user_key = Some(KEY.into());
        });
        let hwid = auto_incy_hwid(&p, 0, &phone()).await;
        assert_eq!(hwid.value, incy_id("00112233aabbccdd"));
        assert_eq!(hwid.source, HwidSource::IncyDerived);
        assert_eq!(p.identity_calls(), ["stored:0:llc.itdev.incy"]);
    }

    #[tokio::test]
    async fn incy_computes_its_ssaid_when_not_installed() {
        let (p, _d) = TestPlatform::new();
        p.identity(|i| i.user_key = Some(KEY.into()));
        let hwid = auto_incy_hwid(&p, 10, &phone()).await;
        let ssaid = ssaid(&decode_user_key(KEY).unwrap(), &INCY_SIGNERS).unwrap();
        assert_ne!(ssaid, KEY_SSAID, "Incy's signer gives its own SSAID");
        assert_eq!(hwid.value, incy_id(&ssaid));
        assert_eq!(hwid.source, HwidSource::IncyDerived);
        assert_eq!(
            p.identity_calls(),
            ["stored:10:llc.itdev.incy", "userkey:10"]
        );
    }

    #[tokio::test]
    async fn incy_falls_back_to_a_kept_random_seed() {
        let (p, _d) = TestPlatform::new();
        p.identity(|i| i.machine_id = Some("m".into()));
        let first = auto_incy_hwid(&p, 0, &phone()).await;
        assert_eq!(first.source, HwidSource::IncySeed);
        assert_eq!(first.value.len(), 36);
        assert_eq!(auto_incy_hwid(&p, 0, &phone()).await, first);
        let seed = std::fs::read_to_string(p.paths().incy_seed()).unwrap();
        assert_eq!(seed.len(), 32);
        assert_eq!(
            first.value,
            derive_hwid(Some(&seed), &Default::default(), "")
        );
    }

    #[tokio::test]
    async fn concurrent_happ_device_id_converges() {
        let (p, _d) = TestPlatform::new();
        let p = std::sync::Arc::new(p);
        let mut tasks = Vec::new();
        for _ in 0..32 {
            let p = p.clone();
            tasks.push(tokio::spawn(async move {
                happ_device_id(p.as_ref(), false).await
            }));
        }
        let mut ids = Vec::new();
        for task in tasks {
            ids.push(task.await.unwrap());
        }
        ids.sort();
        ids.dedup();
        assert_eq!(
            ids.len(),
            1,
            "all callers should observe the same id: {ids:?}"
        );
        assert!(is_hex16(&ids[0]), "{}", ids[0]);

        let stored = std::fs::read_to_string(p.paths().happ_device_id()).unwrap();
        assert_eq!(stored, ids[0]);
    }

    #[tokio::test]
    async fn concurrent_incy_seed_converges() {
        let (p, _d) = TestPlatform::new();
        let p = std::sync::Arc::new(p);
        let mut tasks = Vec::new();
        for _ in 0..32 {
            let p = p.clone();
            tasks.push(tokio::spawn(async move { incy_seed(p.as_ref()).await }));
        }
        let mut ids = Vec::new();
        for task in tasks {
            ids.push(task.await.unwrap());
        }
        ids.sort();
        ids.dedup();
        assert_eq!(
            ids.len(),
            1,
            "all callers should observe the same id: {ids:?}"
        );
        assert_eq!(ids[0].len(), 32);
        assert!(ids[0].bytes().all(|b| b.is_ascii_hexdigit()));

        let stored = std::fs::read_to_string(p.paths().incy_seed()).unwrap();
        assert_eq!(stored, ids[0]);
    }

    #[tokio::test]
    async fn happ_device_id_preserves_valid_and_replaces_corrupt() {
        let (p, _d) = TestPlatform::new();
        std::fs::write(p.paths().happ_device_id(), "00112233aabbccdd").unwrap();
        let kept = happ_device_id(&p, false).await;
        assert_eq!(kept, "00112233aabbccdd");

        std::fs::write(p.paths().happ_device_id(), "broken").unwrap();
        let replaced = happ_device_id(&p, false).await;
        assert!(is_hex16(&replaced));
        assert_ne!(replaced, "broken");
        let stored = std::fs::read_to_string(p.paths().happ_device_id()).unwrap();
        assert_eq!(stored, replaced);
    }

    #[tokio::test]
    async fn incy_seed_preserves_valid_and_replaces_corrupt() {
        let (p, _d) = TestPlatform::new();
        let valid = "00112233445566778899aabbccddeeff";
        std::fs::write(p.paths().incy_seed(), valid).unwrap();
        let kept = incy_seed(&p).await;
        assert_eq!(kept, valid);

        std::fs::write(p.paths().incy_seed(), "not-a-seed").unwrap();
        let replaced = incy_seed(&p).await;
        assert_eq!(replaced.len(), 32);
        assert!(replaced.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(replaced, "not-a-seed");
        let stored = std::fs::read_to_string(p.paths().incy_seed()).unwrap();
        assert_eq!(stored, replaced);
    }
}
