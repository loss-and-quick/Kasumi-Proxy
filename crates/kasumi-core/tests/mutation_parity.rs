use std::collections::HashMap;

use kasumi_core::mutate::{
    MutationIntent, owned_group_left_empty, provider_configs_count, run_mutation_in_memory,
};
use kasumi_core::route::{RouteAssignment, resolve_route_assignments};
use kasumi_core::state::{AppState, Group, default_app_state};
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExpectedSubOwnership {
    empty_owned_group: Option<Group>,
    provider_config_count: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SubOwnershipCheck {
    sub_id: String,
    expected: ExpectedSubOwnership,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ParityCase {
    name: String,
    state: Value,
    intent: MutationIntent,
    #[serde(default)]
    supports_proxy_modes: bool,
    #[serde(default)]
    expected: Option<Value>,
    #[serde(default)]
    expected_error: Option<String>,
    #[serde(default)]
    expected_sub_ownership: Option<SubOwnershipCheck>,
    #[serde(default)]
    expected_route_assignments: Option<HashMap<String, RouteAssignment>>,
}

#[derive(Deserialize)]
struct ParityCorpus {
    cases: Vec<ParityCase>,
}

fn build_state(patch: &Value) -> AppState {
    let mut base = serde_json::to_value(default_app_state()).expect("default state serializes");
    if let (Some(base_obj), Some(patch_obj)) = (base.as_object_mut(), patch.as_object()) {
        for (k, v) in patch_obj {
            if k == "settings" {
                if let (Some(s_base), Some(s_patch)) = (
                    base_obj.get_mut("settings").and_then(|x| x.as_object_mut()),
                    v.as_object(),
                ) {
                    for (sk, sv) in s_patch {
                        s_base.insert(sk.clone(), sv.clone());
                    }
                }
            } else {
                base_obj.insert(k.clone(), v.clone());
            }
        }
    }
    serde_json::from_value(base).expect("valid AppState fixture")
}

#[test]
fn mutation_parity_corpus() {
    let corpus: ParityCorpus = serde_json::from_str(include_str!("fixtures/mutation_parity.json"))
        .expect("valid parity corpus JSON");
    assert!(!corpus.cases.is_empty());

    for case in corpus.cases {
        let actual = build_state(&case.state);
        if let Some(check) = &case.expected_sub_ownership {
            assert_eq!(
                owned_group_left_empty(&actual, &check.sub_id),
                check.expected.empty_owned_group,
                "pre-mutation emptyOwnedGroup mismatch in case: {}",
                case.name
            );
            assert_eq!(
                provider_configs_count(&actual, &check.sub_id),
                check.expected.provider_config_count,
                "pre-mutation providerConfigCount mismatch in case: {}",
                case.name
            );
        }

        let result = run_mutation_in_memory(&actual, &case.intent, case.supports_proxy_modes);
        if let Some(expected_err) = &case.expected_error {
            let err = result
                .err()
                .unwrap_or_else(|| panic!("expected error in case: {}", case.name));
            assert!(
                err.contains(expected_err),
                "error mismatch in case {}: got {err:?}, expected substring {expected_err:?}",
                case.name
            );
            continue;
        }
        let actual =
            result.unwrap_or_else(|e| panic!("unexpected error in case {}: {e}", case.name));

        let expected = build_state(
            case.expected
                .as_ref()
                .unwrap_or_else(|| panic!("missing expected state in case: {}", case.name)),
        );
        assert_eq!(actual, expected, "state mismatch in case: {}", case.name);

        if let Some(expected_routes) = &case.expected_route_assignments {
            assert_eq!(
                &resolve_route_assignments(&actual),
                expected_routes,
                "routeAssignments mismatch in case: {}",
                case.name
            );
        }
    }
}

#[test]
fn import_backup_stamps_current_schema_version() {
    let mut prev = default_app_state();
    prev.schema_version = 0;
    let mut incoming = default_app_state();
    incoming.schema_version = 0;

    let next = run_mutation_in_memory(
        &prev,
        &MutationIntent::ImportBackup {
            incoming: Box::new(incoming),
            mode: kasumi_core::mutate::ImportMode::Replace,
        },
        false,
    )
    .expect("import backup should succeed");

    assert_eq!(next.schema_version, kasumi_core::migrate::SCHEMA_VERSION);
}
