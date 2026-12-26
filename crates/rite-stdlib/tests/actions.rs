//! Focused tests for stdlib actions: each executes one action and asserts its
//! single responsibility (its outcome, the fact it records, or the artifact it
//! produces), not that a whole ceremony runs.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;

use rite_model::{
    ArtifactId, ArtifactRef, NamedInput, Prompt, ResponseRecord, SharingScheme, StepFact, StepId,
    StepInputs, StepOutcome,
};
use rite_runtime::{
    Action, ArtifactValue, ExecutionState, PlannedStep, Response, Share, ShareSet, StepInfo,
    test_support::ReporterHarness,
};
use rite_sdk::{KeyAlgorithm, KeyPolicy, KeySpec, KeyStoreBackend, KeyTransportBackend, KeyUsages};
use rite_stdlib::sharing::{gf256, paper, wire};
use rite_stdlib::{
    AttestAction, CheckValueAction, ClockCheckAction, CombineSharesAction, ConfirmAction,
    DecryptDataAction, DeleteKeyAction, EncryptDataAction, EnterSecretAction, EnterShareAction,
    EnterValueAction, ExportPublicAction, GatherEntropyAction, ImportKeyAction, MachineInfoAction,
    MockBackend, OralReadbackAction, RevealAction, SplitSecretAction, UnwrapKeyAction,
    WrapKeyAction,
};
use secrecy::{ExposeSecret, SecretBox, SecretString};

fn make_state() -> ExecutionState {
    ExecutionState::new(HashMap::new(), HashMap::new(), HashMap::new(), false)
}

/// A bare step with no role, backend, output, or inputs, enough for the
/// interactive verification actions, which read only their params.
fn bare_step(id: &str) -> StepInfo {
    StepInfo::new(StepId::new(id), None, None, None, None)
}

// ── interactive verification / attestation ──────────────────────────────────

#[test]
fn confirm_completes_on_yes() {
    let mut harness = ReporterHarness::new();
    harness.enqueue_response(Response::Bool(true));
    let state = make_state();
    let step = bare_step("confirm");

    let result = {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(step.id.clone());
        ConfirmAction.execute(&step, &ctx, &serde_json::json!({}), &mut reporter, None)
    };

    result.expect("a yes response completes the confirmation");
}

#[test]
fn clock_check_completes_when_clock_confirmed() {
    let mut harness = ReporterHarness::new();
    harness.enqueue_response(Response::Bool(true));
    let state = make_state();
    let step = bare_step("clock");

    let result = {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(step.id.clone());
        ClockCheckAction.execute(&step, &ctx, &serde_json::json!({}), &mut reporter, None)
    };

    result.expect("confirming the clock completes the step");
}

#[test]
fn clock_check_shows_the_run_clock() {
    let fixed = rite_runtime::test_support::fixed_test_time();
    let mut harness = ReporterHarness::new().with_clock(std::sync::Arc::new(
        rite_runtime::test_support::FixedClock(fixed),
    ));
    harness.enqueue_response(Response::Bool(true));
    let state = make_state();
    let step = bare_step("clock");

    {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(step.id.clone());
        ClockCheckAction
            .execute(&step, &ctx, &serde_json::json!({}), &mut reporter, None)
            .expect("confirming the clock completes the step");
    }

    assert!(
        harness
            .logged()
            .contains(&"UTC time:    2023-11-14 22:13:20 UTC".to_string()),
        "clock_check must show the run clock's time"
    );
}

#[test]
fn attest_records_an_attestation_fact() {
    let mut harness = ReporterHarness::new();
    harness.enqueue_response(Response::Text("attest".to_string()));
    let state = make_state();
    let step = bare_step("officer_attest");

    let result = {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(step.id.clone());
        AttestAction.execute(&step, &ctx, &serde_json::json!({}), &mut reporter, None)
    };
    result.expect("typing the literal confirmation completes the attestation");

    assert!(
        harness
            .facts()
            .iter()
            .any(|f| matches!(f, StepFact::AttestationRecorded { .. })),
        "attest must record an AttestationRecorded fact"
    );
}

#[test]
fn gather_entropy_completes_with_a_contribution() {
    let mut harness = ReporterHarness::new();
    harness.enqueue_response(Response::Text("3 1 4 1 5 9 2 6".to_string()));
    let state = make_state();
    let step = bare_step("entropy");

    let result = {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(step.id.clone());
        GatherEntropyAction.execute(&step, &ctx, &serde_json::json!({}), &mut reporter, None)
    };

    result.expect("a non-empty contribution is folded and the step completes");
}

#[test]
fn gather_entropy_asks_with_the_default_when_the_instruction_is_blank() {
    let mut harness = ReporterHarness::new();
    harness.enqueue_response(Response::Text("3 1 4 1 5 9 2 6".to_string()));
    let state = make_state();
    let step = bare_step("entropy");

    {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(step.id.clone());
        let params = serde_json::json!({ "instruction": "  " });
        GatherEntropyAction
            .execute(&step, &ctx, &params, &mut reporter, None)
            .expect("the step completes");
    }

    assert!(
        harness
            .logged()
            .contains(&rite_model::params::DEFAULT_ENTROPY_INSTRUCTION.to_string())
    );
}

// ── typed entry ─────────────────────────────────────────────────────────────

/// A step that creates `produces` and reads nothing, as an entry step does.
fn creating_step(id: &str, produces: &str) -> StepInfo {
    StepInfo::new(
        StepId::new(id),
        None,
        None,
        Some(ArtifactId::new(produces)),
        None,
    )
}

#[test]
fn enter_value_records_what_was_typed_as_a_text_artifact() {
    let mut harness = ReporterHarness::new();
    harness.enqueue_response(Response::Text("SN-4471".to_string()));
    let state = make_state();
    let step = creating_step("read_serial", "serial");

    let result = {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(step.id.clone());
        EnterValueAction
            .execute(
                &step,
                &ctx,
                &serde_json::json!({ "message": "Serial number on the device" }),
                &mut reporter,
                None,
            )
            .expect("a typed value completes the step")
    };

    assert!(matches!(
        produced(&result.artifacts, "serial"),
        ArtifactValue::Text(value) if value == "SN-4471"
    ));
    // The value is evidence, so the prompt fact carries it.
    assert!(harness.facts().iter().any(|fact| matches!(
        fact,
        StepFact::PromptAnswered {
            response: ResponseRecord::Text { value },
            ..
        } if value == "SN-4471"
    )));
}

#[test]
fn enter_secret_holds_the_secret_and_records_only_that_one_was_entered() {
    let mut harness = ReporterHarness::new();
    harness.enqueue_response(Response::Secret(SecretString::from("correct horse")));
    let state = make_state();
    let step = creating_step("unlock", "escrow_passphrase");

    let result = {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(step.id.clone());
        EnterSecretAction
            .execute(
                &step,
                &ctx,
                &serde_json::json!({ "message": "Passphrase for the escrow key" }),
                &mut reporter,
                None,
            )
            .expect("a typed secret completes the step")
    };

    match produced(&result.artifacts, "escrow_passphrase") {
        ArtifactValue::Secret(secret) => {
            assert_eq!(secret.expose_secret(), b"correct horse");
        }
        other => panic!("enter_secret must produce a Secret, got {other:?}"),
    }
    // The fact says a secret was entered, and nothing else about it.
    let recorded = harness
        .facts()
        .iter()
        .find_map(|fact| match fact {
            StepFact::PromptAnswered { response, .. } => Some(response),
            _ => None,
        })
        .expect("the prompt is recorded");
    assert!(matches!(recorded, ResponseRecord::SecretRedacted {}));
    let serialized = serde_json::to_string(harness.facts()).unwrap();
    assert!(!serialized.contains("correct horse"));
}

/// A secret from a sheet in paper32 is asked for row by row: the prompt
/// carries the row count and the rule, a slip in a row is repaired, a value
/// of another length is refused and asked for again, and the artifact is
/// the bytes.
#[test]
fn enter_secret_in_paper32_takes_rows_and_holds_the_bytes() {
    let bytes = [0x5A_u8; 32];
    let right = rite_model::paper32::encode(&bytes);
    let mut chars: Vec<char> = right.chars().collect();
    let slip = chars.get_mut(5).unwrap();
    *slip = if *slip == 'A' { 'B' } else { 'A' };
    let slipped: String = chars.iter().collect();
    let mut harness = ReporterHarness::new();
    harness.enqueue_response(Response::Secret(SecretString::from(
        rite_model::paper32::encode(&[0x5A; 16]),
    )));
    harness.enqueue_retry(Response::Secret(SecretString::from(slipped)));
    let state = make_state();
    let step = creating_step("key_in", "component");

    let result = {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(step.id.clone());
        EnterSecretAction
            .execute(
                &step,
                &ctx,
                &serde_json::json!({
                    "message": "Key component from the sheet",
                    "format": "paper32",
                    "length": 32,
                }),
                &mut reporter,
                None,
            )
            .expect("the second answer is the right length")
    };
    match produced(&result.artifacts, "component") {
        ArtifactValue::Secret(secret) => assert_eq!(secret.expose_secret().as_slice(), bytes),
        other => panic!("enter_secret must produce a Secret, got {other:?}"),
    }
    let prompt = harness
        .facts()
        .iter()
        .find_map(|fact| match fact {
            StepFact::PromptAnswered { prompt, .. } => Some(prompt.clone()),
            _ => None,
        })
        .expect("the prompt is recorded");
    match prompt {
        Prompt::EnterRows {
            rows, validator, ..
        } => {
            assert_eq!(rows, Some(2));
            assert!(validator.is_some());
        }
        other => panic!("expected rows, got {other:?}"),
    }
    let serialized = serde_json::to_string(harness.facts()).unwrap();
    assert!(!serialized.contains(&right[..20]), "{serialized}");
}

/// Rows from a sheet are a secret, so `enter_value`, whose answer the
/// transcript carries, refuses them.
#[test]
fn enter_value_refuses_paper32() {
    let mut harness = ReporterHarness::new();
    let state = make_state();
    let step = creating_step("key_in", "component");
    let ctx = state.handler_context();
    let mut reporter = harness.reporter(step.id.clone());
    let error = EnterValueAction
        .execute(
            &step,
            &ctx,
            &serde_json::json!({ "message": "Component", "format": "paper32" }),
            &mut reporter,
            None,
        )
        .expect_err("a sheet's rows are a secret");
    assert!(error.to_string().contains("enter_secret"), "{error}");
}

/// A recovery phrase is asked for a word per row, the count from
/// `length:`; a phrase whose checksum fails is refused and asked for again,
/// and the artifact is the entropy, not the words.
#[test]
fn enter_secret_in_bip39_takes_words_and_holds_the_entropy() {
    let entropy = [0x7F_u8; 32];
    let phrase = rite_model::bip39::encode(&entropy).unwrap();
    let mut swapped: Vec<&str> = phrase.split(' ').collect();
    swapped.swap(0, 2);
    let mut harness = ReporterHarness::new();
    harness.enqueue_response(Response::Secret(SecretString::from(swapped.join("\n"))));
    harness.enqueue_retry(Response::Secret(SecretString::from(
        phrase.split(' ').collect::<Vec<_>>().join("\n"),
    )));
    let state = make_state();
    let step = creating_step("type_the_phrase", "phrase");

    let result = {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(step.id.clone());
        EnterSecretAction
            .execute(
                &step,
                &ctx,
                &serde_json::json!({
                    "message": "The recovery phrase",
                    "format": "bip39",
                    "length": 24,
                }),
                &mut reporter,
                None,
            )
            .expect("the second answer has the right checksum")
    };
    match produced(&result.artifacts, "phrase") {
        ArtifactValue::Secret(secret) => assert_eq!(secret.expose_secret().as_slice(), entropy),
        other => panic!("enter_secret must produce a Secret, got {other:?}"),
    }
    let prompt = harness
        .facts()
        .iter()
        .find_map(|fact| match fact {
            StepFact::PromptAnswered { prompt, .. } => Some(prompt.clone()),
            _ => None,
        })
        .expect("the prompt is recorded");
    match prompt {
        Prompt::EnterRows { rows, format, .. } => {
            assert_eq!(rows, Some(24));
            assert_eq!(format, rite_model::RevealFormat::Bip39);
        }
        other => panic!("expected rows, got {other:?}"),
    }
    let serialized = serde_json::to_string(harness.facts()).unwrap();
    assert!(!serialized.contains("legal winner"), "{serialized}");
}

/// A recovery phrase is a secret, so `enter_value` refuses it.
#[test]
fn enter_value_refuses_bip39() {
    let mut harness = ReporterHarness::new();
    let state = make_state();
    let step = creating_step("type_the_phrase", "phrase");
    let ctx = state.handler_context();
    let mut reporter = harness.reporter(step.id.clone());
    let error = EnterValueAction
        .execute(
            &step,
            &ctx,
            &serde_json::json!({ "message": "Phrase", "format": "bip39" }),
            &mut reporter,
            None,
        )
        .expect_err("a phrase is a secret");
    assert!(error.to_string().contains("enter_secret"), "{error}");
}

#[test]
fn enter_secret_refuses_a_step_that_holds_the_secret_nowhere() {
    let mut harness = ReporterHarness::new();
    let state = make_state();
    let step = bare_step("unlock");

    let ctx = state.handler_context();
    let mut reporter = harness.reporter(step.id.clone());
    let error = EnterSecretAction
        .execute(
            &step,
            &ctx,
            &serde_json::json!({ "message": "Passphrase" }),
            &mut reporter,
            None,
        )
        .expect_err("a secret with no artifact to hold it would be typed and thrown away");

    assert!(error.to_string().contains("creates:"), "{error}");
    assert!(
        harness.facts().is_empty(),
        "the refusal comes before the person is asked"
    );
}

/// The shape is stated in the label, so the person reads the rule before
/// typing. Applying it is the reporter's job, tested there.
#[test]
fn entry_states_its_shape_in_the_prompt() {
    let mut harness = ReporterHarness::new();
    harness.enqueue_response(Response::Secret(SecretString::from("123456")));
    let state = make_state();
    let step = creating_step("pin", "pin");

    {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(step.id.clone());
        EnterSecretAction
            .execute(
                &step,
                &ctx,
                &serde_json::json!({ "message": "PIN", "format": "digits", "length": 6 }),
                &mut reporter,
                None,
            )
            .expect("six digits fit the shape");
    }

    let prompt = harness
        .facts()
        .iter()
        .find_map(|fact| match fact {
            StepFact::PromptAnswered { prompt, .. } => Some(prompt),
            _ => None,
        })
        .expect("the prompt is recorded");
    assert!(matches!(
        prompt,
        Prompt::Secret { label, .. } if label == "PIN (6 digits)"
    ));
}

#[test]
fn entry_refuses_a_shape_that_describes_no_rule() {
    let mut harness = ReporterHarness::new();
    let state = make_state();
    let step = creating_step("pin", "pin");

    let ctx = state.handler_context();
    let mut reporter = harness.reporter(step.id.clone());
    let error = EnterValueAction
        .execute(
            &step,
            &ctx,
            &serde_json::json!({ "message": "PIN", "format": { "pattern": "[0-9]+" }, "length": 6 }),
            &mut reporter,
            None,
        )
        .expect_err("a pattern beside a length is two rules");

    assert!(error.to_string().contains("pattern"), "{error}");
}

/// With an encoding the string is transport: the prompt fact keeps what was
/// typed and the artifact keeps what it decodes to.
#[test]
fn enter_value_with_an_encoding_keeps_the_decoded_bytes() {
    let mut harness = ReporterHarness::new();
    harness.enqueue_response(Response::Text("DE AD be ef".to_string()));
    let state = make_state();
    let step = creating_step("read_kcv", "kcv");

    let result = {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(step.id.clone());
        EnterValueAction
            .execute(
                &step,
                &ctx,
                &serde_json::json!({ "message": "KCV", "format": "hex", "length": 4 }),
                &mut reporter,
                None,
            )
            .expect("four hex bytes, grouped as typed")
    };

    assert!(matches!(
        produced(&result.artifacts, "kcv"),
        ArtifactValue::Bytes(bytes) if bytes == &[0xde, 0xad, 0xbe, 0xef]
    ));
    assert!(harness.facts().iter().any(|fact| matches!(
        fact,
        StepFact::PromptAnswered {
            response: ResponseRecord::Text { value },
            ..
        } if value == "DE AD be ef"
    )));
}

#[test]
fn enter_secret_with_an_encoding_holds_the_decoded_bytes() {
    let mut harness = ReporterHarness::new();
    harness.enqueue_response(Response::Secret(SecretString::from("00".repeat(32))));
    let state = make_state();
    let step = creating_step("component", "kek_component");

    let result = {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(step.id.clone());
        EnterSecretAction
            .execute(
                &step,
                &ctx,
                &serde_json::json!({ "message": "Component", "format": "hex", "length": 32 }),
                &mut reporter,
                None,
            )
            .expect("a 32-byte component as hex")
    };

    match produced(&result.artifacts, "kek_component") {
        ArtifactValue::Secret(secret) => assert_eq!(secret.expose_secret(), &[0u8; 32]),
        other => panic!("enter_secret must produce a Secret, got {other:?}"),
    }
}

#[test]
fn oral_readback_completes_on_confirmation_and_records_fact() {
    let mut harness = ReporterHarness::new();
    harness.enqueue_response(Response::Bool(true));
    let state = make_state();
    let step = bare_step("readback");

    let result = {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(step.id.clone());
        let params = serde_json::json!({ "value": "RITE-USB-0007" });
        OralReadbackAction.execute(&step, &ctx, &params, &mut reporter, None)
    };

    result.expect("a confirmed readback completes the step");
    let logged = harness.logged();
    assert!(
        logged.iter().any(|l| l.contains("Dash (-)")),
        "hyphens must be spelled, not dropped: {logged:?}"
    );
    let fact = harness
        .facts()
        .iter()
        .find(|f| matches!(f, StepFact::ValueReadBack { .. }))
        .expect("oral_readback must record a ValueReadBack fact");
    match fact {
        StepFact::ValueReadBack {
            source,
            input_digest,
            hashed,
            format,
            characters,
            shown,
            readings,
            confirmed,
            ..
        } => {
            assert_eq!(*source, None);
            assert_eq!(
                *input_digest,
                rite_model::Sha256Digest::of(b"RITE-USB-0007")
            );
            assert_eq!(*hashed, None);
            assert_eq!(*format, rite_model::ReadbackFormat::NatoPhonetic);
            assert_eq!(*characters, 13);
            assert_eq!(shown, "RITE-USB-0007");
            assert_eq!(*readings, 1);
            assert!(*confirmed);
        }
        other => panic!("unexpected fact: {other:?}"),
    }
}

#[test]
fn oral_readback_reads_bytes_and_hashes_with_digest() {
    let mut harness = ReporterHarness::new();
    harness.enqueue_response(Response::Bool(true));
    let raw = vec![0x30, 0x59, 0x30, 0x13, 0xAB, 0xCD];
    let mut state = make_state();
    state.artifacts.insert(
        ArtifactId::new("backup_key"),
        ArtifactValue::Bytes(raw.clone()),
    );
    let step = StepInfo::new(
        StepId::new("readback_fp"),
        None,
        None,
        None,
        Some(StepInputs::Named(HashMap::from([(
            "value".to_string(),
            NamedInput::One(ArtifactRef::Produced {
                id: ArtifactId::new("backup_key"),
                property: None,
            }),
        )]))),
    );

    let result = {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(step.id.clone());
        let params = serde_json::json!({
            "digest": "sha256",
            "format": "hex",
            "characters": 16
        });
        OralReadbackAction.execute(&step, &ctx, &params, &mut reporter, None)
    };
    result.expect("bytes readback with digest succeeds");

    let expected_digest = rite_model::Sha256Digest::of(&raw);
    let expected_hex = expected_digest
        .as_str()
        .strip_prefix("sha256:")
        .unwrap()
        .to_uppercase();
    let fact = harness
        .facts()
        .iter()
        .find(|f| matches!(f, StepFact::ValueReadBack { .. }))
        .expect("ValueReadBack recorded");
    match fact {
        StepFact::ValueReadBack {
            source,
            input_digest,
            hashed,
            format,
            characters,
            shown,
            readings,
            confirmed,
            ..
        } => {
            assert_eq!(source.as_deref(), Some("backup_key"));
            assert_eq!(*input_digest, expected_digest);
            assert_eq!(*hashed, Some(rite_model::ReadbackDigest::Sha256));
            assert_eq!(*format, rite_model::ReadbackFormat::Hex);
            assert_eq!(*characters, 16);
            assert_eq!(shown, &expected_hex[..16]);
            assert_eq!(*readings, 1);
            assert!(*confirmed);
        }
        other => panic!("unexpected fact: {other:?}"),
    }
}

#[test]
fn oral_readback_rereads_on_no_and_fails_procedurally_when_declined() {
    // First attempt: no -> read again: yes -> second attempt: yes
    let mut harness = ReporterHarness::new();
    harness.enqueue_response(Response::Bool(false));
    harness.enqueue_response(Response::Bool(true));
    harness.enqueue_response(Response::Bool(true));
    let state = make_state();
    let step = bare_step("readback_retry");
    let params = serde_json::json!({ "value": "AB12" });
    {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(step.id.clone());
        OralReadbackAction
            .execute(&step, &ctx, &params, &mut reporter, None)
            .expect("second reading succeeds");
    }
    let confirmed_fact = harness
        .facts()
        .iter()
        .find(|f| matches!(f, StepFact::ValueReadBack { .. }))
        .expect("ValueReadBack recorded");
    assert!(matches!(
        confirmed_fact,
        StepFact::ValueReadBack {
            readings: 2,
            confirmed: true,
            ..
        }
    ));
    // Verify the "Read again?" prompt defaults to false so headless never loops.
    assert!(
        harness.facts().iter().any(|f| matches!(
            f,
            StepFact::PromptAnswered {
                prompt: Prompt::Confirm {
                    question,
                    default: Some(false),
                },
                ..
            } if question.contains("again")
        )),
        "re-read prompt must carry default: Some(false)"
    );

    // First attempt: no -> read again: no -> Procedural failure (not Aborted)
    let mut harness = ReporterHarness::new();
    harness.enqueue_response(Response::Bool(false));
    harness.enqueue_response(Response::Bool(false));
    let err = {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(step.id.clone());
        OralReadbackAction
            .execute(&step, &ctx, &params, &mut reporter, None)
            .expect_err("declining re-read fails the step")
    };
    assert!(
        matches!(err, rite_runtime::ActionError::Failed(_)),
        "expected procedural ActionError::Failed, got {err:?}"
    );
    let declined_fact = harness
        .facts()
        .iter()
        .find(|f| matches!(f, StepFact::ValueReadBack { .. }))
        .expect("ValueReadBack recorded on decline");
    assert!(matches!(
        declined_fact,
        StepFact::ValueReadBack {
            readings: 1,
            confirmed: false,
            ..
        }
    ));
}

#[test]
fn oral_readback_reads_kcv_and_text_artifact() {
    // 1. Symmetric BackendKey read through `.kcv`
    let mut mock = MockBackend::new("soft".to_string(), "kcv-seed".to_string());
    let kek = mock
        .generate_key(KeySpec {
            algorithm: KeyAlgorithm::Aes256,
            label: "kek".to_string(),
            policy: KeyPolicy::default_for(KeyAlgorithm::Aes256),
            location_hint: None,
        })
        .unwrap();
    let kcv = kek.check_value.clone().expect("AES-256 key carries a KCV");
    let expected_kcv_hex = rite_model::display::hex_upper(kcv.as_bytes());

    let mut state = make_state();
    state.artifacts.insert(
        ArtifactId::new("kek"),
        ArtifactValue::BackendKey {
            backend_name: "soft".to_string(),
            key_id: kek.key_id,
            algorithm: KeyAlgorithm::Aes256,
            public_key: None,
            check_value: Some(kcv),
        },
    );
    let step_kcv = StepInfo::new(
        StepId::new("read_kcv"),
        None,
        None,
        None,
        Some(StepInputs::Named(HashMap::from([(
            "value".to_string(),
            NamedInput::One(ArtifactRef::Produced {
                id: ArtifactId::new("kek"),
                property: Some("kcv".to_string()),
            }),
        )]))),
    );
    let mut harness = ReporterHarness::new();
    harness.enqueue_response(Response::Bool(true));
    {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(step_kcv.id.clone());
        OralReadbackAction
            .execute(&step_kcv, &ctx, &serde_json::json!({}), &mut reporter, None)
            .expect("KCV readback succeeds");
    }
    let fact = harness
        .facts()
        .iter()
        .find(|f| matches!(f, StepFact::ValueReadBack { .. }))
        .expect("ValueReadBack recorded");
    assert!(matches!(
        fact,
        StepFact::ValueReadBack {
            source: Some(src),
            format: rite_model::ReadbackFormat::Hex,
            characters: 6,
            shown,
            ..
        } if src == "kek.kcv" && shown == &expected_kcv_hex
    ));

    // 2. Text artifact read through reads.value
    state.artifacts.insert(
        ArtifactId::new("label"),
        ArtifactValue::Text("BAG-42".to_string()),
    );
    let step_text = StepInfo::new(
        StepId::new("read_text"),
        None,
        None,
        None,
        Some(StepInputs::Named(HashMap::from([(
            "value".to_string(),
            NamedInput::One(ArtifactRef::Produced {
                id: ArtifactId::new("label"),
                property: None,
            }),
        )]))),
    );
    let mut harness = ReporterHarness::new();
    harness.enqueue_response(Response::Bool(true));
    {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(step_text.id.clone());
        OralReadbackAction
            .execute(
                &step_text,
                &ctx,
                &serde_json::json!({}),
                &mut reporter,
                None,
            )
            .expect("text artifact readback succeeds");
    }
    assert!(harness.facts().iter().any(|f| matches!(
        f,
        StepFact::ValueReadBack {
            source: Some(src),
            format: rite_model::ReadbackFormat::NatoPhonetic,
            shown,
            ..
        } if src == "label" && shown == "BAG-42"
    )));
}

#[test]
fn oral_readback_encodes_bytes_as_base32() {
    // Vector from RFC 4648 section 10: BASE32("foobar") = "MZXW6YTBOI======"
    let mut state = make_state();
    state.artifacts.insert(
        ArtifactId::new("blob"),
        ArtifactValue::Bytes(b"foobar".to_vec()),
    );
    let step_b32 = StepInfo::new(
        StepId::new("read_b32"),
        None,
        None,
        None,
        Some(StepInputs::Named(HashMap::from([(
            "value".to_string(),
            NamedInput::One(ArtifactRef::Produced {
                id: ArtifactId::new("blob"),
                property: None,
            }),
        )]))),
    );
    let mut harness = ReporterHarness::new();
    harness.enqueue_response(Response::Bool(true));
    {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(step_b32.id.clone());
        OralReadbackAction
            .execute(
                &step_b32,
                &ctx,
                &serde_json::json!({ "format": "base32", "characters": 8 }),
                &mut reporter,
                None,
            )
            .expect("base32 readback succeeds");
    }
    assert!(harness.facts().iter().any(|f| matches!(
        f,
        StepFact::ValueReadBack {
            format: rite_model::ReadbackFormat::Base32,
            characters: 8,
            shown,
            ..
        } if shown == "MZXW6YTB"
    )));
}

#[test]
fn oral_readback_refuses_bad_character_bounds() {
    let state = make_state();
    let step = bare_step("bounds");
    for (params, expected) in [
        (
            serde_json::json!({ "value": "AB", "characters": 0 }),
            "at least 1",
        ),
        (
            serde_json::json!({ "value": "AB", "characters": 5 }),
            "exceeds",
        ),
    ] {
        let mut harness = ReporterHarness::new();
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(step.id.clone());
        let err = OralReadbackAction
            .execute(&step, &ctx, &params, &mut reporter, None)
            .expect_err("invalid character bound must fail");
        assert!(err.to_string().contains(expected), "{err}");
    }
}

#[test]
fn oral_readback_refuses_disallowed_artifacts() {
    let share = Share::new(2, 1, vec![0xAA; 16]);
    let share_set = ShareSet::new(
        SharingScheme::RiteSssV1,
        2,
        vec![
            Share::new(2, 1, vec![0xAA; 16]),
            Share::new(2, 2, vec![0xBB; 16]),
        ],
    );
    let disallowed: [(&str, ArtifactValue, &str); 5] = [
        (
            "secret_art",
            ArtifactValue::Secret(SecretBox::new(Box::new(b"123456".to_vec()))),
            "reveal",
        ),
        (
            "priv_art",
            ArtifactValue::PrivateKey(SecretBox::new(Box::new(b"priv".to_vec()))),
            "private key",
        ),
        (
            "share_art",
            ArtifactValue::Share {
                scheme: SharingScheme::RiteSssV1,
                share,
            },
            "share",
        ),
        ("shares_art", ArtifactValue::Shares(share_set), "share"),
        (
            "bare_key",
            ArtifactValue::BackendKey {
                backend_name: "soft".to_string(),
                key_id: rite_sdk::KeyId::new("k1"),
                algorithm: KeyAlgorithm::EcdsaP256,
                public_key: None,
                check_value: None,
            },
            ".public",
        ),
    ];

    for (name, value, expected) in disallowed {
        let mut harness = ReporterHarness::new();
        let mut state = make_state();
        state.artifacts.insert(ArtifactId::new(name), value);
        let step = StepInfo::new(
            StepId::new("readback_bad"),
            None,
            None,
            None,
            Some(StepInputs::Named(HashMap::from([(
                "value".to_string(),
                NamedInput::One(ArtifactRef::Produced {
                    id: ArtifactId::new(name),
                    property: None,
                }),
            )]))),
        );
        let err = {
            let ctx = state.handler_context();
            let mut reporter = harness.reporter(step.id.clone());
            OralReadbackAction
                .execute(&step, &ctx, &serde_json::json!({}), &mut reporter, None)
                .expect_err("disallowed artifact must be refused")
        };
        assert!(err.to_string().contains(expected), "{name}: {err}");
        assert!(
            harness.facts().is_empty(),
            "{name}: refused artifact must emit no fact"
        );
    }
}

#[test]
fn machine_info_records_a_snapshot_fact() {
    let mut harness = ReporterHarness::new();
    let state = make_state();
    let step = bare_step("capture_machine");

    let result = {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(step.id.clone());
        MachineInfoAction.execute(&step, &ctx, &serde_json::json!({}), &mut reporter, None)
    };
    result.expect("capturing machine info completes");

    assert!(
        harness
            .facts()
            .iter()
            .any(|f| matches!(f, StepFact::MachineInfoRecorded { .. })),
        "machine_info must record a MachineInfoRecorded fact"
    );
}

// ── automatic comparison ────────────────────────────────────────────────────

#[test]
fn check_value_passes_on_match_and_fails_on_mismatch() {
    let mut harness = ReporterHarness::new();
    let state = make_state();
    let step = bare_step("check");

    let matched = {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(step.id.clone());
        let params = serde_json::json!({ "actual": "abc123", "expected": "abc123" });
        CheckValueAction.execute(&step, &ctx, &params, &mut reporter, None)
    };
    matched.expect("equal values pass");

    let mismatched = {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(step.id.clone());
        let params = serde_json::json!({ "actual": "abc123", "expected": "different" });
        CheckValueAction.execute(&step, &ctx, &params, &mut reporter, None)
    };
    assert!(mismatched.is_err(), "unequal values must fail the step");
}

// ── backend crypto ──────────────────────────────────────────────────────────

fn key_spec_with(label: &str, algorithm: KeyAlgorithm, policy: KeyPolicy) -> KeySpec {
    KeySpec {
        algorithm,
        label: label.to_string(),
        policy,
        location_hint: None,
    }
}

/// Generate a key on the mock backend and wrap it as a `BackendKey` artifact,
/// the form the crypto actions resolve their inputs from.
fn backend_key(
    backend: &mut MockBackend,
    id: &str,
    algorithm: KeyAlgorithm,
) -> (ArtifactId, ArtifactValue) {
    backend_key_with(backend, id, algorithm, KeyPolicy::default())
}

/// The same, for a key whose policy has to allow what the test does with it.
fn backend_key_with(
    backend: &mut MockBackend,
    id: &str,
    algorithm: KeyAlgorithm,
    policy: KeyPolicy,
) -> (ArtifactId, ArtifactValue) {
    let meta = backend
        .generate_key(key_spec_with(id, algorithm, policy))
        .unwrap();
    (
        ArtifactId::new(id),
        ArtifactValue::BackendKey {
            backend_name: "mock".to_string(),
            key_id: meta.key_id,
            algorithm: meta.algorithm,
            public_key: meta.public_key,
            check_value: meta.check_value,
        },
    )
}

fn step_single(id: &str, produces: &str, input: ArtifactId) -> StepInfo {
    let inputs = StepInputs::Single(ArtifactRef::Produced {
        id: input,
        property: None,
    });
    StepInfo::new(
        StepId::new(id),
        None,
        Some("mock".to_string()),
        Some(ArtifactId::new(produces)),
        Some(inputs),
    )
}

fn step_named(id: &str, produces: &str, pairs: &[(&str, ArtifactId)]) -> StepInfo {
    let map = pairs
        .iter()
        .map(|(name, id)| {
            (
                (*name).to_string(),
                NamedInput::One(ArtifactRef::Produced {
                    id: id.clone(),
                    property: None,
                }),
            )
        })
        .collect();
    StepInfo::new(
        StepId::new(id),
        None,
        Some("mock".to_string()),
        Some(ArtifactId::new(produces)),
        Some(StepInputs::Named(map)),
    )
}

fn produced<'a>(artifacts: &'a [(ArtifactId, ArtifactValue)], id: &str) -> &'a ArtifactValue {
    artifacts
        .iter()
        .find(|(aid, _)| aid.as_str() == id)
        .map_or_else(|| panic!("artifact `{id}` was not produced"), |(_, v)| v)
}

#[test]
fn export_public_produces_a_public_key_artifact() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let (key_id, key) = backend_key(&mut backend, "ca_keypair", KeyAlgorithm::Rsa2048);
    let state = make_state().with_material(key_id.clone(), key);
    let step = step_single("export", "ca_public_key", key_id);
    let mut harness = ReporterHarness::new();

    let result = {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(step.id.clone());
        ExportPublicAction
            .execute(
                &step,
                &ctx,
                &serde_json::json!({}),
                &mut reporter,
                Some(&mut backend),
            )
            .expect("export_public completes")
    };

    assert!(
        matches!(
            produced(&result.artifacts, "ca_public_key"),
            ArtifactValue::PublicKey { .. }
        ),
        "export_public must produce a PublicKey artifact"
    );
}

/// Run `delete_key` on `backend` over the key `key`, and return the
/// step's result.
fn delete_key(
    backend: &mut MockBackend,
    harness: &mut ReporterHarness,
    (key_id, key): (ArtifactId, ArtifactValue),
) -> Result<rite_runtime::StepResult, rite_runtime::ActionError> {
    let state = make_state().with_material(key_id.clone(), key);
    let step = step_single("destroy", "unused", key_id);
    let ctx = state.handler_context();
    let mut reporter = harness.reporter(step.id.clone());
    DeleteKeyAction.execute(
        &step,
        &ctx,
        &serde_json::json!({}),
        &mut reporter,
        Some(backend),
    )
}

#[test]
fn delete_key_records_what_the_device_did_with_the_key_it_names() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let key = backend_key(&mut backend, "ca_key", KeyAlgorithm::EcdsaP256);
    let ArtifactValue::BackendKey {
        key_id, public_key, ..
    } = &key.1
    else {
        unreachable!("backend_key makes a backend key")
    };
    let deleted = key_id.clone();
    let expected = public_key.as_ref().unwrap().fingerprint().to_string();
    let mut harness = ReporterHarness::new();

    let result = delete_key(&mut backend, &mut harness, key).unwrap();

    assert!(
        matches!(
            &result.outcome,
            StepOutcome::Completed { message }
                if message == "The device reports key 'ca_key' destroyed"
        ),
        "{:?}",
        result.outcome
    );
    let (inputs, outputs, fingerprint) = harness
        .facts()
        .iter()
        .find_map(|fact| match fact {
            StepFact::BackendOperation {
                kind,
                inputs,
                outputs,
                fingerprint,
                ..
            } if kind == "delete_key" => Some((inputs, outputs, fingerprint)),
            _ => None,
        })
        .expect("delete_key records a BackendOperation fact");
    assert_eq!(inputs["key_artifact"], "ca_key");
    assert_eq!(inputs["key_algorithm"], "ECDSA-P256");
    assert_eq!(outputs, &serde_json::json!({ "outcome": "destroyed" }));
    assert_eq!(fingerprint.as_deref(), Some(expected.as_str()));
    assert!(
        !backend
            .list_keys()
            .unwrap()
            .iter()
            .any(|listed| listed.key_id == deleted)
    );
}

#[test]
fn delete_key_refuses_a_key_another_backend_holds_before_any_record() {
    let mut holder = MockBackend::new("mock".to_string(), "seed".to_string());
    let key = backend_key(&mut holder, "ca_key", KeyAlgorithm::EcdsaP256);
    let mut other = MockBackend::new("spare".to_string(), "seed".to_string());
    let mut harness = ReporterHarness::new();

    let error = delete_key(&mut other, &mut harness, key).unwrap_err();

    assert!(error.to_string().contains("'mock'"), "{error}");
    assert!(
        !harness
            .facts()
            .iter()
            .any(|fact| matches!(fact, StepFact::BackendOperation { .. })),
        "a refused step records no operation"
    );
}

#[test]
fn wrap_then_unwrap_round_trips_through_the_actions() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    // The scheme is fixed; an RSA recipient makes it a key-transport wrap.
    let (recipient_id, recipient) = backend_key_with(
        &mut backend,
        "recipient",
        KeyAlgorithm::Rsa4096,
        KeyPolicy {
            usages: rite_sdk::KeyUsages::WRAP | rite_sdk::KeyUsages::UNWRAP,
            ..KeyPolicy::default()
        },
    );
    let (secret_id, secret) = backend_key_with(
        &mut backend,
        "secret_key",
        KeyAlgorithm::Rsa4096,
        KeyPolicy {
            extractable: true,
            ..KeyPolicy::default()
        },
    );
    let state = make_state()
        .with_material(recipient_id.clone(), recipient)
        .with_material(secret_id.clone(), secret);

    let wrap_step = step_named(
        "wrap",
        "wrapped_key",
        &[
            ("key_to_wrap", secret_id),
            ("wrapping_key", recipient_id.clone()),
        ],
    );
    let mut harness = ReporterHarness::new();
    let wrapped = {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(wrap_step.id.clone());
        let result = WrapKeyAction
            .execute(
                &wrap_step,
                &ctx,
                &serde_json::json!({}),
                &mut reporter,
                Some(&mut backend),
            )
            .expect("wrap_key completes");
        // ArtifactValue is not Clone, so move the produced value out of the result.
        let value = result
            .artifacts
            .into_iter()
            .find(|(id, _)| id.as_str() == "wrapped_key")
            .map(|(_, v)| v)
            .expect("wrap_key must produce a wrapped_key artifact");
        assert!(
            matches!(value, ArtifactValue::WrappedKey { .. }),
            "wrap_key must produce a WrappedKey artifact"
        );
        value
    };

    let wrapped_id = ArtifactId::new("wrapped_key");
    let state = state.with_material(wrapped_id.clone(), wrapped);
    let unwrap_step = step_named(
        "unwrap",
        "restored_key",
        &[
            ("unwrapping_key", recipient_id),
            ("wrapped_data", wrapped_id),
        ],
    );
    let restored = {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(unwrap_step.id.clone());
        UnwrapKeyAction
            .execute(
                &unwrap_step,
                &ctx,
                &serde_json::json!({}),
                &mut reporter,
                Some(&mut backend),
            )
            .expect("unwrap_key completes")
    };

    assert!(
        matches!(
            produced(&restored.artifacts, "restored_key"),
            ArtifactValue::BackendKey { .. }
        ),
        "unwrap_key must produce a BackendKey artifact"
    );
}

// ── import_key ──────────────────────────────────────────────────────────────

/// An all-zero AES-256 key, whose check value is a published quantity: AES-CMAC
/// over a 16-byte zero block gives `9211053c558ae90ec0af4057758c3cec`, so the
/// leftmost three bytes are `921105`. Cross-checked against `openssl mac -macopt
/// cipher:AES-256-CBC CMAC`.
const ZERO_AES_256: [u8; 32] = [0u8; 32];
const ZERO_AES_256_KCV: &str = "cmac-aes:921105";

fn import_step(id: &str, produces: &str, material: ArtifactId) -> StepInfo {
    step_named(id, produces, &[("key_material", material)])
}

#[test]
fn import_key_lifts_bytes_into_a_backend_key_with_its_check_value() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let material_id = ArtifactId::new("component");
    let state = make_state().with_material(
        material_id.clone(),
        ArtifactValue::Bytes(ZERO_AES_256.to_vec()),
    );
    let step = import_step("import", "kek", material_id);

    let mut harness = ReporterHarness::new();
    let imported = {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(step.id.clone());
        ImportKeyAction
            .execute(
                &step,
                &ctx,
                &serde_json::json!({ "algorithm": "AES-256" }),
                &mut reporter,
                Some(&mut backend),
            )
            .expect("import_key completes")
    };

    match produced(&imported.artifacts, "kek") {
        ArtifactValue::BackendKey {
            algorithm,
            public_key,
            check_value,
            ..
        } => {
            assert_eq!(*algorithm, KeyAlgorithm::Aes256);
            assert!(public_key.is_none(), "a symmetric key has no public half");
            assert_eq!(
                check_value
                    .as_ref()
                    .expect("a symmetric key is named by its check value")
                    .to_string(),
                ZERO_AES_256_KCV
            );
        }
        other => panic!("import_key must produce a BackendKey, got {other:?}"),
    }
}

#[test]
fn import_key_refuses_material_that_is_not_the_declared_key() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let material_id = ArtifactId::new("component");
    let state = make_state().with_material(
        material_id.clone(),
        // Sixteen bytes offered as a 32-byte key.
        ArtifactValue::Bytes(vec![0u8; 16]),
    );
    let step = import_step("import", "kek", material_id);

    let mut harness = ReporterHarness::new();
    let ctx = state.handler_context();
    let mut reporter = harness.reporter(step.id.clone());
    let error = ImportKeyAction
        .execute(
            &step,
            &ctx,
            &serde_json::json!({ "algorithm": "AES-256" }),
            &mut reporter,
            Some(&mut backend),
        )
        .expect_err("a 16-byte value is not an AES-256 key");

    let message = error.to_string();
    assert!(
        message.contains("32") && message.contains("16"),
        "the refusal should name both lengths, got: {message}"
    );
}

#[test]
fn import_key_refuses_a_key_that_is_not_the_one_declared() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let before = backend.list_keys().unwrap().len();
    let material_id = ArtifactId::new("component");
    let state = make_state().with_material(
        material_id.clone(),
        ArtifactValue::Bytes(ZERO_AES_256.to_vec()),
    );
    let step = import_step("import", "kek", material_id);

    let mut harness = ReporterHarness::new();
    let ctx = state.handler_context();
    let mut reporter = harness.reporter(step.id.clone());
    let error = ImportKeyAction
        .execute(
            &step,
            &ctx,
            &serde_json::json!({
                "algorithm": "AES-256",
                "expect_key": "cmac-aes:000000",
            }),
            &mut reporter,
            Some(&mut backend),
        )
        .expect_err("the declared check value does not match the material");

    assert!(
        error.to_string().contains(ZERO_AES_256_KCV),
        "the refusal should name what was actually lifted, got: {error}"
    );
    assert!(error.to_string().contains("deleted"), "{error}");
    assert_eq!(backend.list_keys().unwrap().len(), before);
}

/// Unwrapping refuses a usage the key cannot have, as generating does, so a
/// rehearsal stops where the token would.
#[test]
fn unwrapping_refuses_a_usage_the_key_cannot_have() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let policy = |usages| KeyPolicy {
        extractable: true,
        usages,
        ..KeyPolicy::default()
    };
    let kek = KeyUsages::WRAP | KeyUsages::UNWRAP;
    let kek = backend
        .generate_key(key_spec_with("kek", KeyAlgorithm::Aes256, policy(kek)))
        .unwrap()
        .key_id;
    for algorithm in [KeyAlgorithm::Aes256, KeyAlgorithm::EcdsaP256] {
        let key = backend
            .generate_key(key_spec_with("key", algorithm, policy(KeyUsages::WRAP)))
            .unwrap()
            .key_id;
        let wrapped = backend
            .wrap(&key, &kek, rite_sdk::WrapScheme::Aes256Kwp)
            .unwrap();
        let asked = policy(KeyUsages::DECAPSULATE);
        let error = backend
            .unwrap(&wrapped, &kek, "back", asked, Some(algorithm))
            .expect_err("only an ML-KEM key decapsulates");
        assert!(error.to_string().contains("decapsulate"), "{error}");
    }
}

/// Wrapping to a device's ML-KEM key is this build's work, so a build that
/// cannot is told before the run. On the device it is not this build's.
#[test]
fn wrapping_to_an_ml_kem_key_is_limited_by_the_build() {
    let step = step_named(
        "wrap",
        "wrapped",
        &[
            ("key_to_wrap", ArtifactId::new("payload")),
            ("recipient", ArtifactId::new("reader")),
        ],
    );
    let algorithms = HashMap::from([(ArtifactId::new("reader"), KeyAlgorithm::MlKem768)]);
    let limits = |provider| {
        let step = PlannedStep::new(&step, Some(provider), &algorithms);
        WrapKeyAction
            .unsupported_params(&serde_json::json!({}), &step)
            .len()
    };
    let here = usize::from(rite_openssl::build_limitation(KeyAlgorithm::MlKem768).is_some());
    assert_eq!(limits(rite_sdk::Provider::Openssl), here);
    assert_eq!(limits(rite_sdk::Provider::Pkcs11), 0);
}

/// An ML-KEM key unwrapped with no algorithm said is refused by naming the
/// missing one, not a usage the ceremony never wrote.
#[test]
fn unwrapping_an_ml_kem_key_asks_for_its_algorithm() {
    if !rite_openssl::ML_KEM_AVAILABLE {
        return;
    }
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let kek = backend
        .generate_key(key_spec_with(
            "kek",
            KeyAlgorithm::Aes256,
            KeyPolicy::default_for(KeyAlgorithm::Aes256),
        ))
        .unwrap()
        .key_id;
    let policy = KeyPolicy {
        extractable: true,
        ..KeyPolicy::default_for(KeyAlgorithm::MlKem768)
    };
    let key = backend
        .generate_key(key_spec_with("key", KeyAlgorithm::MlKem768, policy.clone()))
        .unwrap()
        .key_id;
    let wrapped = backend
        .wrap(&key, &kek, rite_sdk::WrapScheme::Aes256Kwp)
        .unwrap();
    let error = backend
        .unwrap(&wrapped, &kek, "back", KeyPolicy::default(), None)
        .expect_err("a signing key's usages");
    assert!(
        error.to_string().contains("algorithm: ML-KEM-768"),
        "{error}"
    );
    backend
        .unwrap(&wrapped, &kek, "back", policy, Some(KeyAlgorithm::MlKem768))
        .expect("the declared algorithm fits");
}

/// A key that is not the declared one does not stay on the backend, where a
/// later step or ceremony would find it.
#[test]
fn unwrap_key_deletes_a_key_that_is_not_the_one_declared() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let kek = backend_key_with(
        &mut backend,
        "kek",
        KeyAlgorithm::Aes256,
        KeyPolicy::default_for(KeyAlgorithm::Aes256),
    );
    let payload = backend
        .generate_key(key_spec_with(
            "payload",
            KeyAlgorithm::Aes256,
            KeyPolicy {
                extractable: true,
                ..KeyPolicy::default_for(KeyAlgorithm::Aes256)
            },
        ))
        .unwrap();
    let ArtifactValue::BackendKey { key_id, .. } = &kek.1 else {
        panic!("a held key");
    };
    let wrapped = backend
        .wrap(&payload.key_id, key_id, rite_sdk::WrapScheme::Aes256Kwp)
        .unwrap();
    let before = backend.list_keys().unwrap().len();
    let wrapped_id = ArtifactId::new("wrapped");
    let step = step_named(
        "restore",
        "restored",
        &[
            ("unwrapping_key", kek.0.clone()),
            ("wrapped_data", wrapped_id.clone()),
        ],
    );
    let state = make_state()
        .with_material(kek.0, kek.1)
        .with_material(wrapped_id, ArtifactValue::WrappedKey(wrapped));

    let mut harness = ReporterHarness::new();
    let ctx = state.handler_context();
    let mut reporter = harness.reporter(step.id.clone());
    let error = UnwrapKeyAction
        .execute(
            &step,
            &ctx,
            &serde_json::json!({
                "algorithm": "AES-256",
                "expect_key": "cmac-aes:000000",
            }),
            &mut reporter,
            Some(&mut backend),
        )
        .expect_err("the declared check value is another key's");

    assert!(error.to_string().contains("deleted"), "{error}");
    assert_eq!(backend.list_keys().unwrap().len(), before);
}

#[test]
fn import_key_defaults_a_symmetric_key_to_wrap_and_unwrap() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let material_id = ArtifactId::new("component");
    let state = make_state().with_material(
        material_id.clone(),
        ArtifactValue::Bytes(ZERO_AES_256.to_vec()),
    );
    let step = import_step("import", "kek", material_id);

    let mut harness = ReporterHarness::new();
    {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(step.id.clone());
        ImportKeyAction
            .execute(
                &step,
                &ctx,
                &serde_json::json!({ "algorithm": "AES-256" }),
                &mut reporter,
                Some(&mut backend),
            )
            .expect("import_key completes");
    }

    let usages = harness
        .facts()
        .iter()
        .find_map(|fact| match fact {
            StepFact::BackendOperation { kind, inputs, .. } if kind == "import_key" => {
                inputs.get("policy").and_then(|p| p.get("usages")).cloned()
            }
            _ => None,
        })
        .expect("import_key records a BackendOperation fact");

    assert_eq!(
        usages,
        serde_json::json!(["wrap", "unwrap"]),
        "a symmetric key cannot sign, so the default follows the algorithm"
    );
}

/// A PKCS#8 DER private key, so the asymmetric arm of `import_key` gets the same
/// coverage the symmetric one has. Generated at test time rather than
/// committed, since what matters is the encoding, not the key.
fn pkcs8_der() -> Vec<u8> {
    let rsa = openssl::rsa::Rsa::generate(2048).unwrap();
    openssl::pkey::PKey::from_rsa(rsa)
        .unwrap()
        .private_key_to_pkcs8()
        .unwrap()
}

#[test]
fn import_key_lifts_a_pkcs8_private_key_and_names_it_by_its_public_half() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let material_id = ArtifactId::new("escrowed");
    let state = make_state().with_material(material_id.clone(), ArtifactValue::Bytes(pkcs8_der()));
    let step = import_step("import", "restored", material_id);

    let mut harness = ReporterHarness::new();
    let imported = {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(step.id.clone());
        ImportKeyAction
            .execute(
                &step,
                &ctx,
                &serde_json::json!({ "algorithm": "RSA-2048" }),
                &mut reporter,
                Some(&mut backend),
            )
            .expect("import_key completes for a keypair")
    };

    match produced(&imported.artifacts, "restored") {
        ArtifactValue::BackendKey {
            algorithm,
            public_key,
            check_value,
            ..
        } => {
            assert_eq!(*algorithm, KeyAlgorithm::Rsa2048);
            assert!(
                public_key.is_some(),
                "a keypair is named by its public half"
            );
            assert!(
                check_value.is_none(),
                "a keypair has no check value, which is what a symmetric key uses instead"
            );
        }
        other => panic!("import_key must produce a BackendKey, got {other:?}"),
    }
}

#[test]
fn import_key_accepts_a_pem_private_key() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let rsa = openssl::rsa::Rsa::generate(2048).unwrap();
    let pem = openssl::pkey::PKey::from_rsa(rsa)
        .unwrap()
        .private_key_to_pem_pkcs8()
        .unwrap();
    let material_id = ArtifactId::new("escrowed");
    let state = make_state().with_material(material_id.clone(), ArtifactValue::Bytes(pem));
    let step = import_step("import", "restored", material_id);

    let mut harness = ReporterHarness::new();
    let imported = {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(step.id.clone());
        ImportKeyAction
            .execute(
                &step,
                &ctx,
                &serde_json::json!({ "algorithm": "RSA-2048" }),
                &mut reporter,
                Some(&mut backend),
            )
            .expect("PEM is what openssl writes by default, so it is accepted")
    };

    assert!(matches!(
        produced(&imported.artifacts, "restored"),
        ArtifactValue::BackendKey { .. }
    ));
}

/// Both encodings of an encrypted PEM, because they say so in different
/// places: PKCS#8 in the preamble, the traditional format in RFC 1421 headers
/// inside an ordinary one. Missing the second would leave OpenSSL to ask for
/// the passphrase itself, on the terminal, in the middle of a ceremony.
fn encrypted_pems(passphrase: &[u8]) -> Vec<Vec<u8>> {
    let rsa = openssl::rsa::Rsa::generate(2048).unwrap();
    let key = openssl::pkey::PKey::from_rsa(rsa).unwrap();
    let cipher = openssl::symm::Cipher::aes_256_cbc();
    let pkcs8 = key
        .private_key_to_pem_pkcs8_passphrase(cipher, passphrase)
        .unwrap();
    let traditional = key
        .rsa()
        .unwrap()
        .private_key_to_pem_passphrase(cipher, passphrase)
        .unwrap();
    assert!(
        traditional.windows(10).any(|w| w == b"Proc-Type:"),
        "the traditional form marks the body, not the preamble"
    );
    vec![pkcs8, traditional]
}

fn secret(text: &str) -> ArtifactValue {
    ArtifactValue::Secret(SecretBox::new(Box::new(text.as_bytes().to_vec())))
}

/// An import step reading `escrowed` as the material and, when given, an
/// artifact as the passphrase.
fn passphrase_import(passphrase: Option<&str>) -> StepInfo {
    let mut reads = vec![("key_material", ArtifactId::new("escrowed"))];
    if let Some(id) = passphrase {
        reads.push(("passphrase", ArtifactId::new(id)));
    }
    step_named("import", "restored", &reads)
}

fn run_import(
    state: &ExecutionState,
    step: &StepInfo,
    harness: &mut ReporterHarness,
) -> Result<rite_runtime::StepResult, rite_runtime::ActionError> {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let ctx = state.handler_context();
    let mut reporter = harness.reporter(step.id.clone());
    ImportKeyAction.execute(
        step,
        &ctx,
        &serde_json::json!({ "algorithm": "RSA-2048" }),
        &mut reporter,
        Some(&mut backend),
    )
}

#[test]
fn import_key_refuses_an_encrypted_pem_by_name() {
    for pem in encrypted_pems(b"secret") {
        let state =
            make_state().with_material(ArtifactId::new("escrowed"), ArtifactValue::Bytes(pem));
        let step = passphrase_import(None);
        let mut harness = ReporterHarness::new();

        let error = run_import(&state, &step, &mut harness)
            .expect_err("the ceremony supplies no passphrase");

        let message = error.to_string();
        assert!(
            message.contains("encrypted PEM") && message.contains("enter_secret"),
            "the refusal should name the encoding and the way out, got: {message}"
        );
    }
}

#[test]
fn import_key_opens_an_encrypted_pem_with_the_secret_a_step_read() {
    for pem in encrypted_pems(b"correct horse") {
        let state = make_state()
            .with_material(ArtifactId::new("escrowed"), ArtifactValue::Bytes(pem))
            .with_material(
                ArtifactId::new("escrow_passphrase"),
                secret("correct horse"),
            );
        let step = passphrase_import(Some("escrow_passphrase"));
        let mut harness = ReporterHarness::new();

        let imported =
            run_import(&state, &step, &mut harness).expect("the passphrase opens the key");

        assert!(matches!(
            produced(&imported.artifacts, "restored"),
            ArtifactValue::BackendKey { .. }
        ));
        // The record names the artifact the passphrase came from and carries
        // nothing of its value.
        let inputs = harness
            .facts()
            .iter()
            .find_map(|fact| match fact {
                StepFact::BackendOperation { inputs, .. } => Some(inputs),
                _ => None,
            })
            .expect("the import is recorded");
        assert_eq!(inputs["passphrase"], "escrow_passphrase");
        assert!(
            !serde_json::to_string(harness.facts())
                .unwrap()
                .contains("correct horse")
        );
    }
}

#[test]
fn import_key_refuses_the_wrong_passphrase_without_naming_it() {
    let pem = encrypted_pems(b"correct horse").swap_remove(0);
    let state = make_state()
        .with_material(ArtifactId::new("escrowed"), ArtifactValue::Bytes(pem))
        .with_material(ArtifactId::new("escrow_passphrase"), secret("wrong horse"));
    let step = passphrase_import(Some("escrow_passphrase"));
    let mut harness = ReporterHarness::new();

    let error = run_import(&state, &step, &mut harness).expect_err("the passphrase is wrong");

    let message = error.to_string();
    assert!(message.contains("does not open"), "{message}");
    assert!(!message.contains("wrong horse"));
}

#[test]
fn import_key_refuses_a_passphrase_that_was_never_needed() {
    let rsa = openssl::rsa::Rsa::generate(2048).unwrap();
    let pem = openssl::pkey::PKey::from_rsa(rsa)
        .unwrap()
        .private_key_to_pem_pkcs8()
        .unwrap();
    let state = make_state()
        .with_material(ArtifactId::new("escrowed"), ArtifactValue::Bytes(pem))
        .with_material(
            ArtifactId::new("escrow_passphrase"),
            secret("correct horse"),
        );
    let step = passphrase_import(Some("escrow_passphrase"));
    let mut harness = ReporterHarness::new();

    let error = run_import(&state, &step, &mut harness)
        .expect_err("a passphrase the record says was used has to have been used");

    assert!(error.to_string().contains("not encrypted"), "{error}");
}

/// Only a secret is a passphrase: bytes are not wiped, and text is shown and
/// recorded.
#[test]
fn import_key_refuses_a_passphrase_that_is_not_a_secret() {
    let pem = encrypted_pems(b"correct horse").swap_remove(0);
    let state = make_state()
        .with_material(ArtifactId::new("escrowed"), ArtifactValue::Bytes(pem))
        .with_material(
            ArtifactId::new("escrow_passphrase"),
            ArtifactValue::Bytes(b"correct horse".to_vec()),
        );
    let step = passphrase_import(Some("escrow_passphrase"));
    let mut harness = ReporterHarness::new();

    let error = run_import(&state, &step, &mut harness).expect_err("bytes are not a secret");

    let message = error.to_string();
    assert!(message.contains("enter_secret"), "{message}");
    assert!(
        harness.facts().is_empty(),
        "the refusal comes before anything is recorded"
    );

    // A text artifact prints its text, and this message becomes a fact, so
    // the refusal names the kind and nothing more.
    let state = make_state()
        .with_material(
            ArtifactId::new("escrowed"),
            ArtifactValue::Bytes(Vec::new()),
        )
        .with_material(
            ArtifactId::new("escrow_passphrase"),
            ArtifactValue::Text("correct horse".to_string()),
        );
    let error = run_import(&state, &step, &mut harness).expect_err("text is not a secret");
    let message = error.to_string();
    assert!(message.contains("is text"), "{message}");
    assert!(!message.contains("correct horse"));
}

/// A file declared `secret` is a passphrase as a typed one is: kept on a
/// medium of its own, it is how custody of a key and of what opens it is
/// split between two people.
#[test]
fn import_key_opens_a_key_with_a_passphrase_from_a_material() {
    // The line break a file ends with, as `echo` or an editor writes one, is
    // not part of the passphrase.
    for file in ["correct horse", "correct horse\n", "correct horse\r\n"] {
        import_with_a_passphrase_file(file.as_bytes());
    }
}

fn import_with_a_passphrase_file(file: &[u8]) {
    let pem = encrypted_pems(b"correct horse").swap_remove(0);
    let state = make_state()
        .with_material(ArtifactId::new("escrowed"), ArtifactValue::Bytes(pem))
        .with_material(
            ArtifactId::new("escrow_passphrase"),
            ArtifactValue::Secret(secrecy::SecretBox::new(Box::new(file.to_vec()))),
        );
    let reads = [
        (
            "key_material".to_string(),
            NamedInput::One(ArtifactRef::Produced {
                id: ArtifactId::new("escrowed"),
                property: None,
            }),
        ),
        (
            "passphrase".to_string(),
            NamedInput::One(ArtifactRef::Material {
                id: rite_model::MaterialId::new("escrow_passphrase"),
                property: None,
            }),
        ),
    ];
    let step = StepInfo::new(
        StepId::new("import"),
        None,
        Some("mock".to_string()),
        Some(ArtifactId::new("restored")),
        Some(StepInputs::Named(reads.into_iter().collect())),
    );
    let mut harness = ReporterHarness::new();

    let imported = run_import(&state, &step, &mut harness).expect("a secret file opens the key");

    assert!(matches!(
        produced(&imported.artifacts, "restored"),
        ArtifactValue::BackendKey { .. }
    ));
}

/// A secret has no properties, so a reference naming one is a slip that
/// would otherwise supply the whole secret without a word.
#[test]
fn import_key_refuses_a_passphrase_reference_with_a_property() {
    let pem = encrypted_pems(b"correct horse").swap_remove(0);
    let state = make_state()
        .with_material(ArtifactId::new("escrowed"), ArtifactValue::Bytes(pem))
        .with_material(
            ArtifactId::new("escrow_passphrase"),
            secret("correct horse"),
        );
    let reads = vec![
        (
            "key_material".to_string(),
            NamedInput::One(ArtifactRef::Produced {
                id: ArtifactId::new("escrowed"),
                property: None,
            }),
        ),
        (
            "passphrase".to_string(),
            NamedInput::One(ArtifactRef::Produced {
                id: ArtifactId::new("escrow_passphrase"),
                property: Some("value".to_string()),
            }),
        ),
    ]
    .into_iter()
    .collect();
    let step = StepInfo::new(
        StepId::new("import"),
        None,
        Some("mock".to_string()),
        Some(ArtifactId::new("restored")),
        Some(StepInputs::Named(reads)),
    );
    let mut harness = ReporterHarness::new();

    let error = run_import(&state, &step, &mut harness).expect_err("a property on a secret");

    assert!(error.to_string().contains("'.value'"), "{error}");
}

#[test]
fn import_key_refuses_material_that_is_not_the_declared_algorithm() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let material_id = ArtifactId::new("escrowed");
    let state = make_state().with_material(
        material_id.clone(),
        ArtifactValue::Bytes(
            openssl::pkey::PKey::generate_ed25519()
                .unwrap()
                .private_key_to_pkcs8()
                .unwrap(),
        ),
    );
    let step = import_step("import", "restored", material_id);

    let mut harness = ReporterHarness::new();
    let ctx = state.handler_context();
    let mut reporter = harness.reporter(step.id.clone());
    let error = ImportKeyAction
        .execute(
            &step,
            &ctx,
            &serde_json::json!({ "algorithm": "RSA-2048" }),
            &mut reporter,
            Some(&mut backend),
        )
        .expect_err("storing it as RSA would put that name in the transcript");

    let message = error.to_string();
    assert!(
        message.contains("RSA-2048") && message.contains("Ed25519"),
        "the refusal should name both, got: {message}"
    );
}

// ── encrypt_data / decrypt_data ─────────────────────────────────────────────

/// A key-encryption key, which is what `encrypt_data` addresses a container to.
///
/// The metadata comes back rather than an artifact, because these tests run
/// two steps against one key and an [`ArtifactValue`] is consumed by the store.
fn kek(backend: &mut MockBackend, id: &str) -> (ArtifactId, rite_sdk::KeyMetadata) {
    let meta = backend
        .generate_key(key_spec_with(
            id,
            KeyAlgorithm::Aes256,
            KeyPolicy {
                usages: rite_sdk::KeyUsages::WRAP | rite_sdk::KeyUsages::UNWRAP,
                ..KeyPolicy::default()
            },
        ))
        .unwrap();
    (ArtifactId::new(id), meta)
}

fn key_artifact(meta: &rite_sdk::KeyMetadata) -> ArtifactValue {
    ArtifactValue::BackendKey {
        backend_name: "mock".to_string(),
        key_id: meta.key_id.clone(),
        algorithm: meta.algorithm,
        public_key: meta.public_key.clone(),
        check_value: meta.check_value.clone(),
    }
}

/// Encrypt `payload` to a fresh KEK, returning both so a decrypt can follow.
fn encrypt_to_new_kek(
    backend: &mut MockBackend,
    payload: &[u8],
) -> (ArtifactId, rite_sdk::KeyMetadata, ArtifactValue) {
    let (kek_id, meta) = kek(backend, "transport_kek");
    let content_id = ArtifactId::new("archive");
    let state = make_state()
        .with_material(content_id.clone(), ArtifactValue::Bytes(payload.to_vec()))
        .with_material(kek_id.clone(), key_artifact(&meta));
    let step = step_named(
        "encrypt",
        "sealed",
        &[("data", content_id), ("encryption_key", kek_id.clone())],
    );

    let mut harness = ReporterHarness::new();
    let mut result = {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(step.id.clone());
        EncryptDataAction
            .execute(
                &step,
                &ctx,
                &serde_json::json!({}),
                &mut reporter,
                Some(backend),
            )
            .expect("encrypt_data completes")
    };

    let sealed = result
        .artifacts
        .pop()
        .expect("encrypt_data produces one artifact")
        .1;
    assert!(
        matches!(sealed, ArtifactValue::EncryptedData(_)),
        "encrypt_data must produce EncryptedData, got {sealed:?}"
    );
    (kek_id, meta, sealed)
}

#[test]
fn encrypt_data_produces_a_container_addressed_to_the_key() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let (_, meta, sealed) = encrypt_to_new_kek(&mut backend, b"the recovery phrase");

    let ArtifactValue::EncryptedData(encrypted) = &sealed else {
        panic!("encrypt_data produces EncryptedData")
    };
    let expected = meta
        .check_value
        .as_ref()
        .expect("an AES key has a check value");

    // The container names its recipient, so a holder of the key can tell
    // whether the blob is theirs without decrypting anything.
    let envelope =
        rite_sdk::cms::read_auth_enveloped(encrypted.data()).expect("the container reads back");
    assert!(envelope.recipient.key_identifier().is_check_value(expected));
    assert_eq!(encrypted.scheme(), rite_sdk::WrapScheme::CmsAes256Gcm);

    // The ciphertext is not the plaintext, which is the one thing a round trip
    // on its own would not catch.
    assert!(
        !envelope
            .ciphertext
            .windows(8)
            .any(|window| window == b"recovery"),
        "the content must not appear in the container"
    );
}

#[test]
fn decrypt_data_recovers_what_encrypt_data_sealed() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let (kek_id, meta, sealed) = encrypt_to_new_kek(&mut backend, b"the recovery phrase");

    let sealed_id = ArtifactId::new("sealed");
    let state = make_state()
        .with_material(sealed_id.clone(), sealed)
        .with_material(kek_id.clone(), key_artifact(&meta));
    let step = step_named(
        "decrypt",
        "recovered",
        &[("encrypted_data", sealed_id), ("decryption_key", kek_id)],
    );

    let mut harness = ReporterHarness::new();
    let result = {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(step.id.clone());
        DecryptDataAction
            .execute(
                &step,
                &ctx,
                &serde_json::json!({}),
                &mut reporter,
                Some(&mut backend),
            )
            .expect("decrypt_data completes")
    };

    // Opened content is the wiped, redacted variant, not plain bytes. The
    // `Debug` form is what a panic message or a log line would print of it.
    let recovered = produced(&result.artifacts, "recovered");
    assert!(
        !format!("{recovered:?}").contains("recovery"),
        "the debug form must not print opened content: {recovered:?}"
    );
    match recovered {
        ArtifactValue::Secret(bytes) => {
            assert_eq!(bytes.expose_secret().as_slice(), b"the recovery phrase");
        }
        other => panic!("decrypt_data must produce Secret, got {other:?}"),
    }
}

#[test]
fn decrypt_data_refuses_a_container_addressed_to_another_key() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let (_, _, sealed) = encrypt_to_new_kek(&mut backend, b"the recovery phrase");
    let (other_id, other_meta) = kek(&mut backend, "a_different_kek");

    let sealed_id = ArtifactId::new("sealed");
    let state = make_state()
        .with_material(sealed_id.clone(), sealed)
        .with_material(other_id.clone(), key_artifact(&other_meta));
    let step = step_named(
        "decrypt",
        "recovered",
        &[("encrypted_data", sealed_id), ("decryption_key", other_id)],
    );

    let mut harness = ReporterHarness::new();
    let ctx = state.handler_context();
    let mut reporter = harness.reporter(step.id.clone());
    let error = DecryptDataAction
        .execute(
            &step,
            &ctx,
            &serde_json::json!({}),
            &mut reporter,
            Some(&mut backend),
        )
        .expect_err("a container addressed elsewhere does not open");

    // Named before any decrypt is attempted, so the operator is told which key
    // the blob wants rather than that a tag failed.
    let message = error.to_string();
    assert!(
        message.contains("addressed to the key identified by"),
        "the refusal must name the recipient, got: {message}"
    );
}

/// An RSA key the backend holds, allowed to open what is sealed to it.
fn rsa_recipient(backend: &mut MockBackend, id: &str) -> (ArtifactId, ArtifactValue) {
    backend_key_with(
        backend,
        id,
        KeyAlgorithm::Rsa2048,
        KeyPolicy {
            usages: rite_sdk::KeyUsages::UNWRAP,
            ..KeyPolicy::default()
        },
    )
}

/// The public half of an RSA key artifact.
fn public_half(key: &ArtifactValue) -> &rite_sdk::PublicKeyDer {
    let ArtifactValue::BackendKey {
        public_key: Some(public_key),
        ..
    } = key
    else {
        panic!("an RSA key has a public half")
    };
    public_key
}

/// Rite's name for a public key: the SHA-256 of its SPKI.
fn spki_digest(public_key: &rite_sdk::PublicKeyDer) -> Vec<u8> {
    openssl::hash::hash(
        openssl::hash::MessageDigest::sha256(),
        public_key.as_bytes(),
    )
    .unwrap()
    .to_vec()
}

/// The name X.509 tooling gives an RSA key, RFC 5280 method 1: the SHA-1 of
/// the `subjectPublicKey` bits, which for RSA are the PKCS#1 `RSAPublicKey`.
/// Computed here from OpenSSL rather than through Rite.
fn rfc5280_identifier(public_key: &rite_sdk::PublicKeyDer) -> Vec<u8> {
    let rsa = openssl::rsa::Rsa::public_key_from_der(public_key.as_bytes()).unwrap();
    let bits = rsa.public_key_to_der_pkcs1().unwrap();
    openssl::hash::hash(openssl::hash::MessageDigest::sha1(), &bits)
        .unwrap()
        .to_vec()
}

/// Content sealed to `recipient`'s public key the way a third party holding
/// only that key would seal it, as an `EncryptedData` artifact.
fn sealed_to_public_key(recipient: &ArtifactValue, payload: &[u8]) -> ArtifactValue {
    let der = sealed_der(recipient, payload, spki_digest);
    let facts = rite_sdk::cms::describe(&der).unwrap();
    ArtifactValue::EncryptedData(
        rite_sdk::EncryptedData::new(rite_sdk::WrapScheme::CmsAes256Gcm, facts.description, der)
            .unwrap(),
    )
}

/// The container's bytes, naming the recipient by `identifier`.
fn sealed_der(
    recipient: &ArtifactValue,
    payload: &[u8],
    identifier: fn(&rite_sdk::PublicKeyDer) -> Vec<u8>,
) -> Vec<u8> {
    let public_key = public_half(recipient);
    let cek = [0x5a; 32];
    let sealed = rite_openssl::seal_content(&cek, payload).unwrap();
    rite_sdk::cms::write_auth_enveloped(&rite_sdk::cms::Envelope {
        recipient: renamed(
            rite_openssl::recipient_info_for(
                &rite_sdk::cms::Recipient::key(public_key.clone()).unwrap(),
                &cek,
                &mut rite_openssl::OpenSslBackend::try_new("random").unwrap(),
            )
            .unwrap(),
            rite_sdk::cms::RecipientIdentifier::new(identifier(public_key)),
        ),
        nonce: sealed.nonce,
        ciphertext: sealed.ciphertext,
        tag: sealed.tag,
    })
    .unwrap()
}

/// `recipient`, naming its key by `identifier` instead.
fn renamed(
    recipient: rite_sdk::cms::RecipientInfo,
    identifier: rite_sdk::cms::RecipientIdentifier,
) -> rite_sdk::cms::RecipientInfo {
    use rite_sdk::cms::{KeyAgreeRecipient, RecipientInfo};
    match recipient {
        RecipientInfo::KeyTransport { encrypted_key, .. } => RecipientInfo::KeyTransport {
            key_identifier: identifier,
            encrypted_key,
        },
        RecipientInfo::KeyAgreement(agreed) => RecipientInfo::KeyAgreement(KeyAgreeRecipient {
            key_identifier: identifier,
            ..agreed
        }),
        other => panic!("a public-key recipient, not {other:?}"),
    }
}

/// Run `decrypt_data` on `sealed` with `key`, returning the result and the
/// facts it recorded.
fn decrypt_with(
    backend: &mut MockBackend,
    sealed: ArtifactValue,
    key: (ArtifactId, ArtifactValue),
) -> (
    Result<rite_runtime::StepResult, rite_runtime::ActionError>,
    Vec<StepFact>,
) {
    let sealed_id = ArtifactId::new("sealed");
    let (key_id, key) = key;
    let state = make_state()
        .with_material(sealed_id.clone(), sealed)
        .with_material(key_id.clone(), key);
    let step = step_named(
        "decrypt",
        "recovered",
        &[("encrypted_data", sealed_id), ("decryption_key", key_id)],
    );

    let mut harness = ReporterHarness::new();
    let result = {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(step.id.clone());
        DecryptDataAction.execute(
            &step,
            &ctx,
            &serde_json::json!({}),
            &mut reporter,
            Some(backend),
        )
    };
    (result, harness.facts().to_vec())
}

/// A container whose content key went to an RSA public key opens under the
/// private half the backend holds, and the record names that key by the
/// fingerprint the container's recipient identifier carries.
#[test]
fn decrypt_data_opens_content_sealed_to_a_public_key() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let recipient = rsa_recipient(&mut backend, "custodian_key");
    let sealed = sealed_to_public_key(&recipient.1, b"the recovery phrase");
    let fingerprint = rite_runtime::compute_fingerprint(public_half(&recipient.1).as_bytes());

    let (result, facts) = decrypt_with(&mut backend, sealed, recipient);
    let result = result.expect("decrypt_data completes");
    match produced(&result.artifacts, "recovered") {
        ArtifactValue::Secret(bytes) => {
            assert_eq!(bytes.expose_secret().as_slice(), b"the recovery phrase");
        }
        other => panic!("decrypt_data must produce Secret, got {other:?}"),
    }

    let recorded = facts.iter().find_map(|fact| match fact {
        StepFact::BackendOperation { kind, inputs, .. } if kind == "decrypt_data" => {
            inputs.get("decryption_key_fingerprint").cloned()
        }
        _ => None,
    });
    assert_eq!(recorded, Some(serde_json::json!(fingerprint)));
}

/// Addressed to another public key, the container is refused before any
/// decrypt, and the refusal names both keys the way the transcript does.
#[test]
fn decrypt_data_refuses_content_sealed_to_another_public_key() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let intended = rsa_recipient(&mut backend, "intended");
    let sealed = sealed_to_public_key(&intended.1, b"the recovery phrase");
    let other = rsa_recipient(&mut backend, "other");

    let (result, _) = decrypt_with(&mut backend, sealed, other);
    let message = result
        .expect_err("a container addressed elsewhere does not open")
        .to_string();
    let named = base16ct::lower::encode_string(public_half(&intended.1).fingerprint().as_bytes());
    assert!(
        message.contains(&format!("addressed to the key identified by {named},")),
        "the refusal must name the recipient, got: {message}"
    );
}

/// A container sealed outside the ceremony arrives as a material's bytes, and
/// names its recipient the way a standard certificate does: by the SHA-1
/// identifier of RFC 5280. It opens under the key it names, and the record
/// still names that key by Rite's own fingerprint.
#[test]
fn decrypt_data_opens_a_material_addressed_by_the_rfc_5280_identifier() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let recipient = rsa_recipient(&mut backend, "custodian_key");
    let der = sealed_der(&recipient.1, b"a document", rfc5280_identifier);
    let fingerprint = rite_runtime::compute_fingerprint(public_half(&recipient.1).as_bytes());

    let (result, facts) = decrypt_with(&mut backend, ArtifactValue::Bytes(der), recipient);
    let result = result.expect("decrypt_data opens a material container");
    match produced(&result.artifacts, "recovered") {
        ArtifactValue::Secret(bytes) => assert_eq!(bytes.expose_secret().as_slice(), b"a document"),
        other => panic!("decrypt_data must produce Secret, got {other:?}"),
    }
    let recorded = facts.iter().find_map(|fact| match fact {
        StepFact::BackendOperation { kind, inputs, .. } if kind == "decrypt_data" => {
            inputs.get("decryption_key_fingerprint").cloned()
        }
        _ => None,
    });
    assert_eq!(recorded, Some(serde_json::json!(fingerprint)));
}

/// An identifier for another key is shown as the bytes it is, not as a
/// fingerprint or check value it might be.
#[test]
fn decrypt_data_names_a_foreign_identifier_as_plain_hex() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let intended = rsa_recipient(&mut backend, "intended");
    let der = sealed_der(&intended.1, b"a document", rfc5280_identifier);
    let other = rsa_recipient(&mut backend, "other");

    let (result, _) = decrypt_with(&mut backend, ArtifactValue::Bytes(der), other);
    let message = result.expect_err("addressed elsewhere").to_string();
    let named = base16ct::lower::encode_string(&rfc5280_identifier(public_half(&intended.1)));
    assert!(
        message.contains(&format!("identified by {named},")),
        "{message}"
    );
}

/// A container whose protected content key opens to a length AES-256-GCM does
/// not take is refused by name, before the cipher sees it.
#[test]
fn decrypt_data_refuses_a_content_key_of_the_wrong_length() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let recipient = rsa_recipient(&mut backend, "custodian_key");
    let public_key = public_half(&recipient.1);
    let der = rite_sdk::cms::write_auth_enveloped(&rite_sdk::cms::Envelope {
        recipient: rite_openssl::recipient_info_for(
            &rite_sdk::cms::Recipient::key(public_key.clone()).unwrap(),
            &[0x5a; 16],
            &mut rite_openssl::OpenSslBackend::try_new("random").unwrap(),
        )
        .unwrap(),
        nonce: vec![0; 12],
        ciphertext: vec![0; 16],
        tag: vec![0; 16],
    })
    .unwrap();

    let (result, _) = decrypt_with(&mut backend, ArtifactValue::Bytes(der), recipient);
    let message = result.expect_err("a 16-byte content key").to_string();
    assert!(message.contains("16 bytes"), "{message}");
}

/// Bytes that are not a CMS container are refused as such.
#[test]
fn decrypt_data_refuses_a_material_that_is_not_a_container() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let recipient = rsa_recipient(&mut backend, "custodian_key");

    let (result, _) = decrypt_with(
        &mut backend,
        ArtifactValue::Bytes(b"not a container".to_vec()),
        recipient,
    );
    let message = result.expect_err("plain bytes do not open").to_string();
    assert!(message.contains("CMS container"), "{message}");
}

/// A symmetric key has no public half to match a key transport recipient.
#[test]
fn decrypt_data_refuses_a_symmetric_key_for_a_public_key_recipient() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let intended = rsa_recipient(&mut backend, "intended");
    let sealed = sealed_to_public_key(&intended.1, b"the recovery phrase");
    let (kek_id, kek_meta) = kek(&mut backend, "a_kek");

    let (result, _) = decrypt_with(&mut backend, sealed, (kek_id, key_artifact(&kek_meta)));
    let message = result.expect_err("an AES key does not open it").to_string();
    assert!(message.contains("RSA-2048 or RSA-4096"), "{message}");
}

#[test]
fn encrypt_data_refuses_a_key_that_is_not_a_256_bit_secret() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let (key_id, key) = backend_key(&mut backend, "signing_key", KeyAlgorithm::EcdsaP256);
    let content_id = ArtifactId::new("archive");
    let state = make_state()
        .with_material(
            content_id.clone(),
            ArtifactValue::Bytes(b"payload".to_vec()),
        )
        .with_material(key_id.clone(), key);
    let step = step_named(
        "encrypt",
        "sealed",
        &[("data", content_id), ("encryption_key", key_id)],
    );

    let mut harness = ReporterHarness::new();
    let ctx = state.handler_context();
    let mut reporter = harness.reporter(step.id.clone());
    let error = EncryptDataAction
        .execute(
            &step,
            &ctx,
            &serde_json::json!({}),
            &mut reporter,
            Some(&mut backend),
        )
        .expect_err("a keypair is not a recipient this container addresses");

    let message = error.to_string();
    assert!(
        message.contains("256-bit symmetric key") && message.contains("ECDSA-P256"),
        "the refusal must name what was asked for and what was given, got: {message}"
    );
}

/// Run `encrypt_data` on `payload` to the public key in `recipient`, returning
/// the result and the facts it recorded.
fn encrypt_to_recipient(
    backend: &mut MockBackend,
    payload: &[u8],
    recipient: ArtifactValue,
    params: &serde_json::Value,
) -> (
    Result<rite_runtime::StepResult, rite_runtime::ActionError>,
    Vec<StepFact>,
) {
    let content_id = ArtifactId::new("archive");
    let recipient_id = ArtifactId::new("custodian_public");
    let state = make_state()
        .with_material(content_id.clone(), ArtifactValue::Bytes(payload.to_vec()))
        .with_material(recipient_id.clone(), recipient);
    let step = step_named(
        "encrypt",
        "sealed",
        &[("data", content_id), ("recipient", recipient_id)],
    );

    let mut harness = ReporterHarness::new();
    let result = {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(step.id.clone());
        EncryptDataAction.execute(&step, &ctx, params, &mut reporter, Some(backend))
    };
    (result, harness.facts().to_vec())
}

/// Content encrypted to a public key read off a disk is addressed to that key
/// by the SHA-256 of its SPKI, and the holder of the private half opens it.
/// The recipient is recorded in a fact of its own, as a wrap's is, and the
/// operation names it only by the input.
#[test]
fn encrypt_data_seals_content_to_a_public_key_its_holder_opens() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let custodian = rsa_recipient(&mut backend, "custodian_key");
    let public_key = public_half(&custodian.1).clone();
    let fingerprint = rite_runtime::compute_fingerprint(public_key.as_bytes());

    let (result, facts) = encrypt_to_recipient(
        &mut backend,
        b"the recovery phrase",
        ArtifactValue::Bytes(public_key.as_bytes().to_vec()),
        &serde_json::json!({}),
    );
    let mut result = result.expect("encrypt_data completes");
    let sealed = result.artifacts.pop().expect("one artifact").1;
    let ArtifactValue::EncryptedData(encrypted) = &sealed else {
        panic!("encrypt_data must produce EncryptedData, got {sealed:?}")
    };
    let envelope =
        rite_sdk::cms::read_auth_enveloped(encrypted.data()).expect("the container reads back");
    assert_eq!(envelope.recipient.kind(), rite_sdk::RecipientInfoKind::Ktri);
    // Named as OpenSSL would name the key in a certificate.
    assert_eq!(
        envelope.recipient.key_identifier().as_bytes(),
        public_key.rfc5280_key_identifier().unwrap().as_bytes()
    );

    let recorded = facts.iter().find_map(|fact| match fact {
        StepFact::WrapRecipientRecorded {
            fingerprint,
            declared,
            source,
            ..
        } => Some((fingerprint.to_string(), *declared, source.clone())),
        _ => None,
    });
    assert_eq!(
        recorded,
        Some((fingerprint.clone(), false, "custodian_public".to_string()))
    );
    let inputs = facts
        .iter()
        .find_map(|fact| match fact {
            StepFact::BackendOperation { kind, inputs, .. } if kind == "encrypt_data" => {
                Some(inputs.clone())
            }
            _ => None,
        })
        .expect("the operation is recorded");
    assert_eq!(
        inputs.get("recipient"),
        Some(&serde_json::json!("custodian_public"))
    );
    assert!(
        !inputs.to_string().contains(&fingerprint),
        "the recipient's fingerprint belongs to its own fact: {inputs}"
    );

    let (opened, _) = decrypt_with(&mut backend, sealed, custodian);
    match produced(
        &opened.expect("decrypt_data completes").artifacts,
        "recovered",
    ) {
        ArtifactValue::Secret(bytes) => {
            assert_eq!(bytes.expose_secret().as_slice(), b"the recovery phrase");
        }
        other => panic!("decrypt_data must produce Secret, got {other:?}"),
    }
}

/// An RSA-2048 SPKI as some encoders write it, with the NULL algorithm
/// parameters left out. OpenSSL reads it as the same key.
fn without_rsa_parameters(spki: &[u8]) -> Vec<u8> {
    const RSA_ENCRYPTION: [u8; 11] = [
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
    ];
    // SEQUENCE { SEQUENCE { rsaEncryption, NULL }, BIT STRING }: leaving out
    // the NULL shortens both SEQUENCEs by its two bytes.
    let head = [
        &[0x30, 0x82, 0x01, 0x22, 0x30, 0x0d][..],
        &RSA_ENCRYPTION,
        &[0x05, 0x00],
    ]
    .concat();
    let key_bits = spki
        .strip_prefix(head.as_slice())
        .expect("an RSA-2048 SPKI as OpenSSL writes it");
    [
        &[0x30, 0x82, 0x01, 0x20, 0x30, 0x0b][..],
        &RSA_ENCRYPTION,
        key_bits,
    ]
    .concat()
}

/// A recipient key supplied without its NULL parameters is still the key the
/// custodian holds: the fact names it as the custodian's backend does, and the
/// custodian opens what was sealed to it.
#[test]
fn encrypt_data_to_an_rsa_key_written_without_parameters_opens_under_its_holder() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let custodian = rsa_recipient(&mut backend, "custodian_key");
    let held = public_half(&custodian.1).clone();
    let supplied = without_rsa_parameters(held.as_bytes());

    let (result, facts) = encrypt_to_recipient(
        &mut backend,
        b"the recovery phrase",
        ArtifactValue::Bytes(supplied),
        &serde_json::json!({}),
    );
    let sealed = result
        .expect("encrypt_data completes")
        .artifacts
        .pop()
        .expect("one artifact")
        .1;
    let recorded = facts.iter().find_map(|fact| match fact {
        StepFact::WrapRecipientRecorded { fingerprint, .. } => Some(*fingerprint),
        _ => None,
    });
    assert_eq!(recorded, Some(held.fingerprint()));

    let (result, _) = decrypt_with(&mut backend, sealed, custodian);
    result.expect("the custodian opens content sealed to their key");
}

/// A recipient other than the one the ceremony declared is refused before
/// anything is encrypted or recorded.
#[test]
fn encrypt_data_refuses_a_recipient_other_than_the_declared_one() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let presented = rsa_recipient(&mut backend, "presented");
    let declared = format!("sha256:{}", "ab".repeat(32));

    let (result, facts) = encrypt_to_recipient(
        &mut backend,
        b"the recovery phrase",
        presented.1,
        &serde_json::json!({ "expect_recipient": declared }),
    );
    let message = result
        .expect_err("a recipient the ceremony did not declare is refused")
        .to_string();
    assert!(message.contains(&declared), "{message}");
    assert!(
        facts.iter().all(|fact| !matches!(
            fact,
            StepFact::BackendOperation { .. } | StepFact::WrapRecipientRecorded { .. }
        )),
        "nothing is recorded for a refused recipient: {facts:?}"
    );
}

/// Declared in advance, the recipient's fact says so.
#[test]
fn encrypt_data_records_a_declared_recipient_as_declared() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let custodian = rsa_recipient(&mut backend, "custodian_key");
    let fingerprint = rite_runtime::compute_fingerprint(public_half(&custodian.1).as_bytes());

    let (result, facts) = encrypt_to_recipient(
        &mut backend,
        b"the recovery phrase",
        custodian.1,
        &serde_json::json!({ "expect_recipient": fingerprint }),
    );
    result.expect("encrypt_data completes");
    assert!(
        facts
            .iter()
            .any(|fact| matches!(fact, StepFact::WrapRecipientRecorded { declared: true, .. }))
    );
}

/// A public key the container cannot address is refused by name.
#[test]
fn encrypt_data_refuses_a_recipient_the_container_cannot_address() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let (_, ed25519) = backend_key(&mut backend, "signing_key", KeyAlgorithm::Ed25519);

    let (result, facts) = encrypt_to_recipient(
        &mut backend,
        b"the recovery phrase",
        ed25519,
        &serde_json::json!({}),
    );
    let message = result
        .expect_err("an Ed25519 key signs and receives nothing")
        .to_string();
    assert!(message.contains("Ed25519"), "{message}");
    // Refused before the recipient is recorded, so the transcript does not
    // say the key received content it never did.
    assert!(
        !facts
            .iter()
            .any(|fact| matches!(fact, StepFact::WrapRecipientRecorded { .. })),
        "{facts:?}"
    );
}

/// A key of another kind than the container is addressed to is refused as
/// the wrong kind of key, not as a different key of the right kind.
#[test]
fn decrypt_data_names_a_key_of_the_wrong_kind_for_a_public_key_recipient() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let custodian = rsa_recipient(&mut backend, "custodian_key");
    let sealed = sealed_to_public_key(&custodian.1, b"the recovery phrase");
    let ec = backend_key(&mut backend, "signing_key", KeyAlgorithm::EcdsaP256);

    let (result, _) = decrypt_with(&mut backend, sealed, ec);
    let message = result
        .expect_err("an EC key does not open an RSA recipient")
        .to_string();
    assert!(
        message.contains("ECDSA-P256") && message.contains("RSA-2048 or RSA-4096"),
        "{message}"
    );
}

/// An EC key the backend holds, allowed to open what is sealed to it.
fn ec_recipient(
    backend: &mut MockBackend,
    id: &str,
    algorithm: KeyAlgorithm,
) -> (ArtifactId, ArtifactValue) {
    backend_key_with(
        backend,
        id,
        algorithm,
        KeyPolicy {
            usages: rite_sdk::KeyUsages::DERIVE,
            ..KeyPolicy::default()
        },
    )
}

/// Content encrypted to an EC public key is addressed through a key
/// agreement, under the same recipient fact an RSA key gets, and the holder of
/// the private half opens it: the backend agrees the secret, and the host
/// unwraps the content key.
#[test]
fn encrypt_data_seals_content_to_an_ec_key_its_holder_opens() {
    for algorithm in [KeyAlgorithm::EcdsaP256, KeyAlgorithm::EcdsaP384] {
        let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
        let custodian = ec_recipient(&mut backend, "custodian_key", algorithm);
        let public_key = public_half(&custodian.1).clone();
        let fingerprint = public_key.fingerprint();

        let (result, facts) = encrypt_to_recipient(
            &mut backend,
            b"the recovery phrase",
            ArtifactValue::Bytes(public_key.as_bytes().to_vec()),
            &serde_json::json!({ "expect_recipient": fingerprint.to_string() }),
        );
        let mut result = result.expect("encrypt_data completes");
        let sealed = result.artifacts.pop().expect("one artifact").1;
        let ArtifactValue::EncryptedData(encrypted) = &sealed else {
            panic!("encrypt_data must produce EncryptedData, got {sealed:?}")
        };
        let envelope = rite_sdk::cms::read_auth_enveloped(encrypted.data()).unwrap();
        assert_eq!(envelope.recipient.kind(), rite_sdk::RecipientInfoKind::Kari);
        assert_eq!(
            envelope.recipient.key_identifier().as_bytes(),
            public_key.rfc5280_key_identifier().unwrap().as_bytes()
        );
        assert!(facts.iter().any(|fact| matches!(
            fact,
            StepFact::WrapRecipientRecorded { fingerprint: recorded, declared: true, .. }
                if *recorded == fingerprint
        )));

        let (opened, facts) = decrypt_with(&mut backend, sealed, custodian);
        match produced(
            &opened.expect("decrypt_data completes").artifacts,
            "recovered",
        ) {
            ArtifactValue::Secret(bytes) => {
                assert_eq!(bytes.expose_secret().as_slice(), b"the recovery phrase");
            }
            other => panic!("decrypt_data must produce Secret, got {other:?}"),
        }
        let recorded = facts.iter().find_map(|fact| match fact {
            StepFact::BackendOperation { kind, inputs, .. } if kind == "decrypt_data" => {
                inputs.get("decryption_key_fingerprint").cloned()
            }
            _ => None,
        });
        assert_eq!(recorded, Some(serde_json::json!(fingerprint.to_string())));
    }
}

/// A key agreement is refused before any agreement when the key is another
/// EC key, or not an EC key at all, each by what is wrong with it.
#[test]
fn decrypt_data_refuses_a_key_agreement_under_any_other_key() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let intended = ec_recipient(&mut backend, "intended", KeyAlgorithm::EcdsaP256);
    let sealed = || sealed_to_public_key(&intended.1, b"the recovery phrase");

    let other = ec_recipient(&mut backend, "other", KeyAlgorithm::EcdsaP256);
    let (result, _) = decrypt_with(&mut backend, sealed(), other);
    let message = result.expect_err("addressed elsewhere").to_string();
    let named = base16ct::lower::encode_string(public_half(&intended.1).fingerprint().as_bytes());
    assert!(
        message.contains(&format!("addressed to the key identified by {named},")),
        "{message}"
    );

    let rsa = rsa_recipient(&mut backend, "rsa");
    let (result, _) = decrypt_with(&mut backend, sealed(), rsa);
    let message = result.expect_err("an RSA key agrees nothing").to_string();
    assert!(
        message.contains("RSA-2048") && message.contains("P-256 or P-384"),
        "{message}"
    );
}

#[test]
fn decrypt_data_refuses_a_wrapped_key() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let (kek_id, meta) = kek(&mut backend, "transport_kek");
    let target = backend
        .generate_key(key_spec_with(
            "target",
            KeyAlgorithm::Aes256,
            KeyPolicy {
                extractable: true,
                ..KeyPolicy::default_for(KeyAlgorithm::Aes256)
            },
        ))
        .unwrap();
    let wrapped = rite_sdk::KeyTransportBackend::wrap(
        &mut backend,
        &target.key_id,
        &meta.key_id,
        rite_sdk::WrapScheme::CmsAes256Gcm,
    )
    .unwrap();
    let wrapped_id = ArtifactId::new("wrapped");
    let state = make_state()
        .with_material(wrapped_id.clone(), ArtifactValue::WrappedKey(wrapped))
        .with_material(kek_id.clone(), key_artifact(&meta));
    let step = step_named(
        "decrypt",
        "recovered",
        &[("encrypted_data", wrapped_id), ("decryption_key", kek_id)],
    );

    let mut harness = ReporterHarness::new();
    let ctx = state.handler_context();
    let mut reporter = harness.reporter(step.id.clone());
    let error = DecryptDataAction
        .execute(
            &step,
            &ctx,
            &serde_json::json!({}),
            &mut reporter,
            Some(&mut backend),
        )
        .expect_err("only an encrypted-data artifact opens here");

    // The two container-bearing artifact types hold the same bytes, so the
    // message points at the step that does handle the other one.
    assert!(
        error.to_string().contains("unwrap_key"),
        "the refusal must name the step that opens a wrapped key, got: {error}"
    );
}

// ── secret sharing ──────────────────────────────────────────────────────────

/// A step whose named inputs are properties of one artifact, the way a drill
/// names `${artifact.shares.share_1}`.
///
/// A `combine_shares` step reading the given shares, each `(artifact, property)`,
/// as its `shares:` list in that order.
fn combine_step(shares: &[(&ArtifactId, Option<&str>)]) -> StepInfo {
    let list = shares
        .iter()
        .map(|(id, property)| ArtifactRef::Produced {
            id: (*id).clone(),
            property: property.map(str::to_string),
        })
        .collect();
    let map = HashMap::from([("shares".to_string(), NamedInput::Many(list))]);
    StepInfo::new(
        StepId::new("combine"),
        None,
        None,
        Some(ArtifactId::new("recovered")),
        Some(StepInputs::Named(map)),
    )
}

fn split(
    backend: &mut MockBackend,
    harness: &mut ReporterHarness,
    secret: &[u8],
    threshold: u8,
    shares: u8,
) -> (ExecutionState, ArtifactValue) {
    let secret = (
        ArtifactId::new("seed_entropy"),
        ArtifactValue::Bytes(secret.to_vec()),
    );
    let (state, made) = try_split(backend, harness, "secret", secret, threshold, shares);
    (state, made.expect("split_secret completes"))
}

/// A `split_secret` step reading `secret` under `input`, `secret` or `key`,
/// with the state holding it so the shares can be added for a combine.
fn try_split(
    backend: &mut MockBackend,
    harness: &mut ReporterHarness,
    input: &str,
    (secret_id, secret): (ArtifactId, ArtifactValue),
    threshold: u8,
    shares: u8,
) -> (
    ExecutionState,
    Result<ArtifactValue, rite_runtime::ActionError>,
) {
    let state = make_state().with_material(secret_id.clone(), secret);
    let step = step_named("split", "shares", &[(input, secret_id)]);
    let made = run_split(&state, &step, harness, backend, threshold, shares).map(|made| {
        let (_, value) = made.artifacts.into_iter().next().expect("one artifact");
        value
    });
    (state, made)
}

/// Run `step` as a `split_secret` step against `state`.
fn run_split(
    state: &ExecutionState,
    step: &StepInfo,
    harness: &mut ReporterHarness,
    backend: &mut MockBackend,
    threshold: u8,
    shares: u8,
) -> Result<rite_runtime::StepResult, rite_runtime::ActionError> {
    let ctx = state.handler_context();
    let mut reporter = harness.reporter(step.id.clone());
    SplitSecretAction.execute(
        step,
        &ctx,
        &serde_json::json!({ "threshold": threshold, "shares": shares }),
        &mut reporter,
        Some(backend),
    )
}

/// The inputs the first `kind` operation recorded, if one was.
fn find_operation(harness: &ReporterHarness, kind: &str) -> Option<serde_json::Value> {
    harness.facts().iter().find_map(|f| match f {
        StepFact::BackendOperation {
            kind: recorded,
            inputs,
            ..
        } if recorded == kind => Some(inputs.clone()),
        _ => None,
    })
}

/// The inputs the first `kind` operation recorded.
fn operation_inputs(harness: &ReporterHarness, kind: &str) -> serde_json::Value {
    find_operation(harness, kind).unwrap_or_else(|| panic!("{kind} records an operation"))
}

#[test]
fn combine_shares_recovers_what_split_secret_made() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let mut harness = ReporterHarness::new();
    let secret = b"32 bytes of wallet seed entropy!";
    let (state, shares) = split(&mut backend, &mut harness, secret, 2, 3);

    assert!(
        !format!("{shares:?}").contains("wallet"),
        "the debug form must not print a share: {shares:?}"
    );
    let ArtifactValue::Shares(set) = &shares else {
        panic!("split_secret must produce Shares, got {shares:?}");
    };
    assert_eq!((set.threshold(), set.count()), (2, 3));

    // The fact says how, and nothing of what.
    assert_eq!(
        operation_inputs(&harness, "split_secret"),
        serde_json::json!({
            "scheme": "rite-sss/v1",
            "secret": "seed_entropy",
            "shares": 3,
            "threshold": 2,
        })
    );

    // Two of three, out of order, by property.
    let shares_id = ArtifactId::new("shares");
    let state = state.with_material(shares_id.clone(), shares);
    let combine = combine_step(&[(&shares_id, Some("share_3")), (&shares_id, Some("share_1"))]);
    let recovered = {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(combine.id.clone());
        CombineSharesAction
            .execute(&combine, &ctx, &serde_json::json!({}), &mut reporter, None)
            .expect("combine_shares completes")
    };
    match produced(&recovered.artifacts, "recovered") {
        ArtifactValue::Secret(bytes) => assert_eq!(bytes.expose_secret().as_slice(), secret),
        other => panic!("combine_shares must produce Secret, got {other:?}"),
    }
}

#[test]
fn combine_shares_refuses_fewer_than_the_threshold() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let mut harness = ReporterHarness::new();
    let (state, shares) = split(&mut backend, &mut harness, &[7; 16], 3, 4);
    let shares_id = ArtifactId::new("shares");
    let state = state.with_material(shares_id.clone(), shares);
    let combine = combine_step(&[(&shares_id, Some("share_2")), (&shares_id, Some("share_4"))]);
    let ctx = state.handler_context();
    let mut reporter = harness.reporter(combine.id.clone());
    let error = CombineSharesAction
        .execute(&combine, &ctx, &serde_json::json!({}), &mut reporter, None)
        .expect_err("two shares of a 3-of-4 split are not enough");
    assert!(error.to_string().contains("3 needed"), "{error}");
}

/// The drill's shape: two shares come back as bytes, each decoded into a set
/// of one, and `combine_shares` names them without a property.
#[test]
fn shares_that_left_as_bytes_come_back_and_combine() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let mut harness = ReporterHarness::new();
    let secret = b"32 bytes of wallet seed entropy!";
    let (state, shares) = split(&mut backend, &mut harness, secret, 2, 3);
    let ArtifactValue::Shares(set) = &shares else {
        panic!("split_secret must produce Shares");
    };

    // What leaves the machine, per share: the wire layout of its parts.
    let leave = |index: u8| {
        let share = set.share(index).expect("share exists");
        let math = gf256::Share::new(share.threshold(), share.index(), share.y().to_vec()).unwrap();
        wire::encode(set.scheme(), &math)
    };
    let bytes_2 = leave(2);
    let bytes_3 = leave(3);
    assert_eq!(
        bytes_2.get(..3),
        Some(&[1, 2, 2][..]),
        "version, threshold, index"
    );

    // What comes back: each decoded into one share, as a typed-back share
    // will arrive.
    let arrive = |bytes: &[u8]| {
        let wire::Decoded { scheme, share } = wire::decode(bytes).unwrap();
        let (threshold, index, y) = share.into_parts();
        ArtifactValue::Share {
            scheme,
            share: Share::new(threshold, index, y),
        }
    };
    let a = ArtifactId::new("custodian_a");
    let b = ArtifactId::new("custodian_b");
    let state = state
        .with_material(a.clone(), arrive(&bytes_3))
        .with_material(b.clone(), arrive(&bytes_2));
    let combine = combine_step(&[(&a, None), (&b, None)]);

    let recovered = {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(combine.id.clone());
        CombineSharesAction
            .execute(&combine, &ctx, &serde_json::json!({}), &mut reporter, None)
            .expect("combine_shares completes")
    };
    match produced(&recovered.artifacts, "recovered") {
        ArtifactValue::Secret(bytes) => assert_eq!(bytes.expose_secret().as_slice(), secret),
        other => panic!("combine_shares must produce Secret, got {other:?}"),
    }
}

/// The policy a key must have been generated with for its value to be split.
fn exportable_policy() -> KeyPolicy {
    KeyPolicy {
        sensitive: false,
        extractable: true,
        ..KeyPolicy::default()
    }
}

#[test]
fn split_secret_splits_a_backend_key_that_its_recovery_imports_back() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let (kek_id, kek) = backend_key_with(
        &mut backend,
        "kek",
        KeyAlgorithm::Aes256,
        exportable_policy(),
    );
    let ArtifactValue::BackendKey {
        check_value: Some(check_value),
        ..
    } = &kek
    else {
        panic!("an AES key is named by its check value");
    };
    let check_value = check_value.to_string();
    let mut harness = ReporterHarness::new();
    let (state, shares) = try_split(&mut backend, &mut harness, "key", (kek_id, kek), 2, 3);
    let shares = shares.expect("an exportable key splits");

    // The record names the key that left by its check value, and still says
    // nothing of its length.
    assert_eq!(
        operation_inputs(&harness, "split_secret"),
        serde_json::json!({
            "key": "kek",
            "key_check_value": check_value,
            "scheme": "rite-sss/v1",
            "shares": 3,
            "threshold": 2,
        })
    );
    // The export is a fact of its own, written before the split.
    let exported = operation_inputs(&harness, "export_secret_key");
    assert_eq!(
        exported.get("key_check_value").and_then(|v| v.as_str()),
        Some(check_value.as_str())
    );

    assert!(matches!(shares, ArtifactValue::Shares(_)), "{shares:?}");
    let shares_id = ArtifactId::new("shares");
    let state = state.with_material(shares_id.clone(), shares);
    let combine = combine_step(&[(&shares_id, Some("share_2")), (&shares_id, Some("share_3"))]);
    let recovered = {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(combine.id.clone());
        CombineSharesAction
            .execute(&combine, &ctx, &serde_json::json!({}), &mut reporter, None)
            .expect("combine_shares completes")
    };
    let ArtifactValue::Secret(bytes) = produced(&recovered.artifacts, "recovered") else {
        panic!("combine_shares must produce Secret");
    };

    // Imported back, the recovered bytes are the key the split named.
    let restored = backend
        .import_key(
            key_spec_with("restored", KeyAlgorithm::Aes256, KeyPolicy::default()),
            bytes.expose_secret(),
            None,
        )
        .unwrap();
    assert_eq!(
        restored.check_value.map(|kcv| kcv.to_string()),
        Some(check_value)
    );
}

#[test]
fn split_secret_refuses_a_key_generated_to_stay_inside() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let kek = backend_key(&mut backend, "kek", KeyAlgorithm::Aes256);
    let mut harness = ReporterHarness::new();
    let (_, made) = try_split(&mut backend, &mut harness, "key", kek, 2, 3);
    let error = made.expect_err("a sensitive key does not leave its backend");
    assert!(
        error.to_string().contains("sensitive: false"),
        "the refusal must say how to generate the key: {error}"
    );
}

#[test]
fn split_secret_reads_a_key_s_check_value_as_secret_bytes() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let (kek_id, kek) = backend_key_with(
        &mut backend,
        "kek",
        KeyAlgorithm::Aes256,
        exportable_policy(),
    );
    let state = make_state().with_material(kek_id.clone(), kek);
    let map = HashMap::from([(
        "secret".to_string(),
        NamedInput::One(ArtifactRef::Produced {
            id: kek_id,
            property: Some("kcv".to_string()),
        }),
    )]);
    let step = StepInfo::new(
        StepId::new("split"),
        None,
        None,
        Some(ArtifactId::new("shares")),
        Some(StepInputs::Named(map)),
    );
    let mut harness = ReporterHarness::new();
    let made = run_split(&state, &step, &mut harness, &mut backend, 2, 3)
        .expect("a check value splits like any bytes");

    // The three bytes `.kcv` names, and nothing leaves the backend.
    let ArtifactValue::Shares(set) = produced(&made.artifacts, "shares") else {
        panic!("split_secret must produce Shares");
    };
    assert_eq!(set.share(1).map(|share| share.y().len()), Some(3));
    assert!(find_operation(&harness, "export_secret_key").is_none());
}

#[test]
fn split_secret_refuses_bytes_read_as_a_key() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let mut harness = ReporterHarness::new();
    let bytes = (ArtifactId::new("seed"), ArtifactValue::Bytes(vec![7; 32]));
    let (_, made) = try_split(&mut backend, &mut harness, "key", bytes, 2, 3);
    let error = made.expect_err("key: reads a key a backend holds");
    assert!(
        error.to_string().contains("Use 'secret:' to read bytes"),
        "{error}"
    );
}

#[test]
fn split_secret_without_creates_refuses_before_the_key_leaves() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let (kek_id, kek) = backend_key_with(
        &mut backend,
        "kek",
        KeyAlgorithm::Aes256,
        exportable_policy(),
    );
    let state = make_state().with_material(kek_id.clone(), kek);
    let mut step = step_named("split", "shares", &[("key", kek_id)]);
    step.produces = None;
    let mut harness = ReporterHarness::new();
    let error = run_split(&state, &step, &mut harness, &mut backend, 2, 3)
        .expect_err("shares no step can name are refused");
    assert!(error.to_string().contains("must create"), "{error}");
    assert!(
        harness.facts().is_empty(),
        "refused before anything happened: {:?}",
        harness.facts()
    );
}

#[test]
fn split_secret_refuses_a_split_with_too_many_subsets_to_check() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let secret_id = ArtifactId::new("s");
    let state = make_state().with_material(secret_id.clone(), ArtifactValue::Bytes(vec![7; 16]));
    let step = step_named("split", "shares", &[("secret", secret_id)]);
    let mut harness = ReporterHarness::new();
    let ctx = state.handler_context();
    let mut reporter = harness.reporter(step.id.clone());
    // 8-of-17 is 24,310 subsets and fine; 9-of-20 is 167,960 and is not.
    let error = SplitSecretAction
        .execute(
            &step,
            &ctx,
            &serde_json::json!({ "threshold": 9, "shares": 20 }),
            &mut reporter,
            Some(&mut backend),
        )
        .expect_err("9-of-20 has more subsets than the step verifies");
    assert!(error.to_string().contains("167960"), "{error}");
    assert!(error.to_string().contains("100000"), "{error}");

    // The share limit is the scheme's, checked before the subsets are counted.
    let mut reporter = harness.reporter(step.id.clone());
    let error = SplitSecretAction
        .execute(
            &step,
            &ctx,
            &serde_json::json!({ "threshold": 2, "shares": 101 }),
            &mut reporter,
            Some(&mut backend),
        )
        .expect_err("rite-sss/v1 makes at most 100 shares");
    assert!(error.to_string().contains("at most 100"), "{error}");
}

/// A share on screen: the prompt carries the rows in their shape, the
/// fact carries the label and nothing of the value, and no log line
/// repeats it.
#[test]
fn reveal_shows_a_share_and_records_only_that_it_was_shown() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let mut harness = ReporterHarness::new();
    let (state, shares) = split(&mut backend, &mut harness, &[0x42; 32], 2, 3);
    let ArtifactValue::Shares(set) = &shares else {
        panic!("split_secret must produce Shares");
    };
    let expected = {
        let share = set.share(2).expect("share 2");
        let math = gf256::Share::new(share.threshold(), share.index(), share.y().to_vec()).unwrap();
        paper::encode(SharingScheme::RiteSssV1, &math)
    };
    let shares_id = ArtifactId::new("shares");
    let state = state.with_material(shares_id.clone(), shares);

    let map = HashMap::from([(
        "value".to_string(),
        NamedInput::One(ArtifactRef::Produced {
            id: shares_id,
            property: Some("share_2".to_string()),
        }),
    )]);
    let step = StepInfo::new(
        StepId::new("show"),
        None,
        None,
        None,
        Some(StepInputs::Named(map)),
    );
    harness.enqueue_response(Response::Acknowledge);
    let result = {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(step.id.clone());
        RevealAction
            .execute(
                &step,
                &ctx,
                &serde_json::json!({ "message": "Write share 2 on the custodian's sheet" }),
                &mut reporter,
                None,
            )
            .expect("reveal completes")
    };
    assert!(result.artifacts.is_empty());

    let recorded = harness
        .facts()
        .iter()
        .find_map(|fact| match fact {
            StepFact::PromptAnswered { prompt, .. } => Some(prompt.clone()),
            _ => None,
        })
        .expect("the prompt is recorded");
    match recorded {
        Prompt::Reveal { label, shown, .. } => {
            assert_eq!(label, "Write share 2 on the custodian's sheet");
            assert_eq!(shown.text(), "", "the value never travels with the fact");
        }
        other => panic!("expected a reveal prompt, got {other:?}"),
    }
    let serialized = serde_json::to_string(harness.facts()).unwrap();
    assert!(!serialized.contains(&expected[..20]), "{serialized}");
    // A 32-byte secret is a 35-byte share: two rows of 32.
    assert_eq!(expected.len(), 64);
}

/// `bip39` shows entropy as its words and counts `length:` in words. A
/// share is not a wallet's entropy and is refused, as is entropy of a
/// length no phrase has.
#[test]
fn reveal_in_bip39_shows_entropy_and_refuses_a_share() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let mut harness = ReporterHarness::new();
    let (state, shares) = split(&mut backend, &mut harness, &[0x42; 32], 2, 3);
    let state = state
        .with_material(ArtifactId::new("shares"), shares)
        .with_material(
            ArtifactId::new("entropy"),
            ArtifactValue::Secret(SecretBox::new(Box::new(vec![0x42; 32]))),
        )
        .with_material(
            ArtifactId::new("odd"),
            ArtifactValue::Secret(SecretBox::new(Box::new(vec![0x42; 15]))),
        );
    let reading = |id: &str, property: Option<&str>| {
        let map = HashMap::from([(
            "value".to_string(),
            NamedInput::One(ArtifactRef::Produced {
                id: ArtifactId::new(id),
                property: property.map(str::to_string),
            }),
        )]);
        StepInfo::new(
            StepId::new("show"),
            None,
            None,
            None,
            Some(StepInputs::Named(map)),
        )
    };
    let run = |harness: &mut ReporterHarness, step: &StepInfo, length: u64| {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(step.id.clone());
        RevealAction.execute(
            step,
            &ctx,
            &serde_json::json!({ "message": "Type these in", "format": "bip39", "length": length }),
            &mut reporter,
            None,
        )
    };

    harness.enqueue_response(Response::Acknowledge);
    run(&mut harness, &reading("entropy", None), 24).expect("32 bytes are 24 words");
    let err = run(&mut harness, &reading("entropy", None), 12).unwrap_err();
    assert!(
        err.to_string()
            .contains("value 'entropy' is 24 words; the step says length: 12"),
        "{err}"
    );
    let err = run(&mut harness, &reading("shares", Some("share_1")), 24).unwrap_err();
    assert!(err.to_string().contains("is a share"), "{err}");
    // 15 bytes round up to 12 words, so only the encoding refuses them.
    let err = run(&mut harness, &reading("odd", None), 12).unwrap_err();
    assert!(err.to_string().contains("16 to 32 bytes"), "{err}");
}

/// The sheet is printed for `length:` bytes before the run. A value of
/// another size is refused before it is shown, so nobody writes into a
/// sheet that cannot hold it.
#[test]
fn reveal_refuses_a_value_whose_length_is_not_the_declared_one() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let mut harness = ReporterHarness::new();
    let (state, shares) = split(&mut backend, &mut harness, &[0x42; 32], 2, 3);
    let shares_id = ArtifactId::new("shares");
    let state = state.with_material(shares_id.clone(), shares);
    let map = HashMap::from([(
        "value".to_string(),
        NamedInput::One(ArtifactRef::Produced {
            id: shares_id,
            property: Some("share_2".to_string()),
        }),
    )]);
    let step = StepInfo::new(
        StepId::new("show"),
        None,
        None,
        None,
        Some(StepInputs::Named(map)),
    );
    let run = |harness: &mut ReporterHarness, length: u64| {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(step.id.clone());
        RevealAction.execute(
            &step,
            &ctx,
            &serde_json::json!({ "message": "Write share 2", "length": length }),
            &mut reporter,
            None,
        )
    };

    // The length counts the share as shown, with its three header bytes.
    let err = run(&mut harness, 32).unwrap_err();
    assert!(
        err.to_string().contains(
            "value 'shares.share_2' is 35 bytes (a share is its secret plus 3 header bytes); \
             the step says length: 32"
        ),
        "{err}"
    );
    assert!(
        harness
            .facts()
            .iter()
            .all(|fact| !matches!(fact, StepFact::PromptAnswered { .. })),
        "nothing was shown"
    );

    harness.enqueue_response(Response::Acknowledge);
    run(&mut harness, 35).expect("the right length is shown");
}

/// Run `enter_share` with `with:`, answering its prompt from the queue, into
/// an artifact named `typed`.
fn enter_share(
    state: &ExecutionState,
    harness: &mut ReporterHarness,
    with: &serde_json::Value,
) -> Result<rite_runtime::StepResult, rite_runtime::ActionError> {
    let step = StepInfo::new(
        StepId::new("type_back"),
        None,
        None,
        Some(ArtifactId::new("typed")),
        None,
    );
    let ctx = state.handler_context();
    let mut reporter = harness.reporter(step.id.clone());
    EnterShareAction.execute(&step, &ctx, with, &mut reporter, None)
}

fn rows(text: String) -> Response {
    Response::Secret(secrecy::SecretString::from(text))
}

/// The recovery's shape: a share typed from its sheet, with a slip in the
/// second row, reads back as the share, and combines with one held in
/// memory. The transcript says which share and which row was repaired, and
/// nothing of the rows.
#[test]
fn a_share_typed_back_with_a_slip_combines() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let mut harness = ReporterHarness::new();
    let secret = b"32 bytes of wallet seed entropy!";
    let (state, shares) = split(&mut backend, &mut harness, secret, 2, 3);
    let ArtifactValue::Shares(set) = &shares else {
        panic!("split_secret must produce Shares");
    };
    let sheet = {
        let share = set.share(3).expect("share 3");
        let math = gf256::Share::new(share.threshold(), share.index(), share.y().to_vec()).unwrap();
        paper::encode(SharingScheme::RiteSssV1, &math)
    };
    // Two rows as a person types them: grouped, lower case, one slip.
    let mut chars: Vec<char> = sheet.to_ascii_lowercase().chars().collect();
    let slip = chars.get_mut(40).unwrap();
    *slip = if *slip == 'a' { 'b' } else { 'a' };
    let typed: String = chars.iter().collect();
    let (row_1, row_2) = typed.split_at(32);
    harness.enqueue_response(rows(format!("{row_1}\n{} {}", &row_2[..16], &row_2[16..])));

    let result = enter_share(
        &state,
        &mut harness,
        &serde_json::json!({ "message": "Recovery share 3", "length": 35 }),
    )
    .expect("enter_share completes");

    let outputs = harness
        .facts()
        .iter()
        .find_map(|f| match f {
            StepFact::BackendOperation { kind, outputs, .. } if kind == "enter_share" => {
                Some(outputs.clone())
            }
            _ => None,
        })
        .expect("enter_share records an operation");
    assert_eq!(outputs.get("index").unwrap(), 3);
    assert_eq!(outputs.get("threshold").unwrap(), 2);
    let repaired = outputs.get("repaired").unwrap().as_array().unwrap();
    assert_eq!(repaired.len(), 1, "{outputs}");
    assert!(
        repaired
            .first()
            .and_then(|r| r.as_str())
            .unwrap()
            .starts_with("row 2:"),
        "{outputs}"
    );
    let serialized = serde_json::to_string(harness.facts()).unwrap();
    assert!(!serialized.contains(&sheet[..20]), "{serialized}");
    assert!(!serialized.contains(&row_1[..20]), "{serialized}");

    let typed_id = ArtifactId::new("typed");
    let shares_id = ArtifactId::new("shares");
    let (_, typed) = result.artifacts.into_iter().next().expect("one artifact");
    let state = state
        .with_material(typed_id.clone(), typed)
        .with_material(shares_id.clone(), shares);
    let combine = combine_step(&[(&typed_id, None), (&shares_id, Some("share_1"))]);
    let recovered = {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(combine.id.clone());
        CombineSharesAction
            .execute(&combine, &ctx, &serde_json::json!({}), &mut reporter, None)
            .expect("combine_shares completes")
    };
    match produced(&recovered.artifacts, "recovered") {
        ArtifactValue::Secret(bytes) => assert_eq!(bytes.expose_secret().as_slice(), secret),
        other => panic!("combine_shares must produce Secret, got {other:?}"),
    }
}

/// Rows that are not a share, and a share of another size than the step
/// says, are refused and asked for again; the right sheet is taken, and
/// only that answer is recorded.
#[test]
fn rows_that_are_not_the_share_are_asked_for_again() {
    let mut harness = ReporterHarness::new();
    let not_a_share = rite_model::paper32::encode(&[9; 20]);
    let other_size = paper::encode(
        SharingScheme::RiteSssV1,
        &gf256::Share::new(2, 1, vec![1; 16]).unwrap(),
    );
    let right = paper::encode(
        SharingScheme::RiteSssV1,
        &gf256::Share::new(2, 1, vec![1; 32]).unwrap(),
    );
    harness.enqueue_response(rows(not_a_share));
    harness.enqueue_retry(rows(other_size));
    harness.enqueue_retry(rows(right));

    let result = enter_share(
        &make_state(),
        &mut harness,
        &serde_json::json!({ "message": "Recovery share 1", "length": 35 }),
    )
    .expect("the third answer is the share");
    match produced(&result.artifacts, "typed") {
        ArtifactValue::Share { share, .. } => {
            assert_eq!((share.threshold(), share.index()), (2, 1));
        }
        other => panic!("enter_share must produce one share, got {other:?}"),
    }
    let answers = harness
        .facts()
        .iter()
        .filter(|f| matches!(f, StepFact::PromptAnswered { .. }))
        .count();
    assert_eq!(answers, 1);
}

/// Shares 1 and 3 of a 2-of-3 split of `examples/showcase/test_data/secret.txt`,
/// as `examples/showcase/test_data/recovery_sheets.txt` prints them.
const SHEET_1: [&str; 2] = [
    "0410 2P86 N88E 54SN T4TH BE2N ZE9K | 4M2Q",
    "BQB9 2YR2 X6S2 A3TG HDPG CPE3 GHE6 | PZTC",
];
const SHEET_3: [&str; 2] = [
    "0410 6GYT 5XRD PV4K M8FZ J395 T9Y8 | 3Y81",
    "7FJK XCAT XGH6 JSK4 5885 YQAJ S4T5 | 1E5Q",
];
const SHEETS_SECRET: &[u8] = b"The safe combination: 31-07-52.\n";

/// Type both sheets back and combine them, and the facts the steps
/// recorded. `slip` changes one character of the first row of sheet 3.
fn recover_from_the_sheets(slip: Option<usize>) -> (Vec<u8>, Vec<StepFact>) {
    let mut facts = Vec::new();
    let mut state = make_state();
    let mut sheet_3 = SHEET_3.map(str::to_string);
    if let Some(at) = slip {
        let mut chars: Vec<char> = sheet_3[0].chars().collect();
        let c = chars.get_mut(at).unwrap();
        *c = if *c == 'A' { 'B' } else { 'A' };
        sheet_3[0] = chars.into_iter().collect();
    }
    let sheets = [
        ("share_1", SHEET_1.join("\n")),
        ("share_3", sheet_3.join("\n")),
    ];
    for (name, typed) in sheets {
        // A harness per step: each reporter numbers its prompts from the
        // start.
        let mut harness = ReporterHarness::new();
        harness.enqueue_response(rows(typed));
        let result = enter_share(
            &state,
            &mut harness,
            &serde_json::json!({ "message": name, "length": 35 }),
        )
        .expect("the sheet reads as a share");
        let (_, share) = result.artifacts.into_iter().next().expect("one artifact");
        state = state.with_material(ArtifactId::new(name), share);
        facts.extend_from_slice(harness.facts());
    }
    let mut harness = ReporterHarness::new();
    let (one, three) = (ArtifactId::new("share_1"), ArtifactId::new("share_3"));
    let combine = combine_step(&[(&three, None), (&one, None)]);
    let recovered = {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(combine.id.clone());
        CombineSharesAction
            .execute(&combine, &ctx, &serde_json::json!({}), &mut reporter, None)
            .expect("combine_shares completes")
    };
    let secret = match produced(&recovered.artifacts, "recovered") {
        ArtifactValue::Secret(bytes) => bytes.expose_secret().clone(),
        other => panic!("combine_shares must produce Secret, got {other:?}"),
    };
    (secret, facts)
}

/// A fixed vector for the paper format and the share layout: sheets printed
/// today must recover the same secret for as long as the format is
/// `rite-sss/v1` in paper32. A change to the alphabet, the bit order, the
/// parity, the row size or the share header fails here.
#[test]
fn the_published_sheets_recover_their_secret() {
    let (secret, facts) = recover_from_the_sheets(None);
    assert_eq!(secret, SHEETS_SECRET);
    let repaired: Vec<_> = facts
        .iter()
        .filter_map(|f| match f {
            StepFact::BackendOperation { kind, outputs, .. } if kind == "enter_share" => {
                Some(outputs.get("repaired").unwrap().clone())
            }
            _ => None,
        })
        .collect();
    assert_eq!(repaired, [serde_json::json!([]), serde_json::json!([])]);

    // The example publishes these sheets and this secret.
    let data =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/showcase/test_data");
    let published = std::fs::read_to_string(data.join("recovery_sheets.txt")).unwrap();
    for row in SHEET_1.iter().chain(&SHEET_3) {
        assert!(published.contains(row), "recovery_sheets.txt lacks {row}");
    }
    assert_eq!(
        std::fs::read(data.join("secret.txt")).unwrap(),
        SHEETS_SECRET
    );
}

/// The same sheets with a character miscopied: the row is repaired and
/// named, and the secret is the same.
#[test]
fn the_published_sheets_recover_their_secret_through_a_slip() {
    let (secret, facts) = recover_from_the_sheets(Some(7));
    assert_eq!(secret, SHEETS_SECRET);
    let serialized = serde_json::to_string(&facts).unwrap();
    assert!(serialized.contains("row 1: character"), "{serialized}");
}

/// An `encrypt_data` step sealing `shares.share_{index}` to the key under
/// `input`, `recipient` or `encryption_key`.
fn seal_share(
    backend: &mut MockBackend,
    harness: &mut ReporterHarness,
    shares: &ArtifactValue,
    index: u8,
    (input, key): (&str, ArtifactValue),
) -> Result<rite_runtime::StepResult, rite_runtime::ActionError> {
    let ArtifactValue::Shares(set) = shares else {
        panic!("split_secret must produce Shares");
    };
    // A copy of the set: the store owns its artifacts.
    let copy = ShareSet::new(
        set.scheme(),
        set.threshold(),
        (1..=set.count()).map(|i| {
            let share = set.share(i).expect("share exists");
            Share::new(share.threshold(), share.index(), share.y().to_vec())
        }),
    );
    let shares_id = ArtifactId::new("shares");
    let key_id = ArtifactId::new("holder_key");
    let state = make_state()
        .with_material(shares_id.clone(), ArtifactValue::Shares(copy))
        .with_material(key_id.clone(), key);
    let map = HashMap::from([
        (
            "data".to_string(),
            NamedInput::One(ArtifactRef::Produced {
                id: shares_id,
                property: Some(format!("share_{index}")),
            }),
        ),
        (
            input.to_string(),
            NamedInput::One(ArtifactRef::Produced {
                id: key_id,
                property: None,
            }),
        ),
    ]);
    let step = StepInfo::new(
        StepId::new(format!("seal_share_{index}")),
        None,
        Some("mock".to_string()),
        Some(ArtifactId::new("sealed")),
        Some(StepInputs::Named(map)),
    );
    let ctx = state.handler_context();
    let mut reporter = harness.reporter(step.id.clone());
    EncryptDataAction.execute(
        &step,
        &ctx,
        &serde_json::json!({}),
        &mut reporter,
        Some(backend),
    )
}

/// The quorum-of-tokens shape: each share sealed to one holder's public key,
/// opened by that holder, and the opened bytes combined. The record names
/// the share by index and threshold, and records no length, as for any
/// content.
#[test]
fn a_share_sealed_to_each_holder_opens_and_combines() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let mut harness = ReporterHarness::new();
    let secret = b"32 bytes of key-encryption key!!";
    let (_, shares) = split(&mut backend, &mut harness, secret, 2, 3);

    let mut opened = Vec::new();
    for (index, holder) in [(1, "holder_a"), (3, "holder_c")] {
        let holder = rsa_recipient(&mut backend, holder);
        let public = ArtifactValue::Bytes(public_half(&holder.1).as_bytes().to_vec());
        let mut sealing = ReporterHarness::new();
        let mut result = seal_share(
            &mut backend,
            &mut sealing,
            &shares,
            index,
            ("recipient", public),
        )
        .expect("encrypt_data seals a share");

        let inputs = operation_inputs(&sealing, "encrypt_data");
        assert_eq!(
            inputs.get("share"),
            Some(&serde_json::json!({
                "scheme": "rite-sss/v1",
                "threshold": 2,
                "index": index,
            }))
        );
        assert!(inputs.get("content_bytes").is_none(), "{inputs}");

        let sealed = result.artifacts.pop().expect("one artifact").1;
        let (decrypted, _) = decrypt_with(&mut backend, sealed, holder);
        let mut decrypted = decrypted.expect("the holder opens their share");
        opened.push(decrypted.artifacts.pop().expect("one artifact").1);
    }

    let a = ArtifactId::new("opened_a");
    let c = ArtifactId::new("opened_c");
    let [opened_a, opened_c] = <[ArtifactValue; 2]>::try_from(opened).unwrap();
    let state = make_state()
        .with_material(a.clone(), opened_a)
        .with_material(c.clone(), opened_c);
    let combine = combine_step(&[(&c, None), (&a, None)]);
    let recovered = {
        let ctx = state.handler_context();
        let mut reporter = harness.reporter(combine.id.clone());
        CombineSharesAction
            .execute(&combine, &ctx, &serde_json::json!({}), &mut reporter, None)
            .expect("combine_shares reads opened shares")
    };
    match produced(&recovered.artifacts, "recovered") {
        ArtifactValue::Secret(bytes) => assert_eq!(bytes.expose_secret().as_slice(), secret),
        other => panic!("combine_shares must produce Secret, got {other:?}"),
    }
    let combined = operation_inputs(&harness, "combine_shares");
    assert_eq!(combined.get("scheme").unwrap(), "rite-sss/v1");
}

/// A share sealed under a symmetric key a holder's backend holds opens
/// under that key, and the record names the key by its check value.
#[test]
fn encrypt_data_seals_a_share_under_a_backend_key() {
    let mut backend = MockBackend::new("mock".to_string(), "seed".to_string());
    let mut harness = ReporterHarness::new();
    let (_, shares) = split(&mut backend, &mut harness, &[7; 32], 2, 3);
    let (kek_id, kek_meta) = kek(&mut backend, "kek");

    let mut sealing = ReporterHarness::new();
    let mut result = seal_share(
        &mut backend,
        &mut sealing,
        &shares,
        2,
        ("encryption_key", key_artifact(&kek_meta)),
    )
    .expect("a share seals under a backend key");
    let inputs = operation_inputs(&sealing, "encrypt_data");
    assert_eq!(
        inputs.get("share").and_then(|s| s.get("index")),
        Some(&serde_json::json!(2))
    );
    assert!(
        inputs.get("encryption_key_check_value").is_some(),
        "{inputs}"
    );

    let sealed = result.artifacts.pop().expect("one artifact").1;
    let (opened, _) = decrypt_with(&mut backend, sealed, (kek_id, key_artifact(&kek_meta)));
    let opened = opened.expect("the key opens the share");
    let ArtifactValue::Shares(set) = &shares else {
        panic!("split_secret must produce Shares");
    };
    let share = set.share(2).expect("share 2");
    match produced(&opened.artifacts, "recovered") {
        ArtifactValue::Secret(bytes) => {
            let bytes = bytes.expose_secret();
            assert_eq!(
                bytes.get(..3),
                Some(&[1, 2, 2][..]),
                "version, threshold, index"
            );
            assert_eq!(bytes.get(3..), Some(share.y()));
        }
        other => panic!("decrypt_data must produce Secret, got {other:?}"),
    }
}

/// Bytes that are not in the share layout are refused by name.
#[test]
fn combine_shares_refuses_bytes_that_are_not_a_share() {
    let mut harness = ReporterHarness::new();
    let a = ArtifactId::new("a");
    let b = ArtifactId::new("b");
    let state = make_state()
        .with_material(a.clone(), ArtifactValue::Bytes(vec![1, 2, 1, 0xAA]))
        .with_material(b.clone(), ArtifactValue::Bytes(vec![9, 2, 2, 0xBB]));
    let combine = combine_step(&[(&a, None), (&b, None)]);
    let ctx = state.handler_context();
    let mut reporter = harness.reporter(combine.id.clone());
    let error = CombineSharesAction
        .execute(&combine, &ctx, &serde_json::json!({}), &mut reporter, None)
        .expect_err("version 9 is no layout this build reads");
    let error = error.to_string();
    assert!(error.contains("shares[1] 'b'"), "{error}");
    assert!(error.contains("version 9"), "{error}");
}
