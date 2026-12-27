//! Integration tests for the templated renderers.

use rite_render::{
    Branding, Theme, render_report, render_script, render_worksheets, validate_accent,
};
use std::path::PathBuf;

fn resolve(rel: &str) -> rite_model::Ceremony {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel);
    let (ceremony, diags) = rite_resolver::analyze(&path, None);
    ceremony.unwrap_or_else(|| panic!("failed to resolve {rel}: {diags:?}"))
}

/// Snapshot a rendered document with the wall-clock timestamp and the release
/// version normalized, so a diff only ever means a real rendering change, not a
/// different run time or release. Only the report's `started_at` fallback
/// (`Utc::now()` when there are no facts) is nondeterministic; fixture-supplied
/// dates render literally so the snapshot still guards how they are formatted.
fn assert_html_snapshot(name: &str, html: &str) {
    insta::with_settings!({filters => vec![
        (r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC", "[DATETIME]"),
        (r"rite \d+\.\d+\.\d+(-[0-9A-Za-z.]+)?", "rite [VERSION]"),
    ]}, {
        insta::assert_snapshot!(name, html);
    });
}

#[test]
fn script_demo_snapshot() {
    // The full script is the contract participants follow by hand: structure,
    // step numbering, role badges, and the fingerprint/signature blocks.
    let ceremony = resolve("examples/showcase/demo.rite.yaml");
    let html = render_script(&ceremony, &Branding::default(), Theme::Formal).unwrap();
    assert_html_snapshot("script_demo", &html);
}

#[test]
fn script_named_acts_snapshot() {
    // root_ca uses named acts, which render as act headers; the snapshot guards
    // the whole structure, not just their presence.
    let ceremony = resolve("examples/pki/root_ca_software.rite.yaml");
    let html = render_script(&ceremony, &Branding::default(), Theme::Formal).unwrap();
    assert_html_snapshot("script_named_acts", &html);
}

#[test]
fn branding_injects_accent_and_name() {
    let ceremony = resolve("examples/showcase/demo.rite.yaml");
    let branding =
        Branding::from_inputs(Some("Acme Corp".to_string()), None, Some("#1F3A5F")).unwrap();
    let html = render_script(&ceremony, &branding, Theme::Formal).unwrap();
    // Accent is normalized to lowercase and injected as a CSS variable.
    assert!(html.contains("--accent: #1f3a5f"));
    assert!(html.contains("brand-name"));
    assert!(html.contains("Acme Corp"));
}

#[test]
fn accent_validation_rejects_non_hex() {
    assert!(validate_accent("#1f3a5f").is_ok());
    assert!(validate_accent("#ABC").is_ok());
    assert!(validate_accent("red").is_err());
    assert!(validate_accent("#12345").is_err());
    assert!(validate_accent("#xyzxyz").is_err());
    // No CSS injection through the accent value.
    assert!(validate_accent("#fff; } body { display:none").is_err());
}

#[test]
fn long_instructions_render_as_paragraphs_and_bullets() {
    let ceremony = resolve("examples/showcase/offline_backup.rite.yaml");
    let html = render_script(&ceremony, &Branding::default(), Theme::Formal).unwrap();
    // Structured prose, not a run-on cell.
    assert!(html.contains("<ul class=\"prose-list\">"));
    assert!(html.contains("<li>Wi-Fi and Bluetooth radios are disabled in firmware</li>"));
    // A multi-paragraph instruction yields more than one <p> in the action cell.
    assert!(html.contains(
        "<p>Verify each item aloud and have a witness confirm it before continuing:</p>"
    ));
    // The literal bullet markers must not leak through as plain text.
    assert!(!html.contains("- All wired network interfaces"));
}

/// A `reveal` step gets a page in the worksheets document: rows of boxes,
/// one per character the person writes, the parity cells at the end of
/// each row, the note. The script itself carries no sheet.
#[test]
fn a_reveal_step_gets_a_worksheet_page_shaped_by_its_format() {
    let ceremony = resolve("examples/showcase/split_and_combine.rite.yaml");
    let html = render_worksheets(&ceremony, &Branding::default(), Theme::Formal)
        .unwrap()
        .expect("the example writes a share by hand");
    assert!(html.contains("Recovery share 3"));
    assert!(html.contains("Write in block capitals."));
    assert!(!html.contains("Step 2"), "the sheet names no step");
    // A 32-byte secret is a 35-byte share, 56 base-32 characters in two
    // rows of 28, each with 4 of parity: 64 boxes, exact since the length
    // was given.
    assert_eq!(html.matches("<span class=\"ws-box\"></span>").count(), 64);
    assert_eq!(html.matches("<div class=\"ws-line\">").count(), 2);
    assert_eq!(html.matches("class=\"ws-group ws-parity\"").count(), 2);
    assert!(!html.contains("Use as many rows"));

    let script = render_script(&ceremony, &Branding::default(), Theme::Formal).unwrap();
    assert!(
        !script.contains("<div class=\"ws-line\">"),
        "the script carries no worksheet rows"
    );

    let none = resolve("examples/showcase/encrypt_and_decrypt.rite.yaml");
    assert!(
        render_worksheets(&none, &Branding::default(), Theme::Formal)
            .unwrap()
            .is_none()
    );
}

/// A phrase shown in `bip39` gets a row per word, as long as the longest
/// word, and no parity.
#[test]
fn a_phrase_gets_a_row_per_word() {
    let ceremony = resolve("examples/showcase/recovery_phrase.rite.yaml");
    let html = render_worksheets(&ceremony, &Branding::default(), Theme::Formal)
        .unwrap()
        .expect("the example writes a share and shows a phrase");
    // The share's two rows of 32, then 24 words of 8 boxes.
    assert_eq!(html.matches("<div class=\"ws-line\">").count(), 2 + 24);
    assert_eq!(
        html.matches("<span class=\"ws-box\"></span>").count(),
        64 + 24 * 8
    );
    assert_eq!(html.matches("class=\"ws-group ws-parity\"").count(), 2);
    assert!(html.contains("Words from the BIP-39 English list"));
}

#[test]
fn worksheets_snapshot() {
    // A sheet is filled in by hand and kept with the value, so its whole
    // layout is guarded: a share with parity and a phrase, one page each.
    let ceremony = resolve("examples/showcase/recovery_phrase.rite.yaml");
    let html = render_worksheets(&ceremony, &Branding::default(), Theme::Formal)
        .unwrap()
        .expect("the example writes a share and shows a phrase");
    assert_html_snapshot("worksheets_recovery_phrase", &html);
}

/// A sheet is sized from `length:` alone, which counts a share with its
/// header: 35 bytes are two rows of 32, whichever step made the share.
#[test]
fn a_share_s_sheet_counts_its_header() {
    let ceremony = resolve("crates/rite-render/tests/fixtures/reissue_a_sheet.rite.yaml");
    let html = render_worksheets(&ceremony, &Branding::default(), Theme::Formal)
        .unwrap()
        .expect("the fixture writes a share by hand");
    assert_eq!(html.matches("<span class=\"ws-box\"></span>").count(), 64);
}

#[test]
fn report_snapshot() {
    let data = rite_render::report::build_report_data(
        std::iter::empty::<(rite_model::EventTime, &rite_model::StepFact)>(),
        "sha256:deadbeef",
    );
    let html = render_report(&data, &Branding::default(), Theme::Formal).unwrap();
    assert_html_snapshot("report_empty", &html);
}

#[test]
fn script_renders_step_specs_resolved_params_and_clean_layout() {
    let ceremony = resolve("examples/pki/root_ca_software.rite.yaml");
    let html = render_script(&ceremony, &Branding::default(), Theme::Formal).unwrap();

    // Header metadata box carries the definition digest, backends, and parameters.
    assert!(html.contains("class=\"meta-grid\""));
    assert!(html.contains("<dt>Definition</dt>"));
    assert!(html.contains("<dt>Backends</dt>"));
    assert!(!html.contains("Devices &amp; Backends"));
    assert!(!html.contains("Verify digital material sources before the ceremony"));
    assert!(!html.contains("Generated by Rite"));

    // Step specs show actions, flattened dotted keys, references, and creates badges.
    assert!(html.contains("class=\"step-spec\""));
    assert!(html.contains("generate_key"));
    assert!(html.contains("policy.extractable"));
    assert!(html.contains("<span class=\"spec-meta\">&rarr; <code>"));
    assert!(html.contains("class=\"val-ref\""));

    // Deviations section provides the open writing box and runtime guidance.
    assert!(html.contains("class=\"deviation-box\""));
    assert!(html.contains("press <code>d</code>"));

    // Resolved `${param.…}` values carry an origin tag; runtime expressions stay `val-expr`.
    let backup = resolve("examples/showcase/offline_backup.rite.yaml");
    let backup_html = render_script(&backup, &Branding::default(), Theme::Formal).unwrap();
    assert!(backup_html.contains("class=\"val-origin\""));
    assert!(backup_html.contains("param.escrow_fingerprint"));
    let wrap = resolve("examples/showcase/wrap_and_unwrap.rite.yaml");
    let wrap_html = render_script(&wrap, &Branding::default(), Theme::Formal).unwrap();
    assert!(wrap_html.contains("class=\"val-expr\""));

    // Retry policy badges render on constrained steps.
    let retry_ceremony = resolve("examples/showcase/retry_guards.rite.yaml");
    let retry_html = render_script(&retry_ceremony, &Branding::default(), Theme::Formal).unwrap();
    assert!(retry_html.contains("class=\"spec-badge\""));
}

#[test]
fn script_preserves_message_or_statement_alongside_description() {
    // offline_backup has confirm/attest steps with both description and message/statement.
    let ceremony = resolve("examples/showcase/offline_backup.rite.yaml");
    let html = render_script(&ceremony, &Branding::default(), Theme::Formal).unwrap();
    assert!(html.contains("class=\"step-prompt\"") || html.contains("class=\"step-statement\""));
}

#[test]
#[allow(clippy::too_many_lines)]
fn report_renders_key_inventory_where_it_ran_and_redaction_marks() {
    use rite_model::{
        EventTime, FileKind, KeyFingerprint, RoleId, Sha256Digest, StepId,
        transcript::{Prompt, ResponseRecord, StepFact, StepOutcome},
    };
    use rite_render::report::{
        ReportEntry, ReportRunMeta, ReportWithheld, build_report_data_from_entries,
    };

    let t: EventTime = "2026-12-10T14:00:00.000000Z".parse().unwrap();
    let fp: KeyFingerprint =
        "sha256:1dfea15e7b29e7199e27206b377565538acea75c7d5b3925c5921247044ec908"
            .parse()
            .unwrap();
    let tpl = Sha256Digest::parse(
        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    )
    .unwrap();

    let started = StepFact::CeremonyStarted {
        name: "Hardware Signing".to_string(),
        template: tpl,
    };
    let role_decl = StepFact::RoleDeclared {
        role: RoleId::new("officer"),
        name: "Crypto Officer".to_string(),
    };
    let backend = StepFact::BackendBound {
        name: "token".to_string(),
        provider: "yubikey".to_string(),
        identity: "YubiKey 5C serial 99887766".to_string(),
    };
    let step_start = StepFact::StepStarted {
        id: StepId::new("gen"),
        label: "1".to_string(),
        role: RoleId::new("officer"),
    };
    let prompt = StepFact::PromptAnswered {
        step: Some(StepId::new("gen")),
        prompt: Prompt::Confirm {
            question: "Proceed?".to_string(),
            default: None,
        },
        response: ResponseRecord::Bool { value: true },
    };
    let op = StepFact::BackendOperation {
        step: StepId::new("gen"),
        backend: Some("token".to_string()),
        kind: "generate_key".to_string(),
        inputs: serde_json::json!({ "algorithm": "ECDSA-P256" }),
        outputs: serde_json::json!({
            "key_id": "piv:9c",
            "multiline_note": "first line\n\nsecond line",
            "extensions": [
                {"critical": true, "name": "basicConstraints", "value": {"ca": true, "path_len": null}},
                {"critical": true, "name": "keyUsage", "value": ["keyCertSign", "cRLSign"]},
                {"critical": false, "name": "note", "value": "<script>&\"escaped\""}
            ]
        }),
        fingerprint: Some(fp.to_string()),
    };
    let art = StepFact::ArtifactWritten {
        step: StepId::new("gen"),
        name: "pub_key".to_string(),
        file: "pub.pem".to_string(),
        kind: Some(FileKind::PublicKey),
        digest: Some(
            Sha256Digest::parse(
                "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            )
            .unwrap(),
        ),
    };
    let step_done = StepFact::StepCompleted {
        id: StepId::new("gen"),
        outcome: StepOutcome::Completed {
            message: "Key generated".to_string(),
        },
    };
    let done = StepFact::CeremonyCompleted {};

    let entries = vec![
        ReportEntry::Fact {
            at: t,
            fact: &started,
        },
        ReportEntry::Fact {
            at: t,
            fact: &role_decl,
        },
        ReportEntry::Withheld {
            level: "confidential".to_string(),
        },
        ReportEntry::Fact {
            at: t,
            fact: &backend,
        },
        ReportEntry::Fact {
            at: t,
            fact: &step_start,
        },
        ReportEntry::Fact {
            at: t,
            fact: &prompt,
        },
        ReportEntry::Fact { at: t, fact: &op },
        ReportEntry::Withheld {
            level: "restricted".to_string(),
        },
        ReportEntry::Fact { at: t, fact: &art },
        ReportEntry::Fact {
            at: t,
            fact: &step_done,
        },
        ReportEntry::Fact { at: t, fact: &done },
    ];

    let mut data = build_report_data_from_entries(
        entries,
        "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
    );
    data.run_meta = ReportRunMeta {
        producer: Some("rite 0.10.0".to_string()),
        run_id: Some("run-123".to_string()),
        dry_run: true,
    };
    data.withheld = Some(ReportWithheld {
        facts: 2,
        levels: vec!["confidential".to_string(), "restricted".to_string()],
    });

    let html = render_report(&data, &Branding::default(), Theme::Formal).unwrap();
    assert!(html.contains("<h2>Devices &amp; Backends</h2>"));
    assert!(html.contains("YubiKey 5C serial 99887766"));
    assert!(html.contains("<h2>Key Inventory</h2>"));
    assert!(html.contains("ECDSA-P256"));
    assert!(html.contains("<h2>Where It Ran</h2>"));
    assert!(html.contains("<strong>Runtime:</strong>"));
    assert!(html.contains("rite 0.10.0"));
    assert!(html.contains("<dt>Run ID</dt>"));
    assert!(html.contains("<dd><code>run-123</code></dd>"));
    assert!(!html.contains("(run <code>run-123</code>)"));
    assert!(html.contains("Rehearsal (dry run):"));
    // Run-level withheld lines are summarized in the Disclosure notice rather than under Roles.
    assert!(html.contains("2 fact(s) withheld, recorded at confidential, restricted."));
    assert!(!html.contains("redacted &middot; confidential"));
    // Step-level withheld lines stay inline inside their step.
    assert!(html.contains("redacted · restricted"));
    // Structured extension arrays render as clean multi-line items, HTML-escaped.
    assert!(html.contains("<ul class=\"kv-lines\">"));
    assert!(html.contains("basicConstraints (critical): ca=true"));
    assert!(html.contains("keyUsage (critical): keyCertSign, cRLSign"));
    assert!(html.contains("note: &lt;script&gt;&amp;&quot;escaped&quot;"));
    assert!(!html.contains("<script>"));
    // Non-digest operation values do not get the `.digest` class; SHA-256 digests do, with `<wbr>`.
    assert!(
        html.contains("<dt>algorithm</dt><dd><code class=\"val-literal\">ECDSA-P256</code></dd>")
    );
    assert!(html.contains(
        "<dt>fingerprint</dt><dd><code class=\"digest val-literal\">sha256:1dfea15e7b29e7199e27206b37756553<wbr>8acea75c7d5b3925c5921247044ec908</code></dd>"
    ));
    // Multi-line scalars drop blank lines rather than emitting empty `<li>` rows.
    assert!(html.contains(
        "<dt>out.multiline_note</dt><dd><ul class=\"kv-lines\"><li><code class=\"val-literal\">first line</code></li><li><code class=\"val-literal\">second line</code></li></ul></dd>"
    ));
    assert!(!html.contains("<li><code class=\"val-literal\"></code></li>"));
    assert!(html.contains("<span class=\"item-kind\">public_key</span>"));
    assert!(!html.contains("Generated by Rite"));
}

/// An AES key has no public key: what names it is shown as a check value.
#[test]
fn report_names_a_held_aes_key_by_its_check_value() {
    use rite_model::{KeyAlgorithm, transcript::StepFact};
    use rite_render::report::{ReportEntry, build_report_data_from_entries};

    let bound = StepFact::KeyBound {
        name: "backup_kek".to_string(),
        backend: "hsm".to_string(),
        key_id: "backup-kek-2026".to_string(),
        algorithm: KeyAlgorithm::Aes256,
        fingerprint: None,
        check_value: Some("cmac-aes:763cbc".parse().unwrap()),
        pinned: true,
    };
    let data = build_report_data_from_entries(
        vec![ReportEntry::Fact {
            at: "2026-12-10T14:00:00.000000Z".parse().unwrap(),
            fact: &bound,
        }],
        "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
    );
    let key = data.keys.first().expect("the key is in the report");
    assert_eq!(key.fingerprint, None);
    assert!(
        key.settings
            .contains(&("check_value".to_string(), "cmac-aes:763cbc".to_string())),
        "{:?}",
        key.settings
    );
}

/// A token whose slot does not claim to be hardware is marked in the
/// report; one that claims it, and another device, are not.
#[test]
fn report_marks_a_token_without_a_hardware_claim() {
    use rite_model::{EventTime, StepFact};
    use rite_render::report::{ReportEntry, build_report_data_from_entries};

    let t: EventTime = "2026-12-10T14:00:00.000000Z".parse().unwrap();
    let marked = |provider: &str, claim: &str| {
        let bound = StepFact::BackendBound {
            name: "hsm".to_string(),
            provider: provider.to_string(),
            identity: format!("pkcs11-token=ca+serial=6a+hardware-slot={claim}"),
        };
        let data = build_report_data_from_entries(
            vec![ReportEntry::Fact {
                at: t,
                fact: &bound,
            }],
            "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
        );
        render_report(&data, &Branding::default(), Theme::Formal)
            .unwrap()
            .contains("does not claim to be hardware")
    };
    assert!(marked("pkcs11", "false"));
    assert!(!marked("pkcs11", "true"));
    assert!(!marked("yubikey", "false"));
}
