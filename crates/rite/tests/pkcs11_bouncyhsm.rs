//! Ceremonies on a `BouncyHsm` token with a PIN pad: the PIN is entered on
//! the device, and Rite never holds it (`source: on_device`).
//!
//! `BouncyHsm` is a simulator. Its pad is a web page behind a `SignalR` hub,
//! which [`PinPad`] answers in place of a person.
//!
//! ```sh
//! RITE_TOKEN_MODULE=<BouncyHsm.Pkcs11Lib> \
//! BOUNCY_HSM_CFG_STRING='Server=127.0.0.1; Port=8765;' RITE_PIN_PAD=127.0.0.1:8080 \
//!     cargo test -p rite --features pkcs11 --test pkcs11_bouncyhsm -- \
//!     --ignored --test-threads=1
//! ```
//!
//! The token is labelled `rite-test`, with a protected authentication path
//! and the user PIN `1234`. The `bouncyhsm` job in
//! `.github/workflows/ci.yml` creates one this way.
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

mod pkcs11;

use std::net::TcpStream;
use std::thread::JoinHandle;
use std::time::Duration;

use openssl::pkey::PKey;
use rite_openssl::OpenSslBackend;
use rite_runtime::Response;
use rite_sdk::cms::Recipient;
use rite_sdk::{
    KeyAlgorithm, KeyPolicy, KeySpec, KeyStoreBackend, KeyTransportBackend, PublicKeyDer,
    WrapScheme,
};
use serde_json::{Value, json};
use tungstenite::{Message, WebSocket};

use pkcs11::{
    TOKEN, USER_CLEANUP, assert_custody, assert_recovery, assert_root_ca, custody, fresh, on_token,
    root_ca_example, run, setting, token, verify_oneshot_off_token,
};

/// What the person at the pad does when the token asks for a PIN.
enum Press {
    Pin(&'static str),
    Cancel,
}

/// A person at the token's PIN pad, who answers the logins it shows.
struct PinPad(JoinHandle<Vec<Value>>);

/// Ends each message of `SignalR`'s JSON protocol.
const END: char = '\u{1e}';

impl PinPad {
    /// Stand at the pad and answer one login with each of `presses`. The pad
    /// shows a login only to those already there, so this returns once the
    /// hub has accepted the connection.
    fn attend(presses: Vec<Press>) -> Self {
        let address = setting("RITE_PIN_PAD");
        let stream = TcpStream::connect(&address).unwrap_or_else(|e| panic!("{address}: {e}"));
        // A login that never reaches the pad fails the test.
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        let (mut hub, _) = tungstenite::client(format!("ws://{address}/paphub"), stream).unwrap();
        send(&mut hub, &json!({"protocol": "json", "version": 1}));
        assert_eq!(receive(&mut hub), [json!({})], "the hub's handshake");

        Self(std::thread::spawn(move || {
            presses
                .into_iter()
                .map(|press| {
                    let login = next_login(&mut hub);
                    let session = &login["loginSession"];
                    let (target, arguments) = match press {
                        Press::Pin(pin) => ("SetLogin", json!([session, pin])),
                        Press::Cancel => ("CancelLogin", json!([session])),
                    };
                    send(
                        &mut hub,
                        &json!({"type": 1, "target": target, "arguments": arguments}),
                    );
                    login
                })
                .collect()
        }))
    }

    /// The logins the pad showed.
    fn shown(self) -> Vec<Value> {
        self.0.join().expect("the token asked for a PIN on its pad")
    }
}

/// The next login the pad shows, past the hub's other messages.
fn next_login(hub: &mut WebSocket<TcpStream>) -> Value {
    loop {
        let shown = receive(hub)
            .into_iter()
            .find(|message| message["target"] == "NotifyLoginInit");
        if let Some(message) = shown {
            return message["arguments"][0].clone();
        }
    }
}

fn send(hub: &mut WebSocket<TcpStream>, message: &Value) {
    hub.send(Message::text(format!("{message}{END}"))).unwrap();
}

fn receive(hub: &mut WebSocket<TcpStream>) -> Vec<Value> {
    let frame = hub.read().expect("a message from the pad");
    frame
        .to_text()
        .unwrap()
        .split_terminator(END)
        .map(|message| serde_json::from_str(message).unwrap())
        .collect()
}

/// The root CA example, its PIN entered on the pad.
fn root_ca_on_the_pad(module: &str) -> (String, Vec<u8>) {
    let (example, manifest) = root_ca_example(
        "root_ca_softhsm.rite.yaml",
        "/opt/homebrew/lib/softhsm/libsofthsm2.so",
        module,
    );
    assert!(example.contains("source: entered"));
    let example = example.replace("source: entered", "source: on_device");
    (example + USER_CLEANUP, manifest)
}

/// The root CA example runs with the PIN entered on the token's pad. Rite
/// asks for no PIN, and records that the credential was presented on the
/// device.
#[test]
#[ignore = "needs a BouncyHsm token; see the module documentation"]
fn the_root_ca_example_runs_with_the_pin_entered_on_the_pad() {
    let (_turn, module) = token();
    let (yaml, manifest) = root_ca_on_the_pad(&module);
    let pad = PinPad::attend(vec![Press::Pin("1234")]);

    // The only answer Rite is given is the attestation: a PIN prompt would
    // take it and fail the run.
    let run = run(&yaml, &manifest, vec![Response::Text("attest".to_string())]);
    run.completed();

    let shown = pad.shown();
    assert_eq!(shown[0]["loginType"], "CKU_USER", "{shown:#?}");
    assert_eq!(
        shown[0]["tokenInfo"],
        format!("Login to: {TOKEN}"),
        "{shown:#?}"
    );
    let logins = run.operations("authenticate");
    assert_eq!(logins.len(), 1, "{logins:#?}");
    assert_eq!(logins[0]["inputs"]["source"], "on_device", "{logins:#?}");
    assert_root_ca(&run, &manifest, true);
}

/// A wrong PIN on the pad, then a cancelled entry, each fail the login and
/// may be retried. The right PIN then logs in.
#[test]
#[ignore = "needs a BouncyHsm token; see the module documentation"]
fn a_login_refused_on_the_pad_is_retried_there() {
    let (_turn, module) = token();
    let (yaml, manifest) = root_ca_on_the_pad(&module);
    let pad = PinPad::attend(vec![Press::Pin("0000"), Press::Cancel, Press::Pin("1234")]);

    let run = run(
        &yaml,
        &manifest,
        vec![
            Response::Bool(true),
            Response::Bool(true),
            Response::Text("attest".to_string()),
        ],
    );
    run.completed();

    assert_eq!(pad.shown().len(), 3);
    let refused: Vec<_> = run
        .facts()
        .into_iter()
        .filter(|fact| fact["type"] == "step_attempt_failed")
        .map(|fact| fact["error"]["message"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        refused,
        [
            "Backend error: PIN verification failed",
            "Backend error: The login was cancelled on the device",
        ]
    );
    assert_eq!(run.operations("authenticate").len(), 1);
}

/// Keys and secrets move through the token: see [`custody`].
#[test]
#[ignore = "needs a BouncyHsm token; see the module documentation"]
fn keys_and_secrets_move_through_the_token() {
    let (_turn, module) = token();
    let data = b"custody\n";
    let _pad = PinPad::attend(vec![Press::Pin("1234")]);
    let run = run(&custody(&module, "on_device"), data, vec![]);
    run.completed();
    assert_custody(&run, data);
}

/// A backup is restored in a later ceremony: see [`assert_recovery`].
#[test]
#[ignore = "needs a BouncyHsm token; see the module documentation"]
fn a_backup_is_restored_in_a_later_ceremony() {
    let (_turn, module) = token();
    let mut pads = Vec::new();
    assert_recovery(&module, "on_device", || {
        pads.push(PinPad::attend(vec![Press::Pin("1234")]));
        vec![]
    });
    for pad in pads {
        assert_eq!(pad.shown().len(), 1);
    }
}

/// Post-quantum keys. One ceremony makes an ML-KEM key on the token and signs
/// with an ML-DSA key. A secret is then sealed to the ML-KEM key outside Rite's
/// ceremonies, and a second one opens it with the key the token holds.
#[test]
#[ignore = "needs a BouncyHsm token; see the module documentation"]
fn post_quantum_keys_sign_and_open() {
    let (_turn, module) = token();
    let label = fresh();
    let data = b"post-quantum\n";
    let _pad = PinPad::attend(vec![Press::Pin("1234")]);
    let first = run(
        &on_token(include_str!("pkcs11/ml_kem_key.rite.yaml"), &module, &label),
        data,
        vec![],
    );
    first.completed();
    let signer = PKey::public_key_from_der(first.bytes("signer_public")).unwrap();
    verify_oneshot_off_token(&signer, data, first.bytes("signature"));

    let reader = PublicKeyDer::new(first.bytes("reader_public").to_vec()).unwrap();
    let mut host = OpenSslBackend::try_new("host").unwrap();
    let secret = [7; 32];
    let spec = KeySpec {
        algorithm: KeyAlgorithm::Aes256,
        label: "secret".to_string(),
        policy: KeyPolicy {
            extractable: true,
            ..KeyPolicy::default_for(KeyAlgorithm::Aes256)
        },
        location_hint: None,
    };
    let secret_key = host.import_key(spec, &secret, None).unwrap();
    let sealed = host
        .wrap_to_public(
            &secret_key.key_id,
            &Recipient::key(reader).unwrap(),
            WrapScheme::CmsAes256Gcm,
        )
        .unwrap();

    let _pad = PinPad::attend(vec![Press::Pin("1234")]);
    let second = run(
        &on_token(
            include_str!("pkcs11/ml_kem_open.rite.yaml"),
            &module,
            &label,
        ),
        sealed.data(),
        vec![],
    );
    second.completed();
    assert_eq!(second.bytes("opened"), secret);
}
