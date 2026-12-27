//! What a case runs on: the backend its steps name.
//!
//! The rows state what Rite does with a key type or a form on the `openssl`
//! backend. A token does less, and each family's `tokens.rs` states where one
//! differs from the rows.
//!
//! A run tests one target. `RITE_MATRIX_TARGET` names it, `openssl` when it is
//! unset. A token needs the `pkcs11` feature and its module's path in
//! `RITE_TOKEN_MODULE`:
//!
//! ```sh
//! RITE_MATRIX_TARGET=softhsm RITE_TOKEN_MODULE=/usr/lib/softhsm/libsofthsm2.so \
//!     cargo test -p rite-stdlib --features pkcs11 --test algorithms
//! ```
//!
//! The token is labelled `rite-test`. Its credentials are those of
//! [`Token::credentials`].

use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::keys::TestKey;

/// A backend the matrix runs its cases on.
#[derive(Debug)]
pub struct Target {
    /// The name `RITE_MATRIX_TARGET` selects it by, and the one the steps give
    /// their backend.
    pub name: &'static str,
    /// The token it is, or `None` for keys in software.
    pub token: Option<Token>,
}

/// The tokens the matrix knows the limits of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::enum_variant_names, reason = "the names of the products")]
pub enum Token {
    SoftHsm,
    BouncyHsm,
    NetHsm,
}

/// Who logs in to a token, and for what.
#[derive(Debug)]
pub struct Credential {
    /// The name the ceremony declares it by.
    pub id: &'static str,
    pub grants: &'static [Grant],
    /// Whether it logs in as the PKCS#11 security officer.
    pub officer: bool,
    pub pin: &'static str,
}

/// What a step on a token needs of the session it runs in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grant {
    ManageKeys,
    UseKeys,
}

impl Grant {
    fn name(self) -> &'static str {
        match self {
            Grant::ManageKeys => "manage_keys",
            Grant::UseKeys => "use_keys",
        }
    }
}

impl Token {
    /// The credentials of the test token.
    pub fn credentials(self) -> &'static [Credential] {
        match self {
            Token::SoftHsm | Token::BouncyHsm => &[Credential {
                id: "pin",
                grants: &[Grant::ManageKeys, Grant::UseKeys],
                officer: false,
                pin: "1234",
            }],
            // Its Administrator makes keys, and its Operator uses them.
            Token::NetHsm => &[
                Credential {
                    id: "administrator",
                    grants: &[Grant::ManageKeys],
                    officer: true,
                    pin: "admin-passphrase",
                },
                Credential {
                    id: "operator",
                    grants: &[Grant::UseKeys],
                    officer: false,
                    pin: "operator-passphrase",
                },
            ],
        }
    }

    /// The usages this token gives a `key` it generates, whatever the step asks
    /// for. Rite refuses a key with other usages than its policy, so the policy
    /// declares these.
    pub fn fixed_usages(self, key: TestKey) -> Option<&'static [&'static str]> {
        match self {
            Token::SoftHsm | Token::BouncyHsm => None,
            Token::NetHsm => match key {
                TestKey::Rsa2048 | TestKey::Rsa4096 => Some(&["sign", "decrypt"]),
                TestKey::P256 | TestKey::P384 | TestKey::Ed25519 => Some(&["sign"]),
                _ => None,
            },
        }
    }

    /// Whether this token keeps a key after the session that made it, whatever
    /// its policy says.
    pub fn keeps_keys(self) -> bool {
        self == Token::NetHsm
    }

    /// The credential that grants `grant`.
    pub fn credential(self, grant: Grant) -> &'static Credential {
        self.credentials()
            .iter()
            .find(|credential| credential.grants.contains(&grant))
            .expect("every grant has a credential")
    }
}

/// Every target. A new one is an entry here and, for a token, its answers in
/// each family's `tokens.rs`.
pub const TARGETS: &[Target] = &[
    OPENSSL,
    Target {
        name: "softhsm",
        token: Some(Token::SoftHsm),
    },
    Target {
        name: "bouncyhsm",
        token: Some(Token::BouncyHsm),
    },
    Target {
        name: "nethsm",
        token: Some(Token::NetHsm),
    },
];

/// Keys in software, in the memory of the process.
pub const OPENSSL: Target = Target {
    name: "openssl",
    token: None,
};

/// The label of every test token.
const TOKEN_LABEL: &str = "rite-test";

impl Target {
    /// The target this run tests.
    pub fn chosen() -> &'static Target {
        let Ok(name) = std::env::var("RITE_MATRIX_TARGET") else {
            return &OPENSSL;
        };
        TARGETS
            .iter()
            .find(|target| target.name == name)
            .unwrap_or_else(|| {
                let names: Vec<_> = TARGETS.iter().map(|target| target.name).collect();
                panic!("RITE_MATRIX_TARGET is '{name}', not one of {names:?}")
            })
    }

    /// The name of the test a row makes on this target: the row's own on
    /// `openssl`, and after the target's name on a token.
    pub fn case(&self, row: String) -> String {
        match self.token {
            None => row,
            Some(_) => format!("{}::{row}", self.name),
        }
    }

    /// The backends a case's ceremony declares, by the name its steps give
    /// them: this one and, beside a token, the `openssl` one that wraps the
    /// keys it is given.
    pub fn declarations(&self) -> BTreeMap<&'static str, Value> {
        let mut declared = BTreeMap::from([(OPENSSL.name, json!({ "provider": "openssl" }))]);
        if self.token.is_some() {
            let token = json!({
                "provider": "pkcs11",
                "module": token_module(),
                "token_label": TOKEN_LABEL,
            });
            declared.insert(self.name, token);
        }
        declared
    }

    /// The credentials a case's ceremony declares.
    pub fn credentials(&self) -> BTreeMap<&'static str, Value> {
        let credentials = self.token.map_or(&[][..], Token::credentials);
        credentials
            .iter()
            .map(|credential| {
                let grants: Vec<_> = credential.grants.iter().map(|g| g.name()).collect();
                let mut declared = json!({
                    "backend": self.name,
                    "grants": grants,
                    "source": "entered",
                });
                if let Some(declared) = declared.as_object_mut().filter(|_| credential.officer) {
                    declared.insert("login".into(), json!("so"));
                }
                (credential.id, declared)
            })
            .collect()
    }

    /// Whether a private `key` reaches this backend wrapped, because it takes
    /// none in the clear.
    pub fn carries(&self, key: TestKey) -> bool {
        self.token.is_some() && !key.is_symmetric()
    }

    /// Whether this backend has no public half to report of `key` once it is
    /// unwrapped.
    pub fn hides_public_half(&self, key: TestKey) -> bool {
        self.carries(key) && key.is_known_by_label()
    }
}

fn token_module() -> String {
    std::env::var("RITE_TOKEN_MODULE").expect("RITE_TOKEN_MODULE names the token's PKCS#11 module")
}
