//! What the managed client and Vault say to each other: the shapes, the limits
//! and the rules for a request and its answer. The client checks with them, and
//! the provider builds its values with them. MIT, so that the client may use it, and
//! without the SDK, a key or JavaScript.
use serde::{Deserialize, Serialize};

/// The most bytes of a request and of a reply.
pub const MAX_REQUEST_BYTES: usize = 8192;
pub const MAX_BYTES: usize = 2 * 1024 * 1024;
/// The most items of an account and of one page of its catalog.
pub const MAX_ITEMS: usize = 10_000;
pub const MAX_PAGE: usize = 1_000;
/// The built-in fields of a card or an identity that can be requested.
pub const OWN_SLOTS: [&str; 7] = [
    "card.cardholderName",
    "card.brand",
    "card.number",
    "card.expMonth",
    "card.expYear",
    "card.code",
    "identity.phone",
];

// The trusted Vault already parsed the provider format. Make the wire shape
// exact, including nested metadata, so new secret-bearing properties cannot
// silently pass through a newer server to an older client.
macro_rules! record {
    ($name:ident { $($(#[$meta:meta])* $key:ident: $value:ty),+ $(,)? }) => {
        #[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
        #[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        pub struct $name { $($(#[$meta])* pub $key: $value,)+ }
    };
}
record!(Stamp {
    snapshot_id: String,
    key_generation: String
});
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub enum Missing {
    Unavailable,
}
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[serde(untagged)]
pub enum Availability<T> {
    Known(T),
    Missing(Missing),
}
record!(Context {default_match:Availability<u8>,equivalent_domains:Availability<Vec<Vec<String>>>});
record!(Uri {uri:Option<String>,r#match:Option<u8>});
record!(Field {name:Option<String>,r#type:u8,linked_id:Option<u32>,code:bool});
record!(Credential {
    credential_id:String,key_type:String,key_algorithm:String,key_curve:String,
    rp_id:String,user_handle:Option<String>,user_name:Option<String>,counter:String,discoverable:String
});
record!(Item {
    id:String,name:String,r#type:u8,folder:Option<String>,collections:Vec<String>,
    inactive:bool,reprompt:bool,username:bool,password:bool,totp:bool,
    fields:Vec<Field>,uris:Vec<Uri>,credentials:Vec<Credential>,

    // Vault leaves these out if it has none, so TypeScript must expect that.
    #[cfg_attr(feature = "ts-export", ts(optional = nullable))]
    evidence:Option<String>,
    #[cfg_attr(feature = "ts-export", ts(optional = nullable))]
    revision_date:Option<String>,
    #[cfg_attr(feature = "ts-export", ts(optional = nullable))]
    filled:Option<Vec<String>>
});
record!(Request {
    v:u8,id:String,connection_id:String,user_id:String,stamp:Option<Stamp>,action:Action
});
record!(Reply {
    v: u8,
    id: String,
    connection_id: String,
    user_id: String,
    stamp: Stamp,
    result: Outcome
});

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase", tag = "op", deny_unknown_fields)]
pub enum Action {
    Catalog {
        offset: usize,
    },
    Field {
        item: String,
        slot: String,
        code: bool,
    },
    // The host supplies the full WebAuthn request separately to the Vault.
    // Only the selected public credential ID participates in reply correlation.
    Assertion {
        item: String,
        credential: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[serde(
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    tag = "kind",
    deny_unknown_fields
)]
pub enum Outcome {
    Page {
        offset: usize,
        total: usize,
        items: Vec<Item>,
        uri_context: Context,
    },
    Text {
        value: String,
    },
    Boolean {
        checked: bool,
    },
    Otp {
        value: String,
        period: u32,
        // At most 2^53 - 1, so that JavaScript reads it exactly.
        #[cfg_attr(feature = "ts-export", ts(type = "number"))]
        valid_until_ms: u64,
    },
    Assertion {
        credential_id: String,
        #[serde(rename = "clientDataJSON")]
        client_data_json: String,
        authenticator_data: String,
        signature: String,
        user_handle: Option<String>,
    },
}

// Identity is opaque and compared exactly. No case folding on the wire.
fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}
fn valid_stamp(stamp: &Stamp) -> bool {
    identifier(&stamp.snapshot_id) && identifier(&stamp.key_generation)
}
fn valid_slot(slot: &str, code: bool) -> bool {
    match slot {
        "login.username" | "login.password" => !code,
        "login.totp-code" => code,
        _ if OWN_SLOTS.contains(&slot) => !code,
        _ => slot
            .strip_prefix("custom.")
            .is_some_and(|i| i.parse::<u16>().is_ok_and(|index| index.to_string() == i)),
    }
}
/// Which built-in fields of a card or an identity hold a value. A login has
/// its own flags, and a secure note has no such field.
fn valid_filled(item: &Item) -> bool {
    let prefix = match item.r#type {
        3 => "card.",
        4 => "identity.",
        _ => return item.filled.is_none(),
    };
    item.filled.iter().flatten().enumerate().all(|(at, slot)| {
        slot.starts_with(prefix)
            && OWN_SLOTS.contains(&slot.as_str())
            && !item
                .filled
                .iter()
                .flatten()
                .take(at)
                .any(|other| other == slot)
    })
}
impl Request {
    /// Whether a client may ask this.
    pub fn is_valid(&self) -> bool {
        self.v == 1
            && identifier(&self.id)
            && identifier(&self.connection_id)
            && identifier(&self.user_id)
            && self.stamp.as_ref().is_none_or(valid_stamp)
            && match &self.action {
                Action::Catalog { offset } => {
                    *offset < MAX_ITEMS && self.stamp.is_some() == (*offset > 0)
                }
                Action::Field { item, slot, code } => {
                    self.stamp.is_some() && identifier(item) && valid_slot(slot, *code)
                }
                Action::Assertion { item, credential } => {
                    self.stamp.is_some() && identifier(item) && encoded(credential, 1364)
                }
            }
    }
}
fn encoded(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

impl Reply {
    /// Whether this is a complete answer to exactly that request.
    pub fn answers(&self, request: &Request) -> bool {
        if !request.is_valid()
            || request.id != self.id
            || self.v != request.v
            || request.connection_id != self.connection_id
            || request.user_id != self.user_id
            || !valid_stamp(&self.stamp)
            || request.stamp.as_ref().is_some_and(|s| s != &self.stamp)
        {
            return false;
        }
        match (&request.action, &self.result) {
            (
                Action::Catalog { offset },
                Outcome::Page {
                    offset: actual,
                    total,
                    items,
                    uri_context,
                },
            ) => {
                actual == offset
                    && *total <= MAX_ITEMS
                    && items.len() <= MAX_PAGE
                    && (items.is_empty() == (*total == 0))
                    && *offset + items.len() <= *total
                    && !matches!(uri_context.default_match, Availability::Known(6..))
                    && items.iter().all(|i| {
                        identifier(&i.id) && (1..=4).contains(&i.r#type) && valid_filled(i)
                    })
            }
            (Action::Field { code: false, .. }, Outcome::Text { value }) => {
                value.len() <= 1_048_576
            }
            (
                Action::Field {
                    slot, code: false, ..
                },
                Outcome::Boolean { .. },
            ) => slot.starts_with("custom."),
            (
                Action::Field { code: true, .. },
                Outcome::Otp {
                    value,
                    period,
                    valid_until_ms,
                },
            ) => {
                encoded(value, 16)
                    && *period > 0
                    && *valid_until_ms > 0
                    && *valid_until_ms <= 9_007_199_254_740_991
            }
            (
                Action::Assertion { credential, .. },
                Outcome::Assertion {
                    credential_id,
                    client_data_json,
                    authenticator_data,
                    signature,
                    user_handle,
                },
            ) => {
                credential == credential_id
                    && encoded(client_data_json, 16384)
                    && encoded(authenticator_data, 50)
                    && authenticator_data.len() == 50
                    && encoded(signature, 128)
                    && user_handle.as_ref().is_none_or(|v| encoded(v, 86))
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_supported_fields() {
        assert!(valid_slot("custom.2", true));
        assert!(valid_slot("login.totp-code", true));
        for invalid in [
            "custom.-1",
            "custom.00",
            "custom.+1",
            "login.totp",
            "login.totp-code",
            "notes",
        ] {
            assert!(!valid_slot(invalid, false));
        }
        for slot in OWN_SLOTS {
            assert!(valid_slot(slot, false));
            assert!(!valid_slot(slot, true));
        }
        for invalid in [
            "card",
            "card.",
            "card.pin",
            "identity.ssn",
            "identity.email",
        ] {
            assert!(!valid_slot(invalid, false));
        }
    }

    #[test]
    fn one_form_on_the_wire() -> serde_json::Result<()> {
        for text in [
            r#"{"kind":"text","value":"example"}"#,
            r#"{"kind":"boolean","checked":true}"#,
            r#"{"kind":"otp","value":"123456","period":30,"validUntilMs":30000}"#,
            r#"{"kind":"assertion","credentialId":"c","clientDataJSON":"d","authenticatorData":"a","signature":"s","userHandle":null}"#,
        ] {
            let outcome: Outcome = serde_json::from_str(text)?;
            assert_eq!(serde_json::to_string(&outcome)?, text);
        }
        let more = r#"{"kind":"text","value":"example","key":"k"}"#;
        assert!(serde_json::from_str::<Outcome>(more).is_err());
        Ok(())
    }

    #[cfg(feature = "ts-export")]
    #[test]
    fn declarations_follow_the_wire() {
        use ts_rs::{Config, TS};

        let config = Config::default();
        let outcome = Outcome::decl(&config);
        for part in [
            r#""kind": "page""#,
            "uriContext: Context",
            "validUntilMs: number",
            "clientDataJSON: string",
        ] {
            assert!(outcome.contains(part), "{part} is missing in {outcome}");
        }
        let item = Item::decl(&config);
        for part in [
            "revisionDate?: string | null",
            "filled?: Array<string> | null",
        ] {
            assert!(item.contains(part), "{part} is missing in {item}");
        }
        assert!(Action::decl(&config).contains(r#""op": "catalog""#));
    }
}
