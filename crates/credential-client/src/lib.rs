//! The extension host owns transport. This client admits only correlated,
//! bounded replies. It has no provider, key, storage or network dependency.
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use wasm_bindgen::prelude::*;

const MAX_BYTES: usize = 2 * 1024 * 1024;
const MAX_ITEMS: usize = 10_000;
const MAX_PAGE: usize = 1_000;
/// The built-in fields of a card or an identity that can be requested.
const OWN_SLOTS: [&str; 7] = [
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
    ($name:ident { $($key:ident: $value:ty),+ $(,)? }) => {
        #[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct $name { $($key: $value,)+ }
    };
}
record!(Stamp {
    snapshot_id: String,
    key_generation: String
});
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
enum Missing {
    Unavailable,
}
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(untagged)]
enum Availability<T> {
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
    evidence:Option<String>,revision_date:Option<String>,filled:Option<Vec<String>>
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
#[serde(rename_all = "camelCase", tag = "op", deny_unknown_fields)]
enum Action {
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
#[serde(
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    tag = "kind",
    deny_unknown_fields
)]
enum Outcome {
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
    fn valid(&self) -> bool {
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

fn correlate(request: &Request, reply: &Reply) -> bool {
    if !request.valid()
        || request.id != reply.id
        || reply.v != request.v
        || request.connection_id != reply.connection_id
        || request.user_id != reply.user_id
        || !valid_stamp(&reply.stamp)
        || request.stamp.as_ref().is_some_and(|s| s != &reply.stamp)
    {
        return false;
    }
    match (&request.action, &reply.result) {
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
                && items
                    .iter()
                    .all(|i| identifier(&i.id) && (1..=4).contains(&i.r#type) && valid_filled(i))
        }
        (Action::Field { code: false, .. }, Outcome::Text { value }) => value.len() <= 1_048_576,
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

fn checked(request: &str, reply: &str) -> Option<Reply> {
    if request.len() > 8192 || reply.len() > MAX_BYTES {
        return None;
    }
    let query: Request = serde_json::from_str(request).ok()?;
    let response: Reply = serde_json::from_str(reply).ok()?;
    correlate(&query, &response).then_some(response)
}

/// Validate each response before parsing it in the JS adapter. Return only a
/// constant error. Input bytes and provider error details must stay private.
#[wasm_bindgen(js_name=acceptReply)]
pub fn accept_reply(request: &str, reply: &str) -> Result<(), JsValue> {
    checked(request, reply).map(|_| ()).ok_or_else(denied)
}
fn denied() -> JsValue {
    JsValue::from_str("unavailable")
}

/// Separate scan per catalog call. A stale page, failure or duplicate poisons
/// the scan. A new request starts again with an empty catalog.
#[wasm_bindgen]
#[derive(Default)]
pub struct Catalog {
    ids: HashSet<String>,
    expected: Option<(String, String, Stamp, usize, Context)>,
    stopped: bool,
}
impl Catalog {
    fn add(&mut self, reply: Reply) -> Option<bool> {
        let Outcome::Page {
            offset,
            total,
            items,
            uri_context,
        } = reply.result
        else {
            return None;
        };
        let metadata = (
            reply.connection_id,
            reply.user_id,
            reply.stamp,
            total,
            uri_context,
        );
        if self.stopped
            || offset != self.ids.len()
            || self
                .expected
                .as_ref()
                .is_some_and(|expected| expected != &metadata)
        {
            return None;
        }
        self.expected = Some(metadata);
        for item in items {
            if !self.ids.insert(item.id.to_ascii_lowercase()) {
                return None;
            }
        }
        Some(self.ids.len() == total)
    }
    fn receive(&mut self, request: &str, reply: &str) -> Option<bool> {
        let done = checked(request, reply).and_then(|page| self.add(page));
        self.stopped = done != Some(false);
        done
    }
}
#[wasm_bindgen]
impl Catalog {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self::default()
    }
    pub fn accept(&mut self, request: &str, reply: &str) -> Result<bool, JsValue> {
        self.receive(request, reply).ok_or_else(denied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const REQUEST: &str = r#"{"v":1,"id":"r","connectionId":"a","userId":"u","stamp":{"snapshotId":"s","keyGeneration":"k"},"action":{"op":"field","item":"i","slot":"login.username","code":false}}"#;
    const REPLY: &str = r#"{"v":1,"id":"r","connectionId":"a","userId":"u","stamp":{"snapshotId":"s","keyGeneration":"k"},"result":{"kind":"text","value":"example"}}"#;
    #[test]
    fn strict_identity_and_operation() {
        assert!(checked(REQUEST, REPLY).is_some());
        for bad in [
            REPLY.replace("\"r\"", "\"other\""),
            REPLY.replace("\"v\":1", "\"v\":2"),
            REPLY.replace("\"u\"", "\"v\""),
            REPLY.replace("\"a\"", "\"b\""),
            REPLY.replace("\"s\"", "\"new\""),
            REPLY.replace("\"k\"", "\"old\""),
            REPLY.replace("\"kind\"", "\"key\":false,\"kind\""),
            REPLY.replace("\"text\"", "\"otp\""),
            REPLY.replace("\"v\":1", "\"v\":1,\"v\":1"),
            " ".repeat(MAX_BYTES + 1),
        ] {
            assert!(checked(REQUEST, &bad).is_none());
        }
        assert!(checked(&REQUEST.replace("login.username", "login.totp"), REPLY).is_none());
    }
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
    fn filled_fields_belong_to_the_item() {
        let accepted = |r#type: u8, filled: &str| {
            let item = format!(
                r#"{{"id":"i","name":"Sample","type":{type},"folder":null,"collections":[],"inactive":false,"reprompt":false,"username":false,"password":false,"totp":false,"fields":[],"uris":[],"credentials":[],"evidence":null,"revisionDate":null{filled}}}"#
            );
            let request = r#"{"v":1,"id":"r","connectionId":"a","userId":"u","stamp":null,"action":{"op":"catalog","offset":0}}"#;
            let reply = format!(
                r#"{{"v":1,"id":"r","connectionId":"a","userId":"u","stamp":{{"snapshotId":"s","keyGeneration":"k"}},"result":{{"kind":"page","offset":0,"total":1,"items":[{item}],"uriContext":{{"defaultMatch":0,"equivalentDomains":[]}}}}}}"#
            );
            checked(request, &reply).is_some()
        };
        for r#type in 1..=4 {
            assert!(accepted(r#type, ""));
        }
        assert!(accepted(3, r#","filled":[]"#));
        assert!(accepted(3, r#","filled":["card.number","card.code"]"#));
        assert!(accepted(4, r#","filled":["identity.phone"]"#));
        for (r#type, slots) in [
            (1, r#""card.number""#),
            (1, ""),
            (2, r#""identity.phone""#),
            (3, r#""identity.phone""#),
            (4, r#""card.number""#),
            (4, r#""identity.ssn""#),
            (3, r#""login.password""#),
            (3, r#""card.code","card.code""#),
        ] {
            assert!(!accepted(r#type, &format!(r#","filled":[{slots}]"#)));
        }
    }
}
