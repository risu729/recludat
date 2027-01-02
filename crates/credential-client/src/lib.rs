//! The extension host owns transport. This client admits only correlated,
//! bounded replies. It has no provider, key, storage or network dependency.
use std::collections::HashSet;

use wasm_bindgen::prelude::*;
use wire_types::{Context, MAX_BYTES, MAX_REQUEST_BYTES, Outcome, Reply, Request, Stamp};

fn checked(request: &str, reply: &str) -> Option<Reply> {
    if request.len() > MAX_REQUEST_BYTES || reply.len() > MAX_BYTES {
        return None;
    }
    let query: Request = serde_json::from_str(request).ok()?;
    let response: Reply = serde_json::from_str(reply).ok()?;
    response.answers(&query).then_some(response)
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
