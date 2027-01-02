//! Private provider for the synthetic comparison. A session owns one verified
//! snapshot. No network client, SDK object or key is returned by this API.
//!
//! This file is the whole interface to JavaScript. Nothing below it uses `JsValue`.

use bitwarden_core::key_management::crypto::{InitOrgCryptoRequest, InitUserCryptoRequest};
use bitwarden_vault::Cipher;
use recludat_core::error::{Denied, Stop};
use serde::Deserialize;
use serde_json::json;
use wasm_bindgen::prelude::*;

mod crypto;
mod read;
mod write;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Account {
    user: InitUserCryptoRequest,
    organizations: InitOrgCryptoRequest,
    minimum_security_version: u64,
    ciphers: Vec<Cipher>,
    management: Option<read::Read>,
    change: Option<write::Change>,
}

#[wasm_bindgen]
pub struct Snapshot(read::Session);

/// What JavaScript learns about a failure. Never add a detail.
fn failed(error: Denied) -> JsValue {
    JsValue::from_str(&error.to_string())
}

/// Encrypt one change for the enrolled account. Returns ciphertext or the
/// reason for refusing, and retains nothing.
#[wasm_bindgen(js_name = prepareChange)]
pub async fn prepare_change(input: &str) -> Result<String, JsValue> {
    let result = match write::prepare(input).await {
        Ok(value) => value,
        Err(Stop::Refused(reason)) => json!({ "refused": reason.to_string() }),
        Err(Stop::Failed(error)) => return Err(failed(error)),
    };
    Ok(result.to_string())
}

#[wasm_bindgen(js_name = openSnapshot)]
pub async fn open_snapshot(input: &str) -> Result<Snapshot, JsValue> {
    read::open(input).await.map(Snapshot).map_err(failed)
}

#[wasm_bindgen]
impl Snapshot {
    /// Login metadata for the authenticated managed extension.
    pub fn describe(&self) -> String {
        self.0.metadata.clone()
    }

    /// One value, as `read` gives it.
    pub async fn field(
        &self,
        id: &str,
        slot: &str,
        code: bool,
        now_ms: f64,
    ) -> Result<String, JsValue> {
        let value = self.0.read(id, slot, code, now_ms).await.map_err(failed)?;
        serde_json::to_string(&value).map_err(|_| failed(Denied))
    }

    #[wasm_bindgen(js_name = signAssertion)]
    pub async fn sign_assertion(
        &self,
        id: &str,
        rp: &str,
        authenticator: &[u8],
        hash: &[u8],
    ) -> Result<Vec<u8>, JsValue> {
        let signature = self.0.sign(id, rp, authenticator, hash).await;
        signature.map_err(failed)
    }
}
