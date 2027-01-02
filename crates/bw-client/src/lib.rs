//! Private provider for the synthetic comparison. A session owns one verified
//! snapshot. No network client, SDK object or key is returned by this API.
//!
//! This file is the whole interface to JavaScript. Nothing below it uses `JsValue`.

use bitwarden_core::key_management::crypto::{InitOrgCryptoRequest, InitUserCryptoRequest};
use bitwarden_vault::Cipher;
use recludat_core::{
    error::{Denied, Stop},
    item,
};
use serde::Deserialize;
use serde_json::{Value, json};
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
    /// Asks for the catalog of managed Pateat.
    #[serde(default)]
    catalog: bool,
    /// Asks for no metadata, because only values of these items will be read.
    #[serde(default)]
    values: bool,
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

fn parsed(record: &str) -> Result<Value, JsValue> {
    serde_json::from_str(record).map_err(|_| failed(Denied))
}

/// The digest of a record as `recludat_core::item` defines it. This and the
/// following functions see only ciphertext and need no key.
#[wasm_bindgen]
pub fn digest(record: &str) -> Result<String, JsValue> {
    Ok(item::digest(&parsed(record)?))
}

/// The digest of an item's content without the properties in `ignored`.
#[wasm_bindgen(js_name = contentDigest)]
pub fn content_digest(record: &str, ignored: Vec<String>) -> Result<String, JsValue> {
    Ok(item::content_digest(&parsed(record)?, &ignored))
}

/// The digest of a list of folders in any order.
#[wasm_bindgen(js_name = foldersDigest)]
pub fn folders_digest(folders: &str) -> Result<String, JsValue> {
    let folders = serde_json::from_str(folders).map_err(|_| failed(Denied))?;
    Ok(item::folders_digest(folders))
}

/// Whether the admitted copy of an item carries all of the provider's answer.
#[wasm_bindgen(js_name = isComplete)]
pub fn is_complete(raw: &str, admitted: &str) -> Result<bool, JsValue> {
    Ok(item::is_complete(&parsed(raw)?, &parsed(admitted)?))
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

    /// The view of an earlier encrypted state of the item or folder that this
    /// management snapshot has read. The host has checked that it belongs to
    /// it. Each is opened alone, so that large ones stay within the memory of a
    /// Worker.
    pub async fn copy(&self, copy: &str) -> Result<String, JsValue> {
        self.0.copy(copy).await.map_err(failed)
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
