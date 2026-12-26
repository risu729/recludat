//! Private provider for the synthetic comparison. A session owns one verified
//! snapshot. No network client, SDK object or key is returned by this API.
use std::collections::{HashMap, HashSet};

use bitwarden_core::{
    Client,
    key_management::{
        PrivateKeySlotId,
        crypto::{InitOrgCryptoRequest, InitUserCryptoMethod, InitUserCryptoRequest},
    },
};
use bitwarden_vault::{
    Cipher, CipherRepromptType, CipherType, CipherView, FieldType, VaultClientExt, generate_totp,
};
use chrono::DateTime;
use js_sys::Function;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use wasm_bindgen::prelude::*;

mod assertion;
mod change;
mod management;
mod overwrite;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Account {
    user: InitUserCryptoRequest,
    organizations: InitOrgCryptoRequest,
    minimum_security_version: u64,
    ciphers: Vec<Cipher>,
    management: Option<management::Read>,
    change: Option<change::Change>,
}

#[wasm_bindgen]
pub struct Snapshot {
    client: Client,
    ciphers: HashMap<String, Cipher>,
    metadata: String,
}

// The own fields of a card and an identity that `own_value` releases.
const OWN_SLOTS: [&str; 7] = [
    "card.cardholderName",
    "card.brand",
    "card.number",
    "card.expMonth",
    "card.expYear",
    "card.code",
    "identity.phone",
];

fn denied() -> JsValue {
    JsValue::from_str("provider-refused")
}

fn present(value: &Option<String>) -> bool {
    value.as_ref().is_some_and(|s| !s.is_empty())
}

// Keep Pateat's TOTP classification, including its treatment of ambiguous
// custom text. This callback lives inside the private, trusted host.
fn seed(check: &Function, text: &str) -> Result<bool, JsValue> {
    check
        .call1(&JsValue::UNDEFINED, &JsValue::from_str(text))
        .map_err(|_| denied())?
        .as_bool()
        .ok_or_else(denied)
}

fn describe(item: &CipherView, check: &Function) -> Result<Value, JsValue> {
    let login = item.login.as_ref();
    let mut fields = Vec::new();
    for f in item.fields.iter().flatten() {
        let code = matches!(f.r#type, FieldType::Text | FieldType::Hidden)
            && seed(check, f.value.as_deref().unwrap_or_default())?;
        fields.push(json!({
            "type": f.r#type, "name": f.name, "linkedId": f.linked_id, "code": code
        }));
    }
    let credentials: Vec<_> = login
        .and_then(|l| l.fido2_credentials.as_ref())
        .into_iter()
        .flatten()
        .map(|c| {
            json!({
                "credentialId": c.credential_id, "keyType": c.key_type,
                "keyAlgorithm": c.key_algorithm, "keyCurve": c.key_curve,
                "rpId": c.rp_id, "userHandle": c.user_handle, "userName": c.user_name,
                "counter": c.counter, "discoverable": c.discoverable,
            })
        })
        .collect();
    let uris: Vec<_> = login
        .and_then(|l| l.uris.as_ref())
        .into_iter()
        .flatten()
        .map(|uri| json!({"uri": uri.uri, "match": uri.r#match}))
        .collect();
    let mut described = json!({
        "id": item.id, "name": item.name, "type": item.r#type,
        "folder": item.folder_id, "collections": item.collection_ids,
        "inactive": item.archived_date.is_some() || item.deleted_date.is_some(),
        "reprompt": item.reprompt == CipherRepromptType::Password,
        "username": login.is_some_and(|l| present(&l.username)),
        "password": login.is_some_and(|l| present(&l.password)),
        "totp": login.is_some_and(|l| present(&l.totp)),
        "fields": fields, "uris": uris, "credentials": credentials,
    });
    // A login has its own flags, and a secure note releases nothing.
    if matches!(item.r#type, CipherType::Card | CipherType::Identity) {
        described["filled"] = OWN_SLOTS
            .into_iter()
            .filter(|slot| own_value(item, slot).is_some_and(present))
            .collect();
    }
    Ok(described)
}

async fn verify(client: &Client, cipher: &Cipher) -> Result<CipherView, JsValue> {
    let view = client
        .vault()
        .ciphers()
        .decrypt(cipher.clone())
        .await
        .map_err(|_| denied())?;
    let expected = cipher
        .login
        .as_ref()
        .and_then(|l| l.fido2_credentials.as_ref());
    let actual = view
        .login
        .as_ref()
        .and_then(|l| l.fido2_credentials.as_ref());
    if view.id != cipher.id
        || view.partial
        || view
            .attachment_decryption_failures
            .as_ref()
            .is_some_and(|f| !f.is_empty())
        || expected.is_some_and(|e| e.len() != actual.map_or(0, Vec::len))
    {
        return Err(denied());
    }
    Ok(view)
}

/// Open the enrolled user's keys. The caller has bound this encrypted
/// envelope to an enrollment and has supplied the corresponding key
/// privately. Reject every other unlock mode.
async fn unlock(
    user: InitUserCryptoRequest,
    keys: InitOrgCryptoRequest,
    minimum: u64,
) -> Result<(Client, u64), JsValue> {
    if !matches!(user.method, InitUserCryptoMethod::DecryptedKey { .. })
        || user.upgrade_token.is_some()
        || user.user_id.is_none()
        || !matches!(minimum, 1 | 2)
    {
        return Err(denied());
    }
    let client = Client::new(None);
    client
        .flags()
        .load(HashMap::from([("strict-cipher-decryption".into(), true)]))
        .await;
    if !client.flags().get().await.strict_cipher_decryption {
        return Err(denied());
    }
    client
        .crypto()
        .initialize_user_crypto(user)
        .await
        .map_err(|_| denied())?;
    let version = {
        let ctx = client.internal.get_key_store().context();
        // The upstream V1 initializer tolerates an unreadable private key.
        // Require the key to have opened, as Pateat does.
        if !ctx.has_private_key(PrivateKeySlotId::UserPrivateKey) {
            return Err(denied());
        }
        ctx.get_security_state_version()
    };
    if version < minimum || version > 2 {
        return Err(denied());
    }
    if !keys.organization_keys.is_empty() {
        client
            .crypto()
            .initialize_org_crypto(keys)
            .await
            .map_err(|_| denied())?;
    }
    Ok((client, version))
}

/// Encrypt one change for the enrolled account. Returns ciphertext or the
/// reason for refusing, and retains nothing.
#[wasm_bindgen(js_name = prepareChange)]
pub async fn prepare_change(input: &str, check: &Function) -> Result<String, JsValue> {
    let account: Account = serde_json::from_str(input).map_err(|_| denied())?;
    // Changes stay inside the personal vault. No organization key is loaded.
    if account.management.is_some()
        || account.ciphers.len() > 1
        || !account.organizations.organization_keys.is_empty()
        || account
            .ciphers
            .iter()
            .any(|cipher| cipher.organization_id.is_some())
    {
        return Err(denied());
    }
    let change = account.change.ok_or_else(denied)?;
    let (client, _) = unlock(
        account.user,
        account.organizations,
        account.minimum_security_version,
    )
    .await?;
    let result = change.prepare(&client, account.ciphers, check).await?;
    Ok(result.to_string())
}

#[wasm_bindgen(js_name = openSnapshot)]
pub async fn open_snapshot(input: &str, check: &Function) -> Result<Snapshot, JsValue> {
    let account: Account = serde_json::from_str(input).map_err(|_| denied())?;
    if account.ciphers.len() > 10_000 || account.change.is_some() {
        return Err(denied());
    }
    let organizations: HashSet<_> = account
        .organizations
        .organization_keys
        .keys()
        .copied()
        .collect();
    let (client, version) = unlock(
        account.user,
        account.organizations,
        account.minimum_security_version,
    )
    .await?;
    let mut items = match &account.management {
        Some(read) => read.start(&client, account.ciphers.len())?,
        None => Vec::new(),
    };
    let mut ciphers = HashMap::new();
    let mut projected = HashSet::new();
    for cipher in account.ciphers {
        let id = cipher.id.ok_or_else(denied)?.to_string();
        if ciphers.contains_key(&id)
            || cipher
                .organization_id
                .is_some_and(|id| !organizations.contains(&id))
        {
            return Err(denied());
        }
        let view = match verify(&client, &cipher).await {
            Ok(view) => view,
            // One item of a newer type that does not open must not block the
            // account. Null keeps its place, so that the host can count it.
            Err(_) if management::is_newer(cipher.r#type) => {
                items.push(Value::Null);
                continue;
            }
            Err(error) => return Err(error),
        };
        if let Some(read) = &account.management {
            // Never retain a cipher for later field or signing operations on
            // a management snapshot.
            if !projected.insert(id) {
                return Err(denied());
            }
            items.push(read.project(&view, &cipher, check)?);
        } else {
            items.push(describe(&view, check)?);
            ciphers.insert(id, cipher);
        }
    }
    let metadata = json!({"securityVersion": version, "items": items}).to_string();
    Ok(Snapshot {
        client,
        ciphers,
        metadata,
    })
}

impl Snapshot {
    async fn active(&self, id: &str) -> Result<CipherView, JsValue> {
        let item = verify(&self.client, self.ciphers.get(id).ok_or_else(denied)?).await?;
        if item.deleted_date.is_some() || item.archived_date.is_some() {
            return Err(denied());
        }
        Ok(item)
    }

    async fn login(&self, id: &str) -> Result<CipherView, JsValue> {
        let item = self.active(id).await?;
        if item.r#type != CipherType::Login {
            return Err(denied());
        }
        Ok(item)
    }
}

/// A built-in value that is no code. Only the content of the item's own type
/// counts. Of an identity Pateat fills the phone number only.
fn own_value<'a>(item: &'a CipherView, slot: &str) -> Option<&'a Option<String>> {
    match (item.r#type, slot.split_once('.')?) {
        (CipherType::Login, ("login", name)) => {
            let login = item.login.as_ref()?;
            match name {
                "username" => Some(&login.username),
                "password" => Some(&login.password),
                _ => None,
            }
        }
        (CipherType::Card, ("card", name)) => {
            let card = item.card.as_ref()?;
            match name {
                "cardholderName" => Some(&card.cardholder_name),
                "expMonth" => Some(&card.exp_month),
                "expYear" => Some(&card.exp_year),
                "code" => Some(&card.code),
                "brand" => Some(&card.brand),
                "number" => Some(&card.number),
                _ => None,
            }
        }
        (CipherType::Identity, ("identity", "phone")) => Some(&item.identity.as_ref()?.phone),
        _ => None,
    }
}

fn text_value(value: &Option<String>) -> Result<Value, JsValue> {
    Ok(json!({"kind":"text", "value": value.as_ref().ok_or_else(denied)?}))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CurrentCode {
    value: String,
    period: u32,
    valid_until_ms: i64,
}

fn current_code(value: &str, now_ms: f64) -> Result<CurrentCode, JsValue> {
    if value.is_empty()
        || value.len() > 8192
        || !now_ms.is_finite()
        || now_ms.fract() != 0.0
        || !(0.0..=8_640_000_000_000_000.0).contains(&now_ms)
    {
        return Err(denied());
    }
    let now = now_ms as i64;
    let time = DateTime::from_timestamp_millis(now).ok_or_else(denied)?;
    let otp = generate_totp(value.to_owned(), Some(time)).map_err(|_| denied())?;
    let period = i64::from(otp.period) * 1000;
    if period == 0 {
        return Err(denied());
    }
    Ok(CurrentCode {
        value: otp.code,
        period: otp.period,
        valid_until_ms: (now / period + 1) * period,
    })
}

fn code_value(value: &str, now_ms: f64) -> Result<Value, JsValue> {
    let otp = current_code(value, now_ms)?;
    Ok(json!({
        "kind": "otp", "value": otp.value, "period": otp.period,
        "validUntilMs": otp.valid_until_ms,
    }))
}

#[wasm_bindgen]
impl Snapshot {
    /// Login metadata for the authenticated managed extension.
    pub fn describe(&self) -> String {
        self.metadata.clone()
    }

    /// One value of a login, a card or an identity, never of a secure note.
    /// Linked custom fields resolve to an authorized built-in in the host.
    /// A custom TOTP seed cannot be returned as text.
    pub async fn field(
        &self,
        id: &str,
        slot: &str,
        code: bool,
        now_ms: f64,
        check: &Function,
    ) -> Result<String, JsValue> {
        let item = self.active(id).await?;
        // Secure notes and newer types release nothing, nor does an item without
        // the content of its own type.
        let complete = match item.r#type {
            CipherType::Login => item.login.is_some(),
            CipherType::Card => item.card.is_some(),
            CipherType::Identity => item.identity.is_some(),
            _ => false,
        };
        if !complete {
            return Err(denied());
        }
        let result = match (slot, code) {
            ("login.totp-code", true) if item.r#type == CipherType::Login => {
                let login = item.login.as_ref().ok_or_else(denied)?;
                code_value(login.totp.as_deref().ok_or_else(denied)?, now_ms)?
            }
            (_, false) if !slot.starts_with("custom.") => {
                text_value(own_value(&item, slot).ok_or_else(denied)?)?
            }
            _ => {
                let index = slot
                    .strip_prefix("custom.")
                    .and_then(|i| i.parse::<usize>().ok())
                    .ok_or_else(denied)?;
                let field = item
                    .fields
                    .as_ref()
                    .and_then(|fields| fields.get(index))
                    .ok_or_else(denied)?;
                match field.r#type {
                    FieldType::Text | FieldType::Hidden => {
                        // A field that was saved without a value reads as an empty one.
                        let value = field.value.as_deref().unwrap_or_default();
                        if seed(check, value)? != code {
                            return Err(denied());
                        }
                        if code {
                            code_value(value.trim(), now_ms)?
                        } else {
                            json!({"kind":"text", "value":value})
                        }
                    }
                    FieldType::Boolean if !code => {
                        let checked = match field.value.as_deref() {
                            Some("true") => true,
                            Some("false") | None => false,
                            _ => return Err(denied()),
                        };
                        json!({"kind":"boolean", "checked":checked})
                    }
                    _ => return Err(denied()),
                }
            }
        };
        Ok(result.to_string())
    }
}
