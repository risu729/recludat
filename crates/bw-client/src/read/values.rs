//! What an item has, and one value of it for a login or a form.

use bitwarden_vault::{CipherRepromptType, CipherType, CipherView, FieldType};
use recludat_core::{error::Denied, text, totp};
use serde_json::{Value, json};

use super::{Session, code::code_value};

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

fn present(value: &Option<String>) -> bool {
    value.as_ref().is_some_and(|s| !s.is_empty())
}

pub(super) fn describe(item: &CipherView) -> Value {
    let login = item.login.as_ref();
    let mut fields = Vec::new();
    for f in item.fields.iter().flatten() {
        let code = matches!(f.r#type, FieldType::Text | FieldType::Hidden)
            && totp::is_seed(f.value.as_deref().unwrap_or_default());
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
    if matches!(item.r#type, CipherType::Card | CipherType::Identity)
        && let Some(entries) = described.as_object_mut()
    {
        let filled = OWN_SLOTS
            .into_iter()
            .filter(|slot| own_value(item, slot).is_some_and(present));
        entries.insert("filled".into(), filled.collect());
    }
    described
}

impl Session {
    /// One value of a login, a card or an identity, never of a secure note.
    /// Linked custom fields resolve to an authorized built-in in the host.
    /// A custom TOTP seed cannot be returned as text.
    pub(crate) async fn read(
        &self,
        id: &str,
        slot: &str,
        code: bool,
        now_ms: f64,
    ) -> Result<Value, Denied> {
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
            return Err(Denied);
        }
        let result = match (slot, code) {
            ("login.totp-code", true) if item.r#type == CipherType::Login => {
                let login = item.login.as_ref().ok_or(Denied)?;
                code_value(login.totp.as_deref().ok_or(Denied)?, now_ms)?
            }
            (_, false) if !slot.starts_with("custom.") => {
                text_value(own_value(&item, slot).ok_or(Denied)?)?
            }
            _ => {
                let index = slot
                    .strip_prefix("custom.")
                    .and_then(|i| i.parse::<usize>().ok())
                    .ok_or(Denied)?;
                let field = item
                    .fields
                    .as_ref()
                    .and_then(|fields| fields.get(index))
                    .ok_or(Denied)?;
                match field.r#type {
                    FieldType::Text | FieldType::Hidden => {
                        // A field that was saved without a value reads as an empty one.
                        let value = field.value.as_deref().unwrap_or_default();
                        if totp::is_seed(value) != code {
                            return Err(Denied);
                        }
                        if code {
                            code_value(text::trim(value), now_ms)?
                        } else {
                            json!({"kind":"text", "value":value})
                        }
                    }
                    FieldType::Boolean if !code => {
                        let checked = match field.value.as_deref() {
                            Some("true") => true,
                            Some("false") | None => false,
                            _ => return Err(Denied),
                        };
                        json!({"kind":"boolean", "checked":checked})
                    }
                    _ => return Err(Denied),
                }
            }
        };
        Ok(result)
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

fn text_value(value: &Option<String>) -> Result<Value, Denied> {
    Ok(json!({"kind":"text", "value": value.as_ref().ok_or(Denied)?}))
}
