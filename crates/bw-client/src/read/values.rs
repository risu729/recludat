//! What an item has, and one value of it for a login or a form.

use bitwarden_vault::{CipherRepromptType, CipherType, CipherView, FieldType};
use recludat_core::{error::Denied, text, totp};
use serde_json::{Value, json};
use wire_types::{Credential, Field, OWN_SLOTS, Outcome, Uri};

use super::{Session, code::code_value};

fn present(value: &Option<String>) -> bool {
    value.as_ref().is_some_and(|s| !s.is_empty())
}

pub(super) fn describe(item: &CipherView) -> Value {
    let login = item.login.as_ref();
    let mut fields = Vec::new();
    for f in item.fields.iter().flatten() {
        let code = matches!(f.r#type, FieldType::Text | FieldType::Hidden)
            && totp::is_seed(f.value.as_deref().unwrap_or_default());
        fields.push(Field {
            name: f.name.clone(),
            r#type: f.r#type as u8,
            linked_id: f.linked_id.map(Into::into),
            code,
        });
    }
    let credentials: Vec<_> = login
        .and_then(|l| l.fido2_credentials.as_ref())
        .into_iter()
        .flatten()
        .map(|c| Credential {
            credential_id: c.credential_id.clone(),
            key_type: c.key_type.clone(),
            key_algorithm: c.key_algorithm.clone(),
            key_curve: c.key_curve.clone(),
            rp_id: c.rp_id.clone(),
            user_handle: c.user_handle.clone(),
            user_name: c.user_name.clone(),
            counter: c.counter.clone(),
            discoverable: c.discoverable.clone(),
        })
        .collect();
    let uris: Vec<_> = login
        .and_then(|l| l.uris.as_ref())
        .into_iter()
        .flatten()
        .map(|uri| Uri {
            uri: uri.uri.clone(),
            r#match: uri.r#match.map(|rule| rule as u8),
        })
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
    ) -> Result<Outcome, Denied> {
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
                            Outcome::Text {
                                value: value.to_owned(),
                            }
                        }
                    }
                    FieldType::Boolean if !code => {
                        let checked = match field.value.as_deref() {
                            Some("true") => true,
                            Some("false") | None => false,
                            _ => return Err(Denied),
                        };
                        Outcome::Boolean { checked }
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

fn text_value(value: &Option<String>) -> Result<Outcome, Denied> {
    let value = value.clone().ok_or(Denied)?;
    Ok(Outcome::Text { value })
}
