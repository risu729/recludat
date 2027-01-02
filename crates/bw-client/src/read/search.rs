//! Hand one opened item to the search, as the read of an item shows it.
use bitwarden_vault::CipherType;
use recludat_core::{
    error::Denied,
    search::{self, Search},
};
use serde_json::{Map, Value};

use super::{
    management::{Content, Detail, FieldValue},
    newer::NEWER,
};

fn kind(r#type: CipherType) -> Option<&'static str> {
    match r#type {
        CipherType::Login => Some("login"),
        CipherType::SecureNote => Some("note"),
        CipherType::Card => Some("card"),
        CipherType::Identity => Some("identity"),
        _ => NEWER
            .iter()
            .find(|kind| kind.r#type == r#type)
            .map(|kind| kind.name),
    }
}

pub(super) fn offer(search: &mut Search<'_>, detail: &Detail<'_>) -> Result<(), Denied> {
    let summary = &detail.summary;
    let kind = kind(summary.r#type).ok_or(Denied)?;
    let own: Option<Map<String, Value>> = match summary.r#type {
        CipherType::Card => to_map(&detail.card)?,
        CipherType::Identity => to_map(&detail.identity)?,
        _ => detail.newer.get(kind).cloned().flatten(),
    };
    let fields = detail.fields.iter().map(|field| search::Field {
        r#type: field.r#type,
        name: field.name,
        content: match &field.content {
            Content::Hidden(hidden) => search::Content::Hidden(hidden.as_ref()),
            Content::Value(FieldValue::Boolean(value)) => search::Content::Boolean(*value),
            content => search::Content::Text(content.text()),
        },
    });
    let passkeys = detail.passkeys.iter().map(|passkey| search::Passkey {
        rp_id: passkey.rp_id,
        rp_name: passkey.rp_name,
        user_name: passkey.user_name,
        user_display_name: passkey.user_display_name,
    });
    search.offer(&search::Item {
        id: &summary.id,
        name: summary.name,
        r#type: summary.r#type as u8,
        kind,
        folder_id: summary.folder_id.as_deref(),
        favorite: summary.favorite,
        revision_date: &summary.revision_date,
        archived: summary.archived,
        deleted: summary.deleted,
        username: summary.username,
        uris: summary.uris.iter().filter_map(|uri| uri.uri).collect(),
        has_totp: summary.has_totp,
        card_number: summary.card_number.as_ref(),
        notes: detail.notes,
        fields: fields.collect(),
        own: own.as_ref(),
        passkeys: passkeys.collect(),
    });
    Ok(())
}

fn to_map(properties: &impl serde::Serialize) -> Result<Option<Map<String, Value>>, Denied> {
    match serde_json::to_value(properties).map_err(|_| Denied)? {
        Value::Object(map) => Ok(Some(map)),
        _ => Ok(None),
    }
}
