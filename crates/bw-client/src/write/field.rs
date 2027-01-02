//! Append a custom field.

use bitwarden_core::Client;
use bitwarden_crypto::CompositeEncryptable;
use bitwarden_vault::{FieldType, FieldView};
use ciborium::Value as Cbor;
use recludat_core::{
    error::{Denied, Refusal, Stop},
    item::Record,
    release,
    secret::Policy,
    totp, uri,
};
use serde_json::{Value, json};

use super::{Item, Written, fits};
use crate::crypto::{edit_sealed, item_key, key_id, list, verify};

/// A value for a hidden custom field. One that happens to look like an
/// authenticator key would later be taken for one and never be released to a
/// Worker.
pub(super) fn generate_secret(policy: &Policy) -> Result<String, Denied> {
    loop {
        let value = policy.generate(&mut bitwarden_random::rng())?;
        if !totp::is_seed(&value) {
            return Ok(value);
        }
    }
}

pub(super) async fn add_field(
    client: &Client,
    item: Option<Item>,
    field: FieldView,
) -> Result<Written, Stop> {
    let value = field.value.as_deref().unwrap_or_default();
    // Reading back would hide such a value. It belongs in the login's own
    // authenticator key and never in visible text.
    if matches!(field.r#type, FieldType::Text) && (uri::is_otp(value) || totp::is_seed(value)) {
        return Err(Refusal::UnsupportedValue.into());
    }
    // Only a text field can release the item to Workers.
    if field.name.as_deref() == Some(release::MARK)
        && !(matches!(field.r#type, FieldType::Text) && release::parse(value).is_some())
    {
        return Err(Refusal::UnsupportedValue.into());
    }
    let Item { cipher, record } = item.ok_or(Denied)?;
    let view = verify(client, &cipher).await?;
    // Hidden and linked fields count too. Two fields with one name are
    // ambiguous for everything that later selects a field by its name.
    if view
        .fields
        .iter()
        .flatten()
        .any(|existing| existing.name == field.name)
    {
        return Err(Refusal::NameInUse.into());
    }
    if cipher.data.is_none() {
        // Encrypt the new field alone, under the key that the item uses.
        // Every other ciphertext of the item stays exactly as it was.
        let mut context = client.internal.get_key_store().context();
        let key = item_key(&mut context, &cipher)?;
        let sealed = field
            .encrypt_composite(&mut context, key)
            .map_err(|_| Denied)?;
        let sealed = serde_json::to_value(sealed).map_err(|_| Denied)?;
        // Fields that the item already has may be longer.
        fits(&Record::from_iter([("field".into(), sealed.clone())]))?;
        let fields = record.get("fields").and_then(Value::as_array);
        let fields = fields.into_iter().flatten().cloned().chain([sealed]);
        let next = Record::from_iter([("fields".into(), fields.collect())]);
        return Ok(Written::Replaced(next, key_id(&context)));
    }
    let entry = Cbor::serialized(&json!({
        "name": field.name, "value": field.value, "type": field.r#type, "linkedId": null,
    }))
    .map_err(|_| Denied)?;
    let mut changed = view;
    changed.fields.get_or_insert_default().push(field);
    let sealed = edit_sealed(client, cipher, &changed, |content| {
        list(content, "fields")?.push(entry);
        Some(())
    })
    .await?;
    Ok(Written::sealed(sealed)?)
}
