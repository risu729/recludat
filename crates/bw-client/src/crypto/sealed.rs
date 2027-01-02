//! An item whose content is one ciphertext, and the keys that an item uses.

use bitwarden_core::{
    Client,
    key_management::{KeySlotIds, SymmetricKeySlotId},
};
use bitwarden_crypto::{
    EncString, KeyStoreContext, generate_versioned_sealable,
    safe::{DataEnvelope, DataEnvelopeNamespace, SealableData, SealableVersionedData},
};
use bitwarden_vault::{Cipher, CipherView};
use ciborium::Value as Cbor;
use recludat_core::error::{Denied, Refusal, Stop};
use serde::{Deserialize, Serialize};

use super::verify;

/// The content of a sealed item as it was written. The SDK's own types would
/// silently drop every property that they do not know.
#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(transparent)]
struct Content(Cbor);

impl SealableData for Content {}

generate_versioned_sealable!(Sealed, DataEnvelopeNamespace::VaultItem, [Content => "1"]);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Container {
    format_version: u8,
    wrapped_cek: EncString,
    envelope: DataEnvelope,
}

/// The value of a property, which is null at first if the item had none.
pub(crate) fn property<'a>(content: &'a mut Cbor, name: &str) -> Option<&'a mut Cbor> {
    let entries = content.as_map_mut()?;
    let known = entries
        .iter()
        .position(|(key, _)| key.as_text() == Some(name));
    let index = known.unwrap_or(entries.len());
    if known.is_none() {
        entries.push((name.into(), Cbor::Null));
    }
    entries.get_mut(index).map(|(_, value)| value)
}

pub(crate) fn list<'a>(content: &'a mut Cbor, name: &str) -> Option<&'a mut Vec<Cbor>> {
    let value = property(content, name)?;
    if value.is_null() {
        *value = Cbor::Array(Vec::new());
    }
    value.as_array_mut()
}

/// Compare what an owner would see. Each encryption wraps the item key anew,
/// and the SDK fills in the checksum of a URI that had none.
pub(crate) fn comparable(view: &CipherView) -> CipherView {
    let mut view = view.clone();
    view.key = None;
    // `verify` has refused an item with any such failure.
    view.attachment_decryption_failures = None;
    view.generate_checksums();
    // The two item formats restore an absent value in different ways.
    view.fields = view.fields.filter(|list| !list.is_empty());
    view.password_history = view.password_history.filter(|list| !list.is_empty());
    view.attachments = view.attachments.filter(|list| !list.is_empty());
    if let Some(login) = &mut view.login {
        login.uris = login.uris.take().filter(|list| !list.is_empty());
        login.fido2_credentials = login
            .fido2_credentials
            .take()
            .filter(|list| !list.is_empty());
        login.http_authentication_enabled = login.http_authentication_enabled.filter(|on| *on);
    }
    view
}

/// The key that the values of this item are encrypted with.
pub(crate) fn item_key(
    context: &mut KeyStoreContext<KeySlotIds>,
    cipher: &Cipher,
) -> Result<SymmetricKeySlotId, Denied> {
    let user = SymmetricKeySlotId::User;
    match &cipher.key {
        Some(wrapped) => context
            .unwrap_symmetric_key(user, wrapped)
            .map_err(|_| Denied),
        None => Ok(user),
    }
}

/// The user key that the provider has to know for the new ciphertext.
pub(crate) fn key_id(context: &KeyStoreContext<KeySlotIds>) -> Option<String> {
    context
        .get_symmetric_key_id(SymmetricKeySlotId::User)
        .map(|id| id.to_string())
}

/// The decrypted content of a sealed item and its format version, or `None` if
/// this code does not know the format.
pub(crate) fn sealed_content(
    context: &mut KeyStoreContext<KeySlotIds>,
    cipher: &Cipher,
) -> Result<Option<(u8, Cbor)>, Denied> {
    let key = item_key(context, cipher)?;
    let data = cipher.data.as_deref().ok_or(Denied)?;
    let Ok(container) = serde_json::from_str::<Container>(data) else {
        return Ok(None);
    };
    let opened = container
        .envelope
        .unseal_with_wrapping_key(&key, &container.wrapped_cek, context);
    Ok(opened
        .ok()
        .map(|Sealed::Content(content)| (container.format_version, content.0)))
}

/// A sealed item has one ciphertext for its whole content. Edit that content
/// as it is, with all properties that a newer client may have stored there.
/// Other clients must then read exactly the item in `changed`. Returns the new
/// ciphertext and the ID of the user key.
pub(crate) async fn edit_sealed(
    client: &Client,
    cipher: Cipher,
    changed: &CipherView,
    edit: impl FnOnce(&mut Cbor) -> Option<()>,
) -> Result<(String, Option<String>), Stop> {
    let unsupported = || Err(Refusal::UnsupportedItem.into());
    let (sealed, output) = {
        let mut context = client.internal.get_key_store().context();
        let key = item_key(&mut context, &cipher)?;
        let Some((format_version, mut content)) = sealed_content(&mut context, &cipher)? else {
            return unsupported();
        };
        if edit(&mut content).is_none() {
            return unsupported();
        }
        let content = Sealed::from(Content(content));
        let (envelope, wrapped_cek) =
            DataEnvelope::seal_with_wrapping_key(content, &key, &mut context)
                .map_err(|_| Denied)?;
        let data = serde_json::to_string(&Container {
            format_version,
            wrapped_cek,
            envelope,
        })
        .map_err(|_| Denied)?;
        let output = (data.clone(), key_id(&context));
        let sealed = Cipher {
            data: Some(data),
            ..cipher
        };
        (sealed, output)
    };
    if comparable(&verify(client, &sealed).await?) != comparable(changed) {
        return unsupported();
    }
    Ok(output)
}
