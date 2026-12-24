//! Encrypt one typed change. The caller receives ciphertext for a fixed
//! provider request. A generated password never leaves this module in clear.

use bitwarden_core::{
    Client,
    key_management::{KeySlotIds, SymmetricKeySlotId},
};
use bitwarden_crypto::{CompositeEncryptable, KeyStoreContext, PrimitiveEncryptable};
use bitwarden_vault::{
    Cipher, CipherRepromptType, CipherType, CipherView, FieldType, FieldView, Folder, FolderId,
    FolderView, LoginUriView, LoginView, VaultClientExt,
};
use chrono::{DateTime, Utc};
use js_sys::Function;
use rand::seq::{IndexedRandom, SliceRandom};
use serde::Deserialize;
use serde_json::{Value, json};
use wasm_bindgen::JsValue;

use super::{
    denied,
    overwrite::{self, Assignment, Target},
    seed, verify,
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Policy {
    length: u8,
    uppercase: bool,
    lowercase: bool,
    digits: bool,
    symbols: bool,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) enum VisibleField {
    Text,
    Boolean,
}

/// The private host has validated the shape of these values. The item to
/// change arrives as the account's only cipher, never as an argument here.
#[derive(Deserialize)]
#[serde(
    tag = "op",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(super) enum Change {
    CreateLogin {
        name: String,
        username: Option<String>,
        uris: Vec<String>,
        notes: Option<String>,
        folder_id: Option<FolderId>,
        password: Policy,
        now: DateTime<Utc>,
    },
    CreateFolder {
        name: String,
        folders: Vec<Folder>,
    },
    AddField {
        name: String,
        r#type: VisibleField,
        value: String,
    },
    SetValues {
        values: Vec<Assignment>,
        overwrite: bool,
        now: DateTime<Utc>,
    },
    EditUris {
        add: Vec<String>,
        remove: Vec<String>,
        now: DateTime<Utc>,
    },
    // `old` is the copy that Sync kept before an earlier change.
    RestoreValues {
        targets: Vec<Target>,
        old: Value,
        now: DateTime<Utc>,
    },
    RestoreUris {
        old: Value,
        now: DateTime<Utc>,
    },
}

pub(super) fn refused(reason: &str) -> Value {
    json!({ "refused": reason })
}

/// Use the characters of Bitwarden's own generator, with the SDK's random
/// source. The SDK's generator would add a parser and its terminal output.
pub(super) fn generate(policy: &Policy) -> Result<String, JsValue> {
    let classes: Vec<&[u8]> = [
        (policy.uppercase, &b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"[..]),
        (policy.lowercase, b"abcdefghijklmnopqrstuvwxyz"),
        (policy.digits, b"0123456789"),
        (policy.symbols, b"!@#$%^&*"),
    ]
    .into_iter()
    .filter_map(|(enabled, class)| enabled.then_some(class))
    .collect();
    let length = usize::from(policy.length);
    if !(8..=128).contains(&length) || classes.is_empty() {
        return Err(denied());
    }
    let all = classes.concat();
    let mut rng = bitwarden_random::rng();
    // One of each class, then any of them, in an order that shows neither.
    let mut password: Vec<u8> = classes
        .into_iter()
        .chain(std::iter::repeat(&all[..]))
        .take(length)
        .filter_map(|class| class.choose(&mut rng).copied())
        .collect();
    password.shuffle(&mut rng);
    String::from_utf8(password).map_err(|_| denied())
}

/// Encrypt with the format that the SDK selects for this account and prove
/// that the result opens to the same item before anything can be sent.
async fn seal(client: &Client, view: CipherView) -> Result<(Cipher, Option<String>), JsValue> {
    let sealed = client
        .vault()
        .ciphers()
        .encrypt(view)
        .await
        .map_err(|_| denied())?;
    Ok((sealed.cipher, sealed.encrypted_by_key_id))
}

/// Compare what an owner would see. Each encryption wraps the item key anew,
/// and the SDK fills in the checksum of a URI that had none.
fn comparable(view: &CipherView) -> CipherView {
    let mut view = view.clone();
    view.key = None;
    // `verify` has refused an item with any such failure.
    view.attachment_decryption_failures = None;
    view.generate_checksums();
    // The sealed format stores this flag as false where the view has none, and
    // an empty list of URIs as an absent one.
    if let Some(login) = &mut view.login {
        login.http_authentication_enabled = login.http_authentication_enabled.or(Some(false));
        login.uris = login.uris.take().filter(|uris| !uris.is_empty());
    }
    if view.fields.as_ref().is_some_and(Vec::is_empty) {
        view.fields = None;
    }
    if view.password_history.as_ref().is_some_and(Vec::is_empty) {
        view.password_history = None;
    }
    if view.attachments.as_ref().is_some_and(Vec::is_empty) {
        view.attachments = None;
    }
    view
}

impl Change {
    pub(super) async fn prepare(
        self,
        client: &Client,
        ciphers: Vec<Cipher>,
        check: &Function,
    ) -> Result<Value, JsValue> {
        match self {
            Self::CreateLogin {
                name,
                username,
                uris,
                notes,
                folder_id,
                password,
                now,
            } if ciphers.is_empty() => {
                let password = generate(&password)?;
                let view = CipherView {
                    id: None,
                    organization_id: None,
                    folder_id,
                    collection_ids: Vec::new(),
                    key: None,
                    name,
                    notes,
                    r#type: CipherType::Login,
                    login: Some(LoginView {
                        username,
                        password: Some(password),
                        password_revision_date: None,
                        uris: Some(
                            uris.into_iter()
                                .map(|uri| LoginUriView {
                                    uri: Some(uri),
                                    r#match: None,
                                    uri_checksum: None,
                                })
                                .collect(),
                        ),
                        totp: None,
                        autofill_on_page_load: None,
                        http_authentication_enabled: None,
                        fido2_credentials: None,
                    }),
                    identity: None,
                    card: None,
                    secure_note: None,
                    ssh_key: None,
                    bank_account: None,
                    drivers_license: None,
                    passport: None,
                    favorite: false,
                    reprompt: CipherRepromptType::None,
                    organization_use_totp: false,
                    edit: true,
                    permissions: None,
                    view_password: true,
                    local_data: None,
                    attachments: None,
                    attachment_decryption_failures: None,
                    fields: None,
                    password_history: None,
                    creation_date: now,
                    deleted_date: None,
                    revision_date: now,
                    archived_date: None,
                    partial: false,
                };
                let (cipher, key_id) = seal(client, view.clone()).await?;
                if comparable(&verify(client, &cipher).await?) != comparable(&view) {
                    return Err(denied());
                }
                let login = cipher.login.as_ref();
                // Only ciphertext and the public shape of a new login.
                Ok(json!({ "request": {
                    "type": cipher.r#type,
                    "folderId": cipher.folder_id,
                    "favorite": false,
                    "reprompt": cipher.reprompt,
                    "key": cipher.key,
                    "name": cipher.name,
                    "notes": cipher.notes,
                    "login": login,
                    "data": cipher.data,
                    "encryptedByKeyId": key_id,
                }}))
            }
            Self::CreateFolder { name, folders } if ciphers.is_empty() => {
                let store = client.internal.get_key_store();
                for folder in &folders {
                    let view: FolderView = store.decrypt(folder).map_err(|_| denied())?;
                    // An unreadable name could hide a duplicate.
                    if view.name.is_empty() {
                        return Err(denied());
                    }
                    if view.name == name {
                        return Ok(refused("name-in-use"));
                    }
                }
                let name = name
                    .encrypt(&mut store.context(), SymmetricKeySlotId::User)
                    .map_err(|_| denied())?;
                Ok(json!({ "request": { "name": name } }))
            }
            Self::AddField {
                name,
                r#type,
                value,
            } => {
                let [cipher]: [Cipher; 1] = ciphers.try_into().map_err(|_| denied())?;
                let field = FieldView {
                    name: Some(name),
                    value: Some(value),
                    r#type: match r#type {
                        VisibleField::Text => FieldType::Text,
                        VisibleField::Boolean => FieldType::Boolean,
                    },
                    linked_id: None,
                };
                add_field(client, cipher, field, check).await
            }
            Self::SetValues {
                values,
                overwrite,
                now,
            } => overwrite::set_values(client, ciphers, values, overwrite, now, check).await,
            Self::EditUris { add, remove, now } => {
                overwrite::edit_uris(client, ciphers, add, remove, now).await
            }
            Self::RestoreValues { targets, old, now } => {
                overwrite::restore_values(client, ciphers, old, targets, now).await
            }
            Self::RestoreUris { old, now } => {
                overwrite::restore_uris(client, ciphers, old, now).await
            }
            _ => Err(denied()),
        }
    }
}

/// The key that the values of this item are encrypted with.
pub(super) fn item_key(
    context: &mut KeyStoreContext<KeySlotIds>,
    cipher: &Cipher,
) -> Result<SymmetricKeySlotId, JsValue> {
    let user = SymmetricKeySlotId::User;
    match &cipher.key {
        Some(wrapped) => context
            .unwrap_symmetric_key(user, wrapped)
            .map_err(|_| denied()),
        None => Ok(user),
    }
}

/// A sealed item has a single ciphertext, so the SDK must encrypt all of it
/// again. Accept that only if everything else survives unchanged.
pub(super) async fn reseal(client: &Client, changed: &CipherView) -> Result<Value, JsValue> {
    let (sealed, key_id) = seal(client, changed.clone()).await?;
    if sealed.data.is_none() || comparable(&verify(client, &sealed).await?) != comparable(changed) {
        return Ok(refused("unsupported-item"));
    }
    Ok(json!({
        "sealed": { "data": sealed.data, "key": sealed.key, "attachments": sealed.attachments },
        "encryptedByKeyId": key_id,
    }))
}

async fn add_field(
    client: &Client,
    cipher: Cipher,
    field: FieldView,
    check: &Function,
) -> Result<Value, JsValue> {
    let value = field.value.as_deref().unwrap_or_default();
    // Reading back would hide such a value. It belongs in the login's own
    // authenticator key and never in visible text.
    if matches!(field.r#type, FieldType::Text) && seed(check, value)? {
        return Ok(refused("unsupported-value"));
    }
    let view = verify(client, &cipher).await?;
    // Hidden and linked fields count too. Two fields with one name are
    // ambiguous for everything that later selects a field by its name.
    if view
        .fields
        .iter()
        .flatten()
        .any(|existing| existing.name == field.name)
    {
        return Ok(refused("name-in-use"));
    }
    if cipher.data.is_none() {
        // Encrypt the new field alone, under the key that the item uses.
        // Every other ciphertext of the item stays exactly as it was.
        let mut context = client.internal.get_key_store().context();
        let key = item_key(&mut context, &cipher)?;
        let sealed = field
            .encrypt_composite(&mut context, key)
            .map_err(|_| denied())?;
        let key_id = context
            .get_symmetric_key_id(SymmetricKeySlotId::User)
            .map(|id| id.to_string());
        return Ok(json!({ "field": sealed, "encryptedByKeyId": key_id }));
    }
    let mut changed = view.clone();
    changed.fields.get_or_insert_default().push(field);
    reseal(client, &changed).await
}
