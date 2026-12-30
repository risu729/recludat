//! Encrypt one typed change. The caller receives ciphertext for a fixed
//! provider request. A generated value never leaves this module in clear.

use bitwarden_core::{
    Client,
    key_management::{KeySlotIds, SymmetricKeySlotId},
};
use bitwarden_crypto::{
    CompositeEncryptable, EncString, KeyStoreContext, PrimitiveEncryptable,
    generate_versioned_sealable,
    safe::{DataEnvelope, DataEnvelopeNamespace, SealableData, SealableVersionedData},
};
use bitwarden_ssh::generator::{KeyAlgorithm, generate_sshkey};
use bitwarden_vault::{
    BankAccountView, CardView, Cipher, CipherRepromptType, CipherType, CipherView,
    DriversLicenseView, FieldType, FieldView, Folder, FolderId, FolderView, IdentityView,
    LoginUriView, LoginView, PassportView, SecureNoteType, SecureNoteView, VaultClientExt,
};
use chrono::{DateTime, Utc};
use ciborium::Value as Cbor;
use js_sys::Function;
use rand::seq::{IndexedRandom, SliceRandom};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use wasm_bindgen::JsValue;

use super::{
    denied,
    management::otp_uri,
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
pub(super) enum NewField {
    Text,
    Boolean,
    Hidden,
}

/// The properties of a new item. A name that the SDK does not know fails.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) enum Properties {
    Card(CardView),
    Identity(IdentityView),
    SshKey(NewKey),
    BankAccount(BankAccountView),
    DriversLicense(DriversLicenseView),
    Passport(PassportView),
}

/// An existing private key, or none to generate one.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct NewKey {
    private_key: Option<String>,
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
    CreateNote {
        name: String,
        notes: String,
        folder_id: Option<FolderId>,
        now: DateTime<Utc>,
    },
    CreateItem {
        name: String,
        notes: Option<String>,
        folder_id: Option<FolderId>,
        content: Properties,
        now: DateTime<Utc>,
    },
    CreateFolder {
        name: String,
        folders: Vec<Folder>,
    },
    RenameFolder {
        id: FolderId,
        name: String,
        folders: Vec<Folder>,
    },
    DeleteFolder {
        id: FolderId,
        folders: Vec<Folder>,
    },
    AddField {
        name: String,
        r#type: NewField,
        value: Option<String>,
        generate: Option<Policy>,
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
    // The private host asks for at least 8 characters in a login's password.
    if !(4..=128).contains(&length) || classes.is_empty() {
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

/// A value for a hidden custom field. One that happens to look like an
/// authenticator key would later be taken for one and never be released to a
/// Worker.
pub(super) fn generate_secret(policy: &Policy, check: &Function) -> Result<String, JsValue> {
    loop {
        let value = generate(policy)?;
        if !seed(check, &value)? {
            return Ok(value);
        }
    }
}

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
pub(super) fn property<'a>(content: &'a mut Cbor, name: &str) -> Option<&'a mut Cbor> {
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

pub(super) fn list<'a>(content: &'a mut Cbor, name: &str) -> Option<&'a mut Vec<Cbor>> {
    let value = property(content, name)?;
    if value.is_null() {
        *value = Cbor::Array(Vec::new());
    }
    value.as_array_mut()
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

/// A personal item without any content of its type.
fn new_item(
    name: String,
    notes: Option<String>,
    folder_id: Option<FolderId>,
    now: DateTime<Utc>,
) -> CipherView {
    CipherView {
        id: None,
        organization_id: None,
        folder_id,
        collection_ids: Vec::new(),
        key: None,
        name,
        notes,
        r#type: CipherType::SecureNote,
        login: None,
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
    }
}

async fn create(client: &Client, view: CipherView) -> Result<Value, JsValue> {
    let (cipher, key_id) = seal(client, view.clone()).await?;
    if comparable(&verify(client, &cipher).await?) != comparable(&view) {
        return Err(denied());
    }
    // Only ciphertext and the public shape of a new item.
    let mut request = json!({
        "type": cipher.r#type,
        "folderId": cipher.folder_id,
        "favorite": false,
        "reprompt": cipher.reprompt,
        "key": cipher.key,
        "name": cipher.name,
        "notes": cipher.notes,
        "data": cipher.data,
        "encryptedByKeyId": key_id,
    });
    let (kind, content) = match cipher.r#type {
        CipherType::Login => ("login", json!(cipher.login)),
        CipherType::SecureNote => ("secureNote", json!(cipher.secure_note)),
        CipherType::Card => ("card", json!(cipher.card)),
        CipherType::Identity => ("identity", json!(cipher.identity)),
        CipherType::SshKey => ("sshKey", json!(cipher.ssh_key)),
        CipherType::BankAccount => ("bankAccount", json!(cipher.bank_account)),
        CipherType::DriversLicense => ("driversLicense", json!(cipher.drivers_license)),
        CipherType::Passport => ("passport", json!(cipher.passport)),
    };
    if let Some(entries) = request.as_object_mut() {
        entries.insert(kind.into(), content);
    }
    Ok(json!({ "request": request }))
}

/// Encrypt a name that no other folder has. `own` is the folder to rename.
fn name_folder(
    client: &Client,
    name: String,
    own: Option<FolderId>,
    folders: &[Folder],
) -> Result<Value, JsValue> {
    let store = client.internal.get_key_store();
    let mut unchanged = false;
    let mut used = false;
    for folder in folders {
        let view: FolderView = store.decrypt(folder).map_err(|_| denied())?;
        // An unreadable name could hide a duplicate.
        if view.name.is_empty() {
            return Err(denied());
        }
        if view.name == name {
            if own.is_some() && view.id == own {
                unchanged = true;
            } else {
                used = true;
            }
        }
    }
    if unchanged {
        return Ok(json!({ "unchanged": true }));
    }
    if used {
        return Ok(refused("name-in-use"));
    }
    let name = name
        .encrypt(&mut store.context(), SymmetricKeySlotId::User)
        .map_err(|_| denied())?;
    Ok(json!({ "request": { "name": name } }))
}

/// Find out if Bitwarden's apps show another folder below this one. They nest
/// `Work/Mail` below `Work` by name alone and ignore slashes at both ends.
fn delete_folder(client: &Client, id: FolderId, folders: &[Folder]) -> Result<Value, JsValue> {
    let store = client.internal.get_key_store();
    let mut parent = None;
    let mut names = Vec::new();
    for folder in folders {
        let view: FolderView = store.decrypt(folder).map_err(|_| denied())?;
        // An unreadable name could hide a nested folder.
        if view.name.is_empty() {
            return Err(denied());
        }
        if view.id == Some(id) {
            parent = Some(view.name.trim_matches('/').to_owned() + "/");
        } else {
            names.push(view.name.trim_matches('/').to_owned());
        }
    }
    let parent = parent.ok_or_else(denied)?;
    if names.iter().any(|name| name.starts_with(&parent)) {
        return Ok(refused("folder-not-empty"));
    }
    Ok(json!({}))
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
                let login = LoginView {
                    username,
                    password: Some(generate(&password)?),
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
                };
                let view = CipherView {
                    r#type: CipherType::Login,
                    login: Some(login),
                    ..new_item(name, notes, folder_id, now)
                };
                create(client, view).await
            }
            Self::CreateNote {
                name,
                notes,
                folder_id,
                now,
            } if ciphers.is_empty() => {
                let secure_note = Some(SecureNoteView {
                    r#type: SecureNoteType::Generic,
                });
                let view = CipherView {
                    r#type: CipherType::SecureNote,
                    secure_note,
                    ..new_item(name, Some(notes), folder_id, now)
                };
                create(client, view).await
            }
            Self::CreateItem {
                name,
                notes,
                folder_id,
                content,
                now,
            } if ciphers.is_empty() => {
                let mut view = new_item(name, notes, folder_id, now);
                match content {
                    Properties::Card(card) => {
                        view.r#type = CipherType::Card;
                        view.card = Some(card);
                    }
                    Properties::Identity(identity) => {
                        view.r#type = CipherType::Identity;
                        view.identity = Some(identity);
                    }
                    Properties::SshKey(NewKey { private_key }) => {
                        let key = match private_key {
                            Some(text) => overwrite::ssh_key(text),
                            // Bitwarden's own clients generate the same kind.
                            None => generate_sshkey(KeyAlgorithm::Ed25519).ok().map(Into::into),
                        };
                        if key.is_none() {
                            return Ok(refused("unsupported-value"));
                        }
                        view.r#type = CipherType::SshKey;
                        view.ssh_key = key;
                    }
                    Properties::BankAccount(account) => {
                        view.r#type = CipherType::BankAccount;
                        view.bank_account = Some(account);
                    }
                    Properties::DriversLicense(license) => {
                        view.r#type = CipherType::DriversLicense;
                        view.drivers_license = Some(license);
                    }
                    Properties::Passport(passport) => {
                        view.r#type = CipherType::Passport;
                        view.passport = Some(passport);
                    }
                }
                create(client, view).await
            }
            Self::CreateFolder { name, folders } if ciphers.is_empty() => {
                name_folder(client, name, None, &folders)
            }
            Self::RenameFolder { id, name, folders } if ciphers.is_empty() => {
                name_folder(client, name, Some(id), &folders)
            }
            Self::DeleteFolder { id, folders } if ciphers.is_empty() => {
                delete_folder(client, id, &folders)
            }
            Self::AddField {
                name,
                r#type,
                value,
                generate: policy,
            } => {
                let [cipher]: [Cipher; 1] = ciphers.try_into().map_err(|_| denied())?;
                let value = match (value, policy, r#type) {
                    (Some(value), None, _) => value,
                    (None, Some(policy), NewField::Hidden) => generate_secret(&policy, check)?,
                    _ => return Err(denied()),
                };
                let field = FieldView {
                    name: Some(name),
                    value: Some(value),
                    r#type: match r#type {
                        NewField::Text => FieldType::Text,
                        NewField::Boolean => FieldType::Boolean,
                        NewField::Hidden => FieldType::Hidden,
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

/// The user key that the provider has to know for the new ciphertext.
pub(super) fn key_id(context: &KeyStoreContext<KeySlotIds>) -> Option<String> {
    context
        .get_symmetric_key_id(SymmetricKeySlotId::User)
        .map(|id| id.to_string())
}

/// The decrypted content of a sealed item and its format version, or `None` if
/// this code does not know the format.
pub(super) fn sealed_content(
    context: &mut KeyStoreContext<KeySlotIds>,
    cipher: &Cipher,
) -> Result<Option<(u8, Cbor)>, JsValue> {
    let key = item_key(context, cipher)?;
    let data = cipher.data.as_deref().ok_or_else(denied)?;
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
/// Other clients must then read exactly the item in `changed`.
pub(super) async fn edit_sealed(
    client: &Client,
    cipher: Cipher,
    changed: &CipherView,
    edit: impl FnOnce(&mut Cbor) -> Option<()>,
) -> Result<Value, JsValue> {
    let unsupported = || Ok(refused("unsupported-item"));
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
                .map_err(|_| denied())?;
        let data = serde_json::to_string(&Container {
            format_version,
            wrapped_cek,
            envelope,
        })
        .map_err(|_| denied())?;
        let output = json!({ "sealed": data, "encryptedByKeyId": key_id(&context) });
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

async fn add_field(
    client: &Client,
    cipher: Cipher,
    field: FieldView,
    check: &Function,
) -> Result<Value, JsValue> {
    let value = field.value.as_deref().unwrap_or_default();
    // Reading back would hide such a value. It belongs in the login's own
    // authenticator key and never in visible text.
    if matches!(field.r#type, FieldType::Text) && (otp_uri(value) || seed(check, value)?) {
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
        return Ok(json!({ "field": sealed, "encryptedByKeyId": key_id(&context) }));
    }
    let entry = Cbor::serialized(&json!({
        "name": field.name, "value": field.value, "type": field.r#type, "linkedId": null,
    }))
    .map_err(|_| denied())?;
    let mut changed = view;
    changed.fields.get_or_insert_default().push(field);
    edit_sealed(client, cipher, &changed, |content| {
        list(content, "fields")?.push(entry);
        Some(())
    })
    .await
}
