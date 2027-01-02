//! Encrypt one typed change. The caller receives ciphertext for a fixed
//! provider request. A generated value never leaves this module in clear.

use std::collections::HashSet;

use bitwarden_core::Client;
use bitwarden_ssh::generator::{KeyAlgorithm, generate_sshkey};
use bitwarden_vault::{
    BankAccountView, CardView, Cipher, CipherType, CipherView, DriversLicenseView, FieldType,
    FieldView, Folder, FolderId, IdentityView, LoginUriView, LoginView, PassportView,
    SecureNoteType, SecureNoteView,
};
use chrono::{DateTime, Utc};
use recludat_core::{
    error::{Denied, Refusal, Stop},
    item::{Record, digest, stored_digest, update},
    secret::Policy,
};
use serde::{Deserialize, de::IntoDeserializer as _};
use serde_json::{Value, json};

mod create;
mod edit;
mod field;
mod folder;
mod uris;
mod values;

use self::{
    create::{create, new_item},
    edit::{Slot, Target},
    field::{add_field, generate_secret},
    folder::{delete_folder, name_folder},
    values::Assignment,
};
use crate::{Account, crypto::unlock};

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
pub(crate) enum Change {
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
    // `old` is the copy that Recludat kept before an earlier change.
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

/// The item to change, as the SDK reads it and as the provider stores it.
pub(super) struct Item {
    cipher: Cipher,
    record: Record,
}

/// What a change writes.
pub(super) enum Written {
    /// The account already is as wanted.
    Unchanged,
    /// Nothing but the change itself is needed.
    Checked,
    /// The encrypted name of a folder.
    Named(Value),
    /// The request for a new item.
    Created(Record),
    /// The properties of an item that change, and the ID of the user key. Whoever
    /// makes one has checked its length.
    Replaced(Record, Option<String>),
}

/// What a later read recognizes a new item by.
fn mark(item: &Record) -> String {
    digest(&json!([
        item.get("key"),
        item.get("name"),
        item.get("data")
    ]))
}

/// Whether `next` has ciphertext that the item did not have before. Nobody else
/// can have written it.
fn is_unique(item: &Record, next: &Record) -> bool {
    fn texts<'a>(value: &'a Value, found: &mut HashSet<&'a str>) {
        match value {
            Value::String(text) => {
                found.insert(text);
            }
            Value::Array(list) => list.iter().for_each(|entry| texts(entry, found)),
            Value::Object(record) => record.values().for_each(|entry| texts(entry, found)),
            _ => {}
        }
    }
    let mut old = HashSet::new();
    item.values().for_each(|value| texts(value, &mut old));
    let mut new = HashSet::new();
    next.values().for_each(|value| texts(value, &mut new));
    // A sealed item is encrypted anew as a whole.
    next.contains_key("data")
        || new.difference(&old).any(|text| {
            text.split_once('.').is_some_and(|(version, _)| {
                !version.is_empty() && version.bytes().all(|b| b.is_ascii_digit())
            })
        })
}

impl Written {
    /// A sealed item has its whole content in one property.
    fn sealed((data, key_id): (String, Option<String>)) -> Result<Self, Refusal> {
        Self::replaced(Record::from_iter([("data".into(), data.into())]), key_id)
    }

    /// The limits cover each changed property as a whole.
    fn replaced(next: Record, key_id: Option<String>) -> Result<Self, Refusal> {
        fits(&next)?;
        Ok(Self::Replaced(next, key_id))
    }

    /// The complete request, and by which digests a later read recognizes it.
    fn finish(self, item: Option<&Record>) -> Result<Value, Stop> {
        match self {
            Self::Unchanged => Ok(json!({ "unchanged": true })),
            Self::Checked => Ok(json!({})),
            Self::Named(name) => {
                let mark = digest(&name);
                let request = Record::from_iter([("name".into(), name)]);
                fits(&request)?;
                Ok(json!({ "request": request, "mark": mark }))
            }
            Self::Created(request) => {
                fits(&request)?;
                Ok(json!({ "mark": mark(&request), "request": request }))
            }
            Self::Replaced(next, key_id) => {
                let item = item.ok_or(Denied)?;
                let mut request = update(item, &next).ok_or(Denied)?;
                request.insert("encryptedByKeyId".into(), key_id.into());
                let unique = is_unique(item, &next);
                let mut after = item.clone();
                after.extend(next);
                Ok(json!({
                    "request": request, "after": stored_digest(&after), "unique": unique,
                }))
            }
        }
    }
}

/// The hosted provider's limits for encrypted text. It would reject a longer
/// value after the request was sent.
fn limit(name: &str) -> usize {
    match name {
        "notes" | "uri" => 10_000,
        "password" | "value" => 5000,
        "privateKey" => 12_000,
        "publicKey" => 6000,
        _ => {
            let name: serde::de::value::StrDeserializer<'_, serde::de::value::Error> =
                name.into_deserializer();
            // Every other value that can be replaced.
            Slot::deserialize(name).map_or(500_000, |_| 1000)
        }
    }
}

fn fits(record: &Record) -> Result<(), Refusal> {
    fn is_short(name: &str, value: &Value) -> bool {
        match value {
            Value::String(text) => text.len() <= limit(name),
            // No entry of a list is a text itself.
            Value::Array(list) => list.iter().all(|entry| is_short("", entry)),
            Value::Object(record) => record.iter().all(|(name, value)| is_short(name, value)),
            _ => true,
        }
    }
    let short = record.iter().all(|(name, value)| is_short(name, value));
    short.then_some(()).ok_or(Refusal::TooLong)
}

impl Change {
    async fn write(self, client: &Client, item: Option<Item>) -> Result<Written, Stop> {
        match self {
            Self::CreateLogin {
                name,
                username,
                uris,
                notes,
                folder_id,
                password,
                now,
            } if item.is_none() => {
                let login = LoginView {
                    username,
                    password: Some(password.generate(&mut bitwarden_random::rng())?),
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
                Ok(create(client, view).await?)
            }
            Self::CreateNote {
                name,
                notes,
                folder_id,
                now,
            } if item.is_none() => {
                let secure_note = Some(SecureNoteView {
                    r#type: SecureNoteType::Generic,
                });
                let view = CipherView {
                    r#type: CipherType::SecureNote,
                    secure_note,
                    ..new_item(name, Some(notes), folder_id, now)
                };
                Ok(create(client, view).await?)
            }
            Self::CreateItem {
                name,
                notes,
                folder_id,
                content,
                now,
            } if item.is_none() => {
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
                            Some(text) => values::ssh_key(text),
                            // Bitwarden's own clients generate the same kind.
                            None => generate_sshkey(KeyAlgorithm::Ed25519).ok().map(Into::into),
                        };
                        if key.is_none() {
                            return Err(Refusal::UnsupportedValue.into());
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
                Ok(create(client, view).await?)
            }
            Self::CreateFolder { name, folders } if item.is_none() => {
                name_folder(client, name, None, &folders)
            }
            Self::RenameFolder { id, name, folders } if item.is_none() => {
                name_folder(client, name, Some(id), &folders)
            }
            Self::DeleteFolder { id, folders } if item.is_none() => {
                delete_folder(client, id, &folders)
            }
            Self::AddField {
                name,
                r#type,
                value,
                generate: policy,
            } => {
                let value = match (value, policy, r#type) {
                    (Some(value), None, _) => value,
                    (None, Some(policy), NewField::Hidden) => generate_secret(&policy)?,
                    _ => return Err(Denied.into()),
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
                add_field(client, item, field).await
            }
            Self::SetValues {
                values,
                overwrite,
                now,
            } => values::set_values(client, item, values, overwrite, now).await,
            Self::EditUris { add, remove, now } => {
                uris::edit_uris(client, item, add, remove, now).await
            }
            Self::RestoreValues { targets, old, now } => {
                values::restore_values(client, item, old, targets, now).await
            }
            Self::RestoreUris { old, now } => uris::restore_uris(client, item, old, now).await,
            _ => Err(Denied.into()),
        }
    }
}

/// The same input with the exact text of the encrypted item. The SDK's type
/// would write it in its own form.
#[derive(Deserialize)]
struct Records {
    ciphers: Vec<Record>,
}

pub(crate) async fn prepare(input: &str) -> Result<Value, Stop> {
    let account: Account = serde_json::from_str(input).map_err(|_| Denied)?;
    // Changes stay inside the personal vault. No organization key is loaded.
    if account.management.is_some()
        || account.catalog
        || account.values
        || account.ciphers.len() > 1
        || !account.organizations.organization_keys.is_empty()
        || account
            .ciphers
            .iter()
            .any(|cipher| cipher.organization_id.is_some())
    {
        return Err(Denied.into());
    }
    let change = account.change.ok_or(Denied)?;
    let (client, _) = unlock(
        account.user,
        account.organizations,
        account.minimum_security_version,
    )
    .await?;
    let records: Records = serde_json::from_str(input).map_err(|_| Denied)?;
    let record = records.ciphers.into_iter().next();
    let item = account.ciphers.into_iter().zip(record.clone()).next();
    let item = item.map(|(cipher, record)| Item { cipher, record });
    change.write(&client, item).await?.finish(record.as_ref())
}
