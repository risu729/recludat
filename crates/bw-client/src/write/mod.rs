//! Encrypt one typed change. The caller receives ciphertext for a fixed
//! provider request. A generated value never leaves this module in clear.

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
    secret::Policy,
};
use serde::Deserialize;
use serde_json::Value;

mod create;
mod edit;
mod field;
mod folder;
mod uris;
mod values;

use self::{
    create::{create, new_item},
    edit::Target,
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

impl Change {
    async fn prepare(self, client: &Client, ciphers: Vec<Cipher>) -> Result<Value, Stop> {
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
            } if ciphers.is_empty() => {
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
                let [cipher]: [Cipher; 1] = ciphers.try_into().map_err(|_| Denied)?;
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
                add_field(client, cipher, field).await
            }
            Self::SetValues {
                values,
                overwrite,
                now,
            } => values::set_values(client, ciphers, values, overwrite, now).await,
            Self::EditUris { add, remove, now } => {
                uris::edit_uris(client, ciphers, add, remove, now).await
            }
            Self::RestoreValues { targets, old, now } => {
                values::restore_values(client, ciphers, old, targets, now).await
            }
            Self::RestoreUris { old, now } => uris::restore_uris(client, ciphers, old, now).await,
            _ => Err(Denied.into()),
        }
    }
}

pub(crate) async fn prepare(input: &str) -> Result<Value, Stop> {
    let account: Account = serde_json::from_str(input).map_err(|_| Denied)?;
    // Changes stay inside the personal vault. No organization key is loaded.
    if account.management.is_some()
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
    change.prepare(&client, account.ciphers).await
}
