//! Allowlisted, read-only management views. No SDK item, credential, field,
//! history or attachment object is serialized directly into the response. A
//! value that a client may not read is still named, with `Hidden` in its place.

use std::collections::{BTreeMap, HashMap, HashSet};

use bitwarden_core::Client;
use bitwarden_vault::{
    Cipher, CipherRepromptType, CipherType, CipherView, FieldType, Folder, FolderView,
    IdentityView, UriMatchType,
};
use recludat_core::{
    card::CardNumber, error::Denied, hidden::Hidden, history, search::Filter, totp, uri,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::{
    code::{CurrentCode, current_code},
    newer::{NEWER, Properties},
};
use crate::crypto::verify;

/// Only the private host builds this input from the admitted envelope.
/// A collection is mapped to its organization only if it allows disclosure.
#[derive(Deserialize)]
#[serde(
    tag = "op",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(crate) enum Read {
    /// Find items by the values and names that `Item` shows, without a code,
    /// dates, files and earlier passwords. Only what matches is released.
    Search {
        collections: HashMap<String, String>,
        filter: Filter,
    },
    Item {
        collections: HashMap<String, String>,
        totp: bool,
        now_ms: i64,
        // Only the history of an item asks for this.
        #[serde(default)]
        repeated: bool,
    },
    Folders {
        folders: Vec<Folder>,
    },
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FolderRow {
    id: String,
    name: String,
    revision_date: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Summary<'a> {
    pub(super) id: String,
    pub(super) name: &'a str,
    pub(super) r#type: CipherType,
    pub(super) folder_id: Option<String>,
    pub(super) organization_id: Option<String>,
    pub(super) collection_ids: Vec<String>,
    pub(super) favorite: bool,
    pub(super) revision_date: String,
    pub(super) archived: bool,
    pub(super) deleted: bool,
    pub(super) username: Option<&'a str>,
    pub(super) uris: Vec<Uri<'a>>,
    pub(super) has_totp: bool,
    pub(super) card_number: Option<CardNumber>,
}

/// A URI without text is one for an authenticator key.
#[derive(Serialize)]
pub(super) struct Uri<'a> {
    pub(super) uri: Option<&'a str>,
    pub(super) r#match: Option<UriMatchType>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Detail<'a> {
    #[serde(flatten)]
    pub(super) summary: Summary<'a>,
    pub(super) notes: Option<&'a str>,
    pub(super) fields: Vec<CustomField<'a>>,
    pub(super) card: Option<Card<'a>>,
    pub(super) identity: Option<Identity<'a>>,
    /// The properties of the newer item types, by the name of the type.
    #[serde(flatten)]
    pub(super) newer: BTreeMap<&'static str, Option<Map<String, Value>>>,
    pub(super) passkeys: Vec<Passkey<'a>>,
    pub(super) totp: Option<CurrentCode>,
    #[serde(flatten)]
    pub(super) record: Option<Record<'a>>,
    /// Names that several custom fields share. Hidden fields count too.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) repeated: Option<HashSet<&'a str>>,
}

/// What only the read of one item needs.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Record<'a> {
    /// The built-in values that are never shown, by the name that a change
    /// uses. Null means that there is none.
    hidden: BTreeMap<&'static str, Option<Hidden>>,
    /// Readable properties whose stored value cannot be opened, or is a date in
    /// another form. They look empty otherwise.
    unreadable: Vec<&'static str>,
    creation_date: String,
    archived_date: Option<String>,
    deleted_date: Option<String>,
    password_revision_date: Option<String>,
    /// Bitwarden's apps ask for the master password before they show secrets.
    reprompt: bool,
    autofill_on_page_load: Option<bool>,
    http_authentication_enabled: Option<bool>,
    attachments: Vec<Attachment<'a>>,
    password_history: Vec<Earlier<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Attachment<'a> {
    file_name: Option<&'a str>,
    size: Option<u64>,
}

/// One entry of Bitwarden's own history.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Earlier<'a> {
    last_used_date: String,
    field: Option<&'a str>,
    hidden: Hidden,
}

impl<'a> Earlier<'a> {
    fn list(item: &'a CipherView) -> Vec<Self> {
        let names: Vec<_> = item
            .fields
            .iter()
            .flatten()
            .filter(|field| field.r#type == FieldType::Hidden)
            .filter_map(|field| field.name.as_deref())
            .collect();
        item.password_history
            .iter()
            .flatten()
            .map(|entry| {
                let (field, value) = history::split(&entry.password, &names);
                Self {
                    last_used_date: entry.last_used_date.to_rfc3339(),
                    field,
                    // The pinned SDK turns an entry that it cannot open into
                    // an empty one.
                    hidden: Hidden::new(Some(value), item.view_password)
                        .unwrap_or_else(Hidden::unknown),
                }
            })
            .collect()
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Passkey<'a> {
    pub(super) rp_id: &'a str,
    pub(super) rp_name: Option<&'a str>,
    pub(super) user_name: Option<&'a str>,
    pub(super) user_display_name: Option<&'a str>,
    pub(super) creation_date: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Card<'a> {
    cardholder_name: Option<&'a str>,
    brand: Option<&'a str>,
    exp_month: Option<&'a str>,
    exp_year: Option<&'a str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Identity<'a> {
    title: Option<&'a str>,
    first_name: Option<&'a str>,
    middle_name: Option<&'a str>,
    last_name: Option<&'a str>,
    address1: Option<&'a str>,
    address2: Option<&'a str>,
    address3: Option<&'a str>,
    city: Option<&'a str>,
    state: Option<&'a str>,
    postal_code: Option<&'a str>,
    country: Option<&'a str>,
    company: Option<&'a str>,
    email: Option<&'a str>,
    phone: Option<&'a str>,
    ssn: Option<&'a str>,
    username: Option<&'a str>,
    passport_number: Option<&'a str>,
    license_number: Option<&'a str>,
}

impl<'a> From<&'a IdentityView> for Identity<'a> {
    fn from(view: &'a IdentityView) -> Self {
        Self {
            title: view.title.as_deref(),
            first_name: view.first_name.as_deref(),
            middle_name: view.middle_name.as_deref(),
            last_name: view.last_name.as_deref(),
            address1: view.address1.as_deref(),
            address2: view.address2.as_deref(),
            address3: view.address3.as_deref(),
            city: view.city.as_deref(),
            state: view.state.as_deref(),
            postal_code: view.postal_code.as_deref(),
            country: view.country.as_deref(),
            company: view.company.as_deref(),
            email: view.email.as_deref(),
            phone: view.phone.as_deref(),
            ssn: view.ssn.as_deref(),
            username: view.username.as_deref(),
            passport_number: view.passport_number.as_deref(),
            license_number: view.license_number.as_deref(),
        }
    }
}

#[derive(Serialize)]
pub(super) struct CustomField<'a> {
    pub(super) r#type: &'static str,
    pub(super) name: Option<&'a str>,
    #[serde(rename = "linkedId", skip_serializing_if = "Option::is_none")]
    pub(super) linked_id: Option<u32>,
    #[serde(flatten)]
    pub(super) content: Content<'a>,
}

/// Every field has either a readable value or what `Hidden` tells.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) enum Content<'a> {
    Value(FieldValue<'a>),
    Hidden(Option<Hidden>),
}

impl Content<'_> {
    pub(super) fn text(&self) -> Option<&str> {
        match self {
            Self::Value(FieldValue::Text(text)) => *text,
            Self::Value(FieldValue::Linked(text)) => text.as_deref(),
            _ => None,
        }
    }
}

#[derive(Serialize)]
#[serde(untagged)]
pub(super) enum FieldValue<'a> {
    Text(Option<&'a str>),
    /// Null if the stored value is neither true nor false.
    Boolean(Option<bool>),
    Linked(Option<String>),
}

impl Detail<'_> {
    /// Resolve links against the public projection alone. The SDK's linked
    /// field may carry stale text of its own. Never use that text.
    fn linked(&self, id: u32) -> Option<Option<String>> {
        let source = match id {
            100 if self.summary.r#type == CipherType::Login => self.summary.username,
            300 => self.card.as_ref()?.cardholder_name,
            301 => self.card.as_ref()?.exp_month,
            302 => self.card.as_ref()?.exp_year,
            304 => self.card.as_ref()?.brand,
            400..=418 => {
                let identity = self.identity.as_ref()?;
                match id {
                    400 => identity.title,
                    401 => identity.middle_name,
                    402 => identity.address1,
                    403 => identity.address2,
                    404 => identity.address3,
                    405 => identity.city,
                    406 => identity.state,
                    407 => identity.postal_code,
                    408 => identity.country,
                    409 => identity.company,
                    410 => identity.email,
                    411 => identity.phone,
                    412 => identity.ssn,
                    413 => identity.username,
                    414 => identity.passport_number,
                    415 => identity.license_number,
                    416 => identity.first_name,
                    417 => identity.last_name,
                    418 => {
                        let parts = [
                            identity.title,
                            identity.first_name,
                            identity.middle_name,
                            identity.last_name,
                        ];
                        let name = parts
                            .into_iter()
                            .flatten()
                            .map(str::trim)
                            .filter(|part| !part.is_empty())
                            .collect::<Vec<_>>()
                            .join(" ");
                        return Some((!name.is_empty()).then_some(name));
                    }
                    _ => return None,
                }
            }
            // Login password (101), card code (303), card number (305)
            // and all unrecognized or mismatched targets have no value here.
            _ => return None,
        };
        Some(source.map(str::to_owned))
    }
}

/// The pinned SDK turns a folder name that it cannot decrypt into an empty
/// string. Such a name cannot be trusted.
fn folder_row(client: &Client, folder: &Folder) -> Result<FolderRow, Denied> {
    let store = client.internal.get_key_store();
    let view: FolderView = store.decrypt(folder).map_err(|_| Denied)?;
    if view.name.is_empty() {
        return Err(Denied);
    }
    Ok(FolderRow {
        id: view.id.ok_or(Denied)?.to_string(),
        name: view.name,
        revision_date: view.revision_date.to_rfc3339(),
    })
}

impl Read {
    pub(super) fn start(&self, client: &Client, count: usize) -> Result<Vec<Value>, Denied> {
        match self {
            Self::Search { .. } if count <= 2000 => Ok(Vec::with_capacity(count)),
            Self::Item { .. } if count == 1 => Ok(Vec::with_capacity(1)),
            Self::Folders { folders } if count == 0 && folders.len() <= 64 => {
                let mut seen = HashSet::new();
                folders
                    .iter()
                    .map(|folder| {
                        let row = folder_row(client, folder)?;
                        if !seen.insert(row.id.clone()) {
                            return Err(Denied);
                        }
                        serde_json::to_value(row).map_err(|_| Denied)
                    })
                    .collect()
            }
            _ => Err(Denied),
        }
    }

    /// The view of an earlier encrypted state of the item or folder, by the same
    /// rules as the view of the present one. The host has kept this copy.
    pub(super) async fn open_copy(&self, client: &Client, copy: &str) -> Result<String, Denied> {
        let view = match self {
            Self::Search { .. } => return Err(Denied),
            Self::Item { .. } => {
                let cipher: Cipher = serde_json::from_str(copy).map_err(|_| Denied)?;
                // Recludat changes only personal items.
                if cipher.organization_id.is_some() {
                    return Err(Denied);
                }
                let view = verify(client, &cipher).await?;
                serde_json::to_string(&self.project(&view, &cipher, false)?)
            }
            Self::Folders { .. } => {
                let folder = serde_json::from_str(copy).map_err(|_| Denied)?;
                serde_json::to_string(&folder_row(client, &folder)?)
            }
        };
        view.map_err(|_| Denied)
    }

    pub(super) fn project<'a>(
        &self,
        item: &'a CipherView,
        stored: &Cipher,
        present: bool,
    ) -> Result<Detail<'a>, Denied> {
        let collections = match self {
            Self::Search { collections, .. } | Self::Item { collections, .. } => collections,
            Self::Folders { .. } => return Err(Denied),
        };
        let login = match item.r#type {
            CipherType::Login => Some(item.login.as_ref().ok_or(Denied)?),
            _ => None,
        };
        let card = match item.r#type {
            CipherType::Card => Some(item.card.as_ref().ok_or(Denied)?),
            _ => None,
        };
        let newer = NEWER.iter().find(|kind| kind.r#type == item.r#type);
        let own = match newer {
            Some(kind) => kind.read(item, stored)?,
            None => Properties::default(),
        };
        let organization_id = item.organization_id.map(|id| id.to_string());
        let collection_ids: Vec<_> = item
            .collection_ids
            .iter()
            .map(ToString::to_string)
            .collect();
        let may_use_totp = item.view_password
            && item.archived_date.is_none()
            && item.deleted_date.is_none()
            && match &organization_id {
                None => collection_ids.is_empty(),
                Some(org) => {
                    item.organization_use_totp
                        && !collection_ids.is_empty()
                        && collection_ids
                            .iter()
                            .all(|id| collections.get(id) == Some(org))
                }
            };
        let secret = login.and_then(|view| view.totp.as_deref()).filter(|value| {
            may_use_totp && !value.is_empty() && !uri::has_scheme(value, "steam://")
        });
        let summary = Summary {
            id: item.id.ok_or(Denied)?.to_string(),
            name: &item.name,
            r#type: item.r#type,
            folder_id: item.folder_id.map(|id| id.to_string()),
            organization_id,
            collection_ids,
            favorite: item.favorite,
            revision_date: item.revision_date.to_rfc3339(),
            archived: item.archived_date.is_some(),
            deleted: item.deleted_date.is_some(),
            username: login.and_then(|view| view.username.as_deref()),
            uris: login
                .and_then(|view| view.uris.as_ref())
                .into_iter()
                .flatten()
                .map(|entry| Uri {
                    uri: entry.uri.as_deref().filter(|uri| !uri::is_otp(uri)),
                    r#match: entry.r#match,
                })
                .collect(),
            has_totp: secret.is_some(),
            card_number: card
                .and_then(|view| view.number.as_deref())
                .and_then(CardNumber::new),
        };
        // One unusual field must not stop the search of all other items.
        let (totp, now_ms, repeated, searching) = match self {
            Self::Item {
                totp,
                now_ms,
                repeated,
                ..
            } => (*totp && present, *now_ms, *repeated, false),
            _ => (false, 0, false, true),
        };
        let code = if totp && let Some(secret) = secret {
            let code = current_code(secret, now_ms as f64)?;
            if !(6..=10).contains(&code.value.len())
                || code.period > 86_400
                || !code.value.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(Denied);
            }
            Some(code)
        } else {
            None
        };
        let password = login.and_then(|view| view.password.as_deref());
        let number = card.and_then(|view| view.number.as_deref());
        let security_code = card.and_then(|view| view.code.as_deref());
        let conceal = |value: Option<&str>| Hidden::new(value, item.view_password);
        let record = (!searching).then(|| Record {
            hidden: match (login, card) {
                (Some(view), _) => BTreeMap::from([
                    ("password", conceal(password)),
                    ("totp", conceal(view.totp.as_deref())),
                ]),
                (_, Some(_)) => BTreeMap::from([
                    ("number", conceal(number)),
                    ("code", conceal(security_code)),
                ]),
                _ => own.hidden,
            },
            unreadable: own.unreadable,
            creation_date: item.creation_date.to_rfc3339(),
            archived_date: item.archived_date.map(|date| date.to_rfc3339()),
            deleted_date: item.deleted_date.map(|date| date.to_rfc3339()),
            password_revision_date: login
                .and_then(|view| view.password_revision_date)
                .map(|date| date.to_rfc3339()),
            reprompt: item.reprompt == CipherRepromptType::Password,
            autofill_on_page_load: login.and_then(|view| view.autofill_on_page_load),
            http_authentication_enabled: login.and_then(|view| view.http_authentication_enabled),
            attachments: item
                .attachments
                .iter()
                .flatten()
                .map(|file| Attachment {
                    file_name: file.file_name.as_deref(),
                    size: file.size.as_deref().and_then(|size| size.parse().ok()),
                })
                .collect(),
            password_history: Earlier::list(item),
        });
        let card = card.map(|view| Card {
            cardholder_name: view.cardholder_name.as_deref(),
            brand: view.brand.as_deref(),
            exp_month: view.exp_month.as_deref(),
            exp_year: view.exp_year.as_deref(),
        });
        let identity = if item.r#type == CipherType::Identity {
            let identity = item.identity.as_ref().map(Identity::from);
            if identity.is_none() && !searching {
                return Err(Denied);
            }
            identity
        } else {
            None
        };
        let mut detail = Detail {
            summary,
            notes: item.notes.as_deref(),
            fields: Vec::new(),
            card,
            identity,
            newer: NEWER
                .iter()
                .map(|kind| {
                    let shown = own.shown.as_ref().filter(|_| kind.r#type == item.r#type);
                    (kind.name, shown.cloned())
                })
                .collect(),
            passkeys: login
                .and_then(|v| v.fido2_credentials.as_ref())
                .into_iter()
                .flatten()
                .map(|passkey| Passkey {
                    rp_id: &passkey.rp_id,
                    rp_name: passkey.rp_name.as_deref(),
                    user_name: passkey.user_name.as_deref(),
                    user_display_name: passkey.user_display_name.as_deref(),
                    creation_date: passkey.creation_date.to_rfc3339(),
                })
                .collect(),
            totp: code,
            record,
            repeated: repeated.then(|| {
                let mut seen = HashSet::new();
                let names = item
                    .fields
                    .iter()
                    .flatten()
                    .filter_map(|f| f.name.as_deref());
                names.filter(|name| !seen.insert(*name)).collect()
            }),
        };
        // A tiny stored link can repeat a large target. Bound its expansion
        // before collecting a response, independently of the final wire cap.
        // A search needs no copy of a value that it reads in its own place.
        let mut link_budget = if searching { 32 } else { 2048_usize } * 1024;
        for field in item.fields.iter().flatten() {
            let raw = field.value.as_deref();
            let content = match (field.r#type, field.linked_id) {
                (FieldType::Text, None) => {
                    let text = raw.unwrap_or_default();
                    if uri::is_otp(text) || totp::is_seed(text) {
                        Content::Hidden(conceal(raw))
                    } else {
                        Content::Value(FieldValue::Text(raw))
                    }
                }
                (FieldType::Boolean, _) => Content::Value(FieldValue::Boolean(match raw {
                    None | Some("false") => Some(false),
                    Some("true") => Some(true),
                    _ => None,
                })),
                (FieldType::Linked, Some(target)) => match detail.linked(target.into()) {
                    Some(value) => {
                        match link_budget.checked_sub(value.as_ref().map_or(0, String::len)) {
                            Some(rest) => {
                                link_budget = rest;
                                Content::Value(FieldValue::Linked(value))
                            }
                            None if searching => Content::Value(FieldValue::Linked(None)),
                            None => return Err(Denied),
                        }
                    }
                    // A link to a missing or foreign value has nothing behind it.
                    None => Content::Hidden(match target.into() {
                        101 => conceal(password),
                        303 => conceal(security_code),
                        305 => conceal(number),
                        _ => None,
                    }),
                },
                // A linked field's own text is stale. Never describe it.
                (FieldType::Linked, None) => Content::Hidden(None),
                // A hidden field, or a text field that also names a target. The
                // text can be a copy of the secret there.
                _ => Content::Hidden(conceal(raw)),
            };
            // No part of a URL with credentials is described.
            let content = match content.text() {
                Some(text) if !uri::is_plain(text) => Content::Hidden(Some(Hidden::unknown())),
                _ => content,
            };
            detail.fields.push(CustomField {
                r#type: match field.r#type {
                    FieldType::Text => "text",
                    FieldType::Hidden => "hidden",
                    FieldType::Boolean => "boolean",
                    FieldType::Linked => "linked",
                },
                name: field.name.as_deref(),
                linked_id: field
                    .linked_id
                    .filter(|_| field.r#type == FieldType::Linked)
                    .map(u32::from),
                content,
            });
        }
        Ok(detail)
    }
}
