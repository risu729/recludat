//! Allowlisted, read-only management views. No SDK item, credential, field,
//! history or attachment object is serialized directly into the response.

use std::collections::{HashMap, HashSet};

use bitwarden_core::Client;
use bitwarden_vault::{CipherType, CipherView, FieldType, Folder, FolderView, IdentityView};
use js_sys::Function;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use wasm_bindgen::JsValue;

use super::{CurrentCode, current_code, denied, seed};

/// Only the private host builds this input from the admitted envelope.
/// A collection is mapped to its organization only if it allows disclosure.
#[derive(Deserialize)]
#[serde(
    tag = "op",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(super) enum Read {
    /// Every value that `Item` shows except a code. The host searches them
    /// and releases only what matches.
    Search {
        collections: HashMap<String, String>,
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
struct Summary<'a> {
    id: String,
    name: &'a str,
    r#type: CipherType,
    folder_id: Option<String>,
    organization_id: Option<String>,
    collection_ids: Vec<String>,
    favorite: bool,
    revision_date: String,
    archived: bool,
    deleted: bool,
    username: Option<&'a str>,
    uris: Vec<&'a str>,
    has_totp: bool,
    card_number: Option<CardNumber>,
}

/// The parts of a card number that may leave Vault. Never add the middle
/// digits, their count or a check result.
#[derive(Serialize)]
struct CardNumber {
    first6: Option<String>,
    last4: String,
}

impl CardNumber {
    /// Six digits identify the network, and four tell cards apart. At least
    /// four digits stay withheld, so 12 or 13 digits give only the last four.
    /// Text that is not a whole card number gives nothing.
    fn new(number: &str) -> Option<Self> {
        let digits: String = number
            .trim()
            .chars()
            .filter(|c| !matches!(c, ' ' | '-'))
            .collect();
        if !(12..=19).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        Some(Self {
            first6: (digits.len() >= 14).then(|| digits[..6].to_owned()),
            last4: digits[digits.len() - 4..].to_owned(),
        })
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Detail<'a> {
    #[serde(flatten)]
    summary: Summary<'a>,
    notes: Option<&'a str>,
    fields: Vec<CustomField<'a>>,
    card: Option<Card<'a>>,
    identity: Option<Identity<'a>>,
    passkeys: Vec<Passkey<'a>>,
    totp: Option<CurrentCode>,
    /// Names that several custom fields share. Hidden fields count too.
    #[serde(skip_serializing_if = "Option::is_none")]
    repeated: Option<HashSet<&'a str>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Passkey<'a> {
    rp_id: &'a str,
    rp_name: Option<&'a str>,
    user_name: Option<&'a str>,
    user_display_name: Option<&'a str>,
    creation_date: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Card<'a> {
    cardholder_name: Option<&'a str>,
    brand: Option<&'a str>,
    exp_month: Option<&'a str>,
    exp_year: Option<&'a str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Identity<'a> {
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
struct CustomField<'a> {
    name: Option<&'a str>,
    #[serde(rename = "linkedId", skip_serializing_if = "Option::is_none")]
    linked_id: Option<u32>,
    #[serde(flatten)]
    value: FieldValue<'a>,
}

#[derive(Serialize)]
#[serde(tag = "type", content = "value", rename_all = "camelCase")]
enum FieldValue<'a> {
    Text(Option<&'a str>),
    /// Null in a search if the stored value is neither true nor false.
    Boolean(Option<bool>),
    Linked(Option<String>),
}

fn has_scheme(value: &str, prefix: &str) -> bool {
    value
        .trim_start()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

pub(super) fn otp_uri(value: &str) -> bool {
    ["otpauth:", "otpauth-migration:", "steam:"]
        .iter()
        .any(|prefix| has_scheme(value, prefix))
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
            // and all unrecognized or mismatched targets are absent.
            _ => return None,
        };
        Some(source.map(str::to_owned))
    }
}

impl Read {
    pub(super) fn start(&self, client: &Client, count: usize) -> Result<Vec<Value>, JsValue> {
        match self {
            Self::Search { .. } if count <= 2000 => Ok(Vec::with_capacity(count)),
            Self::Item { .. } if count == 1 => Ok(Vec::with_capacity(1)),
            Self::Folders { folders } if count == 0 && folders.len() <= 64 => {
                let mut seen = HashSet::new();
                let store = client.internal.get_key_store();
                folders
                    .iter()
                    .map(|folder| {
                        let view: FolderView = store.decrypt(folder).map_err(|_| denied())?;
                        let id = view.id.ok_or_else(denied)?.to_string();
                        // The pinned SDK converts a folder name decryption error
                        // into an empty string. Such a page cannot be trusted.
                        if view.name.is_empty() || !seen.insert(id.clone()) {
                            return Err(denied());
                        }
                        serde_json::to_value(FolderRow {
                            id,
                            name: view.name,
                            revision_date: view.revision_date.to_rfc3339(),
                        })
                        .map_err(|_| denied())
                    })
                    .collect()
            }
            _ => Err(denied()),
        }
    }

    pub(super) fn project(&self, item: &CipherView, check: &Function) -> Result<Value, JsValue> {
        let collections = match self {
            Self::Search { collections } | Self::Item { collections, .. } => collections,
            Self::Folders { .. } => return Err(denied()),
        };
        let login = match item.r#type {
            CipherType::Login => Some(item.login.as_ref().ok_or_else(denied)?),
            CipherType::Identity | CipherType::Card | CipherType::SecureNote => None,
            _ => return Err(denied()),
        };
        let card = match item.r#type {
            CipherType::Card => Some(item.card.as_ref().ok_or_else(denied)?),
            _ => None,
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
        let secret = login
            .and_then(|view| view.totp.as_deref())
            .filter(|value| may_use_totp && !value.is_empty() && !has_scheme(value, "steam://"));
        let summary = Summary {
            id: item.id.ok_or_else(denied)?.to_string(),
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
                .filter_map(|uri| uri.uri.as_deref())
                .filter(|uri| !otp_uri(uri))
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
            } => (*totp, *now_ms, *repeated, false),
            _ => (false, 0, false, true),
        };
        let code = if totp && let Some(secret) = secret {
            let code = current_code(secret, now_ms as f64)?;
            if !(6..=10).contains(&code.value.len())
                || code.period > 86_400
                || !code.value.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(denied());
            }
            Some(code)
        } else {
            None
        };
        let card = card.map(|view| Card {
            cardholder_name: view.cardholder_name.as_deref(),
            brand: view.brand.as_deref(),
            exp_month: view.exp_month.as_deref(),
            exp_year: view.exp_year.as_deref(),
        });
        let identity = if item.r#type == CipherType::Identity {
            let identity = item.identity.as_ref().map(Identity::from);
            if identity.is_none() && !searching {
                return Err(denied());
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
            let value = match (field.r#type, field.linked_id) {
                (FieldType::Text, None) => {
                    let raw = field.value.as_deref().unwrap_or_default();
                    if otp_uri(raw) || seed(check, raw)? {
                        continue;
                    }
                    FieldValue::Text(field.value.as_deref())
                }
                (FieldType::Boolean, None) => FieldValue::Boolean(match field.value.as_deref() {
                    None | Some("false") => Some(false),
                    Some("true") => Some(true),
                    _ if searching => None,
                    _ => return Err(denied()),
                }),
                (FieldType::Linked, Some(target)) => {
                    let Some(value) = detail.linked(target.into()) else {
                        continue;
                    };
                    match link_budget.checked_sub(value.as_ref().map_or(0, String::len)) {
                        Some(rest) => {
                            link_budget = rest;
                            FieldValue::Linked(value)
                        }
                        None if searching => FieldValue::Linked(None),
                        None => return Err(denied()),
                    }
                }
                _ => continue,
            };
            detail.fields.push(CustomField {
                name: field.name.as_deref(),
                linked_id: field.linked_id.map(u32::from),
                value,
            });
        }
        serde_json::to_value(detail).map_err(|_| denied())
    }
}
