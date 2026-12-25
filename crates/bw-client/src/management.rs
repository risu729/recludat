//! Allowlisted, read-only management views. No SDK item, credential, field,
//! history or attachment object is serialized directly into the response. A
//! value that a client may not read is still named, with `Hidden` in its place.

use std::collections::{BTreeMap, HashMap, HashSet};

use bitwarden_core::Client;
use bitwarden_vault::{
    Cipher, CipherRepromptType, CipherType, CipherView, FieldType, Folder, FolderView,
    IdentityView, UriMatchType,
};
use js_sys::Function;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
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
    /// The values and names that `Item` shows, without a code, dates, files and
    /// earlier passwords. The host searches them and releases what matches.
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
    uris: Vec<Uri<'a>>,
    has_totp: bool,
    card_number: Option<CardNumber>,
}

/// A URI without text is one for an authenticator key.
#[derive(Serialize)]
struct Uri<'a> {
    uri: Option<&'a str>,
    r#match: Option<UriMatchType>,
}

/// What a client may learn about a value that it cannot read. Never add a
/// part of the value, a fingerprint or a comparison with another value.
#[derive(Serialize)]
struct Hidden {
    /// Null if there is a value that cannot be described, for example because
    /// an organization does not let this user see it.
    length: Option<usize>,
    characters: Option<Vec<&'static str>>,
}

impl Hidden {
    fn unknown() -> Self {
        Self {
            length: None,
            characters: None,
        }
    }

    /// A missing or empty value gives nothing.
    fn new(value: Option<&str>, permitted: bool) -> Option<Self> {
        let value = value.filter(|text| !text.is_empty())?;
        if !permitted {
            return Some(Self::unknown());
        }
        let used: HashSet<_> = value
            .chars()
            .map(|c| match c {
                'a'..='z' => "lowercase",
                'A'..='Z' => "uppercase",
                '0'..='9' => "digits",
                ' ' => "space",
                _ if c.is_ascii_punctuation() => "symbols",
                _ => "other",
            })
            .collect();
        // Always in the same order. The order in the value is not told.
        let mut characters = vec![
            "lowercase",
            "uppercase",
            "digits",
            "symbols",
            "space",
            "other",
        ];
        characters.retain(|kind| used.contains(kind));
        Some(Self {
            length: Some(value.chars().count()),
            characters: Some(characters),
        })
    }
}

/// The parts of a card number that may leave Vault. Never add the middle
/// digits or a check result.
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
    /// The properties of the newer item types, by the name of the type.
    #[serde(flatten)]
    newer: BTreeMap<&'static str, Option<Map<String, Value>>>,
    passkeys: Vec<Passkey<'a>>,
    totp: Option<CurrentCode>,
    #[serde(flatten)]
    record: Option<Record<'a>>,
    /// Names that several custom fields share. Hidden fields count too.
    #[serde(skip_serializing_if = "Option::is_none")]
    repeated: Option<HashSet<&'a str>>,
}

/// What only the read of one item needs.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Record<'a> {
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
    /// The official clients store an old password as it was, and an old hidden
    /// value as `name: value`. Only the name of a present field tells them
    /// apart. Any other text counts as a whole.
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
                let text = entry.password.as_str();
                let (field, value) = names
                    .iter()
                    .filter_map(|name| {
                        let value = text.strip_prefix(name)?.strip_prefix(": ")?;
                        Some((*name, value))
                    })
                    .max_by_key(|(name, _)| name.len())
                    .map_or((None, text), |(name, value)| (Some(name), value));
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
    r#type: &'static str,
    name: Option<&'a str>,
    #[serde(rename = "linkedId", skip_serializing_if = "Option::is_none")]
    linked_id: Option<u32>,
    #[serde(flatten)]
    content: Content<'a>,
}

/// Every field has either a readable value or what `Hidden` tells.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
enum Content<'a> {
    Value(FieldValue<'a>),
    Hidden(Option<Hidden>),
}

#[derive(Serialize)]
#[serde(untagged)]
enum FieldValue<'a> {
    Text(Option<&'a str>),
    /// Null if the stored value is neither true nor false.
    Boolean(Option<bool>),
    Linked(Option<String>),
}

/// An item type that Bitwarden added after the first four.
struct Newer {
    r#type: CipherType,
    name: &'static str,
    /// The properties that a client may read. Every other one stays behind.
    shown: &'static [&'static str],
    secret: Option<&'static str>,
}

const NEWER: [Newer; 4] = [
    Newer {
        r#type: CipherType::SshKey,
        name: "sshKey",
        shown: &["publicKey", "fingerprint"],
        secret: Some("privateKey"),
    },
    Newer {
        r#type: CipherType::BankAccount,
        name: "bankAccount",
        shown: &[
            "bankName",
            "nameOnAccount",
            "accountType",
            "accountNumber",
            "routingNumber",
            "branchNumber",
            "swiftCode",
            "iban",
            "bankContactPhone",
        ],
        secret: Some("pin"),
    },
    Newer {
        r#type: CipherType::DriversLicense,
        name: "driversLicense",
        shown: &[
            "firstName",
            "middleName",
            "lastName",
            "dateOfBirth",
            "licenseNumber",
            "issuingCountry",
            "issuingState",
            "issueDate",
            "expirationDate",
            "issuingAuthority",
            "licenseClass",
        ],
        secret: None,
    },
    Newer {
        r#type: CipherType::Passport,
        name: "passport",
        shown: &[
            "surname",
            "givenName",
            "dateOfBirth",
            "sex",
            "birthPlace",
            "nationality",
            "issuingCountry",
            "passportNumber",
            "passportType",
            "nationalIdentificationNumber",
            "issuingAuthority",
            "issueDate",
            "expirationDate",
        ],
        secret: None,
    },
];

pub(super) fn is_newer(r#type: CipherType) -> bool {
    NEWER.iter().any(|kind| kind.r#type == r#type)
}

/// What an item of a newer type contributes to its own read.
#[derive(Default)]
struct Properties {
    shown: Option<Map<String, Value>>,
    hidden: BTreeMap<&'static str, Option<Hidden>>,
    unreadable: Vec<&'static str>,
}

impl Newer {
    /// Take only the named properties out of the SDK's object. The pinned SDK
    /// opens a bank account, license or passport leniently: a value that it
    /// cannot open is missing from the view, although the stored item has one.
    fn read(&self, item: &CipherView, stored: &Cipher) -> Result<Properties, JsValue> {
        let (view, stored) = match self.r#type {
            CipherType::SshKey => (
                serde_json::to_value(&item.ssh_key),
                serde_json::to_value(&stored.ssh_key),
            ),
            CipherType::BankAccount => (
                serde_json::to_value(&item.bank_account),
                serde_json::to_value(&stored.bank_account),
            ),
            CipherType::DriversLicense => (
                serde_json::to_value(&item.drivers_license),
                serde_json::to_value(&stored.drivers_license),
            ),
            CipherType::Passport => (
                serde_json::to_value(&item.passport),
                serde_json::to_value(&stored.passport),
            ),
            _ => return Err(denied()),
        };
        let view = view.map_err(|_| denied())?;
        let stored = stored.map_err(|_| denied())?;
        let text = |name| view[name].as_str();
        let lost = |name| view[name].is_null() && !stored[name].is_null();
        let shown = self.shown.iter().map(|&name| {
            let value = text(name).filter(|value| !value.is_empty());
            (name.to_owned(), value.into())
        });
        Ok(Properties {
            // An item without any property of its type is empty, not broken.
            shown: Some(shown.collect()),
            hidden: self
                .secret
                .into_iter()
                .map(|name| {
                    let hidden = if lost(name) {
                        Some(Hidden::unknown())
                    } else {
                        Hidden::new(text(name), item.view_password)
                    };
                    (name, hidden)
                })
                .collect(),
            unreadable: self.shown.iter().copied().filter(|&n| lost(n)).collect(),
        })
    }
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
            // and all unrecognized or mismatched targets have no value here.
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

    pub(super) fn project(
        &self,
        item: &CipherView,
        stored: &Cipher,
        check: &Function,
    ) -> Result<Value, JsValue> {
        let collections = match self {
            Self::Search { collections } | Self::Item { collections, .. } => collections,
            Self::Folders { .. } => return Err(denied()),
        };
        let login = match item.r#type {
            CipherType::Login => Some(item.login.as_ref().ok_or_else(denied)?),
            _ => None,
        };
        let card = match item.r#type {
            CipherType::Card => Some(item.card.as_ref().ok_or_else(denied)?),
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
                .map(|entry| Uri {
                    uri: entry.uri.as_deref().filter(|uri| !otp_uri(uri)),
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
                    if otp_uri(text) || seed(check, text)? {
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
                            None => return Err(denied()),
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
        serde_json::to_value(detail).map_err(|_| denied())
    }
}
