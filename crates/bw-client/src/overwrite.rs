//! Replace chosen values of one item. Bitwarden's servers store what a client
//! sends, so the client itself must record a replaced password or hidden value
//! in the item's password history, as the official clients do.

use bitwarden_core::{
    Client,
    key_management::{KeySlotIds, SymmetricKeySlotId},
};
use bitwarden_crypto::{CompositeEncryptable, Decryptable, KeyStoreContext, PrimitiveEncryptable};
use bitwarden_vault::{
    Cipher, CipherType, CipherView, FieldType, LoginUriView, LoginView, PasswordHistoryView,
};
use chrono::{DateTime, Utc};
use ciborium::Value as Cbor;
use js_sys::Function;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use url::Url;
use wasm_bindgen::JsValue;

use super::{
    change::{Policy, edit_sealed, generate, item_key, key_id, list, property, refused},
    current_code, denied,
    management::otp_uri,
    seed, verify,
};

/// The number of entries that the official clients keep.
const HISTORY: usize = 5;

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
enum Slot {
    Name,
    Notes,
    Username,
    Password,
    Totp,
    CardholderName,
    Brand,
    Number,
    ExpMonth,
    ExpYear,
    Code,
    Title,
    FirstName,
    MiddleName,
    LastName,
    Address1,
    Address2,
    Address3,
    City,
    State,
    PostalCode,
    Country,
    Company,
    Email,
    Phone,
    Ssn,
    PassportNumber,
    LicenseNumber,
    Custom,
}

/// `name` selects a custom field. It is absent for every other slot.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Target {
    field: Slot,
    name: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Assignment {
    field: Slot,
    name: Option<String>,
    value: Option<String>,
    generate: Option<Policy>,
}

/// A refusal has a fixed reason. Every other failure has no detail at all.
enum Stop {
    Refused(&'static str),
    Failed(JsValue),
}

impl From<JsValue> for Stop {
    fn from(error: JsValue) -> Self {
        Self::Failed(error)
    }
}

type Outcome<T> = Result<T, Stop>;

fn finish(outcome: Outcome<Value>) -> Result<Value, JsValue> {
    match outcome {
        Ok(value) => Ok(value),
        Err(Stop::Refused(reason)) => Ok(refused(reason)),
        Err(Stop::Failed(error)) => Err(error),
    }
}

/// Where a value lives. The path is the same in the encrypted item.
struct Place<'a> {
    path: Vec<Key>,
    value: &'a mut Option<String>,
    kind: Option<FieldType>,
}

#[derive(Clone, Copy)]
enum Key {
    Name(&'static str),
    Index(usize),
}

fn stored<'a>(record: &'a Value, path: &[Key]) -> &'a Value {
    path.iter().fold(record, |value, key| match key {
        Key::Name(name) => &value[*name],
        Key::Index(index) => &value[*index],
    })
}

/// The same place in the content of a sealed item. It holds the values of all
/// item types under one name.
fn sealed_place<'a>(content: &'a mut Cbor, path: &[Key]) -> Option<&'a mut Cbor> {
    path.iter().try_fold(content, |node, key| match key {
        Key::Name("login" | "card" | "identity") => property(node, "typeData"),
        Key::Name(name) => property(node, name),
        Key::Index(index) => node.as_array_mut()?.get_mut(*index),
    })
}

fn builtin(view: &mut CipherView, slot: Slot) -> Option<Place<'_>> {
    let (group, key, value) = match view.r#type {
        _ if slot == Slot::Notes => {
            return Some(Place {
                path: vec![Key::Name("notes")],
                value: &mut view.notes,
                kind: None,
            });
        }
        CipherType::Login => {
            let login = view.login.as_mut()?;
            let (key, value) = match slot {
                Slot::Username => ("username", &mut login.username),
                Slot::Password => ("password", &mut login.password),
                Slot::Totp => ("totp", &mut login.totp),
                _ => return None,
            };
            ("login", key, value)
        }
        CipherType::Card => {
            let card = view.card.as_mut()?;
            let (key, value) = match slot {
                Slot::CardholderName => ("cardholderName", &mut card.cardholder_name),
                Slot::Brand => ("brand", &mut card.brand),
                Slot::Number => ("number", &mut card.number),
                Slot::ExpMonth => ("expMonth", &mut card.exp_month),
                Slot::ExpYear => ("expYear", &mut card.exp_year),
                Slot::Code => ("code", &mut card.code),
                _ => return None,
            };
            ("card", key, value)
        }
        CipherType::Identity => {
            let identity = view.identity.as_mut()?;
            let (key, value) = match slot {
                Slot::Title => ("title", &mut identity.title),
                Slot::FirstName => ("firstName", &mut identity.first_name),
                Slot::MiddleName => ("middleName", &mut identity.middle_name),
                Slot::LastName => ("lastName", &mut identity.last_name),
                Slot::Address1 => ("address1", &mut identity.address1),
                Slot::Address2 => ("address2", &mut identity.address2),
                Slot::Address3 => ("address3", &mut identity.address3),
                Slot::City => ("city", &mut identity.city),
                Slot::State => ("state", &mut identity.state),
                Slot::PostalCode => ("postalCode", &mut identity.postal_code),
                Slot::Country => ("country", &mut identity.country),
                Slot::Company => ("company", &mut identity.company),
                Slot::Email => ("email", &mut identity.email),
                Slot::Phone => ("phone", &mut identity.phone),
                Slot::Ssn => ("ssn", &mut identity.ssn),
                Slot::Username => ("username", &mut identity.username),
                Slot::PassportNumber => ("passportNumber", &mut identity.passport_number),
                Slot::LicenseNumber => ("licenseNumber", &mut identity.license_number),
                _ => return None,
            };
            ("identity", key, value)
        }
        _ => return None,
    };
    Some(Place {
        path: vec![Key::Name(group), Key::Name(key)],
        value,
        kind: None,
    })
}

/// Find a value by its property, or a custom field by its exact and unique
/// name. The type and the name of a custom field never change here, so a
/// hidden value can never move into a visible place.
fn place<'a>(view: &'a mut CipherView, target: &Target) -> Outcome<Place<'a>> {
    let Some(name) = &target.name else {
        return builtin(view, target.field).ok_or(Stop::Refused("unsupported-field"));
    };
    if target.field != Slot::Custom || name.is_empty() {
        return Err(Stop::Failed(denied()));
    }
    let mut named = view
        .fields
        .iter_mut()
        .flatten()
        .enumerate()
        .filter(|(_, field)| field.name.as_ref() == Some(name));
    let (index, field) = named.next().ok_or(Stop::Refused("field-not-found"))?;
    if named.next().is_some() {
        return Err(Stop::Refused("ambiguous-field"));
    }
    if !matches!(
        field.r#type,
        FieldType::Text | FieldType::Boolean | FieldType::Hidden
    ) {
        return Err(Stop::Refused("unsupported-field"));
    }
    Ok(Place {
        path: vec![Key::Name("fields"), Key::Index(index), Key::Name("value")],
        kind: Some(field.r#type),
        value: &mut field.value,
    })
}

/// One item while its values are being replaced.
struct Edit<'a> {
    client: &'a Client,
    cipher: Cipher,
    view: CipherView,
    changed: CipherView,
    written: Vec<Vec<Key>>,
    history: Vec<PasswordHistoryView>,
    now: DateTime<Utc>,
}

impl<'a> Edit<'a> {
    async fn open(
        client: &'a Client,
        ciphers: Vec<Cipher>,
        now: DateTime<Utc>,
    ) -> Outcome<Edit<'a>> {
        let [cipher]: [Cipher; 1] = ciphers.try_into().map_err(|_| denied())?;
        let view = verify(client, &cipher).await?;
        Ok(Edit {
            client,
            cipher,
            changed: view.clone(),
            view,
            written: Vec::new(),
            history: Vec::new(),
            now,
        })
    }

    /// Replace one value. `accept` sees the custom field's type and whether a
    /// value exists. It decides on the new one without learning the old one.
    fn write(
        &mut self,
        target: &Target,
        accept: impl FnOnce(Option<FieldType>, bool) -> Outcome<Option<String>>,
    ) -> Outcome<()> {
        if target.field == Slot::Name {
            let name = accept(None, true)?.filter(|name| !name.is_empty());
            self.changed.name = name.ok_or(Stop::Refused("unsupported-value"))?;
            self.written.push(vec![Key::Name("name")]);
            return Ok(());
        }
        let place = place(&mut self.changed, target)?;
        let old = place.value.clone().filter(|value| !value.is_empty());
        let new = accept(place.kind, old.is_some())?;
        place.value.clone_from(&new);
        self.written.push(place.path);
        // Never report whether the values were equal, and record an equal one
        // like any other. An item read shows the dates of the password and of
        // the history. A difference would let a caller test guesses against a
        // value that it cannot read.
        if old.is_none() && new.is_none_or(|value| value.is_empty()) {
            return Ok(());
        }
        let replaced = match (target.field, place.kind) {
            (Slot::Password, _) => {
                let login = self.changed.login.as_mut().ok_or_else(denied)?;
                login.password_revision_date = Some(self.now);
                old
            }
            (_, Some(FieldType::Hidden)) => old.map(|value| {
                let name = target.name.as_deref().unwrap_or_default();
                format!("{name}: {value}")
            }),
            _ => None,
        };
        self.history
            .extend(replaced.map(|password| PasswordHistoryView {
                password,
                last_used_date: self.now,
            }));
        Ok(())
    }

    /// Encrypt what changed. The caller keeps the exact stored text of all
    /// other values, unless the item has only a single ciphertext.
    async fn seal(mut self) -> Outcome<Value> {
        self.history.reverse();
        self.history.truncate(HISTORY);
        if self.cipher.data.is_some() {
            return self.seal_content().await;
        }
        let mut context = self.client.internal.get_key_store().context();
        let key = item_key(&mut context, &self.cipher)?;
        let mut encrypt = |value: &Option<String>| -> Outcome<Value> {
            encrypted(&mut context, key, value).map_err(Stop::from)
        };
        let changed = serde_json::to_value(&self.changed).map_err(|_| denied())?;
        let mut values = Vec::new();
        for path in &self.written {
            let value = stored(&changed, path).as_str().map(str::to_owned);
            let path: Vec<Value> = path
                .iter()
                .map(|key| match key {
                    Key::Name(name) => json!(name),
                    Key::Index(index) => json!(index),
                })
                .collect();
            values.push(json!([path, encrypt(&value)?]));
        }
        let mut history = Vec::new();
        for entry in &self.history {
            history.push(json!({
                "password": encrypt(&Some(entry.password.clone()))?,
                "lastUsedDate": entry.last_used_date,
            }));
        }
        let mut parts = Map::new();
        if let Some(date) = self.revised() {
            values.push(json!([["login", "passwordRevisionDate"], date]));
        }
        parts.insert("values".into(), Value::Array(values));
        parts.insert("history".into(), Value::Array(history));
        Ok(json!({ "parts": parts, "encryptedByKeyId": key_id(&context) }))
    }

    /// The new date of the password, if this edit replaced it.
    fn revised(&self) -> Option<DateTime<Utc>> {
        let date = |view: &CipherView| view.login.as_ref()?.password_revision_date;
        date(&self.changed).filter(|new| date(&self.view) != Some(*new))
    }

    async fn seal_content(mut self) -> Outcome<Value> {
        let record = serde_json::to_value(&self.changed).map_err(|_| denied())?;
        let mut values: Vec<(Vec<Key>, Value)> = self
            .written
            .iter()
            .map(|path| (path.clone(), stored(&record, path).clone()))
            .collect();
        if let Some(date) = self.revised() {
            let path = vec![Key::Name("login"), Key::Name("passwordRevisionDate")];
            values.push((path, json!(date)));
        }
        let entries = self
            .history
            .iter()
            .map(|entry| {
                Cbor::serialized(&json!({
                    "password": entry.password, "lastUsedDate": entry.last_used_date,
                }))
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| denied())?;
        if !self.history.is_empty() {
            let earlier = self.changed.password_history.take().unwrap_or_default();
            self.history.extend(earlier);
            self.history.truncate(HISTORY);
            self.changed.password_history = Some(self.history);
        }
        let edit = |content: &mut Cbor| {
            for (path, value) in values {
                *sealed_place(content, &path)? = Cbor::serialized(&value).ok()?;
            }
            if !entries.is_empty() {
                let history = list(content, "passwordHistory")?;
                history.splice(0..0, entries);
                history.truncate(HISTORY);
            }
            Some(())
        };
        Ok(edit_sealed(self.client, self.cipher, &self.changed, edit).await?)
    }
}

fn encrypted(
    context: &mut KeyStoreContext<KeySlotIds>,
    key: SymmetricKeySlotId,
    value: &Option<String>,
) -> Result<Value, JsValue> {
    let Some(value) = value else {
        return Ok(Value::Null);
    };
    let sealed = value.encrypt(context, key).map_err(|_| denied())?;
    serde_json::to_value(sealed).map_err(|_| denied())
}

/// Replace values with ones from the caller, or with a new password.
pub(super) async fn set_values(
    client: &Client,
    ciphers: Vec<Cipher>,
    values: Vec<Assignment>,
    overwrite: bool,
    now: DateTime<Utc>,
    check: &Function,
) -> Result<Value, JsValue> {
    let run = async {
        let mut edit = Edit::open(client, ciphers, now).await?;
        for Assignment {
            field,
            name,
            value,
            generate: policy,
        } in values
        {
            let value = match policy {
                Some(policy) if field == Slot::Password && value.is_none() => {
                    Some(generate(&policy)?)
                }
                Some(_) => return Err(Stop::Failed(denied())),
                None => value,
            };
            edit.write(&Target { field, name }, |kind, exists| {
                if exists && !overwrite {
                    return Err(Stop::Refused("not-empty"));
                }
                let Some(text) = value.as_deref() else {
                    return Ok(value);
                };
                let valid = match (field, kind) {
                    (Slot::Totp, _) => current_code(text, now.timestamp_millis() as f64).is_ok(),
                    (_, Some(FieldType::Boolean)) => matches!(text, "true" | "false"),
                    // Reading back would hide a code key in visible text.
                    (_, Some(FieldType::Text)) => !otp_uri(text) && !seed(check, text)?,
                    _ => true,
                };
                valid
                    .then_some(value)
                    .ok_or(Stop::Refused("unsupported-value"))
            })?;
        }
        edit.seal().await
    };
    finish(run.await)
}

/// Put back values from an earlier copy of the same item, each into the place
/// that it came from. No value leaves this module in clear.
pub(super) async fn restore_values(
    client: &Client,
    ciphers: Vec<Cipher>,
    old: Value,
    targets: Vec<Target>,
    now: DateTime<Utc>,
) -> Result<Value, JsValue> {
    let run = async {
        let mut edit = Edit::open(client, ciphers, now).await?;
        let (_, mut old) = earlier(client, &edit.cipher, old).await?;
        for target in &targets {
            if target.field == Slot::Name {
                let name = old.name.clone();
                edit.write(target, |_, _| Ok(Some(name)))?;
                continue;
            }
            let from = place(&mut old, target)?;
            edit.write(target, |kind, _| {
                // The owner may have hidden this field since then.
                if kind != from.kind {
                    return Err(Stop::Refused("field-type-changed"));
                }
                Ok(from.value.clone())
            })?;
        }
        edit.seal().await
    };
    finish(run.await)
}

async fn earlier(client: &Client, cipher: &Cipher, old: Value) -> Outcome<(Cipher, CipherView)> {
    // A changed account key or item format leaves earlier copies unreadable.
    let old: Cipher =
        serde_json::from_value(old).map_err(|_| Stop::Refused("unreadable-version"))?;
    if old.id != cipher.id || old.r#type != cipher.r#type || old.organization_id.is_some() {
        return Err(Stop::Failed(denied()));
    }
    let view = verify(client, &old)
        .await
        .map_err(|_| Stop::Refused("unreadable-version"))?;
    Ok((old, view))
}

/// The form of a URI that a client can read. The MCP Worker applies the same
/// rules to its results. A URI that a client cannot see cannot be named.
fn visible_uri(raw: &str) -> Option<String> {
    let mut url = Url::parse(raw).ok()?;
    if otp_uri(raw) || otp_uri(url.as_str()) || url.host_str().is_none_or(str::is_empty) {
        return None;
    }
    if url.username().is_empty() && url.password().is_none_or(str::is_empty) {
        return Some(raw.to_owned());
    }
    url.set_username("").ok()?;
    url.set_password(None).ok()?;
    Some(url.into())
}

/// The URIs in their stored order. The SDK leaves out one whose checksum is
/// missing or wrong when it opens a whole item, so the positions in a view can
/// differ from the stored ones.
fn stored_uris(client: &Client, cipher: &Cipher, view: &CipherView) -> Outcome<Vec<LoginUriView>> {
    let login = view
        .login
        .as_ref()
        .ok_or(Stop::Refused("unsupported-field"))?;
    if cipher.data.is_some() {
        return Ok(login.uris.clone().unwrap_or_default());
    }
    let uris = cipher.login.as_ref().and_then(|login| login.uris.as_ref());
    let mut context = client.internal.get_key_store().context();
    let key = item_key(&mut context, cipher)?;
    uris.into_iter()
        .flatten()
        .map(|uri| uri.decrypt(&mut context, key))
        .collect::<Result<_, _>>()
        .map_err(|_| Stop::Failed(denied()))
}

fn with_checksums(uris: Vec<LoginUriView>) -> Vec<LoginUriView> {
    let mut login = LoginView {
        username: None,
        password: None,
        password_revision_date: None,
        uris: Some(uris),
        totp: None,
        autofill_on_page_load: None,
        http_authentication_enabled: None,
        fido2_credentials: None,
    };
    login.generate_checksums();
    login.uris.unwrap_or_default()
}

pub(super) async fn edit_uris(
    client: &Client,
    ciphers: Vec<Cipher>,
    add: Vec<String>,
    remove: Vec<String>,
    now: DateTime<Utc>,
) -> Result<Value, JsValue> {
    let run = async {
        let edit = Edit::open(client, ciphers, now).await?;
        let uris = stored_uris(client, &edit.cipher, &edit.view)?;
        let mut kept: Vec<usize> = (0..uris.len()).collect();
        for unwanted in &remove {
            let before = kept.len();
            kept.retain(|index| {
                let raw = uris[*index].uri.as_deref();
                raw.and_then(visible_uri).as_ref() != Some(unwanted)
            });
            if kept.len() == before {
                return Err(Stop::Refused("uri-not-found"));
            }
        }
        // One that clients leave out does not count as already there.
        let shown = edit.view.login.iter().flat_map(|login| &login.uris);
        let shown: Vec<_> = shown.flatten().filter_map(|uri| uri.uri.as_ref()).collect();
        let added: Vec<LoginUriView> = add
            .into_iter()
            .filter(|uri| {
                !shown.contains(&uri)
                    || !kept
                        .iter()
                        .any(|index| uris[*index].uri.as_ref() == Some(uri))
            })
            .map(|uri| LoginUriView {
                uri: Some(uri),
                r#match: None,
                uri_checksum: None,
            })
            .collect();
        if added.is_empty() && kept.len() == uris.len() {
            return Ok(json!({ "unchanged": true }));
        }
        seal_uris(edit, kept, with_checksums(added)).await
    };
    finish(run.await)
}

/// Put back the complete list of URIs from an earlier copy, together with the
/// match rule of each one.
pub(super) async fn restore_uris(
    client: &Client,
    ciphers: Vec<Cipher>,
    old: Value,
    now: DateTime<Utc>,
) -> Result<Value, JsValue> {
    let run = async {
        let edit = Edit::open(client, ciphers, now).await?;
        let (old, view) = earlier(client, &edit.cipher, old).await?;
        let uris = if old.data.is_none() && edit.cipher.data.is_none() {
            // A URI with a wrong checksum comes back as it was. Clients go on
            // leaving it out.
            stored_uris(client, &old, &view)?
        } else {
            let login = view.login.ok_or(Stop::Refused("unsupported-field"))?;
            with_checksums(login.uris.unwrap_or_default())
        };
        seal_uris(edit, Vec::new(), uris).await
    };
    finish(run.await)
}

/// `kept` holds positions in the stored list, whose ciphertext stays as it is.
async fn seal_uris(
    mut edit: Edit<'_>,
    kept: Vec<usize>,
    added: Vec<LoginUriView>,
) -> Outcome<Value> {
    if edit.cipher.data.is_some() {
        let entries = added
            .iter()
            .map(|uri| Cbor::serialized(&json!({ "uri": uri.uri, "match": uri.r#match })))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| denied())?;
        let login = edit.changed.login.as_mut().ok_or_else(denied)?;
        let uris = login.uris.take().unwrap_or_default();
        let retained = kept.iter().filter_map(|index| uris.get(*index).cloned());
        login.uris = Some(retained.chain(added).collect());
        let write = |content: &mut Cbor| {
            let uris = list(property(content, "typeData")?, "uris")?;
            let retained: Option<Vec<_>> = kept.iter().map(|i| uris.get(*i).cloned()).collect();
            *uris = retained?.into_iter().chain(entries).collect();
            Some(())
        };
        return Ok(edit_sealed(edit.client, edit.cipher, &edit.changed, write).await?);
    }
    let mut context = edit.client.internal.get_key_store().context();
    let key = item_key(&mut context, &edit.cipher)?;
    let mut uris: Vec<Value> = kept.into_iter().map(Value::from).collect();
    for uri in added {
        let sealed = uri
            .encrypt_composite(&mut context, key)
            .map_err(|_| denied())?;
        uris.push(serde_json::to_value(sealed).map_err(|_| denied())?);
    }
    Ok(json!({ "parts": { "uris": uris }, "encryptedByKeyId": key_id(&context) }))
}
