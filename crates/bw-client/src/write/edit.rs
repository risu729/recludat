//! One item while its values are being replaced. Bitwarden's servers store what a
//! client sends, so the client itself must record a replaced password or hidden
//! value in the item's password history, as the official clients do.

use bitwarden_core::{
    Client,
    key_management::{KeySlotIds, SymmetricKeySlotId},
};
use bitwarden_crypto::{KeyStoreContext, PrimitiveEncryptable};
use bitwarden_vault::{Cipher, CipherType, CipherView, FieldType, PasswordHistoryView, SshKeyView};
use chrono::{DateTime, NaiveDate, Utc};
use ciborium::Value as Cbor;
use recludat_core::{
    error::{Denied, Refusal, Stop},
    history,
    text::exact,
};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::crypto::{edit_sealed, item_key, key_id, list, property, sealed_content, verify};

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) enum Slot {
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
    PrivateKey,
    BankName,
    NameOnAccount,
    AccountType,
    AccountNumber,
    RoutingNumber,
    BranchNumber,
    Pin,
    SwiftCode,
    Iban,
    BankContactPhone,
    DateOfBirth,
    IssuingCountry,
    IssuingState,
    IssueDate,
    ExpirationDate,
    IssuingAuthority,
    LicenseClass,
    Surname,
    GivenName,
    Sex,
    BirthPlace,
    Nationality,
    PassportType,
    NationalIdentificationNumber,
    Custom,
}

/// `name` selects a custom field. It is absent for every other slot.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Target {
    pub(super) field: Slot,
    pub(super) name: Option<String>,
}

pub(super) type Outcome<T> = Result<T, Stop>;

/// A stored value. The SDK opens a date as one, but encrypts its text.
pub(super) enum Held<'a> {
    Text(&'a mut Option<String>),
    Date(&'a mut Option<NaiveDate>),
}

impl<'a> From<&'a mut Option<String>> for Held<'a> {
    fn from(value: &'a mut Option<String>) -> Self {
        Self::Text(value)
    }
}

impl<'a> From<&'a mut Option<NaiveDate>> for Held<'a> {
    fn from(value: &'a mut Option<NaiveDate>) -> Self {
        Self::Date(value)
    }
}

impl Held<'_> {
    pub(super) fn get(&self) -> Option<String> {
        match self {
            Self::Text(value) => (*value).clone(),
            Self::Date(value) => value.map(|date| date.to_string()),
        }
    }

    fn set(&mut self, new: Option<&str>) -> Outcome<()> {
        match self {
            Self::Text(value) => **value = new.map(str::to_owned),
            Self::Date(value) => **value = new.map(date).transpose()?,
        }
        Ok(())
    }
}

/// Accept only `YYYY-MM-DD`, the form in which clients store a date.
fn date(text: &str) -> Outcome<NaiveDate> {
    exact(text)
        .filter(|_| text.len() == 10)
        .ok_or(Stop::from(Refusal::UnsupportedValue))
}

/// Where a value lives. The path is the same in the encrypted item.
pub(super) struct Place<'a> {
    pub(super) path: Vec<Key>,
    pub(super) value: Held<'a>,
    pub(super) kind: Option<FieldType>,
}

#[derive(Clone, Copy)]
pub(super) enum Key {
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
        Key::Name(
            "login" | "card" | "identity" | "sshKey" | "bankAccount" | "driversLicense"
            | "passport",
        ) => property(node, "typeData"),
        Key::Name(name) => property(node, name),
        Key::Index(index) => node.as_array_mut()?.get_mut(*index),
    })
}

/// An item as it is stored. The SDK leaves out some values that it cannot read,
/// such as a date in another form. Never take one of those for an empty value.
pub(super) enum Stored {
    Separate(Value),
    Sealed(Cbor),
}

impl Stored {
    pub(super) fn open(client: &Client, cipher: &Cipher) -> Result<Option<Self>, Denied> {
        if cipher.data.is_none() {
            let record = serde_json::to_value(cipher).map_err(|_| Denied)?;
            return Ok(Some(Self::Separate(record)));
        }
        let mut context = client.internal.get_key_store().context();
        let content = sealed_content(&mut context, cipher)?;
        Ok(content.map(|(_, content)| Self::Sealed(content)))
    }

    pub(super) fn is_empty(&mut self, path: &[Key]) -> bool {
        match self {
            Self::Separate(record) => stored(record, path).is_null(),
            Self::Sealed(content) => {
                sealed_place(content, path).is_some_and(|value| value.is_null())
            }
        }
    }
}

fn builtin(view: &mut CipherView, slot: Slot) -> Option<Place<'_>> {
    let (group, key, value): (_, _, Held<'_>) = match view.r#type {
        _ if slot == Slot::Notes => {
            return Some(Place {
                path: vec![Key::Name("notes")],
                value: (&mut view.notes).into(),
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
            ("login", key, value.into())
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
            ("card", key, value.into())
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
            ("identity", key, value.into())
        }
        CipherType::BankAccount => {
            let account = view.bank_account.as_mut()?;
            let (key, value) = match slot {
                Slot::BankName => ("bankName", &mut account.bank_name),
                Slot::NameOnAccount => ("nameOnAccount", &mut account.name_on_account),
                Slot::AccountType => ("accountType", &mut account.account_type),
                Slot::AccountNumber => ("accountNumber", &mut account.account_number),
                Slot::RoutingNumber => ("routingNumber", &mut account.routing_number),
                Slot::BranchNumber => ("branchNumber", &mut account.branch_number),
                Slot::Pin => ("pin", &mut account.pin),
                Slot::SwiftCode => ("swiftCode", &mut account.swift_code),
                Slot::Iban => ("iban", &mut account.iban),
                Slot::BankContactPhone => ("bankContactPhone", &mut account.bank_contact_phone),
                _ => return None,
            };
            ("bankAccount", key, value.into())
        }
        CipherType::DriversLicense => {
            let license = view.drivers_license.as_mut()?;
            let (key, value) = match slot {
                Slot::FirstName => ("firstName", (&mut license.first_name).into()),
                Slot::MiddleName => ("middleName", (&mut license.middle_name).into()),
                Slot::LastName => ("lastName", (&mut license.last_name).into()),
                Slot::DateOfBirth => ("dateOfBirth", (&mut license.date_of_birth).into()),
                Slot::LicenseNumber => ("licenseNumber", (&mut license.license_number).into()),
                Slot::IssuingCountry => ("issuingCountry", (&mut license.issuing_country).into()),
                Slot::IssuingState => ("issuingState", (&mut license.issuing_state).into()),
                Slot::IssueDate => ("issueDate", (&mut license.issue_date).into()),
                Slot::ExpirationDate => ("expirationDate", (&mut license.expiration_date).into()),
                Slot::IssuingAuthority => {
                    ("issuingAuthority", (&mut license.issuing_authority).into())
                }
                Slot::LicenseClass => ("licenseClass", (&mut license.license_class).into()),
                _ => return None,
            };
            ("driversLicense", key, value)
        }
        CipherType::Passport => {
            let passport = view.passport.as_mut()?;
            let (key, value) = match slot {
                Slot::Surname => ("surname", (&mut passport.surname).into()),
                Slot::GivenName => ("givenName", (&mut passport.given_name).into()),
                Slot::DateOfBirth => ("dateOfBirth", (&mut passport.date_of_birth).into()),
                Slot::Sex => ("sex", (&mut passport.sex).into()),
                Slot::BirthPlace => ("birthPlace", (&mut passport.birth_place).into()),
                Slot::Nationality => ("nationality", (&mut passport.nationality).into()),
                Slot::IssuingCountry => ("issuingCountry", (&mut passport.issuing_country).into()),
                Slot::PassportNumber => ("passportNumber", (&mut passport.passport_number).into()),
                Slot::PassportType => ("passportType", (&mut passport.passport_type).into()),
                Slot::NationalIdentificationNumber => (
                    "nationalIdentificationNumber",
                    (&mut passport.national_identification_number).into(),
                ),
                Slot::IssuingAuthority => {
                    ("issuingAuthority", (&mut passport.issuing_authority).into())
                }
                Slot::IssueDate => ("issueDate", (&mut passport.issue_date).into()),
                Slot::ExpirationDate => ("expirationDate", (&mut passport.expiration_date).into()),
                _ => return None,
            };
            ("passport", key, value)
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
pub(super) fn place<'a>(view: &'a mut CipherView, target: &Target) -> Outcome<Place<'a>> {
    let Some(name) = &target.name else {
        return builtin(view, target.field).ok_or(Stop::from(Refusal::UnsupportedField));
    };
    if target.field != Slot::Custom || name.is_empty() {
        return Err(Denied.into());
    }
    let mut named = view
        .fields
        .iter_mut()
        .flatten()
        .enumerate()
        .filter(|(_, field)| field.name.as_ref() == Some(name));
    let (index, field) = named.next().ok_or(Refusal::FieldNotFound)?;
    if named.next().is_some() {
        return Err(Refusal::AmbiguousField.into());
    }
    if !matches!(
        field.r#type,
        FieldType::Text | FieldType::Boolean | FieldType::Hidden
    ) {
        return Err(Refusal::UnsupportedField.into());
    }
    Ok(Place {
        path: vec![Key::Name("fields"), Key::Index(index), Key::Name("value")],
        kind: Some(field.r#type),
        value: (&mut field.value).into(),
    })
}

/// One item while its values are being replaced.
pub(super) struct Edit<'a> {
    pub(super) client: &'a Client,
    pub(super) cipher: Cipher,
    pub(super) view: CipherView,
    pub(super) changed: CipherView,
    pub(super) written: Vec<Vec<Key>>,
    pub(super) stored: Stored,
    pub(super) history: Vec<PasswordHistoryView>,
    pub(super) now: DateTime<Utc>,
}

impl<'a> Edit<'a> {
    pub(super) async fn open(
        client: &'a Client,
        ciphers: Vec<Cipher>,
        now: DateTime<Utc>,
    ) -> Outcome<Edit<'a>> {
        let [cipher]: [Cipher; 1] = ciphers.try_into().map_err(|_| Denied)?;
        let view = verify(client, &cipher).await?;
        let stored = Stored::open(client, &cipher)?.ok_or(Refusal::UnsupportedItem)?;
        Ok(Edit {
            client,
            cipher,
            changed: view.clone(),
            view,
            written: Vec::new(),
            stored,
            history: Vec::new(),
            now,
        })
    }

    /// Replace one value. `accept` sees the custom field's type and whether a
    /// value exists. It decides on the new one without learning the old one.
    pub(super) fn write(
        &mut self,
        target: &Target,
        accept: impl FnOnce(Option<FieldType>, bool) -> Outcome<Option<String>>,
    ) -> Outcome<()> {
        if target.field == Slot::Name {
            let name = accept(None, true)?.filter(|name| !name.is_empty());
            self.changed.name = name.ok_or(Refusal::UnsupportedValue)?;
            self.written.push(vec![Key::Name("name")]);
            return Ok(());
        }
        let mut place = place(&mut self.changed, target)?;
        let old = place.value.get();
        if old.is_none() && !self.stored.is_empty(&place.path) {
            return Err(Refusal::UnsupportedItem.into());
        }
        let old = old.filter(|value| !value.is_empty());
        let new = accept(place.kind, old.is_some())?;
        place.value.set(new.as_deref())?;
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
                let login = self.changed.login.as_mut().ok_or(Denied)?;
                login.password_revision_date = Some(self.now);
                old
            }
            (_, Some(FieldType::Hidden)) => old.map(|value| {
                let name = target.name.as_deref().unwrap_or_default();
                history::entry(name, &value)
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

    /// Replace an SSH key. Its public key and fingerprint belong to the private
    /// key, so no caller can set them on their own.
    pub(super) fn write_key(&mut self, new: SshKeyView, overwrite: bool) -> Outcome<()> {
        let key = self.changed.ssh_key.as_mut();
        let key = key.ok_or(Refusal::UnsupportedField)?;
        let parts = [&key.private_key, &key.public_key, &key.fingerprint];
        if !overwrite && parts.iter().any(|part| !part.is_empty()) {
            return Err(Refusal::NotEmpty.into());
        }
        *key = new;
        for name in ["privateKey", "publicKey", "fingerprint"] {
            self.written
                .push(vec![Key::Name("sshKey"), Key::Name(name)]);
        }
        Ok(())
    }

    /// Encrypt what changed. The caller keeps the exact stored text of all
    /// other values, unless the item has only a single ciphertext.
    pub(super) async fn seal(mut self) -> Outcome<Value> {
        self.history.reverse();
        self.history.truncate(history::ENTRIES);
        if self.cipher.data.is_some() {
            return self.seal_content().await;
        }
        let mut context = self.client.internal.get_key_store().context();
        let key = item_key(&mut context, &self.cipher)?;
        let mut encrypt =
            |value: &Option<String>| -> Outcome<Value> { Ok(encrypted(&mut context, key, value)?) };
        let changed = serde_json::to_value(&self.changed).map_err(|_| Denied)?;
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
        let record = serde_json::to_value(&self.changed).map_err(|_| Denied)?;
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
            .map_err(|_| Denied)?;
        if !self.history.is_empty() {
            let earlier = self.changed.password_history.take().unwrap_or_default();
            self.history.extend(earlier);
            self.history.truncate(history::ENTRIES);
            self.changed.password_history = Some(self.history);
        }
        let edit = |content: &mut Cbor| {
            for (path, value) in values {
                *sealed_place(content, &path)? = Cbor::serialized(&value).ok()?;
            }
            if !entries.is_empty() {
                let history = list(content, "passwordHistory")?;
                history.splice(0..0, entries);
                history.truncate(history::ENTRIES);
            }
            Some(())
        };
        edit_sealed(self.client, self.cipher, &self.changed, edit).await
    }
}

fn encrypted(
    context: &mut KeyStoreContext<KeySlotIds>,
    key: SymmetricKeySlotId,
    value: &Option<String>,
) -> Result<Value, Denied> {
    let Some(value) = value else {
        return Ok(Value::Null);
    };
    let sealed = value.encrypt(context, key).map_err(|_| Denied)?;
    serde_json::to_value(sealed).map_err(|_| Denied)
}

pub(super) async fn earlier(
    client: &Client,
    cipher: &Cipher,
    old: Value,
) -> Outcome<(Cipher, CipherView)> {
    // A changed account key or item format leaves earlier copies unreadable.
    let old: Cipher =
        serde_json::from_value(old).map_err(|_| Stop::from(Refusal::UnreadableVersion))?;
    if old.id != cipher.id || old.r#type != cipher.r#type || old.organization_id.is_some() {
        return Err(Denied.into());
    }
    let view = verify(client, &old)
        .await
        .map_err(|_| Stop::from(Refusal::UnreadableVersion))?;
    Ok((old, view))
}
