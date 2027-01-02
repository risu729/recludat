//! The item types that Bitwarden added after the first four.

use std::collections::BTreeMap;

use bitwarden_vault::{Cipher, CipherType, CipherView};
use recludat_core::{error::Denied, hidden::Hidden};
use serde_json::{Map, Value};

/// An item type that Bitwarden added after the first four.
pub(super) struct Newer {
    pub(super) r#type: CipherType,
    pub(super) name: &'static str,
    /// The properties that a client may read. Every other one stays behind.
    pub(super) shown: &'static [&'static str],
    pub(super) secret: Option<&'static str>,
}

pub(super) const NEWER: [Newer; 4] = [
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
pub(super) struct Properties {
    pub(super) shown: Option<Map<String, Value>>,
    pub(super) hidden: BTreeMap<&'static str, Option<Hidden>>,
    pub(super) unreadable: Vec<&'static str>,
}

impl Newer {
    /// Take only the named properties out of the SDK's object. The pinned SDK
    /// opens a bank account, license or passport leniently: a value that it
    /// cannot open is missing from the view, although the stored item has one.
    pub(super) fn read(&self, item: &CipherView, stored: &Cipher) -> Result<Properties, Denied> {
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
            _ => return Err(Denied),
        };
        let view = view.map_err(|_| Denied)?;
        let stored = stored.map_err(|_| Denied)?;
        // The object is null if the item has no content of its type.
        let text = |name| view.get(name).and_then(Value::as_str);
        let absent = |object: &Value, name| object.get(name).is_none_or(Value::is_null);
        let lost = |name| absent(&view, name) && !absent(&stored, name);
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
