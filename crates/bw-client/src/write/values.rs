//! Replace chosen values of one item, or put back earlier ones.

use bitwarden_core::Client;
use bitwarden_ssh::import::import_key;
use bitwarden_vault::{FieldType, SshKeyView};
use chrono::{DateTime, Utc};
use recludat_core::{
    error::{Denied, Refusal, Stop},
    release,
    secret::Policy,
    totp, uri,
};
use serde::Deserialize;
use serde_json::Value;

use super::{
    Item, Written,
    edit::{Edit, Outcome, Slot, Stored, Target, earlier, place},
    field::generate_secret,
};
use crate::read::current_code;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Assignment {
    field: Slot,
    name: Option<String>,
    value: Option<String>,
    generate: Option<Policy>,
}

/// Read a private key as the official clients import one. They store it in the
/// OpenSSH format and without a passphrase.
pub(super) fn ssh_key(text: String) -> Option<SshKeyView> {
    import_key(text, None).ok().map(SshKeyView::from)
}

/// Whether the target is the field that releases the item to Workers. Its text
/// is checked before it is saved, because a mistake would show only once a
/// Worker signs in. An empty text takes the release back.
fn is_mark(target: &Target) -> bool {
    target.name.as_deref() == Some(release::MARK)
}

fn releases(text: &str) -> bool {
    text.is_empty() || release::parse(text).is_some()
}

/// Replace values with ones from the caller, or with generated ones.
pub(super) async fn set_values(
    client: &Client,
    item: Option<Item>,
    values: Vec<Assignment>,
    overwrite: bool,
    now: DateTime<Utc>,
) -> Outcome<Written> {
    let mut edit = Edit::open(client, item, now).await?;
    for Assignment {
        field,
        name,
        value,
        generate: policy,
    } in values
    {
        let generated = policy.is_some();
        let value = match policy {
            None => value,
            Some(_) if value.is_some() => return Err(Denied.into()),
            Some(policy) if field == Slot::Password => {
                Some(policy.generate(&mut bitwarden_random::rng())?)
            }
            Some(policy) if field == Slot::Custom => Some(generate_secret(&policy)?),
            Some(_) => return Err(Denied.into()),
        };
        if field == Slot::PrivateKey && name.is_none() {
            let key = value.and_then(ssh_key);
            edit.write_key(key.ok_or(Refusal::UnsupportedValue)?, overwrite)?;
            continue;
        }
        let target = Target { field, name };
        edit.write(&target, |kind, exists| {
            // An item read shows every other custom field.
            if generated && !matches!(kind, None | Some(FieldType::Hidden)) {
                return Err(Refusal::UnsupportedField.into());
            }
            if exists && !overwrite {
                return Err(Refusal::NotEmpty.into());
            }
            let Some(text) = value.as_deref() else {
                return Ok(value);
            };
            let valid = match (field, kind) {
                (Slot::Totp, _) => current_code(text, now.timestamp_millis() as f64).is_ok(),
                (_, Some(FieldType::Boolean)) => matches!(text, "true" | "false"),
                // Reading back would hide a code key in visible text.
                (_, Some(FieldType::Text)) => {
                    !uri::is_otp(text)
                        && !totp::is_seed(text)
                        && (!is_mark(&target) || releases(text))
                }
                _ => true,
            };
            valid
                .then_some(value)
                .ok_or(Stop::from(Refusal::UnsupportedValue))
        })?;
    }
    edit.seal().await
}

/// Put back values from an earlier copy of the same item, each into the place
/// that it came from. No value leaves this module in clear.
pub(super) async fn restore_values(
    client: &Client,
    item: Option<Item>,
    old: Value,
    targets: Vec<Target>,
    now: DateTime<Utc>,
) -> Outcome<Written> {
    let mut edit = Edit::open(client, item, now).await?;
    let (cipher, mut old) = earlier(client, &edit.cipher, old).await?;
    let unreadable = Stop::from(Refusal::UnreadableVersion);
    let mut stored = Stored::open(client, &cipher)?.ok_or(unreadable)?;
    for target in &targets {
        if target.field == Slot::Name {
            let name = old.name.clone();
            edit.write(target, |_, _| Ok(Some(name)))?;
            continue;
        }
        if target.field == Slot::PrivateKey && target.name.is_none() {
            let key = old.ssh_key.clone();
            edit.write_key(key.ok_or(Refusal::UnsupportedField)?, true)?;
            continue;
        }
        let from = place(&mut old, target)?;
        let value = from.value.get();
        if value.is_none() && !stored.is_empty(&from.path) {
            return Err(Refusal::UnreadableVersion.into());
        }
        edit.write(target, |kind, _| {
            // The owner may have hidden this field since then.
            if kind != from.kind {
                return Err(Refusal::FieldTypeChanged.into());
            }
            if is_mark(target)
                && kind == Some(FieldType::Text)
                && !value.as_deref().is_none_or(releases)
            {
                return Err(Refusal::UnsupportedValue.into());
            }
            Ok(value)
        })?;
    }
    edit.seal().await
}
