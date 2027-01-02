//! Read one verified snapshot of the enrolled account.

use std::collections::{HashMap, HashSet};

use bitwarden_core::Client;
use bitwarden_vault::{Cipher, CipherType, CipherView};
use recludat_core::error::Denied;
use serde_json::{Value, json};
use wire_types::MAX_ITEMS;

mod code;
mod management;
mod newer;
mod values;

pub(crate) use code::current_code;
pub(crate) use management::Read;

use self::newer::is_newer;
use crate::{
    Account,
    crypto::{unlock, verify},
};

/// One verified snapshot with the keys of its account.
pub(crate) struct Session {
    client: Client,
    ciphers: HashMap<String, Cipher>,
    pub(crate) metadata: String,
}

impl Session {
    pub(super) async fn active(&self, id: &str) -> Result<CipherView, Denied> {
        let item = verify(&self.client, self.ciphers.get(id).ok_or(Denied)?).await?;
        if item.deleted_date.is_some() || item.archived_date.is_some() {
            return Err(Denied);
        }
        Ok(item)
    }

    pub(crate) async fn login(&self, id: &str) -> Result<CipherView, Denied> {
        let item = self.active(id).await?;
        if item.r#type != CipherType::Login {
            return Err(Denied);
        }
        Ok(item)
    }
}

pub(crate) async fn open(input: &str) -> Result<Session, Denied> {
    let account: Account = serde_json::from_str(input).map_err(|_| Denied)?;
    if account.ciphers.len() > MAX_ITEMS || account.change.is_some() {
        return Err(Denied);
    }
    let organizations: HashSet<_> = account
        .organizations
        .organization_keys
        .keys()
        .copied()
        .collect();
    let (client, version) = unlock(
        account.user,
        account.organizations,
        account.minimum_security_version,
    )
    .await?;
    let mut items = match &account.management {
        Some(read) => read.start(&client, account.ciphers.len())?,
        None => Vec::new(),
    };
    let mut ciphers = HashMap::new();
    let mut projected = HashSet::new();
    for cipher in account.ciphers {
        let id = cipher.id.ok_or(Denied)?.to_string();
        if ciphers.contains_key(&id)
            || cipher
                .organization_id
                .is_some_and(|id| !organizations.contains(&id))
        {
            return Err(Denied);
        }
        let view = match verify(&client, &cipher).await {
            Ok(view) => view,
            // One item of a newer type that does not open must not block the
            // account. Null keeps its place, so that the host can count it.
            Err(_) if is_newer(cipher.r#type) => {
                items.push(Value::Null);
                continue;
            }
            Err(error) => return Err(error),
        };
        if let Some(read) = &account.management {
            // Never retain a cipher for later field or signing operations on
            // a management snapshot.
            if !projected.insert(id) {
                return Err(Denied);
            }
            items.push(read.project(&view, &cipher)?);
        } else {
            items.push(values::describe(&view));
            ciphers.insert(id, cipher);
        }
    }
    let metadata = json!({"securityVersion": version, "items": items}).to_string();
    Ok(Session {
        client,
        ciphers,
        metadata,
    })
}
