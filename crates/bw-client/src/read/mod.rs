//! Read one verified snapshot of the enrolled account.

use std::collections::{HashMap, HashSet};

use bitwarden_core::Client;
use bitwarden_vault::{Cipher, CipherType, CipherView};
use recludat_core::{
    error::Denied,
    search::{Found, Search},
};
use serde_json::{Value, json};
use wire_types::MAX_ITEMS;

mod catalog;
mod code;
mod management;
mod newer;
mod search;
mod values;

pub(crate) use code::current_code;
pub(crate) use management::Read;

use self::{catalog::Catalog, newer::is_newer};
use crate::{
    Account,
    crypto::{unlock, verify},
};

/// One verified snapshot with the keys of its account.
pub(crate) struct Session {
    client: Client,
    ciphers: HashMap<String, Cipher>,
    management: Option<Read>,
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

    /// One kept copy, as `Read::open_copy` gives it.
    pub(crate) async fn copy(&self, copy: &str) -> Result<String, Denied> {
        let read = self.management.as_ref().ok_or(Denied)?;
        read.open_copy(&self.client, copy).await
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
    if account.ciphers.len() > MAX_ITEMS
        || account.change.is_some()
        || [
            account.catalog,
            account.values,
            account.management.is_some(),
        ]
        .into_iter()
        .filter(|mode| *mode)
        .count()
            > 1
    {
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
    // The rows that match, and how many items do not open.
    let mut search = match &account.management {
        Some(Read::Search { filter, .. }) => Some((Search::new(filter), 0_usize)),
        _ => None,
    };
    let mut catalog = match account.catalog {
        true => Some(Catalog::new(input)?),
        false => None,
    };
    let mut ciphers = HashMap::new();
    let mut seen = HashSet::new();
    for cipher in account.ciphers {
        let id = cipher.id.ok_or(Denied)?.to_string();
        if !seen.insert(id.clone())
            || cipher
                .organization_id
                .is_some_and(|id| !organizations.contains(&id))
        {
            return Err(Denied);
        }
        // The caller asks for values of these items only, and each opens then.
        if account.values {
            ciphers.insert(id, cipher);
            continue;
        }
        let view = match verify(&client, &cipher).await {
            Ok(view) => view,
            // One item of a newer type that does not open must not block the
            // account. Null keeps its place, so that the host can count it.
            Err(_) if is_newer(cipher.r#type) => {
                match (&mut search, &mut catalog) {
                    (Some((search, unopened)), _) => {
                        search.skip();
                        *unopened += 1;
                    }
                    (None, Some(catalog)) => catalog.offer(|| Value::Null)?,
                    (None, None) => items.push(Value::Null),
                }
                continue;
            }
            Err(error) => return Err(error),
        };
        if let Some(read) = &account.management {
            // Never retain a cipher for later field or signing operations on
            // a management snapshot.
            let detail = read.project(&view, &cipher, true)?;
            match &mut search {
                Some((search, _)) => search::offer(search, &detail)?,
                None => items.push(serde_json::to_value(detail).map_err(|_| Denied)?),
            }
        } else if let Some(catalog) = &mut catalog {
            // Nor on a catalog. It answers nothing else.
            catalog.offer(|| values::describe(&view))?;
        } else {
            items.push(values::describe(&view));
            ciphers.insert(id, cipher);
        }
    }
    let metadata = match (search, catalog) {
        (Some((search, unopened)), _) => {
            let Found { rows, scanned } = search.finish();
            json!({
                "securityVersion": version, "items": rows,
                "scanned": scanned, "unopened": unopened,
            })
        }
        (None, Some(catalog)) => json!({"securityVersion": version, "pages": catalog.finish()?}),
        (None, None) => json!({"securityVersion": version, "items": items}),
    };
    let metadata = metadata.to_string();
    Ok(Session {
        client,
        ciphers,
        management: account.management,
        metadata,
    })
}
