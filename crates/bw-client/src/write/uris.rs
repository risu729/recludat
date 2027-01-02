//! Edit the list of URIs of a login, or put back an earlier one.

use bitwarden_core::Client;
use bitwarden_crypto::{CompositeEncryptable, Decryptable};
use bitwarden_vault::{Cipher, CipherView, LoginUriView, LoginView};
use chrono::{DateTime, Utc};
use ciborium::Value as Cbor;
use recludat_core::{
    error::{Denied, Refusal},
    item::Record,
    uri,
};
use serde_json::{Value, json};

use super::{
    Item, Written,
    edit::{Edit, Outcome, earlier},
};
use crate::crypto::{edit_sealed, item_key, key_id, list, property};

/// The URIs in their stored order. The SDK leaves out one whose checksum is
/// missing or wrong when it opens a whole item, so the positions in a view can
/// differ from the stored ones.
fn stored_uris(client: &Client, cipher: &Cipher, view: &CipherView) -> Outcome<Vec<LoginUriView>> {
    let login = view.login.as_ref().ok_or(Refusal::UnsupportedField)?;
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
        .map_err(|_| Denied.into())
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
    item: Option<Item>,
    add: Vec<String>,
    remove: Vec<String>,
    now: DateTime<Utc>,
) -> Outcome<Written> {
    let edit = Edit::open(client, item, now).await?;
    let uris = stored_uris(client, &edit.cipher, &edit.view)?;
    let mut kept: Vec<_> = uris.iter().enumerate().collect();
    for unwanted in &remove {
        let before = kept.len();
        kept.retain(|(_, uri)| {
            let raw = uri.uri.as_deref();
            raw.and_then(uri::visible).as_ref() != Some(unwanted)
        });
        if kept.len() == before {
            return Err(Refusal::UriNotFound.into());
        }
    }
    // One that clients leave out does not count as already there.
    let shown = edit.view.login.iter().flat_map(|login| &login.uris);
    let shown: Vec<_> = shown.flatten().filter_map(|uri| uri.uri.as_ref()).collect();
    let added: Vec<LoginUriView> = add
        .into_iter()
        .filter(|uri| {
            !shown.contains(&uri) || !kept.iter().any(|(_, old)| old.uri.as_ref() == Some(uri))
        })
        .map(|uri| LoginUriView {
            uri: Some(uri),
            r#match: None,
            uri_checksum: None,
        })
        .collect();
    if added.is_empty() && kept.len() == uris.len() {
        return Ok(Written::Unchanged);
    }
    let kept = kept.into_iter().map(|(index, _)| index).collect();
    seal_uris(edit, kept, with_checksums(added)).await
}

/// Put back the complete list of URIs from an earlier copy, together with the
/// match rule of each one.
pub(super) async fn restore_uris(
    client: &Client,
    item: Option<Item>,
    old: Value,
    now: DateTime<Utc>,
) -> Outcome<Written> {
    let edit = Edit::open(client, item, now).await?;
    let (old, view) = earlier(client, &edit.cipher, old).await?;
    let uris = if old.data.is_none() && edit.cipher.data.is_none() {
        // A URI with a wrong checksum comes back as it was. Clients go on
        // leaving it out.
        stored_uris(client, &old, &view)?
    } else {
        let login = view.login.ok_or(Refusal::UnsupportedField)?;
        with_checksums(login.uris.unwrap_or_default())
    };
    seal_uris(edit, Vec::new(), uris).await
}

/// `kept` holds positions in the stored list, whose ciphertext stays as it is.
async fn seal_uris(
    mut edit: Edit<'_>,
    kept: Vec<usize>,
    added: Vec<LoginUriView>,
) -> Outcome<Written> {
    if edit.cipher.data.is_some() {
        let entries = added
            .iter()
            .map(|uri| Cbor::serialized(&json!({ "uri": uri.uri, "match": uri.r#match })))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| Denied)?;
        let login = edit.changed.login.as_mut().ok_or(Denied)?;
        let uris = login.uris.take().unwrap_or_default();
        let retained = kept.iter().filter_map(|index| uris.get(*index).cloned());
        login.uris = Some(retained.chain(added).collect());
        let write = |content: &mut Cbor| {
            let uris = list(property(content, "typeData")?, "uris")?;
            let retained: Option<Vec<_>> = kept.iter().map(|i| uris.get(*i).cloned()).collect();
            *uris = retained?.into_iter().chain(entries).collect();
            Some(())
        };
        let sealed = edit_sealed(edit.client, edit.cipher, &edit.changed, write).await?;
        return Ok(Written::sealed(sealed)?);
    }
    let mut context = edit.client.internal.get_key_store().context();
    let key = item_key(&mut context, &edit.cipher)?;
    let mut login = edit.record.get("login").cloned().ok_or(Denied)?;
    let login_record = login.as_object_mut().ok_or(Denied)?;
    let old = login_record.remove("uris").unwrap_or_default();
    let kept = kept.into_iter().map(|index| old.get(index).cloned());
    let mut uris = kept.collect::<Option<Vec<Value>>>().ok_or(Denied)?;
    for uri in added {
        let sealed = uri
            .encrypt_composite(&mut context, key)
            .map_err(|_| Denied)?;
        uris.push(serde_json::to_value(sealed).map_err(|_| Denied)?);
    }
    login_record.insert("uris".into(), uris.into());
    let next = Record::from_iter([("login".into(), login)]);
    Ok(Written::replaced(next, key_id(&context))?)
}
