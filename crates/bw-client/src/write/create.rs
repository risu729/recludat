//! Encrypt a new personal item.

use bitwarden_core::Client;
use bitwarden_vault::{
    Cipher, CipherRepromptType, CipherType, CipherView, FolderId, VaultClientExt,
};
use chrono::{DateTime, Utc};
use recludat_core::{error::Denied, item::finish};
use serde_json::{Value, json};

use super::Written;
use crate::crypto::{comparable, verify};

/// A personal item without any content of its type.
pub(super) fn new_item(
    name: String,
    notes: Option<String>,
    folder_id: Option<FolderId>,
    now: DateTime<Utc>,
) -> CipherView {
    CipherView {
        id: None,
        organization_id: None,
        folder_id,
        collection_ids: Vec::new(),
        key: None,
        name,
        notes,
        r#type: CipherType::SecureNote,
        login: None,
        identity: None,
        card: None,
        secure_note: None,
        ssh_key: None,
        bank_account: None,
        drivers_license: None,
        passport: None,
        favorite: false,
        reprompt: CipherRepromptType::None,
        organization_use_totp: false,
        edit: true,
        permissions: None,
        view_password: true,
        local_data: None,
        attachments: None,
        attachment_decryption_failures: None,
        fields: None,
        password_history: None,
        creation_date: now,
        deleted_date: None,
        revision_date: now,
        archived_date: None,
        partial: false,
    }
}

pub(super) async fn create(client: &Client, view: CipherView) -> Result<Written, Denied> {
    let (cipher, key_id) = seal(client, view.clone()).await?;
    if comparable(&verify(client, &cipher).await?) != comparable(&view) {
        return Err(Denied);
    }
    // Only ciphertext and the public shape of a new item.
    let Value::Object(mut request) = json!({
        "type": cipher.r#type,
        "folderId": cipher.folder_id,
        "favorite": false,
        "reprompt": cipher.reprompt,
        "key": cipher.key,
        "name": cipher.name,
        "notes": cipher.notes,
        "data": cipher.data,
        "encryptedByKeyId": key_id,
    }) else {
        return Err(Denied);
    };
    let (kind, content) = match cipher.r#type {
        CipherType::Login => ("login", json!(cipher.login)),
        CipherType::SecureNote => ("secureNote", json!(cipher.secure_note)),
        CipherType::Card => ("card", json!(cipher.card)),
        CipherType::Identity => ("identity", json!(cipher.identity)),
        CipherType::SshKey => ("sshKey", json!(cipher.ssh_key)),
        CipherType::BankAccount => ("bankAccount", json!(cipher.bank_account)),
        CipherType::DriversLicense => ("driversLicense", json!(cipher.drivers_license)),
        CipherType::Passport => ("passport", json!(cipher.passport)),
    };
    request.insert(kind.into(), content);
    Ok(Written::Created(finish(request)))
}

/// Encrypt with the format that the SDK selects for this account and prove
/// that the result opens to the same item before anything can be sent.
async fn seal(client: &Client, view: CipherView) -> Result<(Cipher, Option<String>), Denied> {
    let sealed = client
        .vault()
        .ciphers()
        .encrypt(view)
        .await
        .map_err(|_| Denied)?;
    Ok((sealed.cipher, sealed.encrypted_by_key_id))
}
