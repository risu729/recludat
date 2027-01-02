//! Everything that needs the account's keys: opening them, checking that an item
//! decrypts, editing a sealed item and signing.

use std::collections::HashMap;

use bitwarden_core::{
    Client,
    key_management::{
        PrivateKeySlotId,
        crypto::{InitOrgCryptoRequest, InitUserCryptoMethod, InitUserCryptoRequest},
    },
};
use bitwarden_vault::{Cipher, CipherView, VaultClientExt};
use recludat_core::error::Denied;

mod assertion;
mod sealed;

pub(crate) use sealed::{
    comparable, edit_sealed, item_key, key_id, list, property, sealed_content,
};

/// Open the enrolled user's keys. The caller has bound this encrypted
/// envelope to an enrollment and has supplied the corresponding key
/// privately. Reject every other unlock mode.
pub(crate) async fn unlock(
    user: InitUserCryptoRequest,
    keys: InitOrgCryptoRequest,
    minimum: u64,
) -> Result<(Client, u64), Denied> {
    if !matches!(user.method, InitUserCryptoMethod::DecryptedKey { .. })
        || user.upgrade_token.is_some()
        || user.user_id.is_none()
        || !matches!(minimum, 1 | 2)
    {
        return Err(Denied);
    }
    let client = Client::new(None);
    client
        .flags()
        .load(HashMap::from([("strict-cipher-decryption".into(), true)]))
        .await;
    if !client.flags().get().await.strict_cipher_decryption {
        return Err(Denied);
    }
    client
        .crypto()
        .initialize_user_crypto(user)
        .await
        .map_err(|_| Denied)?;
    let version = {
        let ctx = client.internal.get_key_store().context();
        // The upstream V1 initializer tolerates an unreadable private key.
        // Require the key to have opened, as Pateat does.
        if !ctx.has_private_key(PrivateKeySlotId::UserPrivateKey) {
            return Err(Denied);
        }
        ctx.get_security_state_version()
    };
    if version < minimum || version > 2 {
        return Err(Denied);
    }
    if !keys.organization_keys.is_empty() {
        client
            .crypto()
            .initialize_org_crypto(keys)
            .await
            .map_err(|_| Denied)?;
    }
    Ok((client, version))
}

pub(crate) async fn verify(client: &Client, cipher: &Cipher) -> Result<CipherView, Denied> {
    let view = client
        .vault()
        .ciphers()
        .decrypt(cipher.clone())
        .await
        .map_err(|_| Denied)?;
    let expected = cipher
        .login
        .as_ref()
        .and_then(|l| l.fido2_credentials.as_ref());
    let actual = view
        .login
        .as_ref()
        .and_then(|l| l.fido2_credentials.as_ref());
    if view.id != cipher.id
        || view.partial
        || view
            .attachment_decryption_failures
            .as_ref()
            .is_some_and(|f| !f.is_empty())
        || expected.is_some_and(|e| e.len() != actual.map_or(0, Vec::len))
    {
        return Err(Denied);
    }
    Ok(view)
}
