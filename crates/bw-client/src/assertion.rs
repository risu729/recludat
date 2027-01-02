//! Private signing primitive called only by the in-Vault assertion builder.
//! The client has no interface for supplying a digest, flags or signing bytes.
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use p256::{
    ecdsa::{Signature, SigningKey, signature::Signer},
    pkcs8::DecodePrivateKey,
};
use recludat_core::error::Denied;
use sha2::{Digest, Sha256};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use super::{Snapshot, failed};

#[wasm_bindgen]
impl Snapshot {
    #[wasm_bindgen(js_name = signAssertion)]
    pub async fn sign_assertion(
        &self,
        id: &str,
        rp: &str,
        authenticator: &[u8],
        hash: &[u8],
    ) -> Result<Vec<u8>, JsValue> {
        let signature = self.sign(id, rp, authenticator, hash).await;
        signature.map_err(failed)
    }
}

impl Snapshot {
    async fn sign(
        &self,
        id: &str,
        rp: &str,
        authenticator: &[u8],
        hash: &[u8],
    ) -> Result<Vec<u8>, Denied> {
        // Pateat requires UP, BE and BS. UV follows its configured policy.
        // Neither UP nor UV establishes that an interactive ceremony took place.
        let expected = Sha256::digest(rp.as_bytes());
        if hash.len() != 32
            || !authenticator
                .strip_prefix(expected.as_slice())
                .is_some_and(|rest| matches!(rest, [0x19 | 0x1d, 0, 0, 0, 0]))
        {
            return Err(Denied);
        }
        let item = self.login(id).await?;
        let credentials = item.login.and_then(|l| l.fido2_credentials).ok_or(Denied)?;
        let [c] = credentials.as_slice() else {
            return Err(Denied);
        };
        if c.rp_id != rp
            || c.counter != "0"
            || c.key_type != "public-key"
            || c.key_algorithm != "ECDSA"
            || c.key_curve != "P-256"
        {
            return Err(Denied);
        }
        let der = Zeroizing::new(
            [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD]
                .iter()
                .find_map(|engine| engine.decode(&c.key_value).ok())
                .ok_or(Denied)?,
        );
        let key = SigningKey::from_pkcs8_der(&der).map_err(|_| Denied)?;
        let signature: Signature = key
            .try_sign(&[authenticator, hash].concat())
            .map_err(|_| Denied)?;
        Ok(signature.to_der().as_bytes().to_vec())
    }
}
