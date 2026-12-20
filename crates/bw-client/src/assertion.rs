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
use sha2::{Digest, Sha256};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use super::{Snapshot, denied};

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
        // Pateat requires UP, BE and BS. UV follows its configured policy.
        // Neither UP nor UV establishes that an interactive ceremony took place.
        if authenticator.len() != 37
            || hash.len() != 32
            || !matches!(authenticator[32..], [0x19 | 0x1d, 0, 0, 0, 0])
            || authenticator[..32] != Sha256::digest(rp.as_bytes())[..]
        {
            return Err(denied());
        }
        let item = self.login(id).await?;
        let credentials = item
            .login
            .and_then(|l| l.fido2_credentials)
            .ok_or_else(denied)?;
        let [c] = credentials.as_slice() else {
            return Err(denied());
        };
        if c.rp_id != rp
            || c.counter != "0"
            || c.key_type != "public-key"
            || c.key_algorithm != "ECDSA"
            || c.key_curve != "P-256"
        {
            return Err(denied());
        }
        let der = Zeroizing::new(
            [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD]
                .iter()
                .find_map(|engine| engine.decode(&c.key_value).ok())
                .ok_or_else(denied)?,
        );
        let key = SigningKey::from_pkcs8_der(&der).map_err(|_| denied())?;
        let signature: Signature = key
            .try_sign(&[authenticator, hash].concat())
            .map_err(|_| denied())?;
        Ok(signature.to_der().as_bytes().to_vec())
    }
}
