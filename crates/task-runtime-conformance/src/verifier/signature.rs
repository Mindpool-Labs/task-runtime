//! The check of the manifest signature against the trust store.

use super::report::SignatureOutcome;
use super::trust::KeyStore;
use task_runtime_core::ed25519::Signature;
use task_runtime_core::profile::validate_public_key;
use task_runtime_runtime::export::{signing_input, BundleManifest};

/// Checks the signature of a manifest.
///
/// The key comes from the trust store only. The bundle holds an identifier and a signature and
/// never a key. The signature is checked, with strict verification, over the digest that the
/// manifest has now, so a manifest that changed after the signature does not verify.
pub fn check(manifest: &BundleManifest, keys: Option<&KeyStore>) -> SignatureOutcome {
    let Some(signature) = &manifest.signature else {
        return SignatureOutcome::Unsigned;
    };
    let Some(keys) = keys else {
        return SignatureOutcome::KeyUntrusted("no trust store was given".to_owned());
    };
    let Some(text) = keys.key(&signature.key_id) else {
        return SignatureOutcome::KeyUntrusted(
            "the trust store holds no key with the identifier of the signature".to_owned(),
        );
    };
    let Ok(key) = validate_public_key(text) else {
        return SignatureOutcome::KeyUntrusted(
            "the key in the trust store fails the strict key check".to_owned(),
        );
    };
    let verified = (|| {
        let digest = manifest.digest().ok()?;
        let bytes = hex::decode(&signature.ed25519_hex).ok()?;
        let parsed = Signature::from_slice(&bytes).ok()?;
        key.verify_strict(&signing_input(&digest), &parsed).ok()
    })();
    if verified.is_some() {
        SignatureOutcome::Verified
    } else {
        SignatureOutcome::Forged
    }
}
