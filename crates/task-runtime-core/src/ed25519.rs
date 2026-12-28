//! Fixed-size Ed25519 keys and signatures shared by the runtime surfaces.
use neuronedge_os_crypto_fips::{FipsEd25519Signer, FipsEd25519Verifier, HardwarePublicKey};
use neuronedge_os_crypto_traits::{CryptoError, Ed25519Signer, Ed25519Verifier};
use std::sync::Arc;
use zeroize::Zeroizing;

/// An Ed25519 private key held by the provider.
#[derive(Clone, Debug)]
pub struct SigningKey(Arc<FipsEd25519Signer>);
/// An encoded Ed25519 public key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifyingKey([u8; 32]);
/// A fixed-length signature.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Signature([u8; 64]);

/// Import a seed as an RFC 8410 PKCS#8 PrivateKeyInfo.
pub fn import_seed(id: &str, seed: &[u8]) -> Result<FipsEd25519Signer, CryptoError> {
    if seed.len() != 32 {
        return Err(CryptoError::InvalidKey);
    }
    let mut der = Zeroizing::new([0u8; 48]);
    der[..16].copy_from_slice(&[
        0x30, 46, 2, 1, 0, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 4, 34, 4, 32,
    ]);
    der[16..].copy_from_slice(seed);
    FipsEd25519Signer::from_pkcs8(id, &der[..])
}
impl SigningKey {
    /// Import a 32-byte seed.
    pub fn from_bytes(seed: &[u8; 32]) -> Self {
        Self(Arc::new(
            import_seed("runtime", seed).expect("fixed-width Ed25519 seed"),
        ))
    }
    /// Corresponding public key.
    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey(self.0.public_key())
    }
}
/// Sign exact protocol bytes.
pub trait Signer {
    /// Compute a deterministic signature.
    fn sign(&self, message: &[u8]) -> Signature;
}
impl Signer for SigningKey {
    fn sign(&self, message: &[u8]) -> Signature {
        Signature(self.0.sign(message).expect("initialized Ed25519 signer"))
    }
}
impl Signature {
    /// Parse exactly 64 bytes.
    pub fn from_slice(b: &[u8]) -> Result<Self, CryptoError> {
        Ok(Self(
            b.try_into().map_err(|_| CryptoError::InvalidSignature)?,
        ))
    }
    /// Wrap fixed-width bytes.
    pub fn from_bytes(b: &[u8; 64]) -> Self {
        Self(*b)
    }
    /// Return the signature bytes.
    pub fn to_bytes(self) -> [u8; 64] {
        self.0
    }
}
impl VerifyingKey {
    /// Refuse noncanonical and small-order encodings.
    pub fn from_bytes(b: &[u8; 32]) -> Result<Self, CryptoError> {
        let key = Self(*b);
        if key.is_weak() {
            return Err(CryptoError::InvalidKey);
        }
        Ok(key)
    }
    /// Check the provider's enrollment constraints.
    pub fn is_weak(&self) -> bool {
        HardwarePublicKey::from_enrolled_bytes(
            &HardwarePublicKey::Ed25519(self.0).to_enrolled_bytes(),
        )
        .is_err()
    }
    /// Borrow the encoded point.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
    /// Copy the encoded point.
    pub fn to_bytes(self) -> [u8; 32] {
        self.0
    }
    /// Verify both point encodings and the signature equation.
    pub fn verify_strict(&self, message: &[u8], signature: &Signature) -> Result<(), CryptoError> {
        Self::from_bytes(
            signature
                .0
                .first_chunk()
                .ok_or(CryptoError::InvalidSignature)?,
        )?;
        FipsEd25519Verifier.verify(&self.0, message, &signature.0)
    }
    // Public trust enrollment only. The RFC 7748 Montgomery ladder computes
    // [L]P in projective coordinates. Only a point of prime order maps to
    // infinity (Z=0) for the odd subgroup order L. Small orders are excluded above.
    pub(crate) fn is_torsion_free(&self) -> bool {
        use crypto_bigint::{impl_modulus, modular::constant_mod::Residue, U256};
        impl_modulus!(
            Prime,
            U256,
            "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed"
        );
        type F = Residue<Prime, 4>;
        let mut bytes = self.0;
        bytes[31] &= 127;
        let y = F::new(&U256::from_le_slice(&bytes));
        let u = (F::ONE + y) * (F::ONE - y).invert().0;
        let order =
            U256::from_be_hex("1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed");
        let a24 = F::new(&U256::from_u64(121665));
        let (mut x, mut z, mut xx, mut zz) = (F::ONE, F::ZERO, u, F::ONE);
        for i in (0..253).rev() {
            let swap = order.bit_vartime(i);
            if swap {
                std::mem::swap(&mut x, &mut xx);
                std::mem::swap(&mut z, &mut zz);
            }
            let (a, b) = (x + z, x - z);
            let (aa, bb) = (a * a, b * b);
            let e = aa - bb;
            let (da, cb) = ((xx - zz) * a, (xx + zz) * b);
            xx = (da + cb) * (da + cb);
            zz = u * (da - cb) * (da - cb);
            x = aa * bb;
            z = e * (aa + a24 * e);
            if swap {
                std::mem::swap(&mut x, &mut xx);
                std::mem::swap(&mut z, &mut zz);
            }
        }
        z == F::ZERO && x != F::ZERO
    }
}
