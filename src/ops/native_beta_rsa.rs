//! Historical NCA0 RSA-OAEP key-area compatibility.
//! LibHac fefa38ff: CryptoOld.DecryptRsaOaep (OAEP-SHA256, empty label).
//! No Nintendo or upstream private key material is part of this implementation.

use crate::keys::KeySet;
use anyhow::{Result, ensure};

#[cfg(windows)]
pub(crate) fn decrypt_nca0_key_area(ciphertext: &[u8], keys: &KeySet) -> Result<[u8; 32]> {
    use anyhow::Context;
    use windows::{Win32::Security::Cryptography::*, core::PCWSTR};
    ensure!(
        ciphertext.len() == 256,
        "Invalid NCA0 RSA ciphertext length"
    );
    // Windows RSA2 private blob is the standard big-endian (e,n,p,q)
    // representation after its six little-endian u32 header fields.
    // Source key bytes are explicitly supplied by the user's key file.
    let n = keys
        .prod_key("beta_nca0_rsa_modulus")
        .context("NCA0 RSA-OAEP modulus missing")?;
    let p = keys
        .prod_key("beta_nca0_rsa_prime1")
        .context("NCA0 RSA-OAEP prime1 missing")?;
    let q = keys
        .prod_key("beta_nca0_rsa_prime2")
        .context("NCA0 RSA-OAEP prime2 missing")?;
    let e = keys
        .prod_key("beta_nca0_rsa_public_exponent")
        .unwrap_or(&[1, 0, 1]);
    ensure!(
        n.len() == 256
            && n[0] & 0x80 != 0
            && p.len() == 128
            && q.len() == 128
            && p != q
            && !e.is_empty()
            && e.len() <= 8
            && e[0] != 0,
        "Invalid NCA0 RSA-2048 key parameters"
    );
    let mut blob = Vec::with_capacity(24 + e.len() + n.len() + p.len() + q.len());
    for word in [
        BCRYPT_RSAPRIVATE_MAGIC.0,
        2048,
        e.len() as u32,
        256,
        128,
        128,
    ] {
        blob.extend_from_slice(&word.to_le_bytes());
    }
    for value in [e, n, p, q] {
        blob.extend_from_slice(value);
    }
    struct Algorithm(BCRYPT_ALG_HANDLE);
    impl Drop for Algorithm {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = BCryptCloseAlgorithmProvider(self.0, 0);
                }
            }
        }
    }
    struct PrivateKey(BCRYPT_KEY_HANDLE);
    impl Drop for PrivateKey {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = BCryptDestroyKey(self.0);
                }
            }
        }
    }
    let mut alg = Algorithm(BCRYPT_ALG_HANDLE::default());
    let open = unsafe {
        BCryptOpenAlgorithmProvider(
            &mut alg.0,
            BCRYPT_RSA_ALGORITHM,
            PCWSTR::null(),
            BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS(0),
        )
    };
    if !open.is_ok() {
        blob.fill(0);
        anyhow::bail!("Windows RSA provider unavailable");
    }
    let mut key = PrivateKey(BCRYPT_KEY_HANDLE::default());
    let import =
        unsafe { BCryptImportKeyPair(alg.0, None, BCRYPT_RSAPRIVATE_BLOB, &mut key.0, &blob, 0) };
    blob.fill(0);
    ensure!(import.is_ok(), "NCA0 RSA private key import failed");
    let padding = BCRYPT_OAEP_PADDING_INFO {
        pszAlgId: BCRYPT_SHA256_ALGORITHM,
        pbLabel: std::ptr::null_mut(),
        cbLabel: 0,
    };
    let mut plain = [0u8; 256];
    let mut written = 0u32;
    let status = unsafe {
        BCryptDecrypt(
            key.0,
            Some(ciphertext),
            Some((&padding as *const BCRYPT_OAEP_PADDING_INFO).cast()),
            None,
            Some(&mut plain),
            &mut written,
            BCRYPT_PAD_OAEP,
        )
    };
    let result = if status.is_ok() && (32..=190).contains(&written) {
        Ok(plain[..32].try_into()?)
    } else {
        Err(anyhow::anyhow!(
            "NCA0 RSA-OAEP SHA256 key area decryption failed"
        ))
    };
    plain.fill(0);
    result
}

#[cfg(not(windows))]
pub(crate) fn decrypt_nca0_key_area(ciphertext: &[u8], _keys: &KeySet) -> Result<[u8; 32]> {
    ensure!(
        ciphertext.len() == 256,
        "Invalid NCA0 RSA ciphertext length"
    );
    anyhow::bail!("NCA0 RSA-OAEP requires the Windows native cryptography provider")
}
