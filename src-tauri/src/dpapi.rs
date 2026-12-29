use zeroize::Zeroizing;

use crate::error::{CredoraError, Result};

pub fn is_available() -> bool {
    cfg!(target_os = "windows")
}

#[cfg(target_os = "windows")]
pub fn protect_bytes(plaintext: &[u8], description: &str) -> Result<Vec<u8>> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let mut desc_utf16: Vec<u16> = description.encode_utf16().chain(std::iter::once(0)).collect();
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: plaintext.len() as u32,
        pbData: plaintext.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };

    // User-scoped DPAPI (never CRYPTPROTECT_LOCAL_MACHINE) — does not lock vault permanently to TPM.
    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            desc_utf16.as_ptr(),
            null(),
            null_mut(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    desc_utf16.fill(0);

    if ok == 0 || out_blob.pbData.is_null() {
        return Err(CredoraError::Crypto);
    }

    let protected = unsafe {
        std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize).to_vec()
    };
    unsafe {
        LocalFree(out_blob.pbData as _);
    }
    Ok(protected)
}

#[cfg(target_os = "windows")]
pub fn unprotect_bytes(ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: ciphertext.len() as u32,
        pbData: ciphertext.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };

    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            null_mut(),
            null(),
            null_mut(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pbData.is_null() {
        return Err(CredoraError::Crypto);
    }

    let slice = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
    let out = Zeroizing::new(slice.to_vec());
    unsafe {
        std::ptr::write_bytes(out_blob.pbData, 0, out_blob.cbData as usize);
        LocalFree(out_blob.pbData as _);
    }
    Ok(out)
}

#[cfg(not(target_os = "windows"))]
pub fn protect_bytes(_plaintext: &[u8], _description: &str) -> Result<Vec<u8>> {
    Err(CredoraError::InvalidInput(
        "Windows DPAPI protection is only available on Windows.".into(),
    ))
}

#[cfg(not(target_os = "windows"))]
pub fn unprotect_bytes(_ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    Err(CredoraError::InvalidInput(
        "Windows DPAPI protection is only available on Windows.".into(),
    ))
}

#[cfg(all(test, target_os = "windows"))]
mod tests {
    use super::*;

    #[test]
    fn dpapi_roundtrip_protects_and_unprotects() {
        let secret = b"credora-blackbox-dpapi-test-key!";
        let wrapped = protect_bytes(secret, "Credora BLACKBOX Test").unwrap();
        assert_ne!(wrapped.as_slice(), secret);
        let unwrapped = unprotect_bytes(&wrapped).unwrap();
        assert_eq!(unwrapped.as_slice(), secret);
    }
}
