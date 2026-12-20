//! Source-image verification for elevated installs from user-writable paths.
//!
//! The launching process hashes the running exe and its WinDivert collateral
//! files before UAC. The elevated child reads each file once into memory,
//! verifies its SHA-256 against the launcher's hash, and copies those exact
//! bytes to the protected install directory. A file swapped after UAC approval
//! therefore fails verification instead of being written.
//!
//! # What the hashes protect
//!
//! The hashes bind the elevated copy step to the exact bytes the launcher
//! inspected. They protect the sibling `WinDivert.dll` / `WinDivert64.sys`
//! files and the files written into the protected directory from being
//! swapped between the launcher's check and the elevated child's read.
//!
//! The launching exe itself is not authenticated by these hashes: a local
//! attacker who can replace the exe can also replace the hash arguments. The
//! exe is trusted through the UAC prompt (its path and publisher as shown by
//! Windows). Once copied, the elevated process loads `WinDivert.dll` only by
//! full path from the verified protected copy, never through the default DLL
//! search order.

use std::ffi::OsString;
use std::path::Path;

use windows::core::PCWSTR;
use windows::Win32::Security::Cryptography::{
    BCryptCloseAlgorithmProvider, BCryptCreateHash, BCryptDestroyHash, BCryptFinishHash,
    BCryptHashData, BCryptOpenAlgorithmProvider, BCRYPT_ALG_HANDLE, BCRYPT_HASH_HANDLE,
    BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS, BCRYPT_SHA256_ALGORITHM,
};

pub const EXE_SHA256_ARG: &str = "--source-sha256";
pub const DLL_SHA256_ARG: &str = "--dll-sha256";
pub const SYS_SHA256_ARG: &str = "--sys-sha256";
pub const MIGRATE_FIRST_ARG: &str = "--migrate-first";

pub const EXE_NAME: &str = "bosphorus.exe";
pub const DLL_NAME: &str = "WinDivert.dll";
pub const SYS_NAME: &str = "WinDivert64.sys";

fn value_after<'a>(args: &'a [String], key: &str) -> Option<&'a str> {
    args.iter()
        .position(|a| a == key)
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExpectedSourceHashes {
    pub exe: Option<String>,
    pub dll: Option<String>,
    pub sys: Option<String>,
}

impl ExpectedSourceHashes {
    pub fn from_args(args: &[String]) -> Self {
        Self {
            exe: value_after(args, EXE_SHA256_ARG).map(str::to_owned),
            dll: value_after(args, DLL_SHA256_ARG).map(str::to_owned),
            sys: value_after(args, SYS_SHA256_ARG).map(str::to_owned),
        }
    }

    /// Hash the exe the user launched and its sibling WinDivert files before
    /// UAC so the elevated child can verify what it reads.
    pub fn for_launch(exe_path: &Path) -> Result<Self, String> {
        let src_dir = exe_path
            .parent()
            .ok_or_else(|| "source executable has no parent directory".to_string())?;
        Ok(Self {
            exe: Some(sha256_file_hex(exe_path)?),
            dll: Some(sha256_file_hex(&src_dir.join(DLL_NAME))?),
            sys: Some(sha256_file_hex(&src_dir.join(SYS_NAME))?),
        })
    }

    pub fn append_to_args(&self, args: &mut Vec<OsString>) {
        for (key, value) in [
            (EXE_SHA256_ARG, &self.exe),
            (DLL_SHA256_ARG, &self.dll),
            (SYS_SHA256_ARG, &self.sys),
        ] {
            if let Some(value) = value {
                args.push(key.into());
                args.push(value.into());
            }
        }
    }
}

pub fn sha256_bytes(data: &[u8]) -> Result<[u8; 32], String> {
    let mut alg = BCRYPT_ALG_HANDLE::default();
    unsafe {
        BCryptOpenAlgorithmProvider(
            &mut alg,
            BCRYPT_SHA256_ALGORITHM,
            PCWSTR::null(),
            BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS(0),
        )
        .map_err(|e| format!("BCryptOpenAlgorithmProvider failed: {e}"))?;
    }
    let result = (|| -> Result<[u8; 32], String> {
        let mut hash = BCRYPT_HASH_HANDLE::default();
        unsafe {
            BCryptCreateHash(alg, &mut hash, None, None, 0)
                .map_err(|e| format!("BCryptCreateHash failed: {e}"))?;
        }
        let hash_result = (|| -> Result<[u8; 32], String> {
            if !data.is_empty() {
                unsafe {
                    BCryptHashData(hash, data, 0)
                        .map_err(|e| format!("BCryptHashData failed: {e}"))?;
                }
            }
            let mut out = [0u8; 32];
            unsafe {
                BCryptFinishHash(hash, &mut out, 0)
                    .map_err(|e| format!("BCryptFinishHash failed: {e}"))?;
            }
            Ok(out)
        })();
        unsafe {
            let _ = BCryptDestroyHash(hash);
        }
        hash_result
    })();
    unsafe {
        let _ = BCryptCloseAlgorithmProvider(alg, 0);
    }
    result
}

pub fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub fn sha256_hex(data: &[u8]) -> Result<String, String> {
    Ok(hex_lower(&sha256_bytes(data)?))
}

pub fn sha256_file_hex(path: &Path) -> Result<String, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    sha256_hex(&bytes)
}

pub fn verify_expected_hex(expected: Option<&str>, bytes: &[u8]) -> Result<(), String> {
    let Some(expected) = expected else {
        return Ok(());
    };
    let expected = expected.trim().to_ascii_lowercase();
    let actual = sha256_hex(bytes)?;
    if expected.is_empty() || expected != actual {
        return Err(format!("expected {expected}, got {actual}"));
    }
    Ok(())
}

pub fn read_verified_file(path: &Path, expected: Option<&str>) -> Result<Vec<u8>, String> {
    super::install_path::ensure_regular_file(path).map_err(|e| e.to_string())?;
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    verify_expected_hex(expected, &bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(bytes)
}

pub struct SourceFiles {
    pub exe: Vec<u8>,
    pub dll: Vec<u8>,
    pub sys: Vec<u8>,
}

impl SourceFiles {
    pub fn load(
        current_exe: &Path,
        src_dir: &Path,
        expected: &ExpectedSourceHashes,
    ) -> Result<Self, String> {
        Ok(Self {
            exe: read_verified_file(current_exe, expected.exe.as_deref())?,
            dll: read_verified_file(&src_dir.join(DLL_NAME), expected.dll.as_deref())?,
            sys: read_verified_file(&src_dir.join(SYS_NAME), expected.sys.as_deref())?,
        })
    }

    pub fn collateral(&self, name: &str) -> Option<&[u8]> {
        match name {
            DLL_NAME => Some(&self.dll),
            SYS_NAME => Some(&self.sys),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn sha256_matches_known_vector() {
        assert_eq!(
            sha256_hex(b"abc").unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"").unwrap(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn hash_args_round_trip_and_tampered_source_is_rejected() {
        let args = vec![
            "service".to_string(),
            "install".to_string(),
            EXE_SHA256_ARG.to_string(),
            "aa".repeat(32),
            DLL_SHA256_ARG.to_string(),
            "bb".repeat(32),
            SYS_SHA256_ARG.to_string(),
            "cc".repeat(32),
        ];
        let parsed = ExpectedSourceHashes::from_args(&args);
        assert_eq!(parsed.exe, Some("aa".repeat(32)));
        assert_eq!(parsed.dll, Some("bb".repeat(32)));
        assert_eq!(parsed.sys, Some("cc".repeat(32)));
        let mut out = Vec::new();
        parsed.append_to_args(&mut out);
        let out: Vec<String> = out
            .iter()
            .map(|value| value.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            out,
            vec![
                EXE_SHA256_ARG.to_string(),
                "aa".repeat(32),
                DLL_SHA256_ARG.to_string(),
                "bb".repeat(32),
                SYS_SHA256_ARG.to_string(),
                "cc".repeat(32),
            ]
        );

        let dir = std::env::temp_dir().join(format!(
            "bosphorus-source-verify-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("bosphorus.exe");
        std::fs::write(&file, b"approved-binary").unwrap();
        let expected = sha256_file_hex(&file).unwrap();
        assert_eq!(
            read_verified_file(&file, Some(&expected)).unwrap(),
            b"approved-binary"
        );

        // Simulate a swap between UAC approval and the elevated child's read.
        std::fs::write(&file, b"swapped-binary").unwrap();
        let err = read_verified_file(&file, Some(&expected)).unwrap_err();
        assert!(err.contains("expected"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn launch_hashes_verify_exact_exe_and_collateral_bytes() {
        let dir = std::env::temp_dir().join(format!(
            "bosphorus-source-files-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join(EXE_NAME);
        let dll = dir.join(DLL_NAME);
        let sys = dir.join(SYS_NAME);
        std::fs::write(&exe, b"exe-bytes").unwrap();
        std::fs::write(&dll, b"dll-bytes").unwrap();
        std::fs::write(&sys, b"sys-bytes").unwrap();
        let expected = ExpectedSourceHashes::for_launch(&exe).unwrap();
        let files = SourceFiles::load(&exe, &dir, &expected).unwrap();
        assert_eq!(files.exe, b"exe-bytes");
        assert_eq!(files.collateral(DLL_NAME).unwrap(), b"dll-bytes");
        assert_eq!(files.collateral(SYS_NAME).unwrap(), b"sys-bytes");

        // Any collateral swap after hashing is rejected before writing.
        std::fs::write(&dll, b"swapped-dll").unwrap();
        let err = SourceFiles::load(&exe, &dir, &expected).err().unwrap();
        assert!(err.contains("expected"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
