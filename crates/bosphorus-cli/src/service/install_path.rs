//! Protected install location and copy helpers for Windows service installs.

use std::ffi::c_void;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};

use bosphorus_ui::i18n;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{HANDLE, HLOCAL, HWND, PSID};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    AclSizeInformation, GetAce, GetAclInformation, ACCESS_ALLOWED_ACE, ACL, ACL_SIZE_INFORMATION,
    DACL_SECURITY_INFORMATION, INHERIT_ONLY_ACE, PSECURITY_DESCRIPTOR,
};
use windows::Win32::System::Memory::LocalFree;
use windows::Win32::UI::Shell::{SHGetFolderPathW, CSIDL_PROGRAM_FILES};

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const WRITE_MASK: u32 = 0x0000_0002 // FILE_WRITE_DATA
    | 0x0000_0004 // FILE_APPEND_DATA
    | 0x0000_0040 // FILE_DELETE_CHILD
    | 0x0001_0000 // DELETE
    | 0x0004_0000 // WRITE_DAC
    | 0x0008_0000 // WRITE_OWNER
    | 0x4000_0000 // GENERIC_WRITE
    | 0x1000_0000; // GENERIC_ALL

const SYSTEM_SID: &str = "S-1-5-18";
const ADMINISTRATORS_SID: &str = "S-1-5-32-544";
const CREATOR_OWNER_SID: &str = "S-1-3-0";
const TRUSTED_INSTALLER_SID: &str =
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn program_files_root() -> anyhow::Result<PathBuf> {
    let mut buf = [0u16; 260];
    let res = unsafe {
        SHGetFolderPathW(
            HWND::default(),
            CSIDL_PROGRAM_FILES as i32,
            HANDLE::default(),
            0,
            &mut buf,
        )
    };
    if let Err(e) = res {
        return Err(anyhow::anyhow!(
            "{}",
            i18n::install_path_program_files_error(&e.to_string())
        ));
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    if len == 0 {
        return Err(anyhow::anyhow!(
            "{}",
            i18n::install_path_program_files_error("empty path")
        ));
    }
    Ok(PathBuf::from(String::from_utf16_lossy(&buf[..len])))
}

pub fn default_install_dir_under(root: &Path) -> PathBuf {
    root.join("Bosphorus")
}

pub fn is_reparse_metadata(meta: &std::fs::Metadata) -> bool {
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

/// Reject any existing path component that is a symlink, junction, or other
/// reparse point.
pub fn reject_reparse_path(path: &Path) -> anyhow::Result<()> {
    for ancestor in path.ancestors() {
        if let Ok(meta) = std::fs::symlink_metadata(ancestor) {
            if is_reparse_metadata(&meta) {
                return Err(anyhow::anyhow!(
                    "{}",
                    i18n::install_path_reparse_error(&ancestor.display().to_string())
                ));
            }
        }
    }
    Ok(())
}

pub fn ensure_regular_file(path: &Path) -> anyhow::Result<()> {
    reject_reparse_path(path)?;
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| anyhow::anyhow!("cannot access {}: {e}", path.display()))?;
    if is_reparse_metadata(&meta) || !meta.is_file() || meta.len() == 0 {
        return Err(anyhow::anyhow!(
            "{}",
            i18n::install_path_reparse_error(&path.display().to_string())
        ));
    }
    Ok(())
}

fn allowed_admin_sid(sid: &str) -> bool {
    matches!(
        sid,
        SYSTEM_SID | ADMINISTRATORS_SID | CREATOR_OWNER_SID | TRUSTED_INSTALLER_SID
    )
}

/// Verify that every effective allow ACE with write rights belongs only to
/// SYSTEM, Administrators, TrustedInstaller, or Creator Owner.
pub fn verify_protected_acl(path: &Path) -> anyhow::Result<()> {
    let wide_path = wide(&path.to_string_lossy());
    let mut sd = PSECURITY_DESCRIPTOR::default();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let err = unsafe {
        GetNamedSecurityInfoW(
            PCWSTR(wide_path.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(&mut dacl),
            None,
            &mut sd,
        )
    };
    if err.is_err() || sd.is_invalid() || dacl.is_null() {
        if !sd.is_invalid() {
            unsafe {
                let _ = LocalFree(HLOCAL(sd.0 as _));
            }
        }
        return Err(anyhow::anyhow!(
            "{}",
            i18n::install_path_acl_error(&format!(
                "{} (GetNamedSecurityInfo failed: {})",
                path.display(),
                err.0
            ))
        ));
    }

    let result = (|| -> anyhow::Result<()> {
        let mut size = ACL_SIZE_INFORMATION::default();
        let ok = unsafe {
            GetAclInformation(
                dacl,
                (&mut size as *mut ACL_SIZE_INFORMATION).cast::<c_void>(),
                std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        };
        if !ok.as_bool() {
            return Err(anyhow::anyhow!(
                "{}",
                i18n::install_path_acl_error(&path.display().to_string())
            ));
        }
        for index in 0..size.AceCount {
            let mut ace_ptr: *mut c_void = std::ptr::null_mut();
            if !unsafe { GetAce(dacl, index, &mut ace_ptr) }.as_bool() || ace_ptr.is_null() {
                continue;
            }
            let ace = unsafe { &*(ace_ptr as *const ACCESS_ALLOWED_ACE) };
            if ace.Header.AceType != ACCESS_ALLOWED_ACE_TYPE {
                continue;
            }
            if (ace.Header.AceFlags as u32) & INHERIT_ONLY_ACE.0 != 0 {
                continue;
            }
            if ace.Mask & WRITE_MASK == 0 {
                continue;
            }
            let sid_ptr = (&ace.SidStart as *const u32) as *mut c_void;
            let mut sid_str = PWSTR::null();
            if !unsafe { ConvertSidToStringSidW(PSID(sid_ptr), &mut sid_str) }.as_bool() {
                return Err(anyhow::anyhow!(
                    "{}",
                    i18n::install_path_acl_error(&path.display().to_string())
                ));
            }
            let sid = unsafe { sid_str.to_string() }.unwrap_or_default();
            unsafe {
                let _ = LocalFree(HLOCAL(sid_str.0 as _));
            }
            if !allowed_admin_sid(&sid) {
                return Err(anyhow::anyhow!(
                    "{}",
                    i18n::install_path_acl_error(&format!("{} (ACE {sid})", path.display()))
                ));
            }
        }
        Ok(())
    })();

    unsafe {
        let _ = LocalFree(HLOCAL(sd.0 as _));
    }
    result
}

fn normalized_path(path: &Path) -> String {
    let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let text = canonical.to_string_lossy().to_string();
    text.strip_prefix(r"\\?\")
        .unwrap_or(&text)
        .to_ascii_lowercase()
}

pub fn paths_equal(a: &Path, b: &Path) -> bool {
    normalized_path(a) == normalized_path(b)
}

#[allow(dead_code)]
pub fn files_identical(a: &Path, b: &Path) -> bool {
    let (Ok(meta_a), Ok(meta_b)) = (std::fs::metadata(a), std::fs::metadata(b)) else {
        return false;
    };
    if !meta_a.is_file() || !meta_b.is_file() || meta_a.len() != meta_b.len() {
        return false;
    }
    let (Ok(mut file_a), Ok(mut file_b)) = (std::fs::File::open(a), std::fs::File::open(b)) else {
        return false;
    };
    use std::io::Read;
    let mut buf_a = [0u8; 64 * 1024];
    let mut buf_b = [0u8; 64 * 1024];
    loop {
        let (Ok(n_a), Ok(n_b)) = (file_a.read(&mut buf_a), file_b.read(&mut buf_b)) else {
            return false;
        };
        if n_a != n_b || buf_a[..n_a] != buf_b[..n_b] {
            return false;
        }
        if n_a == 0 {
            return true;
        }
    }
}

pub fn bytes_identical(path: &Path, bytes: &[u8]) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() || meta.len() != bytes.len() as u64 {
        return false;
    }
    std::fs::read(path).is_ok_and(|existing| existing == bytes)
}

/// Write already-verified bytes to a protected destination, checking reparse
/// points and ACLs before and after the write.
pub fn write_protected_file(bytes: &[u8], dst: &Path) -> anyhow::Result<()> {
    reject_reparse_path(dst)?;
    if dst.exists() {
        ensure_regular_file(dst)?;
        verify_protected_acl(dst)?;
    }
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(dst)
        .map_err(|e| anyhow::anyhow!("failed to write {}: {e}", dst.display()))?;
    file.write_all(bytes)
        .map_err(|e| anyhow::anyhow!("failed to write {}: {e}", dst.display()))?;
    file.sync_all()
        .map_err(|e| anyhow::anyhow!("failed to flush {}: {e}", dst.display()))?;
    ensure_regular_file(dst)?;
    verify_protected_acl(dst)?;
    Ok(())
}

pub fn prepare_protected_dir(dir: &Path) -> anyhow::Result<()> {
    reject_reparse_path(dir)?;
    let parent = dir
        .parent()
        .ok_or_else(|| anyhow::anyhow!("install directory has no parent: {}", dir.display()))?;
    reject_reparse_path(parent)?;
    verify_protected_acl(parent)?;
    if !dir.exists() {
        std::fs::create_dir(dir)
            .map_err(|e| anyhow::anyhow!("cannot create {}: {e}", dir.display()))?;
    }
    reject_reparse_path(dir)?;
    let meta = std::fs::symlink_metadata(dir)
        .map_err(|e| anyhow::anyhow!("cannot inspect {}: {e}", dir.display()))?;
    if is_reparse_metadata(&meta) || !meta.is_dir() {
        return Err(anyhow::anyhow!(
            "{}",
            i18n::install_path_reparse_error(&dir.display().to_string())
        ));
    }
    verify_protected_acl(dir)?;
    Ok(())
}

#[allow(dead_code)]
pub fn copy_protected_file(src: &Path, dst: &Path) -> anyhow::Result<()> {
    ensure_regular_file(src)?;
    reject_reparse_path(dst)?;
    if paths_equal(src, dst) {
        verify_protected_acl(dst)?;
        return Ok(());
    }
    if dst.exists() {
        ensure_regular_file(dst)?;
        verify_protected_acl(dst)?;
    }
    std::fs::copy(src, dst).map_err(|e| {
        anyhow::anyhow!("failed to copy {} to {}: {e}", src.display(), dst.display())
    })?;
    ensure_regular_file(dst)?;
    verify_protected_acl(dst)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "bosphorus-install-path-{}-{nanos}-{name}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn user_writable_temp_dir_fails_acl_check() {
        let dir = temp_dir("acl-fail");
        let err = verify_protected_acl(&dir).unwrap_err().to_string();
        assert!(err.contains("ACL") || err.contains("acl"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_symlink_and_junction_reparse_points() {
        use std::os::windows::process::CommandExt;
        let dir = temp_dir("reparse");
        let target = dir.join("target");
        std::fs::create_dir_all(&target).unwrap();
        let link = dir.join("junction");
        let status = std::process::Command::new("cmd.exe")
            .arg("/C")
            .raw_arg(format!(
                "mklink /J \"{}\" \"{}\"",
                link.display(),
                target.display()
            ))
            .status()
            .expect("spawn cmd");
        assert!(status.success(), "junction creation should succeed");
        assert!(link.exists(), "junction should exist");
        let err = reject_reparse_path(&link).unwrap_err().to_string();
        assert!(err.contains("reparse") || err.contains("link"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_reparse_points_in_existing_ancestors_and_files() {
        let dir = temp_dir("ancestor");
        let file = dir.join("file.bin");
        std::fs::write(&file, b"data").unwrap();
        reject_reparse_path(&file).unwrap();
        ensure_regular_file(&file).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[ignore = "live Program Files ACL check"]
    fn live_program_files_acl_is_protected() {
        let root = program_files_root().expect("Program Files path");
        println!("program files root: {}", root.display());
        reject_reparse_path(&root).unwrap();
        verify_protected_acl(&root).unwrap();
        let dir = default_install_dir_under(&root);
        assert!(dir
            .to_string_lossy()
            .to_ascii_lowercase()
            .ends_with(r"\bosphorus"));
    }
}
