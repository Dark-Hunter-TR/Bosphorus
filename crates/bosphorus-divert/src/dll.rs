//! Runtime loader for `WinDivert.dll`.
//!
//! The binary has no static import of WinDivert: every API call resolves the
//! DLL explicitly by full path next to the running executable. For the
//! installed service that is the verified protected copy in `%ProgramFiles%`;
//! the elevated installer's own driver preflight separately loads the
//! protected `dest_dir\WinDivert.dll` by full path before any driver call.

use std::ffi::{c_char, c_void, CStr, OsStr};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use windivert_sys::address::WINDIVERT_ADDRESS;
use windivert_sys::{
    ChecksumFlags, WinDivertFlags, WinDivertLayer, WinDivertParam, WinDivertShutdownMode,
};
use windows::core::{PCSTR, PCWSTR};
use windows::Win32::Foundation::{BOOL, HANDLE, HMODULE};
use windows::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
};

pub(crate) struct WinDivertApi {
    pub open: unsafe extern "C" fn(*const c_char, WinDivertLayer, i16, WinDivertFlags) -> HANDLE,
    pub close: unsafe extern "C" fn(HANDLE) -> BOOL,
    pub recv:
        unsafe extern "C" fn(HANDLE, *mut c_void, u32, *mut u32, *mut WINDIVERT_ADDRESS) -> BOOL,
    pub send: unsafe extern "C" fn(
        HANDLE,
        *const c_void,
        u32,
        *mut u32,
        *const WINDIVERT_ADDRESS,
    ) -> BOOL,
    pub shutdown: unsafe extern "C" fn(HANDLE, WinDivertShutdownMode) -> BOOL,
    pub set_param: unsafe extern "C" fn(HANDLE, WinDivertParam, u64) -> BOOL,
    pub get_param: unsafe extern "C" fn(HANDLE, WinDivertParam, *mut u64) -> BOOL,
    pub helper_calc_checksums:
        unsafe extern "C" fn(*mut c_void, u32, *mut WINDIVERT_ADDRESS, ChecksumFlags) -> BOOL,
    pub helper_eval_filter:
        unsafe extern "C" fn(*const c_char, *const c_void, u32, *const WINDIVERT_ADDRESS) -> BOOL,
    pub helper_compile_filter: unsafe extern "C" fn(
        *const c_char,
        WinDivertLayer,
        *mut c_char,
        u32,
        *mut *const c_char,
        *mut u32,
    ) -> BOOL,
}

static API: OnceLock<Result<WinDivertApi, String>> = OnceLock::new();

pub(crate) fn api() -> Result<&'static WinDivertApi, String> {
    API.get_or_init(load_api).as_ref().map_err(|e| e.clone())
}

fn dll_path() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let dir = exe
        .parent()
        .ok_or_else(|| format!("executable has no parent directory: {}", exe.display()))?;
    Ok(dll_search_path(&dir.join("WinDivert.dll"), &exe))
}

/// Pick the DLL path for `exe`. Installed/service binaries use their sibling
/// copy only. Cargo test/example binaries live under `<profile>/build/...` or
/// `<profile>/deps/`; for those development layouts only, fall back to the
/// staged copy in `<profile>/`, never to PATH or the default DLL search order.
fn dll_search_path(sibling: &Path, exe: &Path) -> PathBuf {
    if sibling.is_file() {
        return sibling.to_path_buf();
    }
    if let Some(profile_dir) = cargo_profile_dir(exe) {
        let staged = profile_dir.join("WinDivert.dll");
        if staged.is_file() {
            return staged;
        }
    }
    sibling.to_path_buf()
}

fn cargo_profile_dir(exe: &Path) -> Option<&Path> {
    let dir = exe.parent()?;
    if dir.file_name()? == "deps" {
        return dir.parent();
    }
    // <profile>/build/<pkg>/<hash>/out/<test>.exe
    if dir.file_name()? != "out" {
        return None;
    }
    let hash_dir = dir.parent()?;
    let pkg_dir = hash_dir.parent()?;
    let build_dir = pkg_dir.parent()?;
    if build_dir.file_name()? != "build" {
        return None;
    }
    build_dir.parent()
}

fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

fn symbol<T: Copy>(module: HMODULE, name: &CStr) -> Result<T, String> {
    let proc = unsafe { GetProcAddress(module, PCSTR::from_raw(name.as_ptr().cast())) }
        .ok_or_else(|| {
            format!(
                "missing export {} from WinDivert.dll",
                name.to_string_lossy()
            )
        })?;
    if std::mem::size_of::<T>() != std::mem::size_of_val(&proc) {
        return Err(format!(
            "unexpected function pointer size for {}",
            name.to_string_lossy()
        ));
    }
    // SAFETY: `proc` is a valid function pointer for the requested export, and
    // the size equality above guarantees `transmute_copy` copies exactly one
    // pointer-sized value into the matching function-pointer type.
    Ok(unsafe { std::mem::transmute_copy(&proc) })
}

fn load_api() -> Result<WinDivertApi, String> {
    let path = dll_path()?;
    let wide_path = wide(path.as_os_str());
    let module = unsafe {
        LoadLibraryExW(
            PCWSTR(wide_path.as_ptr()),
            HANDLE::default(),
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    }
    .map_err(|e| format!("could not load {}: {e}", path.display()))?;

    Ok(WinDivertApi {
        open: symbol(module, c"WinDivertOpen")?,
        close: symbol(module, c"WinDivertClose")?,
        recv: symbol(module, c"WinDivertRecv")?,
        send: symbol(module, c"WinDivertSend")?,
        shutdown: symbol(module, c"WinDivertShutdown")?,
        set_param: symbol(module, c"WinDivertSetParam")?,
        get_param: symbol(module, c"WinDivertGetParam")?,
        helper_calc_checksums: symbol(module, c"WinDivertHelperCalcChecksums")?,
        helper_eval_filter: symbol(module, c"WinDivertHelperEvalFilter")?,
        helper_compile_filter: symbol(module, c"WinDivertHelperCompileFilter")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loader_is_lazy_and_uses_a_sibling_dll_path() {
        let path = dll_path().expect("sibling DLL path");
        assert_eq!(
            path.file_name().and_then(|name| name.to_str()),
            Some("WinDivert.dll")
        );
        assert!(path.is_absolute(), "{}", path.display());
    }

    #[test]
    fn only_cargo_development_layouts_have_a_profile_fallback() {
        assert_eq!(
            cargo_profile_dir(Path::new(
                r"C:\repo\target\debug\build\bosphorus-cli\abc123\out\test.exe"
            )),
            Some(Path::new(r"C:\repo\target\debug"))
        );
        assert_eq!(
            cargo_profile_dir(Path::new(r"C:\repo\target\debug\deps\test.exe")),
            Some(Path::new(r"C:\repo\target\debug"))
        );
        assert_eq!(
            cargo_profile_dir(Path::new(r"C:\Program Files\Bosphorus\bosphorus.exe")),
            None
        );
        assert_eq!(
            cargo_profile_dir(Path::new(r"C:\Build\Bosphorus\bosphorus.exe")),
            None
        );
    }
}
