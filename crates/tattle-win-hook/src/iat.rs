//! Pure-Rust PE Import Address Table (IAT) parser and patcher for Windows.

#![cfg(target_os = "windows")]

use std::ffi::c_void;
use std::mem::size_of;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use windows_sys::core::PCSTR;
use windows_sys::Win32::Foundation::HMODULE;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Memory::{VirtualProtect, PAGE_READWRITE};
use windows_sys::Win32::System::ProcessStatus::{K32EnumProcessModules, K32GetModuleBaseNameW};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

const IMAGE_DOS_SIGNATURE: u16 = 0x5A4D; // "MZ"
const IMAGE_NT_SIGNATURE: u32 = 0x0000_4550; // "PE\0\0"
const IMAGE_NT_OPTIONAL_HDR32_MAGIC: u16 = 0x10B;
const IMAGE_NT_OPTIONAL_HDR64_MAGIC: u16 = 0x20B;
const IMAGE_DIRECTORY_ENTRY_IMPORT: usize = 1;
const IMAGE_IMPORT_DESCRIPTOR_SIZE: usize = 20;
const IMAGE_ORDINAL_FLAG: usize = 1usize << (usize::BITS - 1);

static PATCH_LOCK: AtomicBool = AtomicBool::new(false);

struct SpinGuard;

impl SpinGuard {
    fn lock() -> Self {
        while PATCH_LOCK
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            std::hint::spin_loop();
        }
        Self
    }
}

impl Drop for SpinGuard {
    fn drop(&mut self) {
        PATCH_LOCK.store(false, Ordering::Release);
    }
}

/// Hook function pointers and atomic slots storing the resolved real functions.
pub struct HookTargets {
    pub real_create_file_w: AtomicUsize,
    pub hook_create_file_w: usize,
    pub real_create_file_a: AtomicUsize,
    pub hook_create_file_a: usize,

    pub real_delete_file_w: AtomicUsize,
    pub hook_delete_file_w: usize,
    pub real_delete_file_a: AtomicUsize,
    pub hook_delete_file_a: usize,

    pub real_load_library_w: AtomicUsize,
    pub hook_load_library_w: usize,
    pub real_load_library_a: AtomicUsize,
    pub hook_load_library_a: usize,
    pub real_load_library_ex_w: AtomicUsize,
    pub hook_load_library_ex_w: usize,
    pub real_load_library_ex_a: AtomicUsize,
    pub hook_load_library_ex_a: usize,

    pub real_create_process_w: AtomicUsize,
    pub hook_create_process_w: usize,
    pub real_create_process_a: AtomicUsize,
    pub hook_create_process_a: usize,

    pub real_get_env_var_w: AtomicUsize,
    pub hook_get_env_var_w: usize,
    pub real_get_env_var_a: AtomicUsize,
    pub hook_get_env_var_a: usize,

    pub real_connect: AtomicUsize,
    pub hook_connect: usize,
    pub real_wsa_connect: AtomicUsize,
    pub hook_wsa_connect: usize,
    pub real_send: AtomicUsize,
    pub hook_send: usize,
    pub real_wsa_send: AtomicUsize,
    pub hook_wsa_send: usize,
    pub real_getaddrinfo: AtomicUsize,
    pub hook_getaddrinfo: usize,
    pub real_get_addr_info_w: AtomicUsize,
    pub hook_get_addr_info_w: usize,

    // Helper (resolved from ws2_32.dll, not hooked)
    pub real_getsockopt: AtomicUsize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ImportDll {
    Kernel,
    Ws2_32,
}

fn wide_literal(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe fn resolve_symbol(module: HMODULE, name: &[u8], slot: &AtomicUsize) {
    if slot.load(Ordering::Acquire) != 0 || module.is_null() {
        return;
    }
    if let Some(proc_fn) = GetProcAddress(module, name.as_ptr() as PCSTR) {
        let addr = proc_fn as usize;
        if addr != 0 {
            let _ = slot.compare_exchange(0, addr, Ordering::Release, Ordering::Relaxed);
        }
    }
}

/// Resolve real function pointers from already-loaded `kernel32.dll` and `ws2_32.dll`.
/// Uses `GetModuleHandleW` only (never `LoadLibraryW`) so it is safe under the loader lock.
pub unsafe fn resolve_real_functions(targets: &HookTargets) {
    let k32_name = wide_literal("kernel32.dll");
    let k32 = GetModuleHandleW(k32_name.as_ptr());
    if !k32.is_null() {
        resolve_symbol(k32, b"CreateFileW\0", &targets.real_create_file_w);
        resolve_symbol(k32, b"CreateFileA\0", &targets.real_create_file_a);
        resolve_symbol(k32, b"DeleteFileW\0", &targets.real_delete_file_w);
        resolve_symbol(k32, b"DeleteFileA\0", &targets.real_delete_file_a);
        resolve_symbol(k32, b"LoadLibraryW\0", &targets.real_load_library_w);
        resolve_symbol(k32, b"LoadLibraryA\0", &targets.real_load_library_a);
        resolve_symbol(k32, b"LoadLibraryExW\0", &targets.real_load_library_ex_w);
        resolve_symbol(k32, b"LoadLibraryExA\0", &targets.real_load_library_ex_a);
        resolve_symbol(k32, b"CreateProcessW\0", &targets.real_create_process_w);
        resolve_symbol(k32, b"CreateProcessA\0", &targets.real_create_process_a);
        resolve_symbol(
            k32,
            b"GetEnvironmentVariableW\0",
            &targets.real_get_env_var_w,
        );
        resolve_symbol(
            k32,
            b"GetEnvironmentVariableA\0",
            &targets.real_get_env_var_a,
        );
    }

    let ws2_name = wide_literal("ws2_32.dll");
    let ws2 = GetModuleHandleW(ws2_name.as_ptr());
    if !ws2.is_null() {
        resolve_symbol(ws2, b"connect\0", &targets.real_connect);
        resolve_symbol(ws2, b"WSAConnect\0", &targets.real_wsa_connect);
        resolve_symbol(ws2, b"send\0", &targets.real_send);
        resolve_symbol(ws2, b"WSASend\0", &targets.real_wsa_send);
        resolve_symbol(ws2, b"getaddrinfo\0", &targets.real_getaddrinfo);
        resolve_symbol(ws2, b"GetAddrInfoW\0", &targets.real_get_addr_info_w);
        resolve_symbol(ws2, b"getsockopt\0", &targets.real_getsockopt);
    }
}

/// Enumerate all loaded modules in the current process and patch their IAT entries.
pub unsafe fn patch_all_modules(our_module: HMODULE, targets: &HookTargets) {
    let _guard = SpinGuard::lock();
    resolve_real_functions(targets);

    let process = GetCurrentProcess();
    let mut modules: Vec<HMODULE> = vec![std::ptr::null_mut(); 512];
    let mut needed: u32 = 0;

    loop {
        let cb = (modules.len() * size_of::<HMODULE>()) as u32;
        if K32EnumProcessModules(process, modules.as_mut_ptr(), cb, &mut needed) == 0 {
            return;
        }
        let count = (needed as usize) / size_of::<HMODULE>();
        if count <= modules.len() || modules.len() >= 4096 {
            modules.truncate(count.min(modules.len()));
            break;
        }
        modules.resize(count.min(4096), std::ptr::null_mut());
    }

    let mut name_buf = [0u16; 260];
    for hmod in modules {
        if hmod.is_null() || hmod == our_module || ((hmod as usize) & 0x3) != 0 {
            continue;
        }
        let len = K32GetModuleBaseNameW(process, hmod, name_buf.as_mut_ptr(), name_buf.len() as u32)
            as usize;
        if len == 0 {
            continue;
        }
        let base_name = String::from_utf16_lossy(&name_buf[..len]).to_ascii_lowercase();
        if should_skip_module(&base_name) {
            continue;
        }
        patch_module_iat(hmod, targets);
    }
}

fn should_skip_module(base_name_lower: &str) -> bool {
    matches!(
        base_name_lower,
        "tattle_win_hook.dll" | "ntdll.dll" | "kernel32.dll" | "kernelbase.dll"
    ) || base_name_lower.starts_with("api-ms-")
}

fn classify_import_dll(name_lower: &str) -> Option<ImportDll> {
    if name_lower == "ws2_32.dll" {
        Some(ImportDll::Ws2_32)
    } else if name_lower == "kernel32.dll"
        || name_lower == "kernelbase.dll"
        || name_lower.starts_with("api-ms-win-core-")
        || name_lower.starts_with("ext-ms-win-")
    {
        Some(ImportDll::Kernel)
    } else {
        None
    }
}

fn match_by_name<'a>(
    dll: ImportDll,
    func_name: &str,
    targets: &'a HookTargets,
) -> Option<(usize, &'a AtomicUsize)> {
    match dll {
        ImportDll::Kernel => match func_name {
            "CreateFileW" => Some((targets.hook_create_file_w, &targets.real_create_file_w)),
            "CreateFileA" => Some((targets.hook_create_file_a, &targets.real_create_file_a)),
            "DeleteFileW" => Some((targets.hook_delete_file_w, &targets.real_delete_file_w)),
            "DeleteFileA" => Some((targets.hook_delete_file_a, &targets.real_delete_file_a)),
            "LoadLibraryW" => Some((targets.hook_load_library_w, &targets.real_load_library_w)),
            "LoadLibraryA" => Some((targets.hook_load_library_a, &targets.real_load_library_a)),
            "LoadLibraryExW" => Some((
                targets.hook_load_library_ex_w,
                &targets.real_load_library_ex_w,
            )),
            "LoadLibraryExA" => Some((
                targets.hook_load_library_ex_a,
                &targets.real_load_library_ex_a,
            )),
            "CreateProcessW" => Some((
                targets.hook_create_process_w,
                &targets.real_create_process_w,
            )),
            "CreateProcessA" => Some((
                targets.hook_create_process_a,
                &targets.real_create_process_a,
            )),
            "GetEnvironmentVariableW" => {
                Some((targets.hook_get_env_var_w, &targets.real_get_env_var_w))
            }
            "GetEnvironmentVariableA" => {
                Some((targets.hook_get_env_var_a, &targets.real_get_env_var_a))
            }
            _ => None,
        },
        ImportDll::Ws2_32 => match func_name {
            "connect" => Some((targets.hook_connect, &targets.real_connect)),
            "WSAConnect" => Some((targets.hook_wsa_connect, &targets.real_wsa_connect)),
            "send" => Some((targets.hook_send, &targets.real_send)),
            "WSASend" => Some((targets.hook_wsa_send, &targets.real_wsa_send)),
            "getaddrinfo" => Some((targets.hook_getaddrinfo, &targets.real_getaddrinfo)),
            "GetAddrInfoW" => Some((targets.hook_get_addr_info_w, &targets.real_get_addr_info_w)),
            _ => None,
        },
    }
}

fn match_by_addr(
    dll: ImportDll,
    current: usize,
    targets: &HookTargets,
) -> Option<(usize, &AtomicUsize)> {
    if current == 0 {
        return None;
    }
    let pairs: &[(usize, &AtomicUsize)] = match dll {
        ImportDll::Ws2_32 => &[
            (targets.hook_connect, &targets.real_connect),
            (targets.hook_wsa_connect, &targets.real_wsa_connect),
            (targets.hook_send, &targets.real_send),
            (targets.hook_wsa_send, &targets.real_wsa_send),
            (targets.hook_getaddrinfo, &targets.real_getaddrinfo),
            (targets.hook_get_addr_info_w, &targets.real_get_addr_info_w),
        ],
        ImportDll::Kernel => &[],
    };
    for &(hook, slot) in pairs {
        let real = slot.load(Ordering::Acquire);
        if real != 0 && current == real {
            return Some((hook, slot));
        }
    }
    None
}

unsafe fn read_u16(base: *const u8, offset: usize) -> u16 {
    u16::from_le_bytes(*(base.add(offset) as *const [u8; 2]))
}

unsafe fn read_u32(base: *const u8, offset: usize) -> u32 {
    u32::from_le_bytes(*(base.add(offset) as *const [u8; 4]))
}

unsafe fn read_c_string_bounded(base: *const u8, rva: usize, image_size: usize) -> Option<String> {
    if rva >= image_size {
        return None;
    }
    let max_len = (image_size - rva).min(256);
    let ptr = base.add(rva);
    let mut len = 0usize;
    while len < max_len {
        if *ptr.add(len) == 0 {
            let bytes = std::slice::from_raw_parts(ptr, len);
            return std::str::from_utf8(bytes).ok().map(str::to_string);
        }
        len += 1;
    }
    None
}

unsafe fn patch_module_iat(hmod: HMODULE, targets: &HookTargets) {
    let base = hmod as *const u8;
    // DOS header minimum size = 0x40 bytes
    if read_u16(base, 0) != IMAGE_DOS_SIGNATURE {
        return;
    }
    let e_lfanew = read_u32(base, 0x3C) as i32;
    if e_lfanew <= 0 || e_lfanew > 0x10000 {
        return;
    }
    let nt_off = e_lfanew as usize;
    if read_u32(base, nt_off) != IMAGE_NT_SIGNATURE {
        return;
    }
    // FileHeader is 20 bytes starting at nt_off + 4; OptionalHeader starts at nt_off + 24.
    let opt_off = nt_off + 24;
    let opt_magic = read_u16(base, opt_off);
    let data_dir_off = match opt_magic {
        IMAGE_NT_OPTIONAL_HDR64_MAGIC => opt_off + 112,
        IMAGE_NT_OPTIONAL_HDR32_MAGIC => opt_off + 96,
        _ => return,
    };
    let image_size = read_u32(base, opt_off + 56) as usize;
    if image_size < opt_off + 128 {
        return;
    }

    let import_entry_off = data_dir_off + IMAGE_DIRECTORY_ENTRY_IMPORT * 8;
    let import_rva = read_u32(base, import_entry_off) as usize;
    let import_size = read_u32(base, import_entry_off + 4) as usize;
    if import_rva == 0
        || import_size < IMAGE_IMPORT_DESCRIPTOR_SIZE
        || import_rva.saturating_add(IMAGE_IMPORT_DESCRIPTOR_SIZE) > image_size
    {
        return;
    }

    let ptr_size = size_of::<usize>();
    let mut desc_off = import_rva;
    while desc_off.saturating_add(IMAGE_IMPORT_DESCRIPTOR_SIZE) <= image_size {
        let orig_first_thunk = read_u32(base, desc_off) as usize;
        let name_rva = read_u32(base, desc_off + 12) as usize;
        let first_thunk = read_u32(base, desc_off + 16) as usize;
        if orig_first_thunk == 0 && name_rva == 0 && first_thunk == 0 {
            break;
        }
        desc_off += IMAGE_IMPORT_DESCRIPTOR_SIZE;

        if name_rva == 0 || first_thunk == 0 || first_thunk >= image_size {
            continue;
        }
        let Some(raw_dll_name) = read_c_string_bounded(base, name_rva, image_size) else {
            continue;
        };
        let dll_lower = raw_dll_name.to_ascii_lowercase();
        let Some(import_dll) = classify_import_dll(&dll_lower) else {
            continue;
        };

        let ilt_rva = if orig_first_thunk != 0 {
            orig_first_thunk
        } else {
            first_thunk
        };
        let mut idx = 0usize;
        loop {
            let ilt_entry_off = ilt_rva.saturating_add(idx.saturating_mul(ptr_size));
            let iat_entry_off = first_thunk.saturating_add(idx.saturating_mul(ptr_size));
            if ilt_entry_off.saturating_add(ptr_size) > image_size
                || iat_entry_off.saturating_add(ptr_size) > image_size
            {
                break;
            }
            let ilt_val = std::ptr::read_unaligned(base.add(ilt_entry_off) as *const usize);
            if ilt_val == 0 {
                break;
            }

            let iat_slot = base.add(iat_entry_off) as *mut usize;
            let current = std::ptr::read_volatile(iat_slot);

            let matched = if (ilt_val & IMAGE_ORDINAL_FLAG) == 0 {
                // Import by name: IMAGE_IMPORT_BY_NAME = u16 hint + C string
                let sym_rva = (ilt_val as u32) as usize;
                let name_start = sym_rva.saturating_add(2);
                read_c_string_bounded(base, name_start, image_size)
                    .and_then(|sym| match_by_name(import_dll, &sym, targets))
            } else {
                // Import by ordinal (common in ws2_32.dll, e.g. connect = #4)
                match_by_addr(import_dll, current, targets)
            };

            if let Some((hook_ptr, real_slot)) = matched {
                if current != 0 && current != hook_ptr {
                    if real_slot.load(Ordering::Acquire) == 0 {
                        let _ = real_slot.compare_exchange(
                            0,
                            current,
                            Ordering::Release,
                            Ordering::Relaxed,
                        );
                    }
                    let mut old_protect: u32 = 0;
                    if VirtualProtect(
                        iat_slot as *const c_void,
                        ptr_size,
                        PAGE_READWRITE,
                        &mut old_protect,
                    ) != 0
                    {
                        std::ptr::write_volatile(iat_slot, hook_ptr);
                        let mut dummy: u32 = 0;
                        VirtualProtect(
                            iat_slot as *const c_void,
                            ptr_size,
                            old_protect,
                            &mut dummy,
                        );
                    }
                }
            }

            idx += 1;
        }
    }
}
