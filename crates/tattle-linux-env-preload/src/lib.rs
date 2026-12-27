//! Linux LD_PRELOAD shim capturing getenv() and secure_getenv() calls over
//! `TATTLE_ENV_PIPE_FD` with zero heap allocation and no `dlsym` calls so it is
//! safe during `ld.so` startup and inside arbitrary allocators.

#[cfg(target_os = "linux")]
mod shim {
    use core::ptr;
    use core::sync::atomic::{AtomicBool, Ordering};

    const PIPE_FD_VAR: &[u8] = b"TATTLE_ENV_PIPE_FD";
    const TATTLE_PREFIX: &[u8] = b"TATTLE_";
    const MAX_KEY_BYTES: usize = 511;

    static IN_GETENV: AtomicBool = AtomicBool::new(false);

    extern "C" {
        static environ: *const *const libc::c_char;
        fn __errno_location() -> *mut libc::c_int;
    }

    unsafe fn cstr_len(s: *const libc::c_char) -> usize {
        let mut len = 0usize;
        while *s.add(len) != 0 {
            len += 1;
        }
        len
    }

    unsafe fn bytes_eq(a: *const u8, b: *const u8, len: usize) -> bool {
        let mut i = 0usize;
        while i < len {
            if *a.add(i) != *b.add(i) {
                return false;
            }
            i += 1;
        }
        true
    }

    unsafe fn has_byte(s: *const u8, len: usize, needle: u8) -> bool {
        let mut i = 0usize;
        while i < len {
            if *s.add(i) == needle {
                return true;
            }
            i += 1;
        }
        false
    }

    unsafe fn lookup_environ(name: *const u8, name_len: usize) -> *mut libc::c_char {
        let mut envp = environ;
        if envp.is_null() {
            return ptr::null_mut();
        }
        while !(*envp).is_null() {
            let entry = (*envp).cast::<u8>();
            if bytes_eq(entry, name, name_len) && *entry.add(name_len) == b'=' {
                return entry.add(name_len + 1).cast::<libc::c_char>().cast_mut();
            }
            envp = envp.add(1);
        }
        ptr::null_mut()
    }

    unsafe fn parse_pipe_fd() -> Option<libc::c_int> {
        let val = lookup_environ(PIPE_FD_VAR.as_ptr(), PIPE_FD_VAR.len());
        if val.is_null() {
            return None;
        }
        let mut p = val.cast::<u8>();
        let mut saw_digit = false;
        let mut acc: u32 = 0;
        while *p != 0 {
            let b = *p;
            if !b.is_ascii_digit() {
                return None;
            }
            saw_digit = true;
            acc = acc.checked_mul(10)?.checked_add((b - b'0') as u32)?;
            p = p.add(1);
        }
        if !saw_digit || acc > i32::MAX as u32 {
            return None;
        }
        Some(acc as libc::c_int)
    }

    unsafe fn report_getenv(name: *const u8, name_len: usize) {
        if name_len == 0 || name_len > MAX_KEY_BYTES {
            return;
        }
        if name_len >= TATTLE_PREFIX.len()
            && bytes_eq(name, TATTLE_PREFIX.as_ptr(), TATTLE_PREFIX.len())
        {
            return;
        }
        if IN_GETENV
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return;
        }

        let errno_ptr = __errno_location();
        let saved_errno = if !errno_ptr.is_null() { *errno_ptr } else { 0 };

        if let Some(fd) = parse_pipe_fd() {
            let mut buf = [0u8; MAX_KEY_BYTES + 1];
            let mut i = 0usize;
            while i < name_len {
                buf[i] = *name.add(i);
                i += 1;
            }
            buf[name_len] = b'\n';
            let total = name_len + 1;
            // Best-effort non-blocking write; ignore EAGAIN / EPIPE / short errors.
            let _ = libc::write(fd, buf.as_ptr().cast::<libc::c_void>(), total);
        }

        if !errno_ptr.is_null() {
            *errno_ptr = saved_errno;
        }
        IN_GETENV.store(false, Ordering::Release);
    }

    /// # Safety
    /// Follows the C `getenv(const char *name)` contract.
    #[no_mangle]
    pub unsafe extern "C" fn getenv(name: *const libc::c_char) -> *mut libc::c_char {
        if name.is_null() {
            return ptr::null_mut();
        }
        let name_bytes = name.cast::<u8>();
        let name_len = cstr_len(name);
        if name_len == 0 || has_byte(name_bytes, name_len, b'=') {
            return ptr::null_mut();
        }

        let result = lookup_environ(name_bytes, name_len);
        report_getenv(name_bytes, name_len);
        result
    }

    /// # Safety
    /// Follows the glibc `secure_getenv(const char *name)` contract.
    #[no_mangle]
    pub unsafe extern "C" fn secure_getenv(name: *const libc::c_char) -> *mut libc::c_char {
        if libc::getauxval(libc::AT_SECURE) != 0 {
            return ptr::null_mut();
        }
        getenv(name)
    }
}
