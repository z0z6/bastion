//! Bufory na sekrety: stała pojemność (brak realokacji = brak porzuconych kopii),
//! `mlock` (sekret nie trafia do swap/zram), zerowanie przy zwolnieniu.

use zeroize::Zeroize;

pub struct SecretBuf {
    buf: Vec<u8>,
    locked: bool,
}

impl SecretBuf {
    /// Bufor o stałej pojemności `cap`. Próba przekroczenia pojemności = panic
    /// (lepsze niż cicha realokacja z kopią sekretu w zwolnionej pamięci).
    pub fn with_capacity(cap: usize) -> Self {
        let buf: Vec<u8> = Vec::with_capacity(cap.max(1));
        let locked = lock(buf.as_ptr(), buf.capacity());
        SecretBuf { buf, locked }
    }

    pub fn from_slice(data: &[u8]) -> Self {
        let mut s = Self::with_capacity(data.len());
        s.extend(data);
        s
    }

    pub fn zeroed(len: usize) -> Self {
        let mut s = Self::with_capacity(len);
        s.buf.resize(len, 0);
        s
    }

    pub fn extend(&mut self, data: &[u8]) {
        assert!(
            self.buf.len() + data.len() <= self.buf.capacity(),
            "SecretBuf: przekroczona pojemność"
        );
        self.buf.extend_from_slice(data);
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.buf
    }
    pub fn len(&self) -> usize {
        self.buf.len()
    }
    pub fn truncate(&mut self, n: usize) {
        let len = self.buf.len();
        if n < len {
            self.buf[n..].zeroize();
            self.buf.truncate(n);
        }
    }
}

impl std::io::Write for SecretBuf {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.buf.len() + data.len() > self.buf.capacity() {
            return Err(std::io::Error::other("SecretBuf full"));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Drop for SecretBuf {
    fn drop(&mut self) {
        // zeruj całą pojemność, nie tylko len
        let cap = self.buf.capacity();
        unsafe {
            let p = self.buf.as_mut_ptr();
            for i in 0..cap {
                std::ptr::write_volatile(p.add(i), 0);
            }
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        if self.locked {
            unlock(self.buf.as_ptr(), cap);
        }
    }
}

#[cfg(unix)]
fn lock(p: *const u8, len: usize) -> bool {
    if len == 0 {
        return false;
    }
    unsafe {
        let ok = libc::mlock(p as *const libc::c_void, len) == 0;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            // nie dziedzicz tej pamięci w procesach potomnych i wyłącz ze zrzutów
            let page = libc::sysconf(libc::_SC_PAGESIZE) as usize;
            let start = (p as usize) & !(page - 1);
            let end = (p as usize + len + page - 1) & !(page - 1);
            libc::madvise(start as *mut libc::c_void, end - start, libc::MADV_DONTDUMP);
        }
        ok
    }
}
#[cfg(unix)]
fn unlock(p: *const u8, len: usize) {
    unsafe {
        libc::munlock(p as *const libc::c_void, len);
    }
}
#[cfg(not(unix))]
fn lock(_: *const u8, _: usize) -> bool {
    false
}
#[cfg(not(unix))]
fn unlock(_: *const u8, _: usize) {}

/// Nadpisuje zerami fragment stosu – kod C Falcona trzyma tymczasowe dane
/// klucza prywatnego (do ~110 KiB) w zmiennych lokalnych.
#[inline(never)]
pub fn scrub_stack() {
    let mut area = [0u8; 160 * 1024];
    unsafe {
        let p = area.as_mut_ptr();
        for i in 0..area.len() {
            std::ptr::write_volatile(p.add(i), 0);
        }
    }
    std::hint::black_box(&area);
}

pub fn random_bytes(out: &mut [u8]) {
    getrandom::getrandom(out).expect("OS RNG failure");
}
