//! Utwardzenie procesu i raport bezpieczeństwa środowiska.

use serde::Serialize;

#[derive(Serialize, Clone)]
pub struct Check {
    pub name: String,
    /// "ok" | "warn" | "info"
    pub level: String,
    pub detail: String,
}

fn c(name: &str, level: &str, detail: impl Into<String>) -> Check {
    Check { name: name.into(), level: level.into(), detail: detail.into() }
}

/// Wywoływane przed utworzeniem okna.
pub fn init() {
    #[cfg(unix)]
    unsafe {
        // pliki tworzone przez proces: tylko właściciel
        libc::umask(0o077);
        // brak zrzutów pamięci (core dump) z kluczami
        let zero = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        libc::setrlimit(libc::RLIMIT_CORE, &zero);
    }
    #[cfg(target_os = "linux")]
    unsafe {
        // proces nie-„dumpable”: inne procesy tego samego użytkownika nie mogą
        // podpiąć się ptrace ani czytać /proc/<pid>/mem (np. złośliwe rozszerzenie
        // czy skrypt w sesji użytkownika).
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn tracer_pid() -> Option<u32> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    s.lines().find(|l| l.starts_with("TracerPid:"))?.split_whitespace().nth(1)?.parse().ok()
}

pub fn report(vault_dir: &std::path::Path) -> Vec<Check> {
    let mut r = Vec::new();
    r.push(c(
        "Szyfrowanie sejfu",
        "ok",
        "Argon2id → HKDF-SHA3-512 → AES-256-GCM-SIV + XChaCha20-Poly1305 (kaskada), commitment HMAC-SHA3-256",
    ));
    let groups = crate::net::kx_groups();
    let pq = groups.first().map(|g| g.contains("MLKEM")).unwrap_or(false);
    r.push(c(
        "Połączenia z siecią",
        if pq { "ok" } else { "warn" },
        format!("TLS z preferowaną wymianą kluczy {} (hybryda ML-KEM), wbudowane korzenie CA", groups.first().cloned().unwrap_or_default()),
    ));

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        match tracer_pid() {
            Some(0) | None => r.push(c("Debugger", "ok", "Nikt nie śledzi procesu (ptrace)")),
            Some(p) => r.push(c("Debugger", "warn", format!("Proces jest śledzony przez PID {p} – nie podpisuj transakcji"))),
        }
        let mut lim = libc::rlimit { rlim_cur: 1, rlim_max: 1 };
        unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut lim) };
        r.push(c(
            "Zrzuty pamięci",
            if lim.rlim_cur == 0 { "ok" } else { "warn" },
            if lim.rlim_cur == 0 { "Wyłączone (core dump = 0)" } else { "Włączone" },
        ));
        let vp = crate::vault::vault_path(vault_dir);
        #[cfg(unix)]
        if let Ok(m) = std::fs::metadata(&vp) {
            use std::os::unix::fs::PermissionsExt;
            let mode = m.permissions().mode() & 0o777;
            r.push(c(
                "Uprawnienia sejfu",
                if mode & 0o077 == 0 { "ok" } else { "warn" },
                format!("{:o} ({})", mode, if mode & 0o077 == 0 { "tylko właściciel" } else { "dostęp dla innych!" }),
            ));
        }
    }

    #[cfg(target_os = "linux")]
    {
        let dumpable = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) };
        r.push(c(
            "Izolacja pamięci",
            if dumpable == 0 { "ok" } else { "warn" },
            if dumpable == 0 { "PR_SET_DUMPABLE=0: inne procesy nie odczytają pamięci portfela" } else { "Proces dostępny dla ptrace" },
        ));
        if unsafe { libc::geteuid() } == 0 {
            r.push(c("Uprawnienia", "warn", "Portfel działa jako root – uruchom jako zwykły użytkownik"));
        }
        if let Ok(v) = std::env::var("LD_PRELOAD") {
            if !v.is_empty() {
                r.push(c("Wstrzykiwanie bibliotek", "warn", format!("Ustawione LD_PRELOAD={v} – możliwa podmiana funkcji")));
            }
        } else {
            r.push(c("Wstrzykiwanie bibliotek", "ok", "Brak LD_PRELOAD"));
        }
        let session = std::env::var("XDG_SESSION_TYPE").unwrap_or_default();
        if session == "x11" || (std::env::var("WAYLAND_DISPLAY").is_err() && std::env::var("DISPLAY").is_ok()) {
            r.push(c(
                "Serwer wyświetlania",
                "warn",
                "X11: każda aplikacja może podsłuchiwać klawiaturę i ekran. Zalecana sesja Wayland",
            ));
        } else if !session.is_empty() || std::env::var("WAYLAND_DISPLAY").is_ok() {
            r.push(c("Serwer wyświetlania", "ok", "Wayland – izolacja wejścia i ekranu między aplikacjami"));
        }
        let mut lim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut lim) };
        r.push(c(
            "Blokada swap dla kluczy",
            if lim.rlim_cur >= 64 * 1024 { "ok" } else { "warn" },
            format!("mlock, limit {} KiB", lim.rlim_cur / 1024),
        ));
        if std::env::var("APPIMAGE").is_ok() {
            r.push(c("Pakiet", "info", "AppImage – weryfikuj sumę SHA-256 pobranego pliku"));
        }
    }

    #[cfg(target_os = "android")]
    {
        let su = ["/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su", "/system/app/Superuser.apk", "/data/adb/magisk"];
        let rooted = su.iter().any(|p| std::path::Path::new(p).exists());
        r.push(c(
            "Root",
            if rooted { "warn" } else { "ok" },
            if rooted { "Wykryto ślady roota – inne aplikacje mogą czytać pamięć portfela" } else { "Nie wykryto roota" },
        ));
    }
    r
}
