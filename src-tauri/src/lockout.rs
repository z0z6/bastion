//! Licznik błędnych haseł zapisany na dysku.
//!
//! Wcześniej licznik i blokada żyły tylko w pamięci: zamknięcie i ponowne
//! uruchomienie aplikacji zerowało je, więc zgadywanie hasła w aplikacji
//! (np. przez kogoś z dostępem do odblokowanego telefonu) nie było niczym
//! ograniczone poza kosztem Argon2id. Teraz blokada przetrwa restart.
//!
//! Plik nie zawiera nic tajnego. Kto może go skasować, i tak ma dostęp do
//! pliku sejfu, a atak poza aplikacją ogranicza wyłącznie Argon2id.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Serialize, Deserialize, Default, Clone, Copy, PartialEq, Debug)]
pub struct Lockout {
    /// kolejne błędne hasła od ostatniego poprawnego
    pub failures: u32,
    /// koniec blokady (sekundy od 1970-01-01 UTC), 0 = brak blokady
    pub until_unix: u64,
}

fn path(dir: &Path) -> PathBuf {
    dir.join("lockout.json")
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Długość blokady po `failures` błędach: od trzeciego 10 s, potem
/// podwojenie aż do ~21 min (tak jak dotąd).
pub fn delay(failures: u32) -> Option<Duration> {
    if failures < 3 {
        return None;
    }
    Some(Duration::from_secs(2u64.pow((failures - 2).min(8)) * 5))
}

pub fn load(dir: &Path) -> Lockout {
    std::fs::read(path(dir))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// Zapis „najlepszy możliwy”: błąd zapisu nie może zablokować odblokowania.
pub fn store(dir: &Path, l: &Lockout) {
    use std::io::Write;
    if *l == Lockout::default() {
        let _ = std::fs::remove_file(path(dir));
        return;
    }
    let Ok(data) = serde_json::to_vec(l) else {
        return;
    };
    let _ = std::fs::create_dir_all(dir);
    let tmp = dir.join("lockout.json.tmp");
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    if let Ok(mut f) = opts.open(&tmp) {
        if f.write_all(&data).and_then(|_| f.sync_all()).is_ok() {
            let _ = std::fs::rename(&tmp, path(dir));
        }
    }
}

/// Stan w pamięci odtworzony z pliku przy starcie: (błędy, koniec blokady).
pub fn restore(dir: &Path) -> (u32, Option<Instant>) {
    let l = load(dir);
    let now = now_unix();
    let until = if l.until_unix > now {
        // nie dłużej niż maksymalna blokada – cofnięty zegar systemowy nie
        // może zablokować portfela na lata
        let left = Duration::from_secs(l.until_unix - now).min(delay(10).unwrap_or_default());
        Some(Instant::now() + left)
    } else {
        None
    };
    (l.failures, until)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delays_grow_and_stop() {
        assert_eq!(delay(2), None);
        assert_eq!(delay(3), Some(Duration::from_secs(10)));
        assert_eq!(delay(4), Some(Duration::from_secs(20)));
        assert_eq!(delay(10), Some(Duration::from_secs(1280)));
        assert_eq!(delay(50), delay(10));
    }

    #[test]
    fn survives_restart_and_clears() {
        let dir = std::env::temp_dir().join(format!(
            "bastion-lockout-{}",
            now_unix() ^ std::process::id() as u64
        ));
        let l = Lockout {
            failures: 4,
            until_unix: now_unix() + 20,
        };
        store(&dir, &l);
        assert_eq!(load(&dir), l);
        let (f, until) = restore(&dir);
        assert_eq!(f, 4);
        assert!(until.is_some());
        store(&dir, &Lockout::default());
        assert!(!path(&dir).exists());
        assert_eq!(restore(&dir), (0, None));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn far_future_is_capped() {
        let dir = std::env::temp_dir().join(format!("bastion-lockout-cap-{}", std::process::id()));
        store(
            &dir,
            &Lockout {
                failures: 9,
                until_unix: now_unix() + 10 * 365 * 24 * 3600,
            },
        );
        let (_, until) = restore(&dir);
        let left = until.unwrap().saturating_duration_since(Instant::now());
        assert!(left <= Duration::from_secs(1280));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
