//! Deterministyczny Falcon-1024 (det1024) – zgodny bit w bit z go-algorand
//! (`falcon_verify`) i z narzędziem algorandfoundation/falcon-signatures.

use crate::secure::{scrub_stack, SecretBuf};

pub const PUBKEY_SIZE: usize = 1793;
pub const PRIVKEY_SIZE: usize = 2305;
pub const SIG_COMPRESSED_MAXSIZE: usize = 1423;

#[repr(C)]
struct Shake256Context {
    opaque: [u64; 26],
}

#[allow(non_snake_case)]
extern "C" {
    #[link_name = "shake256_init_prng_from_seed"]
    fn shake256_init_prng_from_seed_c(sc: *mut Shake256Context, seed: *const u8, len: usize);
    fn falcon_det1024_keygen(rng: *mut Shake256Context, privkey: *mut u8, pubkey: *mut u8) -> i32;
    fn falcon_det1024_sign_compressed(
        sig: *mut u8,
        sig_len: *mut usize,
        privkey: *const u8,
        data: *const u8,
        data_len: usize,
    ) -> i32;
    fn falcon_det1024_verify_compressed(
        sig: *const u8,
        sig_len: usize,
        pubkey: *const u8,
        data: *const u8,
        data_len: usize,
    ) -> i32;
}

pub struct FalconKeyPair {
    pub public: Vec<u8>,  // 1793 B
    pub private: SecretBuf, // 2305 B
}

/// Generacja klucza z ziarna (48 B wg falcon-signatures). Deterministyczna.
pub fn keygen_from_seed(seed: &[u8]) -> Result<FalconKeyPair, String> {
    let mut rng = Shake256Context { opaque: [0; 26] };
    let mut public = vec![0u8; PUBKEY_SIZE];
    let mut private = SecretBuf::zeroed(PRIVKEY_SIZE);
    let r = unsafe {
        shake256_init_prng_from_seed_c(&mut rng, seed.as_ptr(), seed.len());
        let r = falcon_det1024_keygen(&mut rng, private.as_mut_slice().as_mut_ptr(), public.as_mut_ptr());
        // wyczyść stan PRNG (zawiera ziarno)
        for w in rng.opaque.iter_mut() {
            std::ptr::write_volatile(w, 0);
        }
        r
    };
    scrub_stack();
    if r != 0 {
        return Err(format!("Falcon keygen error {r}"));
    }
    Ok(FalconKeyPair { public, private })
}

pub fn sign(private: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    if private.len() != PRIVKEY_SIZE {
        return Err("bad Falcon private key".into());
    }
    let mut sig = vec![0u8; SIG_COMPRESSED_MAXSIZE];
    let mut len: usize = 0;
    let r = unsafe {
        falcon_det1024_sign_compressed(
            sig.as_mut_ptr(),
            &mut len,
            private.as_ptr(),
            if data.is_empty() { std::ptr::null() } else { data.as_ptr() },
            data.len(),
        )
    };
    scrub_stack();
    if r != 0 {
        return Err(format!("Falcon sign error {r}"));
    }
    sig.truncate(len);
    Ok(sig)
}

pub fn verify(public: &[u8], sig: &[u8], data: &[u8]) -> bool {
    if public.len() != PUBKEY_SIZE || sig.is_empty() {
        return false;
    }
    let r = unsafe {
        falcon_det1024_verify_compressed(
            sig.as_ptr(),
            sig.len(),
            public.as_ptr(),
            if data.is_empty() { std::ptr::null() } else { data.as_ptr() },
            data.len(),
        )
    };
    r == 0
}
