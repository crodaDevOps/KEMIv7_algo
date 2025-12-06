// src/rng.rs
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};

/// Accepts any-length `seed` and derives a 32-byte seed for ChaCha20Rng.
pub fn generate_deterministic_randomness(seed: &[u8], len: usize) -> Vec<u8> {
    let mut seed32 = [0u8; 32];
    if seed.len() >= 32 {
        seed32.copy_from_slice(&seed[..32]);
    } else {
        // Fill beginning with seed and the remainder with a deterministic expansion
        seed32[..seed.len()].copy_from_slice(seed);
        // Simple expansion: hash the seed into the rest (stable)
        use sha2::{Sha256, Digest};
        let mut hasher = Sha256::new();
        hasher.update(seed);
        let digest = hasher.finalize();
        let to_copy = 32 - seed.len();
        seed32[seed.len()..].copy_from_slice(&digest[..to_copy]);
    }
    let mut rng = ChaCha20Rng::from_seed(seed32);
    let mut out = vec![0u8; len];
    rng.fill_bytes(&mut out);
    out
}