// src/kem.rs
use serde::{Serialize, Deserialize};
use hex::encode;
use anyhow::Result;

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct KemVector {
    pub seed: String,
    pub pk: String,
    pub sk: String,
    pub ct: String,
    pub ss_enc: String,
    pub ss_dec: String,
}

pub trait KemBackend {
    /// Generate deterministic KEM vector using 'seed' bytes (deterministic RNG)
    fn generate_vector(&self, seed: &[u8]) -> Result<KemVector>;
}

/// The front-facing generator: given a backend, produce N vectors
pub fn generate_with_backend<B: KemBackend>(backend: &B, count: usize) -> Result<Vec<KemVector>> {
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let seed_string = format!("kimi_v7_mlkem_seed_{:03}", i);
        let seed_bytes = seed_string.as_bytes();
        let vec = backend.generate_vector(seed_bytes)?;
        out.push(vec);
    }
    Ok(out)
}