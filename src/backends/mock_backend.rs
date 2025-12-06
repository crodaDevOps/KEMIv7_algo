// src/backends/mock_backend.rs
use crate::kem::{KemBackend, KemVector};
use crate::rng::generate_deterministic_randomness;
use anyhow::Result;
use hex::encode;

pub struct MockKemBackend;

impl MockKemBackend {
    pub fn new() -> Self { Self }
}

impl KemBackend for MockKemBackend {
    fn generate_vector(&self, seed: &[u8]) -> Result<KemVector> {
        // sizes per spec
        let pk_len = 1184usize;
        let sk_len = 2400usize;
        let ct_len = 1088usize;
        let ss_len = 32usize;

        let pk = generate_deterministic_randomness(seed, pk_len);
        let sk = generate_deterministic_randomness(&pk, sk_len);
        let ct = generate_deterministic_randomness(&sk, ct_len);
        let ss = generate_deterministic_randomness(&ct, ss_len);

        Ok(KemVector {
            seed: encode(seed),
            pk: encode(pk),
            sk: encode(sk),
            ct: encode(ct),
            ss_enc: encode(&ss),
            ss_dec: encode(&ss),
        })
    }
}