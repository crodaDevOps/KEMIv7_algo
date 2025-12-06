// src/backends/liboqs_backend.rs
#[cfg(feature = "liboqs")]
pub mod liboqs_backend {
    use anyhow::Result;
    use hex::encode;
    use serde::{Serialize, Deserialize};
    use crate::kem::{KemBackend, KemVector};
    use crate::rng::generate_deterministic_randomness;

    // Try to import the 'oqs' crate
    // NOTE: adjust module path to the version you added to Cargo.toml
    use oqs::kem::Kem; // crate 'oqs' exposes kem::Kem trait type

    pub struct LiboqsBackend {
        alg_name: &'static str,
    }

    impl LiboqsBackend {
        pub fn new() -> Result<Self> {
            // Use ML-KEM-768 algorithm name from liboqs
            // liboqs uses e.g. "Kyber768" or "kyber_768" depending on version.
            // Replace with your installed liboqs algorithm string if needed.
            Ok(Self { alg_name: "Kyber768" })
        }
    }

    impl KemBackend for LiboqsBackend {
        fn generate_vector(&self, seed: &[u8]) -> Result<KemVector> {
            // Note: Many liboqs wrappers do NOT provide seedable deterministic keygen.
            // If the wrapper supports `keypair_from_seed` use it. Otherwise you must
            // rely on liboqs nondeterministic keygen and cannot produce deterministic vectors.
            //
            // The minimal working example (non-deterministic) might look like:
            //
            // let kem = oqs::kem::Kem::new(self.alg_name)?;
            // let (pk, sk) = kem.keypair()?;
            // let (ct, ss_enc) = kem.encapsulate(&pk)?;
            // let ss_dec = kem.decapsulate(&sk, &ct)?;
            //
            // But since you requested deterministic vectors, you need an API that accepts seed.
            // If not available, run the liboqs keygen once and record vectors (non-deterministic).
            //
            // Here we attempt to use the oqs crate basic API as a demonstration.

            let kem = oqs::kem::Kem::new(self.alg_name)
                .map_err(|e| anyhow::anyhow!("oqs init error: {:?}", e))?;

            // Some wrappers use kem.keypair(). If unavailable, adapt accordingly.
            let (pk, sk) = kem.keypair().map_err(|e| anyhow::anyhow!("{:?}", e))?;
            let (ct, ss_enc) = kem.encapsulate(&pk).map_err(|e| anyhow::anyhow!("{:?}", e))?;
            let ss_dec = kem.decapsulate(&sk, &ct).map_err(|e| anyhow::anyhow!("{:?}", e))?;

            Ok(KemVector {
                seed: encode(seed),
                pk: encode(pk),
                sk: encode(sk),
                ct: encode(ct),
                ss_enc: encode(ss_enc),
                ss_dec: encode(ss_dec),
            })
        }
    }
}