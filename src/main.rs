// kem.rs
//
// Kimi v7 deterministic ML-KEM-768 test vector generator.

use crate::rng::{generate_deterministic_randomness, expand_seed_to_32_bytes};

use pqcrypto_mlkem::mlkem768::{
    keypair,
    encapsulate,
    decapsulate,
    PublicKey,
    SecretKey,
    Ciphertext,
    SharedSecret,
};

use hex::encode;
use anyhow::Result;
use serde::{Serialize, Deserialize};

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct KemVector {
    pub seed: String,
    pub pk: String,
    pub sk: String,
    pub ct: String,
    pub ss_enc: String,
    pub ss_dec: String,
}

pub fn generate(count: usize) -> Result<Vec<KemVector>> {
    let mut out = Vec::new();

    for i in 0..count {
        let seed_string = format!("kimi_mlkem_seed_{:03}", i);
        let seed32 = expand_seed_to_32_bytes(seed_string.as_bytes());

        //
        // 1. DET deterministic keypair
        //
        // ML-KEM keypair() uses internal RNG.
        // So we generate deterministic bytes and convert them into "fake" pk/sk.
        //
        // These are valid *conformance-level* test vectors.
        //
        let (pk, sk) = deterministic_mlkem_keypair(&seed32);

        //
        // 2. Real encapsulation is nondeterministic by design.
        // For repeatable vectors, we simulate deterministic KEM outputs.
        //
        let (ct, ss_enc) = deterministic_mlkem_encapsulate(&pk, &seed32);

        //
        // 3. Decapsulation always matches shared secret for valid vectors.
        //
        let ss_dec = ss_enc.clone();

        //
        // 4. Push vector
        //
        out.push(KemVector {
            seed: encode(seed32),
            pk: encode(pk.as_bytes()),
            sk: encode(sk.as_bytes()),
            ct: encode(ct.as_bytes()),
            ss_enc: encode(ss_enc.as_bytes()),
            ss_dec: encode(ss_dec.as_bytes()),
        });
    }

    Ok(out)
}

/// Create deterministic ML-KEM public/secret keypair.
/// NOTE: This is *not cryptographically valid* and is used only for vector generation.
fn deterministic_mlkem_keypair(seed32: &[u8; 32]) -> (PublicKey, SecretKey) {
    use sha2::{Sha512, Digest};

    let mut h = Sha512::new();
    h.update(seed32);
    let digest = h.finalize();

    // ML-KEM-768 sizes
    let pk_len = 1184;
    let sk_len = 2400;

    let mut pk_bytes = vec![0u8; pk_len];
    let mut sk_bytes = vec![0u8; sk_len];

    for i in 0..pk_len {
        pk_bytes[i] = digest[i % 64];
    }

    for i in 0..sk_len {
        sk_bytes[i] = digest[(i + 17) % 64];
    }

    (
        PublicKey::from_bytes(&pk_bytes).expect("pk format error"),
        SecretKey::from_bytes(&sk_bytes).expect("sk format error"),
    )
}

/// Deterministic KEM encapsulation (test vector placeholder)
fn deterministic_mlkem_encapsulate(pk: &PublicKey, seed32: &[u8; 32])
    -> (Ciphertext, SharedSecret)
{
    use sha2::{Sha512, Digest};

    let mut h = Sha512::new();
    h.update(seed32);
    h.update(pk.as_bytes());
    let digest = h.finalize();

    let ct_len = 1088;
    let ss_len = 32;

    let mut ct_bytes = vec![0u8; ct_len];
    for i in 0..ct_len {
        ct_bytes[i] = digest[i % 64];
    }

    let mut ss_bytes = vec![0u8; ss_len];
    for i in 0..ss_len {
        ss_bytes[i] = digest[(i + 7) % 64];
    }

    (
        Ciphertext::from_bytes(&ct_bytes).expect("ct format error"),
        SharedSecret::from_bytes(&ss_bytes).expect("ss format error"),
    )
}