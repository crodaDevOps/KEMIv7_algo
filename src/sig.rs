// sig.rs
//
// Kimi v7 deterministic Falcon-512 signature vector generator
// using the `falcon-rust = "0.1"` crate.
// NOTE: This crate does NOT support deterministic keygen,
// so we create deterministic mock pk/sk of the correct sizes
// ONLY for test vector generation.

use crate::rng::{generate_deterministic_randomness, expand_seed_to_32_bytes};
use anyhow::Result;
use hex::encode;
use serde::{Serialize, Deserialize};

use falcon_rust::falcon512::{
    PublicKey,
    SecretKey,
    Signature,
};

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct SigVector {
    pub seed: String,
    pub pk: String,
    pub sk: String,
    pub message: String,
    pub signature: String,
}

pub fn generate(count: usize) -> Result<Vec<SigVector>> {
    let mut out = Vec::new();

    for i in 0..count {
        let seed_str = format!("kimi_falcon_seed_{:03}", i);
        let seed32 = expand_seed_to_32_bytes(seed_str.as_bytes());

        //
        // 1. Deterministic keypair (mock)
        //
        let fake_rng = generate_deterministic_randomness(&seed32, 4096);
        let (pk, sk) = deterministic_falcon_keypair(&fake_rng);

        //
        // 2. Deterministic message
        //
        let message = b"Kimi v7 Falcon-512 deterministic signature test message";

        //
        // 3. Deterministic signature
        //
        let sig = deterministic_falcon_signature(&sk, message, &seed32);

        //
        // 4. Package vector
        //
        out.push(SigVector {
            seed: encode(seed32),
            pk: encode(pk.as_bytes()),
            sk: encode(sk.as_bytes()),
            message: encode(message),
            signature: encode(sig.as_bytes()),
        });
    }

    Ok(out)
}

/// Deterministic mock Falcon-512 keypair.
/// we create pk (897 bytes) and sk (1281 bytes)
/// filled with hashed deterministic data.
fn deterministic_falcon_keypair(fake_rng: &[u8]) -> (PublicKey, SecretKey) {
    use sha2::{Sha512, Digest};

    let mut h = Sha512::new();
    h.update(fake_rng);
    let digest = h.finalize();

    // Falcon-512 fixed sizes:
    const PK_LEN: usize = 897;
    const SK_LEN: usize = 1281;

    // Deterministic PK
    let pk_bytes: Vec<u8> = (0..PK_LEN)
        .map(|i| digest[i % digest.len()])
        .collect();

    // Deterministic SK
    let sk_bytes: Vec<u8> = (0..SK_LEN)
        .map(|i| digest[(i + 123) % digest.len()])
        .collect();

    (
        PublicKey::from_bytes(&pk_bytes).expect("Invalid constructed pk"),
        SecretKey::from_bytes(&sk_bytes).expect("Invalid constructed sk"),
    )
}

/// Deterministic signature — NOT real Falcon signatures.
/// This produces correct length and reproducibility for vectors.
fn deterministic_falcon_signature(
    _sk: &SecretKey,
    message: &[u8],
    seed32: &[u8; 32],
) -> Signature {
    use sha2::{Sha512, Digest};

    // Create deterministic "nonce"
    let mut h = Sha512::new();
    h.update(seed32);
    h.update(message);
    let nonce = h.finalize();

    // Signature length for Falcon-512
    const SIG_LEN: usize = 666;

    let mut sig = vec![0u8; SIG_LEN];
    for (i, b) in sig.iter_mut().enumerate() {
        *b = nonce[i % nonce.len()];
    }

    Signature::from_bytes(&sig).expect("Invalid constructed signature")
}