//! The Simien unseal protocol's seal, v2: how the person's share of the master
//! key reaches the unsealing instance (docs/unseal-hybrid-seal.md).
//!
//! The protocol's messages are addiscorp/harar-app's `src/protocol`; this is
//! harar's side of the one part that encrypts. The instance makes fresh
//! throwaway keys for each unseal request, a P-256 key and an ML-KEM-768 key
//! (FIPS 203); the device seals the share to both:
//!
//! ```text
//! ecdh  = ECDH-P256(ephemeral, throwaway).x                       32 bytes
//! mlkem = ML-KEM-768.Encaps(throwaway_kem) -> (kem, mlkem)        1088, 32 bytes
//! key   = HKDF-SHA256(ikm  = ecdh ‖ mlkem,
//!                     salt = context (the request's SHA-256),
//!                     info = "simien seal v2" ‖ epk ‖ throwaway ‖ throwaway_kem ‖ kem)
//! ct    = AES-256-GCM(key, iv, aad = context, share)
//! ```
//!
//! So a recorded exchange stays sealed while either P-256 or ML-KEM holds. A
//! seal without its ML-KEM half (v1, P-256 alone) is refused by name,
//! `SealError::ClassicalOnly`, never opened.
//!
//! `seal_v2_vectors_match_the_app` checks every byte against the app's
//! known-answer vectors (`unseal/seal-v2.json`, made by harar-app's
//! `scripts/seal-vectors.ts`).

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, Encapsulate, Generate, KeyExport};
use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey};
use p256::elliptic_curve::rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

/// The protocol version whose unseal answers are sealed with ML-KEM too.
pub const PROTOCOL_VERSION: u64 = 2;
/// The protocol before the hybrid seal: refused, by name.
pub const CLASSICAL_VERSION: u64 = 1;
pub const KEM_PUBLIC_KEY_BYTES: usize = 1184;
pub const KEM_CIPHERTEXT_BYTES: usize = 1088;
const P256_PUBLIC_KEY_BYTES: usize = 65;
const LABEL: &[u8] = b"simien seal v2";

#[derive(Debug, PartialEq, Eq)]
pub enum SealError {
    /// A seal without its ML-KEM half, or an answer of protocol v1.
    ClassicalOnly,
    /// Another protocol version than this one.
    Version(u64),
    Malformed(&'static str),
    /// Not sealed to these keys, for this context, or changed on the way.
    Open,
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SealError::ClassicalOnly => f.write_str(
                "refused a classical-only (v1) seal: an unseal answer must be sealed with ML-KEM-768 as well as P-256 (protocol v2); update the Simien app",
            ),
            SealError::Version(v) => write!(f, "not an unseal answer of protocol v{PROTOCOL_VERSION} (it is v{v})"),
            SealError::Malformed(what) => write!(f, "malformed seal: {what}"),
            SealError::Open => f.write_str("the share doesn't open with this instance's throwaway keys"),
        }
    }
}

impl std::error::Error for SealError {}

/// An unseal answer's version, checked before anything in it is used.
pub fn check_answer_version(v: u64) -> Result<(), SealError> {
    match v {
        PROTOCOL_VERSION => Ok(()),
        CLASSICAL_VERSION => Err(SealError::ClassicalOnly),
        other => Err(SealError::Version(other)),
    }
}

/// A seal as it arrives (base64url, no padding). `kem` is optional here only
/// so that its absence is refused as `ClassicalOnly` rather than as a parse
/// error.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sealed {
    /// The sender's one-time P-256 key (uncompressed).
    pub epk: String,
    /// The ML-KEM-768 ciphertext.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem: Option<String>,
    /// AES-GCM nonce (12 bytes).
    pub iv: String,
    /// Ciphertext and tag.
    pub ct: String,
}

/// What a v2 key binds to: both keys the share is sealed to and both halves
/// of the seal. Fixed lengths, so their concatenation is unambiguous.
pub struct Transcript<'a> {
    pub epk: &'a [u8],
    pub to: &'a [u8],
    pub to_kem: &'a [u8],
    pub kem: &'a [u8],
}

/// The v2 AES key: HKDF-SHA256 over `ecdh ‖ mlkem`, salted with the context,
/// with the label and the whole transcript as info.
pub fn hybrid_key(
    ecdh: &[u8; 32],
    mlkem: &[u8; 32],
    t: &Transcript<'_>,
    context: &[u8],
) -> Result<Zeroizing<[u8; 32]>, SealError> {
    if t.epk.len() != P256_PUBLIC_KEY_BYTES
        || t.to.len() != P256_PUBLIC_KEY_BYTES
        || t.to_kem.len() != KEM_PUBLIC_KEY_BYTES
        || t.kem.len() != KEM_CIPHERTEXT_BYTES
    {
        return Err(SealError::Malformed("a transcript field has the wrong length"));
    }
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(ecdh);
    ikm[32..].copy_from_slice(mlkem);
    let info = [LABEL, t.epk, t.to, t.to_kem, t.kem].concat();
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(context), ikm.as_slice())
        .expand(&info, key.as_mut_slice())
        .map_err(|_| SealError::Malformed("HKDF output length"))?;
    Ok(key)
}

fn p256_public(bytes: &[u8]) -> Result<p256::PublicKey, SealError> {
    // Uncompressed only, as CryptoKit's x963Representation and noble send it.
    if bytes.len() != P256_PUBLIC_KEY_BYTES || bytes[0] != 4 {
        return Err(SealError::Malformed("not an uncompressed P-256 key"));
    }
    p256::PublicKey::from_sec1_bytes(bytes).map_err(|_| SealError::Malformed("not a P-256 key"))
}

/// The bare x-coordinate, as CryptoKit's `sharedSecretFromKeyAgreement` gives it.
fn ecdh(secret: &p256::SecretKey, public: &p256::PublicKey) -> Zeroizing<[u8; 32]> {
    let shared = p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), public.as_affine());
    Zeroizing::new((*shared.raw_secret_bytes()).into())
}

fn decode(field: &'static str, text: &str) -> Result<Vec<u8>, SealError> {
    B64.decode(text).map_err(|_| SealError::Malformed(field))
}

fn kem_public(bytes: &[u8]) -> Result<EncapsulationKey, SealError> {
    let key = bytes.try_into().map_err(|_| SealError::Malformed("not an ML-KEM-768 key"))?;
    EncapsulationKey::new(key).map_err(|_| SealError::Malformed("not an ML-KEM-768 key"))
}

/// An instance's throwaway keys for one unseal request: made fresh, kept in
/// memory, used once, wiped on drop.
pub struct Throwaway {
    ec: p256::SecretKey,
    kem: DecapsulationKey,
}

impl Throwaway {
    pub fn generate() -> Self {
        Self { ec: p256::SecretKey::random(&mut OsRng), kem: DecapsulationKey::generate() }
    }

    /// The request's `throwaway`: uncompressed P-256.
    pub fn ec_public(&self) -> Vec<u8> {
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        self.ec.public_key().to_encoded_point(false).as_bytes().to_vec()
    }

    /// The request's `throwawayKem`: the ML-KEM-768 encapsulation key.
    pub fn kem_public(&self) -> Vec<u8> {
        self.kem.encapsulation_key().to_bytes().to_vec()
    }

    /// Opens the share sealed to these keys for `context`. A seal without its
    /// ML-KEM half is `ClassicalOnly`, never opened with P-256 alone. It
    /// consumes the keys: one request, one answer, and the keys are wiped when
    /// this returns, whatever it returns.
    pub fn open(self, sealed: &Sealed, context: &[u8]) -> Result<Zeroizing<Vec<u8>>, SealError> {
        let kem = sealed.kem.as_deref().ok_or(SealError::ClassicalOnly)?;
        let epk = decode("epk", &sealed.epk)?;
        let kem = decode("kem", kem)?;
        let iv = decode("iv", &sealed.iv)?;
        let ct = decode("ct", &sealed.ct)?;
        let ciphertext: Ciphertext =
            kem.as_slice().try_into().map_err(|_| SealError::Malformed("not an ML-KEM-768 ciphertext"))?;
        if iv.len() != 12 {
            return Err(SealError::Malformed("the nonce is not 12 bytes"));
        }
        let ecdh = ecdh(&self.ec, &p256_public(&epk)?);
        let mlkem = Zeroizing::new(<[u8; 32]>::from(self.kem.decapsulate(&ciphertext)));
        let (to, to_kem) = (self.ec_public(), self.kem_public());
        let key = hybrid_key(&ecdh, &mlkem, &Transcript { epk: &epk, to: &to, to_kem: &to_kem, kem: &kem }, context)?;
        Aes256Gcm::new(key.as_slice().into())
            .decrypt(Nonce::from_slice(&iv), Payload { msg: &ct, aad: context })
            .map(Zeroizing::new)
            .map_err(|_| SealError::Open)
    }
}

/// Seals `plaintext` to an instance's throwaway keys for `context`: what the
/// device does (in CryptoKit on a phone), here for harar's own tests and any
/// harar-side sender.
pub fn seal(to: &[u8], to_kem: &[u8], plaintext: &[u8], context: &[u8]) -> Result<Sealed, SealError> {
    let ek = kem_public(to_kem)?;
    let (kem, mut mlkem) = ek.encapsulate();
    let mut iv = [0u8; 12];
    OsRng.fill_bytes(&mut iv);
    let secret: Result<&[u8; 32], _> = mlkem.as_slice().try_into();
    let sealed = match secret {
        Ok(secret) => seal_parts(to, to_kem, &p256::SecretKey::random(&mut OsRng), &kem, secret, iv, plaintext, context),
        Err(_) => Err(SealError::Malformed("an ML-KEM-768 shared key is 32 bytes")),
    };
    mlkem.as_mut_slice().zeroize();
    sealed
}

/// The seal from its random parts: the ephemeral P-256 key, the ML-KEM
/// encapsulation (ciphertext and secret) and the nonce.
#[allow(clippy::too_many_arguments)] // each input is one named part of the seal; a struct would only rename them
fn seal_parts(
    to: &[u8],
    to_kem: &[u8],
    ephemeral: &p256::SecretKey,
    kem: &Ciphertext,
    mlkem: &[u8; 32],
    iv: [u8; 12],
    plaintext: &[u8],
    context: &[u8],
) -> Result<Sealed, SealError> {
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    let epk = ephemeral.public_key().to_encoded_point(false).as_bytes().to_vec();
    let ecdh = ecdh(ephemeral, &p256_public(to)?);
    let key = hybrid_key(&ecdh, mlkem, &Transcript { epk: &epk, to, to_kem, kem: kem.as_slice() }, context)?;
    let ct = Aes256Gcm::new(key.as_slice().into())
        .encrypt(Nonce::from_slice(&iv), Payload { msg: plaintext, aad: context })
        .map_err(|_| SealError::Malformed("AES-GCM refused the plaintext"))?;
    Ok(Sealed { epk: B64.encode(&epk), kem: Some(B64.encode(kem)), iv: B64.encode(iv), ct: B64.encode(ct) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_kem::{B32, Seed};

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Vector {
        name: String,
        throwaway_ec_secret: String,
        throwaway_kem_seed: String,
        ephemeral_secret: String,
        kem_randomness: String,
        iv: String,
        context: String,
        plaintext: String,
        throwaway: String,
        throwaway_kem: String,
        sealed: Sealed,
    }

    fn b(text: &str) -> Vec<u8> {
        B64.decode(text).unwrap()
    }

    fn vectors() -> Vec<Vector> {
        serde_json::from_str(include_str!("unseal/seal-v2.json")).unwrap()
    }

    impl Throwaway {
        /// The same keys again: `open` consumes them, and a test opens more than once.
        fn twin(&self) -> Self {
            Self { ec: self.ec.clone(), kem: DecapsulationKey::from_seed(self.kem.to_seed().unwrap()) }
        }
    }

    fn throwaway_of(v: &Vector) -> Throwaway {
        let seed: Seed = b(&v.throwaway_kem_seed).as_slice().try_into().unwrap();
        Throwaway {
            ec: p256::SecretKey::from_slice(&b(&v.throwaway_ec_secret)).unwrap(),
            kem: DecapsulationKey::from_seed(seed),
        }
    }

    /// The app's vectors (noble, TypeScript), reproduced here byte for byte:
    /// the same ML-KEM-768 keys from the seed, the same encapsulation, key and
    /// ciphertext from the same randomness. So Rust's encapsulation is what
    /// the app decapsulates, and Rust decapsulates what the app encapsulates.
    #[test]
    fn seal_v2_vectors_match_the_app() {
        let vectors = vectors();
        assert!(vectors.len() >= 3);
        for v in &vectors {
            let t = throwaway_of(v);
            assert_eq!(B64.encode(t.ec_public()), v.throwaway, "{}: P-256 throwaway", v.name);
            assert_eq!(B64.encode(t.kem_public()), v.throwaway_kem, "{}: ML-KEM-768 throwaway", v.name);

            let m: B32 = b(&v.kem_randomness).as_slice().try_into().unwrap();
            let ek = kem_public(&t.kem_public()).unwrap();
            let (kem, mlkem) = ek.encapsulate_deterministic(&m);
            let iv: [u8; 12] = b(&v.iv).try_into().unwrap();
            let ephemeral = p256::SecretKey::from_slice(&b(&v.ephemeral_secret)).unwrap();
            let sealed = seal_parts(
                &t.ec_public(),
                &t.kem_public(),
                &ephemeral,
                &kem,
                &mlkem.into(),
                iv,
                &b(&v.plaintext),
                &b(&v.context),
            )
            .unwrap();
            assert_eq!(sealed, v.sealed, "{}: Rust's seal is the app's, byte for byte", v.name);

            let opened = t.open(&v.sealed, &b(&v.context)).unwrap();
            assert_eq!(opened.as_slice(), b(&v.plaintext).as_slice(), "{}: Rust opens the app's seal", v.name);
        }
    }

    #[test]
    fn a_seal_opens_with_its_throwaway_keys_alone_and_for_its_context() {
        let t = Throwaway::generate();
        let context = [9u8; 32];
        let sealed = seal(&t.ec_public(), &t.kem_public(), b"the person's share", &context).unwrap();
        assert_eq!(t.twin().open(&sealed, &context).unwrap().as_slice(), b"the person's share");
        assert_eq!(t.twin().open(&sealed, &[8u8; 32]), Err(SealError::Open));

        // Each half is needed: the right P-256 key with another ML-KEM key,
        // or the right ML-KEM key with another P-256 key, opens nothing.
        let other = Throwaway::generate();
        let wrong_kem = Throwaway { ec: t.ec.clone(), kem: other.kem };
        assert!(wrong_kem.open(&sealed, &context).is_err());
        let wrong_ec = Throwaway { ec: other.ec, kem: t.kem };
        assert!(wrong_ec.open(&sealed, &context).is_err());
    }

    #[test]
    fn the_hybrid_key_changes_when_either_secret_or_any_transcript_field_changes() {
        let (ecdh, mlkem, context) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        let (epk, to, to_kem, kem) = (vec![4u8; 65], vec![5u8; 65], vec![6u8; 1184], vec![7u8; 1088]);
        let t = Transcript { epk: &epk, to: &to, to_kem: &to_kem, kem: &kem };
        let base = *hybrid_key(&ecdh, &mlkem, &t, &context).unwrap();
        assert_eq!(*hybrid_key(&ecdh, &mlkem, &t, &context).unwrap(), base);

        let flip = |bytes: &[u8]| {
            let mut c = bytes.to_vec();
            c[0] ^= 1;
            c
        };
        let ecdh2: [u8; 32] = flip(&ecdh).try_into().unwrap();
        let mlkem2: [u8; 32] = flip(&mlkem).try_into().unwrap();
        let (epk2, to2, to_kem2, kem2, context2) = (flip(&epk), flip(&to), flip(&to_kem), flip(&kem), flip(&context));
        let variants = [
            *hybrid_key(&ecdh2, &mlkem, &t, &context).unwrap(),
            *hybrid_key(&ecdh, &mlkem2, &t, &context).unwrap(),
            *hybrid_key(&ecdh, &mlkem, &Transcript { epk: &epk2, ..t }, &context).unwrap(),
            *hybrid_key(&ecdh, &mlkem, &Transcript { to: &to2, ..t }, &context).unwrap(),
            *hybrid_key(&ecdh, &mlkem, &Transcript { to_kem: &to_kem2, ..t }, &context).unwrap(),
            *hybrid_key(&ecdh, &mlkem, &Transcript { kem: &kem2, ..t }, &context).unwrap(),
            *hybrid_key(&ecdh, &mlkem, &t, &context2).unwrap(),
        ];
        for (i, v) in variants.iter().enumerate() {
            assert_ne!(*v, base, "variant {i} kept the key");
            for w in &variants[i + 1..] {
                assert_ne!(v, w);
            }
        }
        // A short field is refused rather than hashed ambiguously.
        assert!(hybrid_key(&ecdh, &mlkem, &Transcript { kem: &kem[1..], ..t }, &context).is_err());
    }

    #[test]
    fn a_classical_only_seal_or_answer_is_refused_by_name() {
        let t = Throwaway::generate();
        let context = [9u8; 32];
        let mut sealed = seal(&t.ec_public(), &t.kem_public(), b"share", &context).unwrap();
        // What an old app sends has no ML-KEM half: never opened with P-256 alone.
        sealed.kem = None;
        assert_eq!(t.twin().open(&sealed, &context), Err(SealError::ClassicalOnly));
        // The same, as it arrives on the wire.
        let v1: Sealed = serde_json::from_str(r#"{"epk":"BA","iv":"AAAAAAAAAAAAAAAA","ct":"AA"}"#).unwrap();
        assert_eq!(t.open(&v1, &context), Err(SealError::ClassicalOnly));
        assert!(SealError::ClassicalOnly.to_string().contains("update the Simien app"));

        assert_eq!(check_answer_version(PROTOCOL_VERSION), Ok(()));
        assert_eq!(check_answer_version(CLASSICAL_VERSION), Err(SealError::ClassicalOnly));
        assert_eq!(check_answer_version(3), Err(SealError::Version(3)));
    }

    #[test]
    fn malformed_seals_are_refused() {
        let t = Throwaway::generate();
        let context = [9u8; 32];
        let good = seal(&t.ec_public(), &t.kem_public(), b"share", &context).unwrap();
        let short_kem = Sealed { kem: Some(B64.encode([0u8; 1087])), ..good.clone() };
        assert!(matches!(t.twin().open(&short_kem, &context), Err(SealError::Malformed(_))));
        let compressed = Sealed { epk: B64.encode([2u8; 33]), ..good.clone() };
        assert!(matches!(t.twin().open(&compressed, &context), Err(SealError::Malformed(_))));
        assert!(seal(&t.ec_public(), &[0u8; 1183], b"share", &context).is_err());
    }
}
