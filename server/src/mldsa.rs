//! ML-DSA-65 (FIPS 204) signing keys held inside `harar agent`.
//!
//! Keys are stored encrypted in the agent's vault under the reserved prefix
//! `harar:mldsa65:<name>` as a 32-byte FIPS 204 seed (`xi`). Private seeds are
//! generated inside the agent using the OS CSPRNG and never leave it; callers
//! only receive public keys (1952 bytes, lowercase hex) and deterministic
//! signatures (3309 bytes, lowercase hex).

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use ml_dsa::{ExpandedSigningKey, Keypair, MlDsa65, Seed, Signature, SigningKey, VerifyingKey};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

pub(crate) const ALGORITHM: &str = "ml-dsa-65";
pub(crate) const SEED_BYTES: usize = 32;
pub(crate) const PUBLIC_KEY_BYTES: usize = 1952;
pub(crate) const SIGNATURE_BYTES: usize = 3309;
/// FIPS 204 caps the ML-DSA context string at 255 bytes.
pub(crate) const MAX_CONTEXT_BYTES: usize = 255;
pub(crate) const MAX_NAME_LEN: usize = 128;
/// Raw message cap per signing request; base64-encoded (~44 KiB) this fits
/// well inside `common::MAX_REQUEST_BYTES` (64 KiB).
pub(crate) const MAX_MESSAGE_BYTES: usize = 32 * 1024;
/// Reserved vault key prefix; starts with `harar:` so raw `get`/`put`/`delete`/
/// `list`/`send` can never read or overwrite a private seed.
pub(crate) const VAULT_PREFIX: &str = "harar:mldsa65:";

/// What the encrypted vault stores at `harar:mldsa65:<name>`.
#[derive(Serialize, Deserialize)]
struct StoredMldsa65 {
    algorithm: String,
    /// 32-byte FIPS 204 seed (`xi`), standard base64.
    seed_b64: String,
}

impl Drop for StoredMldsa65 {
    fn drop(&mut self) {
        self.seed_b64.zeroize();
    }
}

/// Validates a signing key name: non-empty, at most 128 bytes, starts with an
/// ASCII letter or digit, contains only `[A-Za-z0-9._-]`, and contains no `..`.
pub(crate) fn valid_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_NAME_LEN
        && bytes[0].is_ascii_alphanumeric()
        && !name.contains("..")
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

pub(crate) fn vault_key(name: &str) -> String {
    format!("{VAULT_PREFIX}{name}")
}

/// Generates a fresh 32-byte FIPS 204 seed from the OS CSPRNG.
pub(crate) fn generate_seed() -> Zeroizing<[u8; SEED_BYTES]> {
    let mut seed = Zeroizing::new([0u8; SEED_BYTES]);
    OsRng.fill_bytes(seed.as_mut_slice());
    seed
}

/// Serializes a 32-byte seed for storage in the encrypted vault.
pub(crate) fn encode_stored(seed: &[u8; SEED_BYTES]) -> Zeroizing<String> {
    let stored = StoredMldsa65 {
        algorithm: ALGORITHM.to_string(),
        seed_b64: BASE64.encode(seed),
    };
    Zeroizing::new(serde_json::to_string(&stored).expect("StoredMldsa65 serializes"))
}

/// Deserializes a 32-byte seed from the encrypted vault.
pub(crate) fn decode_stored(text: &str) -> Result<Zeroizing<[u8; SEED_BYTES]>, &'static str> {
    let stored: StoredMldsa65 = serde_json::from_str(text).map_err(|_| "signing_key_unreadable")?;
    if stored.algorithm != ALGORITHM {
        return Err("signing_key_unreadable");
    }
    let decoded = Zeroizing::new(
        BASE64
            .decode(&stored.seed_b64)
            .map_err(|_| "signing_key_unreadable")?,
    );
    let seed: [u8; SEED_BYTES] = decoded
        .as_slice()
        .try_into()
        .map_err(|_| "signing_key_unreadable")?;
    Ok(Zeroizing::new(seed))
}

/// Derives the ML-DSA-65 public key (1952 bytes) from a 32-byte seed via
/// FIPS 204 `ML-DSA.KeyGen_internal` and returns it as lowercase hex (3904 chars).
pub(crate) fn public_key_hex(seed: &[u8; SEED_BYTES]) -> String {
    let xi = Zeroizing::new(Seed::from(*seed));
    let sk = SigningKey::<MlDsa65>::from_seed(&xi);
    let encoded = sk.verifying_key().encode();
    debug_assert_eq!(encoded.len(), PUBLIC_KEY_BYTES);
    encode_hex(encoded.as_slice())
}

/// Deterministically signs `message` with FIPS 204 `context` (at most 255 bytes)
/// using `ExpandedSigningKey::<MlDsa65>::from_seed` and returns the 3309-byte
/// signature as lowercase hex (6618 chars).
pub(crate) fn sign_deterministic(
    seed: &[u8; SEED_BYTES],
    message: &[u8],
    context: &[u8],
) -> Result<String, &'static str> {
    if context.len() > MAX_CONTEXT_BYTES {
        return Err("context_too_long");
    }
    if message.len() > MAX_MESSAGE_BYTES {
        return Err("message_too_large");
    }
    let xi = Zeroizing::new(Seed::from(*seed));
    let expanded = ExpandedSigningKey::<MlDsa65>::from_seed(&xi);
    let sig = expanded
        .sign_deterministic(message, context)
        .map_err(|_| "signing_failed")?;
    let encoded = sig.encode();
    debug_assert_eq!(encoded.len(), SIGNATURE_BYTES);
    Ok(encode_hex(encoded.as_slice()))
}

/// Validates a hex-encoded 1952-byte ML-DSA-65 public key and returns it
/// normalized to lowercase hex (3904 chars).
pub(crate) fn normalize_public_key_hex(public_hex: &str) -> Result<String, &'static str> {
    let trimmed = public_hex.trim();
    if trimmed.len() != PUBLIC_KEY_BYTES * 2 {
        return Err("bad_public_key");
    }
    let pk_bytes = decode_hex(trimmed).map_err(|_| "bad_public_key")?;
    let pk_arr: [u8; PUBLIC_KEY_BYTES] = pk_bytes
        .as_slice()
        .try_into()
        .map_err(|_| "bad_public_key")?;
    // Confirm the bytes decode cleanly as an ML-DSA-65 verifying key.
    let vk = VerifyingKey::<MlDsa65>::decode(&pk_arr.into());
    Ok(encode_hex(vk.encode().as_slice()))
}

/// Human-verifiable 32-bit SHA-256 fingerprint (`XXXX-XXXX`) of an ML-DSA-65
/// public key, matching Harar's enrollment code format.
pub(crate) fn public_key_fingerprint(public_hex: &str) -> Result<String, &'static str> {
    let normalized = normalize_public_key_hex(public_hex)?;
    let pk_bytes = decode_hex(&normalized).map_err(|_| "bad_public_key")?;
    let digest = Sha256::digest(&pk_bytes);
    Ok(format!(
        "{:02X}{:02X}-{:02X}{:02X}",
        digest[0], digest[1], digest[2], digest[3]
    ))
}

/// Verifies a hex-encoded 3309-byte ML-DSA-65 signature over `message` with
/// FIPS 204 `context` (at most 255 bytes) against a hex-encoded 1952-byte
/// ML-DSA-65 public key. Never panics on malformed inputs.
pub(crate) fn verify_signature(
    public_hex: &str,
    message: &[u8],
    context: &[u8],
    sig_hex: &str,
) -> bool {
    if context.len() > MAX_CONTEXT_BYTES
        || public_hex.len() != PUBLIC_KEY_BYTES * 2
        || sig_hex.len() != SIGNATURE_BYTES * 2
    {
        return false;
    }
    let Ok(pk_bytes) = decode_hex(public_hex) else {
        return false;
    };
    let Ok(pk_arr): Result<[u8; PUBLIC_KEY_BYTES], _> = pk_bytes.as_slice().try_into() else {
        return false;
    };
    let Ok(sig_bytes) = decode_hex(sig_hex) else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; SIGNATURE_BYTES], _> = sig_bytes.as_slice().try_into() else {
        return false;
    };
    let vk = VerifyingKey::<MlDsa65>::decode(&pk_arr.into());
    let Some(sig) = Signature::<MlDsa65>::decode(&sig_arr.into()) else {
        return false;
    };
    vk.verify_with_context(message, context, &sig)
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn decode_hex(text: &str) -> Result<Vec<u8>, &'static str> {
    let (pairs, remainder) = text.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return Err("odd hex length");
    }
    let mut out = Vec::with_capacity(pairs.len());
    for &[hi, lo] in pairs {
        let hi = hex_nibble(hi).ok_or("invalid hex character")?;
        let lo = hex_nibble(lo).ok_or("invalid hex character")?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_dsa::{Signature, VerifyingKey};

    fn verify(public_hex: &str, message: &[u8], context: &[u8], sig_hex: &str) -> bool {
        let pk_bytes = decode_hex(public_hex).expect("public key hex");
        let pk_arr = pk_bytes
            .as_slice()
            .try_into()
            .expect("1952-byte public key");
        let vk = VerifyingKey::<MlDsa65>::decode(&pk_arr);
        let sig_bytes = decode_hex(sig_hex).expect("signature hex");
        let sig_arr = sig_bytes
            .as_slice()
            .try_into()
            .expect("3309-byte signature");
        let sig =
            Signature::<MlDsa65>::decode(&sig_arr).expect("valid ML-DSA-65 signature encoding");
        vk.verify_with_context(message, context, &sig)
    }

    #[test]
    fn canonical_pq_kat_v1_json_matches_harar_mldsa65_byte_for_byte() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;

        let kat: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/pq-kat.v1.json")).unwrap();
        assert_eq!(kat["schemaVersion"], "addis.pq-kat.v1");
        assert_eq!(kat["algorithm"], "ML-DSA-65");

        // Vector 1: seed = [0x42; 32]
        let v1 = &kat["vectors"][0];
        let seed1: [u8; SEED_BYTES] = decode_hex(v1["seedHex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let pk1_bytes = decode_hex(&public_key_hex(&seed1)).unwrap();
        assert_eq!(pk1_bytes.len(), PUBLIC_KEY_BYTES);
        let pk1_b64 = URL_SAFE_NO_PAD.encode(&pk1_bytes);
        assert_eq!(
            URL_SAFE_NO_PAD.encode(Sha256::digest(&pk1_bytes)),
            v1["publicKeySha256Base64Url"].as_str().unwrap()
        );
        let canonical_jwk1 = format!(r#"{{"alg":"ML-DSA-65","kty":"AKP","pub":"{pk1_b64}"}}"#);
        assert_eq!(
            URL_SAFE_NO_PAD.encode(Sha256::digest(canonical_jwk1.as_bytes())),
            v1["akpJkt"].as_str().unwrap()
        );

        // Vector 2: seed = [0x11; 32], pure FIPS 204 (ctx = b"")
        let v2 = &kat["vectors"][1];
        let seed2: [u8; SEED_BYTES] = decode_hex(v2["seedHex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let pk2_hex = public_key_hex(&seed2);
        let pk2_bytes = decode_hex(&pk2_hex).unwrap();
        let pk2_b64 = URL_SAFE_NO_PAD.encode(&pk2_bytes);
        assert!(pk2_b64.starts_with(v2["publicKeyBase64UrlPrefix"].as_str().unwrap()));
        let canonical_jwk2 = format!(r#"{{"alg":"ML-DSA-65","kty":"AKP","pub":"{pk2_b64}"}}"#);
        assert_eq!(
            URL_SAFE_NO_PAD.encode(Sha256::digest(canonical_jwk2.as_bytes())),
            v2["akpJkt"].as_str().unwrap()
        );

        let msg = v2["messageUtf8"].as_str().unwrap().as_bytes();
        let sig_hex = sign_deterministic(&seed2, msg, b"").unwrap();
        let sig_bytes = decode_hex(&sig_hex).unwrap();
        assert_eq!(sig_bytes.len(), SIGNATURE_BYTES);
        assert_eq!(
            encode_hex(Sha256::digest(&sig_bytes).as_slice()),
            v2["signatureSha256Hex"].as_str().unwrap()
        );
        assert!(URL_SAFE_NO_PAD
            .encode(&sig_bytes)
            .starts_with(v2["signatureBase64UrlPrefix"].as_str().unwrap()));
        assert!(verify_signature(&pk2_hex, msg, b"", &sig_hex));
    }

    #[test]
    fn deterministic_signing_from_fixed_seed_verifies_with_context() {
        let seed = [0x42u8; SEED_BYTES];
        let pk = public_key_hex(&seed);
        assert_eq!(pk.len(), PUBLIC_KEY_BYTES * 2);
        assert!(
            pk.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "lowercase hex"
        );

        // ExpandedSigningKey and SigningKey derive the exact same verifying key.
        let direct_vk = ExpandedSigningKey::<MlDsa65>::from_seed(&Seed::from(seed))
            .verifying_key()
            .encode();
        assert_eq!(pk, encode_hex(direct_vk.as_slice()));

        let message = b"gild-trust entry payload";
        let context = b"gild-trust/v1/entry";
        let sig1 = sign_deterministic(&seed, message, context).unwrap();
        let sig2 = sign_deterministic(&seed, message, context).unwrap();
        assert_eq!(sig1, sig2, "ML-DSA-65 deterministic signing is repeatable");
        assert_eq!(sig1.len(), SIGNATURE_BYTES * 2);
        assert!(
            sig1.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "lowercase hex"
        );

        assert!(verify(&pk, message, context, &sig1));
        assert!(
            !verify(&pk, message, b"gild-trust/v1/agent-challenge", &sig1),
            "wrong context fails"
        );
        assert!(
            !verify(&pk, message, b"", &sig1),
            "empty context fails when signed with context"
        );
        assert!(
            !verify(&pk, b"gild-trust entry payloaD", context, &sig1),
            "tampered message fails"
        );

        let other_pk = public_key_hex(&[0x43u8; SEED_BYTES]);
        assert!(
            !verify(&other_pk, message, context, &sig1),
            "wrong public key fails"
        );
    }

    #[test]
    fn empty_message_and_context_length_bounds() {
        let seed = [0x07u8; SEED_BYTES];
        let pk = public_key_hex(&seed);

        let empty_sig = sign_deterministic(&seed, b"", b"").unwrap();
        assert!(verify(&pk, b"", b"", &empty_sig));

        let max_ctx = [0xabu8; MAX_CONTEXT_BYTES];
        let max_sig = sign_deterministic(&seed, b"boundary", &max_ctx).unwrap();
        assert!(verify(&pk, b"boundary", &max_ctx, &max_sig));

        let too_long_ctx = [0xabu8; MAX_CONTEXT_BYTES + 1];
        assert_eq!(
            sign_deterministic(&seed, b"boundary", &too_long_ctx),
            Err("context_too_long")
        );

        let too_large_msg = vec![0u8; MAX_MESSAGE_BYTES + 1];
        assert_eq!(
            sign_deterministic(&seed, &too_large_msg, b""),
            Err("message_too_large")
        );
    }

    #[test]
    fn stored_seed_round_trips_and_rejects_malformed_entries() {
        let seed = generate_seed();
        let encoded = encode_stored(&seed);
        let decoded = decode_stored(&encoded).unwrap();
        assert_eq!(*decoded, *seed);

        assert_eq!(decode_stored("not json"), Err("signing_key_unreadable"));
        assert_eq!(
            decode_stored(
                r#"{"algorithm":"ed25519","seed_b64":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}"#
            ),
            Err("signing_key_unreadable")
        );
        assert_eq!(
            decode_stored(r#"{"algorithm":"ml-dsa-65","seed_b64":"not-base64!!!"}"#),
            Err("signing_key_unreadable")
        );
        assert_eq!(
            decode_stored(r#"{"algorithm":"ml-dsa-65","seed_b64":"AAAA"}"#),
            Err("signing_key_unreadable")
        );
    }

    #[test]
    fn key_name_validation_rejects_unsafe_names() {
        for good in [
            "gild-root",
            "agent_1",
            "gg.addis.agent.ava",
            "Root2026",
            "a",
            &"a".repeat(MAX_NAME_LEN),
        ] {
            assert!(valid_name(good), "expected valid: {good:?}");
        }
        for bad in [
            "",
            ".hidden",
            "-flag",
            "_lead",
            "a/b",
            "a\\b",
            "..",
            "a..b",
            "has space",
            "has\nnewline",
            "has\0nul",
            "harar:mldsa65:x",
            &"a".repeat(MAX_NAME_LEN + 1),
        ] {
            assert!(!valid_name(bad), "expected invalid: {bad:?}");
        }
    }

    #[test]
    fn hex_round_trip_and_errors() {
        assert_eq!(encode_hex(&[]), "");
        assert_eq!(decode_hex("").unwrap(), Vec::<u8>::new());
        let sample = [0x00u8, 0x0f, 0x10, 0xab, 0xff];
        assert_eq!(encode_hex(&sample), "000f10abff");
        assert_eq!(decode_hex("000f10ABff").unwrap(), sample);
        assert!(decode_hex("abc").is_err());
        assert!(decode_hex("zz").is_err());
    }

    #[test]
    fn public_verify_and_fingerprint_handle_valid_and_malformed_inputs() {
        let seed = [0x99u8; SEED_BYTES];
        let pk = public_key_hex(&seed);
        let msg = b"broker request bytes";
        let ctx = b"harar.broker.token.v1";
        let sig = sign_deterministic(&seed, msg, ctx).unwrap();

        assert_eq!(
            normalize_public_key_hex(&pk.to_ascii_uppercase()).unwrap(),
            pk
        );
        let fp = public_key_fingerprint(&pk).unwrap();
        assert_eq!(fp.len(), 9);
        assert_eq!(fp.as_bytes()[4], b'-');
        assert_eq!(
            public_key_fingerprint(&pk.to_ascii_uppercase()).unwrap(),
            fp
        );

        assert!(verify_signature(&pk, msg, ctx, &sig));
        assert!(!verify_signature(&pk, b"tampered", ctx, &sig));
        assert!(!verify_signature(&pk, msg, b"wrong.ctx", &sig));
        assert!(!verify_signature("deadbeef", msg, ctx, &sig));
        assert!(!verify_signature(&pk, msg, ctx, "deadbeef"));
        assert!(!verify_signature(
            &pk,
            msg,
            &[0u8; MAX_CONTEXT_BYTES + 1],
            &sig
        ));
        assert!(normalize_public_key_hex("deadbeef").is_err());
        assert!(normalize_public_key_hex(&"z".repeat(PUBLIC_KEY_BYTES * 2)).is_err());
    }
}
