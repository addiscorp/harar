# The unseal seal, v2: P-256 and ML-KEM-768 together

addiscorp/audit#117 found that the Simien unseal exchange could be recorded
now and opened later, once P-256 falls. In that exchange the phone sends the
person's share of the master key to the unsealing instance, over plain HTTP on
the LAN. Protocol v2 seals that share with a hybrid KEM. The code is
`server/src/unseal.rs` here, `src/protocol/seal.ts` in addiscorp/harar-app,
and `modules/simien-enclave/ios/Seal.swift` (CryptoKit) on the phone.

## Threat model

- **Who.** Anyone on the LAN, or on any path the traffic crosses, who records
  an unseal and keeps it until a quantum computer (or a classical break)
  solves P-256 ECDH.
- **What they get under v1.** The person's 32-byte share. It is one of the
  master key's two shares. The other share, the machine's, stays in the
  machine's chip, so a recorded share alone doesn't give the master key. It
  removes one of the two factors.
- **What v2 changes.** The share now opens only for someone who breaks both
  P-256 and ML-KEM-768. A recorded v2 exchange stays sealed as long as either
  one holds.
- **Out of scope here:**
  - The ECDSA P-256 signatures on requests and answers. A future break lets
    someone forge them, but not read a past recording. They are a separate,
    later item.
  - Pairing. See "Not covered" below.

## The seal

For each unseal request, the instance makes fresh throwaway keys: a P-256 key
and an ML-KEM-768 key (FIPS 203). They live in memory, are used once, and are
wiped when dropped. The signed request carries both public halves:
`throwaway` (65 bytes, uncompressed) and `throwawayKem` (1184 bytes).

The device opens its share at rest (v1, its Secure Enclave key) and seals it
again to both throwaway keys:

```text
ecdh  = ECDH-P256(ephemeral, throwaway).x                         32 bytes
(kem, mlkem) = ML-KEM-768.Encaps(throwawayKem)                    1088, 32 bytes
key   = HKDF-SHA256(
          ikm  = ecdh ‖ mlkem,                                    64 bytes
          salt = context,                     the request's SHA-256 (32 bytes)
          info = "simien seal v2" ‖ epk ‖ throwaway ‖ throwawayKem ‖ kem,
          L    = 32)
ct    = AES-256-GCM(key, iv = 12 random bytes, aad = context, share)
wire  = { epk, kem, iv, ct }                                      base64url, no padding
```

- **KDF inputs.** The IKM is both shared secrets, concatenated. HKDF-Extract is
  a PRF keyed by the salt, and both secrets go into it. So someone who knows
  one secret but not the other still can't compute the key.
- **Transcript.** The info binds the label, both keys sealed to (`throwaway`,
  `throwawayKem`) and both halves of the seal (`epk`, the ML-KEM ciphertext
  `kem`). Every field has a fixed length, and each implementation checks the
  lengths, so the concatenation is unambiguous. Binding the ciphertext and the
  encapsulation key follows the X-Wing and "KitchenSink" combiners. A
  ciphertext swapped from another seal, or a key from another instance, yields
  a different key.
- **Context.** As in v1, the salt and the AES-GCM associated data are the
  request's hash. An answer can't be replayed into another request.
- **Label.** The label `simien seal v2` differs from v1's, so a v1 key and a
  v2 key are never the same, even for the same ECDH secret.
- **Libraries.** None of the primitives are hand-rolled:
  - Rust: RustCrypto `ml-kem` =0.3.4, `p256` 0.13 (`ecdh`), `hkdf` =0.12.4 and
    `aes-gcm` =0.10.3.
  - TypeScript: `@noble/post-quantum` 0.7.1, alongside noble-curves, hashes
    and ciphers 2.4.0.
  - Phone: CryptoKit's `MLKEM768`, from iOS 26.
  - Every version is pinned exactly, from the registries (APS 10).

## Versioning and migration

- **The version.** v2 bumps the protocol `v` field from 1 to 2, on every
  message: hello, pairing and unsealing. The HTTP paths (`/simien/v1/...`)
  are routes and stay as they are.
- **Refusal.** v1 is refused by name on both sides, after the peer's signature
  or code proof checks out. There is no transition mode and no knob that
  allows a P-256-only seal.

| Old app, new harar | New app, old harar |
|---|---|
| The new instance asks with `v: 2`. The old app's `requestProblem` doesn't recognise it ("not an unseal request"), so it never answers, and nothing is sent. An old app's v1 answer, or any seal without `kem`, gets `SealError::ClassicalOnly`: "refused a classical-only (v1) seal … update the Simien app". An old app's pairing gets "this device speaks protocol v1: update the Simien app to pair". | The app refuses the v1 request: "<machine> speaks protocol v1, which seals your share with P-256 alone (no post-quantum protection): update harar on it". Pairing with an old harar fails the same way, from its `hello`. Nothing is sealed. |

- **What a mismatch costs.** Unsealing waits until the lagging side is
  updated. It never falls back.
- **Upgrade order.** Either order works, and neither leaks the share. Update
  the app first: a new app pins machines exactly as the old one did, so
  devices that are already paired stay paired. Their share at rest is still
  the v1 seal to the Secure Enclave key, and it opens as before.
- **Older iPhones.** On iOS below 26 the app says that unsealing needs iOS 26
  and seals nothing.

## Tests

- **Known-answer vectors.** `server/src/unseal/seal-v2.json` is a copy of the
  app's `tests/vectors/seal-v2.json`, made by its `scripts/seal-vectors.ts`
  and byte for byte the same. `seal_v2_vectors_match_the_app` checks that
  Rust reproduces each case from its inputs: the same ML-KEM keys from the
  seed, the same encapsulation, key and ciphertext. Rust also opens each case.
  The app's `tests/seal.test.ts` checks that noble does the same. So Rust's
  encapsulation is exactly what TypeScript decapsulates, and the reverse.
- **CryptoKit against noble.** `npm run test:native`, in the app, has CryptoKit
  encapsulate and noble decapsulate.
- **The key needs both secrets.** Changing either secret, or any transcript
  field, or the context, changes the key, on both sides. The right P-256 key
  with the wrong ML-KEM key opens nothing, and so does the reverse.
- **Refusal.** A v1 seal, a v2 seal with its `kem` stripped, or a v1 answer is
  refused as `ClassicalOnly`, never opened.

## Not covered (next items)

- **Pairing still seals the person's share with P-256 alone.** At pairing, the
  machine sends the share sealed to the device's Secure Enclave key, over the
  same LAN. A recorded pairing therefore exposes the same share, once P-256
  falls. Closing it needs a device ML-KEM key (CryptoKit has
  `SecureEnclave.MLKEM768` from iOS 26) and the pairing seal moved to v2.
  That changes the device enrolment, so it is its own item.
- **Request and answer signatures.** They stay ECDSA P-256.
- **harar does not serve the Simien protocol yet.** `scripts/peer.ts` in
  harar-app stands in for it. `unseal.rs` is the seal the handler will call,
  and it is the only part of the exchange that encrypts.
