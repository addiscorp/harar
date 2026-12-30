# Remote Machine Broker Protocol (`harar broker` / `harar serve --broker-listen`)

This document specifies Harar's native remote machine broker for issuing
short-lived identity tokens to actors running on enrolled fleet machines
(e.g. `imac`, `simien`) without distributing signing keys or long-lived
credentials into agent home directories.

## Architecture

1. **Primary (`harar serve --broker-listen <ip:port>`)**
   - Refuses unspecified bind addresses (`0.0.0.0`, `::`); requires an explicit
     IP:port (e.g. a Tailscale address such as `100.94.165.20:8442`).
   - Enrolls remote machines pinned to post-quantum **ML-DSA-65 (FIPS 204)**
     public keys via `harar policy broker enroll <machine> --public-key <hex>`.
     Enrollment uses reserved approval class `hosts.enroll` (architecture §6)
     and atomically registers `<org>.zone.<machine>` (`kind = machine`,
     `broker = <org>.broker.<machine>`).
   - Evaluates `model::decide` natively in-process for
     `(actor, zone, via: broker, Action::Token { audience, scopes })`.
   - Mints standard short-lived JWTs (default 5 min, cap 1 hour, ES256 or EdDSA)
     carrying `iss`, `sub`, `org`, `zone`, `via`, `aud`, `scope`, `iat`, `nbf`,
     `exp`, `jti`, and `txn` (26-char lowercase ULID).
   - Records every allow and refusal in Harar's SHA-256 hash-chained audit log
     (fail-closed: no token is returned if the audit write fails).
   - Revoking a machine (`harar policy broker revoke <machine>`) is a narrowing
     change (`policy.narrow`) that takes effect immediately without waiting,
     revoking both the broker key and its machine zone.

2. **Remote Machine Broker (`harar broker`)**
   - Generates a machine keypair via `harar broker keygen --out <path>` (mode
     `0400`, 32-byte FIPS 204 seed, never overwrites an existing file).
   - Runs as a daemon on the remote machine, listening on a local Unix socket
     (`0666`, e.g. `/var/run/harar.sock`) speaking Harar's standard
     `PrimaryRequest`/`PrimaryResponse` protocol (`token` and `health`; vault
     and policy operations are refused with `broker_token_only`).
   - Attests callers via kernel peer credentials (`LOCAL_PEERCRED` /
     `getpeereid` + `LOCAL_PEERPID` on macOS; `SO_PEERCRED` on Linux).
   - Maps the kernel-attested OS username to a Harar actor via `--map`,
     `--map-file`, and/or `--agent-prefix` (fail-closed: unmapped OS users get
     `unknown_caller`).
   - Signs the canonical token request with ML-DSA-65 and forwards it over HTTP
     or PQ-hybrid HTTPS (`X25519MLKEM768` via `aws-lc-rs`) to
     `POST <primary>/v1/broker/token`.
   - Standard `harar token --socket /var/run/harar.sock --aud ... --scope ...`
     works transparently against the broker socket.

## Cryptographic Specification & Domain Separation

- **Signature algorithm:** FIPS 204 ML-DSA-65 (`ml-dsa = "0.1.2"`), deterministic
  signing (`ExpandedSigningKey::<MlDsa65>::sign_deterministic`).
  - Public key: 1952 bytes, encoded as 3904 lowercase hex characters.
  - Fingerprint: first 32 bits of `SHA-256(pk_bytes)` formatted `XXXX-XXXX`.
  - Signature: 3309 bytes, encoded as 6618 lowercase hex characters.
- **FIPS 204 domain-separation context:**
  ```text
  harar.broker.token.v1
  ```
- **Canonical signed payload (`BrokerTokenPayload::canonical_bytes`):**
  Version byte `0x01` followed by length-prefixed (`u32` big-endian length +
  UTF-8 bytes) or fixed-width big-endian integer fields in exact order:
  1. `org` (string)
  2. `zone` (string)
  3. `broker` (string)
  4. `os_user` (string)
  5. `actor` (string)
  6. `ask.audience` (string)
  7. `ask.scopes` (`u32` BE count, then each scope string)
  8. `ask.ttl_seconds` (`0x00` for `None`, `0x01 || u64 BE` for `Some`)
  9. `ask.alg` (`0x00` for `None`, `0x01` for `ES256`, `0x02` for `EdDSA`)
  10. `ts` (`u64` BE Unix epoch seconds)
  11. `nonce` (string, 32–64 hex chars, >= 128 bits CSPRNG)
  12. `txn` (`0x00` for `None`, `0x01 || string` for `Some`)
- **Single-primary-per-key rule:** Each machine's ML-DSA-65 keypair is bound to
  one org (included in canonical bytes) and must be enrolled on at most one
  primary for that org. Never reuse a machine's ML-DSA-65 keypair across
  separate primaries.
- **Transport security:** `harar broker` disables HTTP redirects
  (`max_redirects(0)`) and ignores `HTTP_PROXY`/`HTTPS_PROXY` environment
  variables (`proxy(None)`). When `--primary` uses `https://`, Harar negotiates
  PQ-hybrid `X25519MLKEM768` TLS via `aws-lc-rs`. Because minted bearer JWTs
  are returned in the HTTP response body, prefer `https://` whenever the path
  is not already protected by a private WireGuard/Tailscale overlay.

## Verification Order (Fail-Closed)

On `POST /v1/broker/token` (body capped at 32 KiB, `Transfer-Encoding` and
conflicting `Content-Length` headers rejected):

1. Validate structural fields (`algorithm == "ml-dsa-65"`, org/kind checks
   including rejecting `Kind::User`, valid `os_user`, `nonce`, `txn`,
   `audience`, `scopes`, `act.is_none()`).
2. Look up enrolled broker by `broker` name; reject unknown (`401 unknown_broker`)
   or revoked (`401 broker_revoked`) with bounded per-bucket and global
   unauthenticated audit rate limiting.
3. Enforce timestamp skew `|now - ts| <= 30s` (`401 timestamp_skew`).
4. Verify ML-DSA-65 signature with context `harar.broker.token.v1` **before**
   touching the replay cache (`401 invalid_signature`) so unauthenticated
   packets cannot poison or exhaust the nonce table.
5. Check and record `(broker, lowercase(nonce))` in the bounded replay cache
   (90s retention > 2 × 30s skew, cap 65,536 entries; `401 replay_detected` /
   `503 replay_cache_full`).
6. Verify `payload.zone == enrolled.zone` (`403 wrong_broker`) and, if the
   enrolled broker specifies a primary-side `users` allowlist, verify
   `users[os_user] == actor` (`403 unmapped_os_user`).
7. Re-check revocation, verify `policy.zone(&payload.zone).broker == Some(&enrolled.broker)`
   (preventing bypass on brokerless zones), and evaluate `Policy::decide`
   natively under lock for `(actor, zone, via: Some(broker), Action::Token { audience, scopes })`.
8. Issue the JWT carrying `org`, `zone`, `via`, `txn`, append a hash-chained
   entry to `audit.log` (`SHA-256("harar.audit.v1\0" || prev_hash || canonical_row)`),
   and return the token only if the audit write succeeds.

## Quickstart

```sh
# 1. On the remote machine (e.g. imac): generate 0400 ML-DSA-65 keypair
sudo harar broker keygen --out /etc/harar/broker.key

# 2. On the primary (e.g. storage): enroll the machine and bind roles to its zone
harar policy broker enroll imac --public-key <3904-hex-pk>
harar policy role set com.addisresearch.role.git-forge \
  --token 'https://git.addisresearch.com git:read git:push'
harar policy bind 'com.addisresearch.agent.*' \
  --role com.addisresearch.role.git-forge \
  --zone com.addisresearch.zone.imac

# 3. On the primary: enable the broker listener on the tailnet IP
harar serve --org com.addisresearch --machine mesh \
  --broker-listen 100.94.165.20:8442 ...

# 4. On the remote machine: run the local broker daemon
sudo harar broker \
  --socket /var/run/harar.sock \
  --org com.addisresearch \
  --machine imac \
  --key /etc/harar/broker.key \
  --primary http://100.94.165.20:8442 \
  --map sami=com.addisresearch.human.sami \
  --agent-prefix agent-

# 5. Any mapped OS user on the remote machine requests a token natively
harar token --socket /var/run/harar.sock \
  --aud https://git.addisresearch.com --scope git:push --raw
```
