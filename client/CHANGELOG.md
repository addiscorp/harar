# Changelog

The `harar` crate's version is harar's release version: it is published to
crates.io when a release is promoted to stable, never from a canary.

## 0.6.0

- Native post-quantum **ML-DSA-65 remote machine broker** wire types and
  `VaultClient` methods (`broker_enroll`, `broker_list`, `broker_revoke`,
  `decide_in_zone`, `EnrolledBroker`, `EnrolledBrokerResult`,
  `BrokerTokenPayload`, `SignedBrokerTokenRequest`, `BROKER_TOKEN_CONTEXT`,
  `MAX_BROKER_TIMESTAMP_SKEW_SECONDS`).
- **Breaking (0.x minor bump) for exhaustive Rust matches:** `PrimaryRequest`
  adds `BrokerEnroll`, `BrokerList`, and `BrokerRevoke`; `PrimaryRequest::Decide`
  adds an optional `zone: Option<Name>` field (serde-defaulted to `None`, wire
  backward-compatible); `Waiting` adds `BrokerEnroll { broker }`.
- Server binary adds `harar serve --broker-listen <ip:port>`, `harar broker`
  (`keygen`, `pubkey`, and local Unix-socket daemon with
  `LOCAL_PEERCRED`/`SO_PEERCRED` attestation), SHA-256 hash-chained audit logs,
  `txn` ULID claims on minted JWTs, and Wave 1 + Wave 2 security gates.

## 0.2.0

- First release on crates.io, as `harar` (it was `harar-client`, on a private
  registry, whose 0.2.0 and 0.2.1 are not this code). `use harar::VaultClient`.
- `VaultClient` speaks to a harar primary or the per-user agent over its local
  socket: secrets (`get`, `put`, `delete`, `list`), where a secret may go
  (`hosts`, `allow_host`, `revoke_host`, `send`), identity tokens (`token`),
  policy (`policy_show`, `policy_change`), and approvals, approver devices and
  recovery.
- `oidc`, `model`, `approvals`, `recovery` and `primary` hold the identity
  model and the wire types the server uses.
