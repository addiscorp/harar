//! What a client says to a harar primary over its local socket, and what it
//! hears back. Secret reads and writes use the same `get`/`put`/`list`/
//! `delete` shape as the per-user agent, so one client speaks to both.

use crate::approvals::{Approval, ApprovalRequest, ApproverDevice};
use crate::model::{Action, Binding, Name, Policy, Profile, Role, Zone};
use crate::oidc::{IdentityClaims, TokenAsk};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum PrimaryRequest {
    Get { key: String },
    Put { key: String, value: String },
    Delete { key: String },
    /// The secret paths the caller may read.
    List,
    /// The hosts the caller may send `key` to (patterns, `*.` for any name
    /// under one): what a station opens for that secret.
    Hosts { key: String },
    /// The value of `key`, to put into a request for `host` only: allowed by
    /// a `send` permission, without `read`, and recorded with the host.
    Send { key: String, host: String },
    /// The per-user agent's own list of where a secret may go. A primary
    /// refuses them: there, a host is a role's `send` permission.
    AllowHost { key: String, host: String },
    RevokeHost { key: String, host: String },
    /// An identity token for the calling actor.
    Token(TokenAsk),
    Health,
    /// The policy and which OS users speak as which actors.
    PolicyShow,
    PolicyChange { change: PolicyChange },
    /// A dry run of the request rule: would `actor` (the caller if absent),
    /// in `zone` (this primary's machine zone if absent), be allowed `action`?
    Decide {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        actor: Option<Name>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        zone: Option<Name>,
        action: Action,
    },
    /// The requests waiting for a person, and the approver devices.
    Approvals,
    /// A person's decision on a waiting request, signed by one of their devices.
    Submit { approval: Approval },
    /// Enrolls an approver device for the calling human. The primary sets its
    /// id, owner and enrollment time; a human's first device is enrolled at
    /// once, another one waits for an approval from a device they already have.
    AddDevice { device: ApproverDevice },
    /// Asks to revoke one of the calling human's devices: a reserved
    /// `device.remove` request one of their own devices approves (never the
    /// OS account alone), refused if it would leave no device that could
    /// approve a widening (then recovery codes are the way back).
    RemoveDevice { id: String },
    /// Enrolls a new Mac key for the calling human with one of their
    /// recovery codes, when they have no device left (architecture, §6). The
    /// code is used up; the device may approve reserved classes only after a
    /// day.
    Recover { code: String, device: ApproverDevice },
    /// Asks for a new set of recovery codes for the calling human, replacing
    /// the old one: a reserved `recovery.codes` change their own device
    /// approves, and the approval returns the codes.
    NewRecoveryCodes,
    /// Registers a member of the org: a human or an agent (architecture,
    /// §2a). Grants nothing by itself; bindings do. One name, one member: a
    /// local label already held by another kind is refused. Adding one that
    /// is already there is ok and changes nothing, so a retry is safe.
    /// Allowed by `approve actors.add`.
    ActorAdd { actor: Name },
    /// Takes a member out, at once (it only takes away): the registry entry
    /// and every binding that names it exactly. Removing one that isn't there
    /// is ok. Allowed by `approve actors.remove`.
    ActorRemove { actor: Name },
    /// A registered member and its groups: the roles bound to it in every
    /// zone (`<org>.zone.*`), what an identity provider puts in `groups`.
    /// Not registered: `not_found`. Allowed by `approve actors.show`.
    ActorShow { actor: Name },
    /// Generate a new ML-DSA-65 (FIPS 204) signing key inside the per-user
    /// agent's vault; the 32-byte seed never leaves the agent. A primary
    /// refuses signing requests.
    SignKeygen { name: String },
    /// Export the ML-DSA-65 public key for `name` from the per-user agent.
    SignPubkey { name: String },
    /// List ML-DSA-65 signing keys held in the per-user agent (names and public keys).
    SignList,
    /// Deterministically sign a base64-encoded message with an optional
    /// base64-encoded FIPS 204 context (at most 255 bytes) inside the per-user
    /// agent.
    Sign {
        name: String,
        message_b64: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        context_b64: String,
    },
    /// Enroll a remote machine broker pinned to its ML-DSA-65 public key
    /// (1952 bytes / 3904-char lowercase hex). Atomically registers the
    /// machine zone `<org>.zone.<machine>` with broker `<org>.broker.<machine>`.
    /// Allowed by `approve hosts.enroll` (reserved class).
    BrokerEnroll {
        machine: String,
        public_key: String,
        /// Optional primary-side OS user → actor allowlist for this machine.
        /// When non-empty, only listed `(os_user, actor)` pairs are accepted.
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        users: BTreeMap<String, Name>,
    },
    /// List enrolled remote machine brokers. Allowed by `approve policy.show`.
    BrokerList,
    /// Revoke an enrolled remote machine broker and its machine zone at once
    /// (narrowing; never waits). Allowed by `approve policy.narrow`.
    BrokerRevoke { machine: String },
}

/// FIPS 204 domain-separation context for signed remote machine broker token requests.
pub const BROKER_TOKEN_CONTEXT: &[u8] = b"harar.broker.token.v1";

/// Maximum clock skew (±30s) accepted on signed remote machine broker requests.
pub const MAX_BROKER_TIMESTAMP_SKEW_SECONDS: u64 = 30;

/// An enrolled remote machine broker pinned to its post-quantum ML-DSA-65 public key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrolledBroker {
    pub machine: String,
    pub zone: Name,
    pub broker: Name,
    pub algorithm: String,
    /// Lowercase-hex encoded 1952-byte ML-DSA-65 public key (3904 hex chars).
    pub public_key: String,
    /// Human-verifiable 32-bit SHA-256 fingerprint (`XXXX-XXXX`).
    pub fingerprint: String,
    /// Optional primary-side OS user → actor allowlist for this machine.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub users: BTreeMap<String, Name>,
    pub enrolled_at: u64,
    pub enrolled_by: Name,
    #[serde(default)]
    pub revoked: bool,
}

/// A token request attested by an enrolled remote machine broker.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerTokenPayload {
    pub zone: Name,
    pub broker: Name,
    pub os_user: String,
    pub actor: Name,
    pub ask: TokenAsk,
    pub ts: u64,
    pub nonce: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub txn: Option<String>,
}

impl BrokerTokenPayload {
    /// Deterministic, length-prefixed binary encoding covered by the remote
    /// machine broker's ML-DSA-65 signature (with FIPS 204 context
    /// `BROKER_TOKEN_CONTEXT`).
    pub fn canonical_bytes(&self) -> Vec<u8> {
        debug_assert!(
            self.ask.act.is_none(),
            "BrokerTokenPayload::canonical_bytes does not encode ask.act"
        );
        fn push_str(out: &mut Vec<u8>, s: &str) {
            let bytes = s.as_bytes();
            out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            out.extend_from_slice(bytes);
        }
        let mut out = Vec::with_capacity(256);
        out.push(0x01);
        push_str(&mut out, self.zone.org().as_str());
        push_str(&mut out, &self.zone.to_string());
        push_str(&mut out, &self.broker.to_string());
        push_str(&mut out, &self.os_user);
        push_str(&mut out, &self.actor.to_string());
        push_str(&mut out, &self.ask.audience);
        out.extend_from_slice(&(self.ask.scopes.len() as u32).to_be_bytes());
        for scope in &self.ask.scopes {
            push_str(&mut out, scope);
        }
        match self.ask.ttl_seconds {
            None => out.push(0),
            Some(ttl) => {
                out.push(1);
                out.extend_from_slice(&ttl.to_be_bytes());
            }
        }
        match self.ask.alg {
            None => out.push(0),
            Some(crate::oidc::Alg::ES256) => out.push(1),
            Some(crate::oidc::Alg::EdDSA) => out.push(2),
        }
        out.extend_from_slice(&self.ts.to_be_bytes());
        push_str(&mut out, &self.nonce);
        match &self.txn {
            None => out.push(0),
            Some(txn) => {
                out.push(1);
                push_str(&mut out, txn);
            }
        }
        out
    }
}

/// A remote machine broker token request signed with ML-DSA-65.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedBrokerTokenRequest {
    pub payload: BrokerTokenPayload,
    /// Always `"ml-dsa-65"`.
    pub algorithm: String,
    /// Lowercase-hex encoded 3309-byte ML-DSA-65 signature (6618 hex chars).
    pub signature: String,
}

/// Public metadata of an ML-DSA-65 signing key held by `harar agent` (never its
/// private seed).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningKeyInfo {
    pub name: String,
    pub algorithm: String,
    /// Lowercase-hex encoded ML-DSA-65 public key (1952 bytes / 3904 hex chars).
    pub ml_dsa_65: String,
}

/// An ML-DSA-65 deterministic signature produced inside `harar agent`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureReply {
    pub algorithm: String,
    /// Lowercase-hex encoded ML-DSA-65 signature (3309 bytes / 6618 hex chars).
    pub ml_dsa_65: String,
}

/// A member of the org, as `actor_show` answers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActorView {
    pub name: Name,
    /// The local labels of the roles bound to it in every zone, sorted.
    pub groups: Vec<String>,
    pub added_at: u64,
    /// Who registered it.
    pub added_by: Name,
}

/// What a waiting request would do once approved.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "waiting", rename_all = "snake_case")]
pub enum Waiting {
    Policy { change: PolicyChange },
    Device { device: ApproverDevice },
    /// A new set of recovery codes for `human`.
    RecoveryCodes { human: crate::model::Name },
    /// Revoke `human`'s approver device `id`.
    RemoveDevice { id: String, human: crate::model::Name },
    /// Enroll a remote machine broker pinned to its ML-DSA-65 public key.
    BrokerEnroll { broker: EnrolledBroker },
}

/// SHA-256 (hex) of exactly what a waiting request would do: its
/// `ApprovalRequest::detail`, signed with it. The primary sets it; a device
/// recomputes it from what it shows the person before signing.
pub fn waiting_detail(waiting: &Waiting) -> String {
    use sha2::{Digest, Sha256};
    let bytes = serde_json::to_vec(waiting).expect("a waiting change serializes");
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// A request waiting for a person, as the primary shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    /// What a device signs over (`ApprovalRequest::challenge`).
    pub request: ApprovalRequest,
    pub waiting: Waiting,
    /// One line for a person: who asks, from where, for exactly what.
    pub description: String,
}

/// One change to the policy. Narrowing changes apply at once; widening ones
/// need the right to widen (and, once approver devices exist, an approval).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "change", rename_all = "snake_case")]
pub enum PolicyChange {
    SetRole { role: Role },
    RemoveRole { name: Name },
    Bind { binding: Binding },
    Unbind { binding: Binding },
    SetProfile { profile: Profile },
    RemoveProfile { name: Name },
    AddZone { zone: Zone },
    RevokeZone { name: Name },
    /// Lets the OS user `user` on this machine speak as `actor`.
    MapUser { user: String, actor: Name },
    UnmapUser { user: String },
}

impl PolicyChange {
    /// Whether the change can only take away. Those never wait.
    pub fn narrows(&self) -> bool {
        matches!(
            self,
            PolicyChange::RemoveRole { .. }
                | PolicyChange::Unbind { .. }
                | PolicyChange::RemoveProfile { .. }
                | PolicyChange::RevokeZone { .. }
                | PolicyChange::UnmapUser { .. }
        )
    }
}

/// The policy as the primary shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyView {
    pub policy: Policy,
    /// OS user on the primary's machine → the actor it speaks as.
    pub users: BTreeMap<String, Name>,
    /// The primary's own machine zone and broker.
    pub zone: Name,
    pub broker: Name,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrimaryResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keys: Option<Vec<String>>,
    /// For `hosts`: where the secret may go.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hosts: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claims: Option<IdentityClaims>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<PolicyView>,
    /// For `decide`: `allow by <role>` or the reason it was refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// A change that now waits for a person instead of applying.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<Pending>,
    /// For `approvals`: what waits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approvals: Option<Vec<Pending>>,
    /// For `approvals` and `add_device`: the approver devices.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub devices: Option<Vec<ApproverDevice>>,
    /// One-time recovery codes, shown once: for a person's first device, and
    /// for an approved new set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_codes: Option<Vec<String>>,
    /// For `approvals`: what happened to the caller's own account lately (a
    /// device recovered with a code, codes replaced), and how many of their
    /// recovery codes are left.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notices: Option<Vec<Notice>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_codes_left: Option<usize>,
    /// For `actor_show`: the member.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<ActorView>,
    /// For `sign_keygen` and `sign_pubkey`: the signing key's public metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_key: Option<SigningKeyInfo>,
    /// For `sign_list`: every ML-DSA-65 signing key in the agent's vault.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_keys: Option<Vec<SigningKeyInfo>>,
    /// For `sign`: the deterministic ML-DSA-65 signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<SignatureReply>,
    /// For `broker_enroll`: the enrolled broker metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broker: Option<EnrolledBroker>,
    /// For `broker_list`: every enrolled remote machine broker.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brokers: Option<Vec<EnrolledBroker>>,
}

/// Something a person should know about their own account, kept a week.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notice {
    pub human: crate::model::Name,
    pub at: u64,
    pub text: String,
}

impl PrimaryResponse {
    pub fn ok() -> PrimaryResponse {
        PrimaryResponse { ok: true, ..PrimaryResponse::default() }
    }

    pub fn error(error: impl Into<String>) -> PrimaryResponse {
        PrimaryResponse { ok: false, error: Some(error.into()), ..PrimaryResponse::default() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_requests_keep_the_agent_shape() {
        let get: PrimaryRequest = serde_json::from_str(r#"{"op":"get","key":"prod/a"}"#).unwrap();
        assert_eq!(get, PrimaryRequest::Get { key: "prod/a".into() });
        assert_eq!(serde_json::to_string(&PrimaryRequest::List).unwrap(), r#"{"op":"list"}"#);
        let token: PrimaryRequest = serde_json::from_str(r#"{"op":"token","audience":"https://api.simien.dev","scopes":["deploy:site"]}"#).unwrap();
        assert!(matches!(token, PrimaryRequest::Token(ask) if ask.audience == "https://api.simien.dev"));
    }

    #[test]
    fn actor_requests_are_what_the_javascript_client_sends() {
        let add: PrimaryRequest = serde_json::from_str(r#"{"op":"actor_add","actor":"gg.addis.agent.ava"}"#).unwrap();
        assert_eq!(add, PrimaryRequest::ActorAdd { actor: "gg.addis.agent.ava".parse().unwrap() });
        let show: PrimaryRequest = serde_json::from_str(r#"{"op":"actor_show","actor":"gg.addis.human.sami"}"#).unwrap();
        assert_eq!(show, PrimaryRequest::ActorShow { actor: "gg.addis.human.sami".parse().unwrap() });
        assert!(serde_json::from_str::<PrimaryRequest>(r#"{"op":"actor_remove","actor":"not a name"}"#).is_err());
        // The answer js/test/actors.test.js reads back.
        let view = ActorView { name: "gg.addis.agent.ava".parse().unwrap(), groups: vec!["staff".into()], added_at: 1_800_000_000, added_by: "gg.addis.service.id".parse().unwrap() };
        let answer = serde_json::to_value(PrimaryResponse { actor: Some(view), ..PrimaryResponse::ok() }).unwrap();
        assert_eq!(
            answer,
            serde_json::json!({ "ok": true, "actor": { "name": "gg.addis.agent.ava", "groups": ["staff"], "added_at": 1_800_000_000u64, "added_by": "gg.addis.service.id" } })
        );
    }

    #[test]
    fn changes_say_whether_they_only_take_away() {
        let user = PolicyChange::UnmapUser { user: "site".into() };
        assert!(user.narrows());
        let map = PolicyChange::MapUser { user: "site".into(), actor: "gg.addis.service.site".parse().unwrap() };
        assert!(!map.narrows());
        let json = serde_json::to_string(&PrimaryRequest::PolicyChange { change: map.clone() }).unwrap();
        assert_eq!(serde_json::from_str::<PrimaryRequest>(&json).unwrap(), PrimaryRequest::PolicyChange { change: map });
    }

    #[test]
    fn signing_requests_and_replies_serialize_cleanly() {
        let keygen = PrimaryRequest::SignKeygen { name: "gild-root".into() };
        assert_eq!(serde_json::to_value(&keygen).unwrap(), serde_json::json!({ "op": "sign_keygen", "name": "gild-root" }));
        assert_eq!(serde_json::from_str::<PrimaryRequest>(r#"{"op":"sign_list"}"#).unwrap(), PrimaryRequest::SignList);
        let sign = PrimaryRequest::Sign { name: "gild-root".into(), message_b64: "aGVsbG8=".into(), context_b64: String::new() };
        assert_eq!(
            serde_json::to_value(&sign).unwrap(),
            serde_json::json!({ "op": "sign", "name": "gild-root", "message_b64": "aGVsbG8=" })
        );
        let parsed: PrimaryRequest = serde_json::from_str(r#"{"op":"sign","name":"gild-root","message_b64":"aGVsbG8="}"#).unwrap();
        assert_eq!(parsed, sign);
    }

    #[test]
    fn broker_token_payload_canonical_bytes_are_unambiguous() {
        let base = BrokerTokenPayload {
            zone: "com.addisresearch.zone.imac".parse().unwrap(),
            broker: "com.addisresearch.broker.imac".parse().unwrap(),
            os_user: "agent-dalia".into(),
            actor: "com.addisresearch.agent.dalia".parse().unwrap(),
            ask: TokenAsk {
                audience: "https://git.addisresearch.com".into(),
                scopes: vec!["git:push".into()],
                ttl_seconds: Some(300),
                act: None,
                alg: Some(crate::oidc::Alg::ES256),
            },
            ts: 1_800_000_000,
            nonce: "0123456789abcdef0123456789abcdef".into(),
            txn: Some("01jbx4k2000000000000000000".into()),
        };
        let bytes = base.canonical_bytes();
        // Same payload produces identical bytes.
        assert_eq!(bytes, base.canonical_bytes());
        // Mutating any field changes the canonical encoding.
        let mut diff_user = base.clone();
        diff_user.os_user = "agent-khalid".into();
        assert_ne!(bytes, diff_user.canonical_bytes());
        let mut diff_scope = base.clone();
        diff_scope.ask.scopes = vec!["git:push".into(), "git:admin".into()];
        assert_ne!(bytes, diff_scope.canonical_bytes());
        let mut diff_alg = base.clone();
        diff_alg.ask.alg = Some(crate::oidc::Alg::EdDSA);
        assert_ne!(bytes, diff_alg.canonical_bytes());
        let mut diff_txn = base.clone();
        diff_txn.txn = None;
        assert_ne!(bytes, diff_txn.canonical_bytes());
        // Scope boundary smuggling cannot collide: ["ab", "c"] != ["a", "bc"].
        let mut s1 = base.clone();
        s1.ask.scopes = vec!["ab".into(), "c".into()];
        let mut s2 = base;
        s2.ask.scopes = vec!["a".into(), "bc".into()];
        assert_ne!(s1.canonical_bytes(), s2.canonical_bytes());
    }
}
