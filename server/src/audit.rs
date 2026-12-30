//! Hash-chained audit log for `harar serve` (architecture, §8).
//!
//! Each line is a JSON `AuditEntry` containing `seq`, `prev_hash`, and
//! `hash = sha256("harar.audit.v1\0" || prev_hash || canonical_fields)`.
//! Modifying, deleting, or reordering any entry breaks the hash chain.

use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Mutex;

/// `prev_hash` of the first entry in a fresh audit log.
pub(crate) const GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

const AUDIT_HASH_DOMAIN: &[u8] = b"harar.audit.v1\0";

/// Fields for one audit event before chain sequencing and hashing.
#[derive(Clone, Debug)]
pub(crate) struct AuditRecord {
    pub at: u64,
    pub txn: Option<String>,
    pub uid: Option<u32>,
    pub pid: Option<i32>,
    pub os_user: Option<String>,
    pub actor: Option<String>,
    pub zone: String,
    pub via: Option<String>,
    pub op: String,
    pub subject: Option<String>,
    pub by_role: Option<String>,
    pub result: String,
}

/// One hash-chained JSON line in the primary's audit log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct AuditEntry {
    pub seq: u64,
    pub at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub txn: Option<String>,
    pub uid: Option<u32>,
    pub pid: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_user: Option<String>,
    pub actor: Option<String>,
    pub zone: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    pub op: String,
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by_role: Option<String>,
    pub result: String,
    pub prev_hash: String,
    pub hash: String,
}

impl AuditEntry {
    /// Deterministic SHA-256 hash over `prev_hash` and every canonical field
    /// (length-prefixed binary framing, immune to JSON formatting differences).
    pub(crate) fn compute_hash(&self) -> String {
        fn push_str(h: &mut Sha256, s: &str) {
            let bytes = s.as_bytes();
            h.update((bytes.len() as u32).to_be_bytes());
            h.update(bytes);
        }
        fn push_opt_str(h: &mut Sha256, opt: Option<&str>) {
            match opt {
                None => h.update([0u8]),
                Some(s) => {
                    h.update([1u8]);
                    push_str(h, s);
                }
            }
        }
        let mut h = Sha256::new();
        h.update(AUDIT_HASH_DOMAIN);
        push_str(&mut h, &self.prev_hash);
        h.update(self.seq.to_be_bytes());
        h.update(self.at.to_be_bytes());
        push_opt_str(&mut h, self.txn.as_deref());
        match self.uid {
            None => h.update([0u8]),
            Some(uid) => {
                h.update([1u8]);
                h.update(uid.to_be_bytes());
            }
        }
        match self.pid {
            None => h.update([0u8]),
            Some(pid) => {
                h.update([1u8]);
                h.update(pid.to_be_bytes());
            }
        }
        push_opt_str(&mut h, self.os_user.as_deref());
        push_opt_str(&mut h, self.actor.as_deref());
        push_str(&mut h, &self.zone);
        push_opt_str(&mut h, self.via.as_deref());
        push_str(&mut h, &self.op);
        push_opt_str(&mut h, self.subject.as_deref());
        push_opt_str(&mut h, self.by_role.as_deref());
        push_str(&mut h, &self.result);
        crate::mldsa::encode_hex(&h.finalize())
    }
}

/// In-memory head of the primary's hash-chained audit log, serialized so
/// concurrent writers never fork or skip sequence numbers.
pub(crate) struct AuditChain {
    head: Mutex<(u64, String)>,
}

impl Default for AuditChain {
    fn default() -> Self {
        Self {
            head: Mutex::new((0, GENESIS_HASH.to_string())),
        }
    }
}

impl AuditChain {
    /// Resumes the chain from the tail of an existing audit log, or starts at
    /// `(0, GENESIS_HASH)` for a fresh/empty log. Fail-closed on symlink,
    /// unreadable file, malformed JSON, or corrupted tail hash; pre-0.6.0
    /// legacy JSON lines without `hash`/`seq` anchor seamlessly onto
    /// `sha256(last_line)`.
    pub(crate) fn open(path: &Path) -> Result<Self> {
        let mut file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
        {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(err) => {
                return Err(err).with_context(|| format!("open audit log {}", path.display()));
            }
        };
        let mut contents = String::new();
        file.read_to_string(&mut contents)
            .with_context(|| format!("read audit log {}", path.display()))?;
        let non_empty: Vec<&str> = contents.lines().filter(|l| !l.trim().is_empty()).collect();
        let Some(&last) = non_empty.last() else {
            return Ok(Self::default());
        };
        let raw: serde_json::Value = serde_json::from_str(last)
            .with_context(|| format!("parse tail of audit log {}", path.display()))?;
        if !raw.is_object() {
            return Err(anyhow!(
                "audit log {} tail is not a JSON object",
                path.display()
            ));
        }
        if raw.get("hash").is_some() || raw.get("seq").is_some() {
            let entry: AuditEntry = serde_json::from_value(raw)
                .with_context(|| format!("decode tail entry of audit log {}", path.display()))?;
            if entry.hash != entry.compute_hash() {
                return Err(anyhow!(
                    "audit log {} tail entry (seq {}) failed hash verification",
                    path.display(),
                    entry.seq
                ));
            }
            return Ok(Self {
                head: Mutex::new((entry.seq, entry.hash)),
            });
        }
        // Pre-0.6.0 legacy JSON audit line: anchor seamlessly onto its SHA-256.
        let anchor = crate::mldsa::encode_hex(&Sha256::digest(last.as_bytes()));
        Ok(Self {
            head: Mutex::new((non_empty.len() as u64, anchor)),
        })
    }

    /// Appends one hash-chained entry to `path` in a single atomic `write_all`.
    /// Only advances the chain head after the write succeeds so a failed audit
    /// write never leaves a gap.
    pub(crate) fn append(&self, path: &Path, record: AuditRecord) -> Result<AuditEntry> {
        let mut head = self.head.lock().unwrap_or_else(|p| p.into_inner());
        let seq = head.0 + 1;
        let prev_hash = head.1.clone();
        let mut entry = AuditEntry {
            seq,
            at: record.at,
            txn: record.txn,
            uid: record.uid,
            pid: record.pid,
            os_user: record.os_user,
            actor: record.actor,
            zone: record.zone,
            via: record.via,
            op: record.op,
            subject: record.subject,
            by_role: record.by_role,
            result: record.result,
            prev_hash,
            hash: String::new(),
        };
        entry.hash = entry.compute_hash();
        let mut line = serde_json::to_vec(&entry).expect("AuditEntry serializes");
        line.push(b'\n');
        OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .and_then(|mut file| file.write_all(&line))
            .with_context(|| format!("audit {}", path.display()))?;
        head.0 = seq;
        head.1 = entry.hash.clone();
        Ok(entry)
    }
}

/// Verifies every hash-chained line of an audit log from `GENESIS_HASH`.
/// Returns the number of verified entries or the first broken sequence.
#[cfg(test)]
pub(crate) fn verify_chain(log_text: &str) -> std::result::Result<u64, String> {
    let mut expected_seq = 1u64;
    let mut expected_prev = GENESIS_HASH.to_string();
    for (idx, line) in log_text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .enumerate()
    {
        let entry: AuditEntry = serde_json::from_str(line)
            .map_err(|e| format!("line {}: invalid json: {e}", idx + 1))?;
        if entry.seq != expected_seq {
            return Err(format!(
                "line {}: expected seq {expected_seq}, got {}",
                idx + 1,
                entry.seq
            ));
        }
        if entry.prev_hash != expected_prev {
            return Err(format!(
                "seq {}: prev_hash mismatch (expected {expected_prev}, got {})",
                entry.seq, entry.prev_hash
            ));
        }
        let recomputed = entry.compute_hash();
        if entry.hash != recomputed {
            return Err(format!(
                "seq {}: hash mismatch (expected {recomputed}, got {})",
                entry.seq, entry.hash
            ));
        }
        expected_prev = entry.hash;
        expected_seq += 1;
    }
    Ok(expected_seq - 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(op: &str, result: &str) -> AuditRecord {
        AuditRecord {
            at: 1_800_000_000,
            txn: Some("01jbx4k2000000000000000000".into()),
            uid: None,
            pid: None,
            os_user: Some("agent-dalia".into()),
            actor: Some("com.addisresearch.agent.dalia".into()),
            zone: "com.addisresearch.zone.imac".into(),
            via: Some("com.addisresearch.broker.imac".into()),
            op: op.into(),
            subject: Some("https://git.addisresearch.com".into()),
            by_role: Some("com.addisresearch.role.git".into()),
            result: result.into(),
        }
    }

    #[test]
    fn hash_chain_verifies_and_catches_tampering_or_deletion() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let chain = AuditChain::default();
        chain.append(&path, sample("broker_token", "ok")).unwrap();
        chain
            .append(&path, sample("broker_token", "no_binding"))
            .unwrap();
        chain.append(&path, sample("broker_token", "ok")).unwrap();

        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(verify_chain(&text).unwrap(), 3);

        // Resuming from disk continues seamlessly.
        let resumed = AuditChain::open(&path).unwrap();
        resumed.append(&path, sample("broker_token", "ok")).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(verify_chain(&text).unwrap(), 4);

        // Tampering with any field breaks the chain, and AuditChain::open rejects a tampered tail.
        let tampered = text.replacen("\"no_binding\"", "\"ok\"", 1);
        assert!(verify_chain(&tampered).is_err());
        let bad_tail_path = dir.path().join("tampered.log");
        let bad_tail = text.replacen(
            &format!("\"hash\":\"{}\"", resumed.head.lock().unwrap().1),
            "\"hash\":\"0000000000000000000000000000000000000000000000000000000000000000\"",
            1,
        );
        std::fs::write(&bad_tail_path, bad_tail).unwrap();
        assert!(AuditChain::open(&bad_tail_path).is_err());

        // Legacy pre-0.6.0 unchained JSON line resumes cleanly.
        let legacy_path = dir.path().join("legacy.log");
        std::fs::write(
            &legacy_path,
            "{\"at\":1800000000,\"op\":\"list\",\"result\":\"ok\"}\n",
        )
        .unwrap();
        let legacy = AuditChain::open(&legacy_path).unwrap();
        let next = legacy
            .append(&legacy_path, sample("broker_token", "ok"))
            .unwrap();
        assert_eq!(next.seq, 2);

        // Deleting a middle line breaks the chain.
        let lines: Vec<&str> = text.lines().collect();
        let deleted = format!("{}\n{}\n{}\n", lines[0], lines[2], lines[3]);
        assert!(verify_chain(&deleted).is_err());
    }

    #[test]
    fn failed_write_does_not_advance_chain_head() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let chain = AuditChain::default();
        chain.append(&path, sample("broker_token", "ok")).unwrap();
        assert!(
            chain
                .append(
                    &dir.path().join("missing/audit.log"),
                    sample("broker_token", "ok")
                )
                .is_err()
        );
        chain.append(&path, sample("broker_token", "ok")).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(verify_chain(&text).unwrap(), 2);
    }
}
