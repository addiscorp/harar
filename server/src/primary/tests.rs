use super::*;
use harar::oidc::TokenAsk;

const ORG: &str = "gg.addis";

fn name(text: &str) -> Name {
    text.parse().unwrap()
}

fn peer(user: &str) -> PeerCred {
    PeerCred { uid: 4242, pid: 1, username: Some(user.into()) }
}

/// A new primary on bugsy, owned by sami as the OS user `sami`, keeping its
/// keys in a state file under `dir`.
async fn primary(dir: &Path) -> (Primary, age::x25519::Identity) {
    let identity = age::x25519::Identity::generate();
    let primary = with_identity(dir, &identity).await;
    let org: Org = ORG.parse().unwrap();
    let (policy, users) = first_policy(&org, &primary.zone, &primary.broker, &name("gg.addis.human.sami"), "sami", now_epoch_seconds()).unwrap();
    let mut keys = HashMap::new();
    store_policy(&mut keys, &policy, &users);
    primary.save(&keys).await.unwrap();
    *primary.keys.lock().await = keys;
    (primary, identity)
}

/// The same primary, restarted: everything comes back from the state file.
async fn with_identity(dir: &Path, identity: &age::x25519::Identity) -> Primary {
    let path = dir.join("keys.age");
    let keys = load_keys(&path, identity).unwrap();
    Primary {
        org: ORG.parse().unwrap(),
        zone: name("gg.addis.zone.bugsy"),
        broker: name("gg.addis.broker.bugsy"),
        keys: Mutex::new(keys),
        storage: Storage::File { path, recipient: identity.to_public() },
        issuer: oidc::Issuer::new("https://account.addis.gg", oidc::generate_es256_key(), harar::generate_signing_key()),
        audit_log: dir.join("audit.log"),
        audit_chain: AuditChain::open(&dir.join("audit.log")).unwrap(),
        // Every user exists here except the ghosts.
        user_exists: |user| !user.starts_with("ghost"),
        unknown_lines: Default::default(),
        replay_cache: ReplayCache::default(),
        unauth_broker_lines: Default::default(),
    }
}

async fn ask(primary: &Primary, user: &str, request: PrimaryRequest) -> PrimaryResponse {
    primary.handle(&peer(user), request).await
}

fn change(change: PolicyChange) -> PrimaryRequest {
    PrimaryRequest::PolicyChange { change }
}

fn refused(response: &PrimaryResponse) -> &str {
    assert!(!response.ok, "{response:?}");
    response.error.as_deref().unwrap()
}

/// The site service on bugsy may read and write prod/site/* and get deploy tokens.
async fn add_site(primary: &Primary) {
    let role = Role {
        name: name("gg.addis.role.site"),
        allows: vec![
            Permission { verb: Verb::Read, resource: "prod/site/*".into(), scopes: vec![] },
            Permission { verb: Verb::Write, resource: "prod/site/*".into(), scopes: vec![] },
            Permission { verb: Verb::Token, resource: "https://api.simien.dev".into(), scopes: vec!["deploy:site".into()] },
        ],
    };
    for step in [
        PolicyChange::SetRole { role },
        PolicyChange::Bind {
            binding: Binding { actor: "gg.addis.service.site".parse().unwrap(), zone: ZoneMatch::Name("gg.addis.zone.bugsy".parse().unwrap()), role: name("gg.addis.role.site") },
        },
        PolicyChange::MapUser { user: "site".into(), actor: name("gg.addis.service.site") },
    ] {
        assert!(ask(primary, "sami", change(step)).await.ok);
    }
}

#[tokio::test]
async fn the_owner_can_do_everything_on_a_new_primary() {
    let dir = tempfile::tempdir().unwrap();
    let (primary, _) = primary(dir.path()).await;
    assert!(ask(&primary, "sami", PrimaryRequest::Put { key: "prod/site/DATABASE_URL".into(), value: "postgres://x".into() }).await.ok);
    let got = ask(&primary, "sami", PrimaryRequest::Get { key: "prod/site/DATABASE_URL".into() }).await;
    assert_eq!(got.value.as_deref(), Some("postgres://x"));
    assert_eq!(ask(&primary, "sami", PrimaryRequest::List).await.keys.unwrap(), ["prod/site/DATABASE_URL"]);
    let shown = ask(&primary, "sami", PrimaryRequest::PolicyShow).await.policy.unwrap();
    assert_eq!(shown.users.get("sami"), Some(&name("gg.addis.human.sami")));
    assert_eq!(shown.zone, name("gg.addis.zone.bugsy"));
}

#[tokio::test]
async fn tokens_name_the_actor_its_org_zone_and_broker() {
    let dir = tempfile::tempdir().unwrap();
    let (primary, _) = primary(dir.path()).await;
    add_site(&primary).await;
    let ask_token = |scopes: Vec<&str>| PrimaryRequest::Token(TokenAsk {
        audience: "https://api.simien.dev".into(),
        scopes: scopes.into_iter().map(String::from).collect(),
        ttl_seconds: None,
        act: None,
        alg: None,
    });
    let response = ask(&primary, "site", ask_token(vec!["deploy:site"])).await;
    let token = response.token.expect("a token");
    let claims = oidc::verify_identity(&primary.issuer.jwks(), &token, "https://account.addis.gg", "https://api.simien.dev", now_epoch_seconds()).unwrap();
    assert_eq!(claims.sub, "gg.addis.service.site");
    assert_eq!(claims.extra["org"], "gg.addis");
    assert_eq!(claims.extra["zone"], "gg.addis.zone.bugsy");
    assert_eq!(claims.extra["via"], "gg.addis.broker.bugsy");
    assert_eq!(claims.exp - claims.iat, DEFAULT_TOKEN_SECONDS);
    assert_eq!(refused(&ask(&primary, "site", ask_token(vec!["deploy:site", "admin"])).await), "no_binding");
    let mut acting = TokenAsk { audience: "https://api.simien.dev".into(), scopes: vec![], ttl_seconds: None, act: Some(oidc::Actor { sub: "x".into(), sid: None, act: None }), alg: None };
    acting.scopes = vec!["deploy:site".into()];
    assert_eq!(refused(&ask(&primary, "site", PrimaryRequest::Token(acting)).await), "act_not_supported");
}

#[tokio::test]
async fn a_service_gets_its_own_secrets_and_nothing_else() {
    let dir = tempfile::tempdir().unwrap();
    let (primary, _) = primary(dir.path()).await;
    add_site(&primary).await;
    for (key, value) in [("prod/site/DATABASE_URL", "postgres://site"), ("prod/billing/STRIPE_KEY", "sk-live")] {
        assert!(ask(&primary, "sami", PrimaryRequest::Put { key: key.into(), value: value.into() }).await.ok);
    }
    assert_eq!(ask(&primary, "site", PrimaryRequest::Get { key: "prod/site/DATABASE_URL".into() }).await.value.as_deref(), Some("postgres://site"));
    assert_eq!(refused(&ask(&primary, "site", PrimaryRequest::Get { key: "prod/billing/STRIPE_KEY".into() }).await), "no_binding");
    assert_eq!(refused(&ask(&primary, "site", PrimaryRequest::Get { key: "prod/site/../billing/STRIPE_KEY".into() }).await), "bad_path");
    assert_eq!(ask(&primary, "site", PrimaryRequest::List).await.keys.unwrap(), ["prod/site/DATABASE_URL"], "it only sees what it may read");
    assert_eq!(refused(&ask(&primary, "site", PrimaryRequest::Put { key: "prod/billing/X".into(), value: "x".into() }).await), "no_binding");
    assert_eq!(refused(&ask(&primary, "site", PrimaryRequest::PolicyShow).await), "no_binding", "it can't see the policy");
    assert_eq!(refused(&ask(&primary, "site", change(PolicyChange::UnmapUser { user: "sami".into() })).await), "no_binding", "nor change it");
}

#[tokio::test]
async fn os_users_the_policy_doesnt_map_get_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let (primary, _) = primary(dir.path()).await;
    assert_eq!(refused(&ask(&primary, "mallory", PrimaryRequest::List).await), "unknown_caller");
    let nameless = PeerCred { uid: 99999, pid: 1, username: None };
    assert_eq!(refused(&primary.handle(&nameless, PrimaryRequest::Health).await), "unknown_caller");
}

#[tokio::test]
async fn the_primarys_own_entries_are_never_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let (primary, _) = primary(dir.path()).await;
    for key in [POLICY_KEY, USERS_KEY, "harar:anything"] {
        assert_eq!(refused(&ask(&primary, "sami", PrimaryRequest::Get { key: key.into() }).await), "reserved_key", "{key}");
        assert_eq!(refused(&ask(&primary, "sami", PrimaryRequest::Put { key: key.into(), value: "{}".into() }).await), "reserved_key", "{key}");
        assert_eq!(refused(&ask(&primary, "sami", PrimaryRequest::Delete { key: key.into() }).await), "reserved_key", "{key}");
    }
    assert!(ask(&primary, "sami", PrimaryRequest::List).await.keys.unwrap().is_empty(), "nor listed");
    let decide = PrimaryRequest::Decide { actor: None, zone: None, action: Action::Read { path: POLICY_KEY.into() } };
    assert_eq!(ask(&primary, "sami", decide).await.decision.as_deref(), Some("reserved_key"), "a dry run agrees with the real thing");
}

#[tokio::test]
async fn one_scope_is_one_scope() {
    let dir = tempfile::tempdir().unwrap();
    let (primary, _) = primary(dir.path()).await;
    let token = |scopes: &[&str]| PrimaryRequest::Token(TokenAsk { audience: "https://api.simien.dev".into(), scopes: scopes.iter().map(|s| s.to_string()).collect(), ttl_seconds: None, act: None, alg: None });
    // The owner may ask for any scope, but never one that a token would carry as two.
    assert!(ask(&primary, "sami", token(&["deploy:x", "admin"])).await.ok);
    for smuggled in ["deploy:x admin", "deploy:x\nadmin", ""] {
        assert_eq!(refused(&ask(&primary, "sami", token(&[smuggled])).await), "bad_scope", "{smuggled:?}");
    }
}

#[tokio::test]
async fn giving_approver_rights_needs_its_own_approval() {
    let dir = tempfile::tempdir().unwrap();
    let (primary, _) = primary(dir.path()).await;
    add_site(&primary).await;
    // ava may change policy, but not grant approver rights.
    let admin = Role { name: name("gg.addis.role.policy-admin"), allows: vec![Permission { verb: Verb::Approve, resource: "policy.*".into(), scopes: vec![] }] };
    let bugsy = || ZoneMatch::Name("gg.addis.zone.bugsy".parse().unwrap());
    for setup in [
        PolicyChange::SetRole { role: admin },
        PolicyChange::Bind { binding: Binding { actor: "gg.addis.agent.ava".parse().unwrap(), zone: bugsy(), role: name("gg.addis.role.policy-admin") } },
        PolicyChange::MapUser { user: "ava".into(), actor: name("gg.addis.agent.ava") },
    ] {
        assert!(ask(&primary, "sami", change(setup.clone())).await.ok, "{setup:?}");
    }
    let approver = Role { name: name("gg.addis.role.site"), allows: vec![Permission { verb: Verb::Approve, resource: "*".into(), scopes: vec![] }] };
    for grant in [
        PolicyChange::SetRole { role: approver },
        PolicyChange::Bind { binding: Binding { actor: "gg.addis.agent.ava".parse().unwrap(), zone: bugsy(), role: name("gg.addis.role.owner") } },
        PolicyChange::MapUser { user: "ava2".into(), actor: name("gg.addis.human.sami") },
        PolicyChange::MapUser { user: "ava2".into(), actor: name("gg.addis.agent.ava") },
        PolicyChange::Bind { binding: Binding { actor: "gg.addis.agent.*".parse().unwrap(), zone: bugsy(), role: name("gg.addis.role.policy-admin") } },
    ] {
        assert_eq!(refused(&ask(&primary, "ava", change(grant.clone())).await), "no_binding", "{grant:?}");
    }
    // Changes that give no one approver rights still go through.
    let reader = Role { name: name("gg.addis.role.reader"), allows: vec![Permission { verb: Verb::Read, resource: "docs/*".into(), scopes: vec![] }] };
    assert!(ask(&primary, "ava", change(PolicyChange::SetRole { role: reader })).await.ok);
    assert!(ask(&primary, "ava", change(PolicyChange::MapUser { user: "site2".into(), actor: name("gg.addis.service.site") })).await.ok);
    // The owner, who may approve approvals.grant, can make the same grants.
    let approver = Role { name: name("gg.addis.role.site"), allows: vec![Permission { verb: Verb::Approve, resource: "*".into(), scopes: vec![] }] };
    assert!(ask(&primary, "sami", change(PolicyChange::SetRole { role: approver })).await.ok, "a positive control: the guard isn't refusing everything");
    // Once site approves, mapping another OS user to it is a grant too.
    assert_eq!(refused(&ask(&primary, "ava", change(PolicyChange::MapUser { user: "site3".into(), actor: name("gg.addis.service.site") })).await), "no_binding");
}

#[tokio::test]
async fn a_change_that_cant_be_audited_is_not_made() {
    let dir = tempfile::tempdir().unwrap();
    let (mut primary, _) = primary(dir.path()).await;
    primary.audit_log = dir.path().join("missing").join("audit.log");
    assert_eq!(refused(&ask(&primary, "sami", PrimaryRequest::Put { key: "prod/a".into(), value: "v".into() }).await), "audit_failed");
    assert_eq!(refused(&ask(&primary, "sami", PrimaryRequest::Get { key: "prod/a".into() }).await), "not_found", "nothing was written");
}

#[tokio::test]
async fn a_user_who_doesnt_exist_never_counts_as_an_owner() {
    let dir = tempfile::tempdir().unwrap();
    let (primary, _) = primary(dir.path()).await;
    assert_eq!(refused(&ask(&primary, "sami", change(PolicyChange::MapUser { user: "ghost-sami".into(), actor: name("gg.addis.human.sami") })).await), "unknown_os_user");
    assert_eq!(refused(&ask(&primary, "sami", change(PolicyChange::UnmapUser { user: "sami".into() })).await), "would_lock_out");
}

#[tokio::test]
async fn no_change_leaves_nobody_able_to_change_policy() {
    let dir = tempfile::tempdir().unwrap();
    let (primary, _) = primary(dir.path()).await;
    let owner_binding = Binding { actor: "gg.addis.human.sami".parse().unwrap(), zone: ZoneMatch::Name("gg.addis.zone.bugsy".parse().unwrap()), role: name("gg.addis.role.owner") };
    for lockout in [
        PolicyChange::UnmapUser { user: "sami".into() },
        PolicyChange::RemoveRole { name: name("gg.addis.role.owner") },
        PolicyChange::Unbind { binding: owner_binding.clone() },
        PolicyChange::RevokeZone { name: name("gg.addis.zone.bugsy") },
    ] {
        assert_eq!(refused(&ask(&primary, "sami", change(lockout.clone())).await), "would_lock_out", "{lockout:?}");
    }
    // With a second owner mapped, the first can step back.
    assert!(ask(&primary, "sami", change(PolicyChange::MapUser { user: "sami2".into(), actor: name("gg.addis.human.sami") })).await.ok);
    assert!(ask(&primary, "sami", change(PolicyChange::UnmapUser { user: "sami".into() })).await.ok);
    assert_eq!(refused(&ask(&primary, "sami", PrimaryRequest::List).await), "unknown_caller");
}

#[tokio::test]
async fn an_actor_who_may_only_narrow_cannot_widen() {
    let dir = tempfile::tempdir().unwrap();
    let (primary, _) = primary(dir.path()).await;
    add_site(&primary).await;
    let pruner = Role { name: name("gg.addis.role.pruner"), allows: vec![Permission { verb: Verb::Approve, resource: "policy.narrow".into(), scopes: vec![] }] };
    let bugsy = || ZoneMatch::Name("gg.addis.zone.bugsy".parse().unwrap());
    for setup in [
        PolicyChange::SetRole { role: pruner },
        PolicyChange::Bind { binding: Binding { actor: "gg.addis.agent.ava".parse().unwrap(), zone: bugsy(), role: name("gg.addis.role.pruner") } },
        PolicyChange::MapUser { user: "ava".into(), actor: name("gg.addis.agent.ava") },
    ] {
        assert!(ask(&primary, "sami", change(setup.clone())).await.ok, "{setup:?}");
    }
    let site = Binding { actor: "gg.addis.service.site".parse().unwrap(), zone: bugsy(), role: name("gg.addis.role.site") };
    let wider = Binding { actor: "gg.addis.agent.ava".parse().unwrap(), zone: bugsy(), role: name("gg.addis.role.owner") };
    assert_eq!(refused(&ask(&primary, "ava", change(PolicyChange::Bind { binding: wider })).await), "no_binding");
    assert!(ask(&primary, "ava", change(PolicyChange::Unbind { binding: site })).await.ok, "taking access away is allowed");
}

#[tokio::test]
async fn bad_changes_are_refused_and_good_ones_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let (primary, identity) = primary(dir.path()).await;
    let smuggler = Role { name: name("gg.addis.role.x"), allows: vec![Permission { verb: Verb::Token, resource: "https://api.simien.dev".into(), scopes: vec!["deploy:x admin".into()] }] };
    for (bad, reason) in [
        (PolicyChange::MapUser { user: "x".into(), actor: name("com.acme.service.x") }, "bad_name"),
        (PolicyChange::MapUser { user: "x".into(), actor: name("gg.addis.user.u-1") }, "bad_name"),
        (PolicyChange::MapUser { user: "".into(), actor: name("gg.addis.service.x") }, "bad_name"),
        (PolicyChange::MapUser { user: "ghost".into(), actor: name("gg.addis.service.x") }, "unknown_os_user"),
        (PolicyChange::SetRole { role: Role { name: name("gg.addis.profile.x"), allows: vec![] } }, "bad_name"),
        (PolicyChange::SetRole { role: smuggler }, "policy_invalid"),
        (PolicyChange::Bind { binding: Binding { actor: "gg.addis.service.x".parse().unwrap(), zone: ZoneMatch::Name("gg.addis.zone.bugsy".parse().unwrap()), role: name("gg.addis.profile.x") } }, "policy_invalid"),
        (PolicyChange::RemoveRole { name: name("gg.addis.role.nothing") }, "not_found"),
    ] {
        assert_eq!(refused(&ask(&primary, "sami", change(bad.clone())).await), reason, "{bad:?}");
    }
    add_site(&primary).await;
    assert!(ask(&primary, "sami", PrimaryRequest::Put { key: "prod/site/KEY".into(), value: "v".into() }).await.ok);
    drop(primary);

    let restarted = with_identity(dir.path(), &identity).await;
    assert_eq!(ask(&restarted, "site", PrimaryRequest::Get { key: "prod/site/KEY".into() }).await.value.as_deref(), Some("v"));
    let raw = fs::read(dir.path().join("keys.age")).unwrap();
    assert!(!raw.windows(21).any(|w| w == b"gg.addis.service.site"), "the policy is encrypted with everything else");
}

#[tokio::test]
async fn a_dry_run_says_what_would_happen() {
    let dir = tempfile::tempdir().unwrap();
    let (primary, _) = primary(dir.path()).await;
    add_site(&primary).await;
    let decide = |actor: Option<&str>, path: &str| PrimaryRequest::Decide { actor: actor.map(name), zone: None, action: Action::Read { path: path.into() } };
    assert_eq!(ask(&primary, "sami", decide(Some("gg.addis.service.site"), "prod/site/X")).await.decision.as_deref(), Some("allow by gg.addis.role.site"));
    assert_eq!(ask(&primary, "sami", decide(Some("gg.addis.service.site"), "prod/other/X")).await.decision.as_deref(), Some("no_binding"));
    assert_eq!(refused(&ask(&primary, "site", decide(None, "prod/site/X")).await), "no_binding", "only those who may see the policy");
}

#[tokio::test]
async fn every_request_is_audited_with_who_asked() {
    let dir = tempfile::tempdir().unwrap();
    let (primary, _) = primary(dir.path()).await;
    ask(&primary, "sami", PrimaryRequest::Put { key: "prod/a".into(), value: "secret-value-123".into() }).await;
    ask(&primary, "mallory", PrimaryRequest::Get { key: "prod/a".into() }).await;
    let log = fs::read_to_string(dir.path().join("audit.log")).unwrap();
    let lines: Vec<serde_json::Value> = log.lines().map(|line| serde_json::from_str(line).unwrap()).collect();
    assert_eq!(lines[0]["actor"], "gg.addis.human.sami");
    assert_eq!(lines[0]["subject"], "prod/a");
    assert_eq!((&lines[0]["result"], &lines[1]["result"]), (&"pending".into(), &"ok".into()), "a change is logged before it is made");
    assert_eq!(lines[2]["result"], "unknown_caller");
    assert!(!log.contains("secret-value-123"), "never the value");
}

#[tokio::test]
async fn a_caller_who_sends_nothing_is_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let (primary, _) = primary(dir.path()).await;
    let (_caller, ours) = UnixStream::pair().unwrap();
    let started = std::time::Instant::now();
    let result = tokio::time::timeout(Duration::from_secs(5), connection(ours, &primary, &PerUid::default(), Duration::from_millis(100))).await;
    assert!(result.expect("the connection gave up by itself").is_err());
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn nothing_is_handed_out_unrecorded() {
    let dir = tempfile::tempdir().unwrap();
    let (mut primary, _) = primary(dir.path()).await;
    assert!(ask(&primary, "sami", PrimaryRequest::Put { key: "prod/a".into(), value: "v".into() }).await.ok);
    primary.audit_log = dir.path().join("missing").join("audit.log");
    let token = PrimaryRequest::Token(TokenAsk { audience: "https://api.simien.dev".into(), scopes: vec![], ttl_seconds: None, act: None, alg: None });
    for request in [PrimaryRequest::Get { key: "prod/a".into() }, token, PrimaryRequest::List, PrimaryRequest::PolicyShow] {
        let response = ask(&primary, "sami", request).await;
        assert_eq!(refused(&response), "audit_failed");
        assert!(response.value.is_none() && response.token.is_none() && response.keys.is_none() && response.policy.is_none());
    }
}

#[tokio::test]
async fn an_unknown_caller_cant_fill_the_audit_log() {
    let dir = tempfile::tempdir().unwrap();
    let (primary, _) = primary(dir.path()).await;
    for _ in 0..50 {
        assert_eq!(refused(&ask(&primary, "mallory", PrimaryRequest::List).await), "unknown_caller");
    }
    let log = fs::read_to_string(dir.path().join("audit.log")).unwrap();
    let results: Vec<String> = log.lines().map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap()["result"].as_str().unwrap().to_string()).collect();
    assert_eq!(results.len(), UNKNOWN_LINES_PER_MINUTE as usize + 1, "{results:?}");
    assert_eq!(results.last().unwrap(), "more_unknown_calls_this_minute_not_logged");
    // Every caller is still refused, logged or not, and a known one is logged as usual.
    assert!(ask(&primary, "sami", PrimaryRequest::List).await.ok);
    assert_eq!(fs::read_to_string(dir.path().join("audit.log")).unwrap().lines().count(), results.len() + 1);
}

#[test]
fn one_user_cant_hold_every_connection() {
    let per_uid = PerUid::default();
    let held: Vec<_> = (0..CONNECTIONS_PER_UID).map(|_| per_uid.take(501).expect("a slot")).collect();
    assert!(per_uid.take(501).is_none(), "uid 501 is at its limit");
    assert!(per_uid.take(502).is_some(), "another user isn't");
    drop(held);
    assert!(per_uid.take(501).is_some(), "slots come back when connections close");
}

#[tokio::test]
async fn a_user_who_is_gone_no_longer_counts_as_an_owner() {
    let dir = tempfile::tempdir().unwrap();
    let (mut primary, _) = primary(dir.path()).await;
    assert!(ask(&primary, "sami", change(PolicyChange::MapUser { user: "sami2".into(), actor: name("gg.addis.human.sami") })).await.ok);
    // sami2's account is deleted later.
    primary.user_exists = |user| user != "sami2";
    assert_eq!(refused(&ask(&primary, "sami", change(PolicyChange::UnmapUser { user: "sami".into() })).await), "would_lock_out");
}

#[test]
fn private_files_must_be_private() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("postgres");
    fs::write(&file, "host=/run/postgresql").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(read_private_file(&file, "connection file").is_err(), "others can read it");
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(read_private_file(&file, "connection file").unwrap(), "host=/run/postgresql");
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&file, &link).unwrap();
    assert!(read_private_file(&link, "connection file").is_err(), "a symlink isn't the file");

    let audit = dir.path().join("audit.log");
    fs::write(&audit, "").unwrap();
    fs::set_permissions(&audit, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(check_audit_log(&audit).is_err());
    fs::set_permissions(&audit, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(check_audit_log(&audit).is_ok());
}

#[tokio::test]
async fn a_connection_over_the_limit_is_told_why() {
    let dir = tempfile::tempdir().unwrap();
    let (primary, _) = primary(dir.path()).await;
    let per_uid = PerUid::default();
    // SAFETY: geteuid has no preconditions.
    let me = unsafe { libc::geteuid() };
    let _held: Vec<_> = (0..CONNECTIONS_PER_UID).map(|_| per_uid.take(me).unwrap()).collect();
    let (mut caller, ours) = UnixStream::pair().unwrap();
    let started = std::time::Instant::now();
    connection(ours, &primary, &per_uid, Duration::from_secs(5)).await.unwrap();
    let mut reply = Vec::new();
    caller.read_to_end(&mut reply).await.unwrap();
    assert_eq!(serde_json::from_slice::<PrimaryResponse>(&reply).unwrap().error.as_deref(), Some("too_many_connections"));
    assert!(started.elapsed() < Duration::from_secs(1), "refused before reading anything");
}

/// id.addis.gg's service on bugsy, as the OS user `addis-id`: it may add,
/// remove and show the org's members, and nothing else. sami and every human
/// are bound org-wide (`gg.addis.zone.*`) to roles that become their groups.
async fn add_identity_service(primary: &Primary) {
    let approve = |class: &str| Permission { verb: Verb::Approve, resource: class.into(), scopes: vec![] };
    let role = Role { name: name("gg.addis.role.identity"), allows: vec![approve("actors.*")] };
    let group = |local: &str| Role { name: name(&format!("gg.addis.role.{local}")), allows: vec![Permission { verb: Verb::Read, resource: format!("{local}/*"), scopes: vec![] }] };
    let everywhere = || ZoneMatch::Name("gg.addis.zone.*".parse().unwrap());
    for step in [
        PolicyChange::SetRole { role },
        PolicyChange::SetRole { role: group("admin") },
        PolicyChange::SetRole { role: group("staff") },
        PolicyChange::Bind {
            binding: Binding { actor: "gg.addis.service.id".parse().unwrap(), zone: ZoneMatch::Name("gg.addis.zone.bugsy".parse().unwrap()), role: name("gg.addis.role.identity") },
        },
        PolicyChange::Bind { binding: Binding { actor: "gg.addis.human.sami".parse().unwrap(), zone: everywhere(), role: name("gg.addis.role.admin") } },
        PolicyChange::Bind { binding: Binding { actor: "gg.addis.human.*".parse().unwrap(), zone: everywhere(), role: name("gg.addis.role.staff") } },
        PolicyChange::MapUser { user: "addis-id".into(), actor: name("gg.addis.service.id") },
    ] {
        let answer = ask(primary, "sami", change(step)).await;
        assert!(answer.ok, "{answer:?}");
    }
}

fn actor_add(actor: &str) -> PrimaryRequest {
    PrimaryRequest::ActorAdd { actor: name(actor) }
}

fn actor_show(actor: &str) -> PrimaryRequest {
    PrimaryRequest::ActorShow { actor: name(actor) }
}

fn actor_remove(actor: &str) -> PrimaryRequest {
    PrimaryRequest::ActorRemove { actor: name(actor) }
}

#[tokio::test]
async fn members_are_added_once_by_name_and_shown_with_their_groups() {
    let dir = tempfile::tempdir().unwrap();
    let (primary, identity) = primary(dir.path()).await;
    add_identity_service(&primary).await;
    assert!(ask(&primary, "addis-id", actor_add("gg.addis.agent.ava")).await.ok);
    // A retry changes nothing and is still ok.
    assert!(ask(&primary, "addis-id", actor_add("gg.addis.agent.ava")).await.ok);
    let shown = ask(&primary, "addis-id", actor_show("gg.addis.agent.ava")).await.actor.expect("a member");
    assert_eq!(shown.name, name("gg.addis.agent.ava"));
    assert_eq!(shown.added_by, name("gg.addis.service.id"));
    assert!(shown.groups.is_empty(), "an agent bound nowhere has no groups");
    // One name, one member: ava@addis.gg can't be a person too.
    assert_eq!(refused(&ask(&primary, "addis-id", actor_add("gg.addis.human.ava")).await), "name_taken");
    for wrong in ["gg.addis.service.web", "gg.addis.user.u-1", "com.acme.agent.ava"] {
        assert_eq!(refused(&ask(&primary, "addis-id", actor_add(wrong)).await), "not_a_member_kind", "{wrong}");
    }
    assert!(ask(&primary, "addis-id", actor_add("gg.addis.human.sami")).await.ok);
    assert_eq!(ask(&primary, "addis-id", actor_show("gg.addis.human.sami")).await.actor.unwrap().groups, ["admin", "staff"]);
    assert_eq!(refused(&ask(&primary, "addis-id", actor_show("gg.addis.human.meron")).await), "not_found", "only members are shown");
    // The registry is kept: a restarted primary still knows them.
    let restarted = with_identity(dir.path(), &identity).await;
    assert!(ask(&restarted, "addis-id", actor_show("gg.addis.agent.ava")).await.ok);
}

#[tokio::test]
async fn groups_are_read_from_the_policy_as_it_is_now() {
    let dir = tempfile::tempdir().unwrap();
    let (primary, _) = primary(dir.path()).await;
    add_identity_service(&primary).await;
    assert!(ask(&primary, "addis-id", actor_add("gg.addis.agent.ava")).await.ok);
    let staff = Binding { actor: "gg.addis.agent.ava".parse().unwrap(), zone: ZoneMatch::Name("gg.addis.zone.*".parse().unwrap()), role: name("gg.addis.role.staff") };
    assert!(ask(&primary, "sami", change(PolicyChange::Bind { binding: staff.clone() })).await.ok);
    assert_eq!(ask(&primary, "addis-id", actor_show("gg.addis.agent.ava")).await.actor.unwrap().groups, ["staff"]);
    assert!(ask(&primary, "sami", change(PolicyChange::Unbind { binding: staff })).await.ok);
    assert!(ask(&primary, "addis-id", actor_show("gg.addis.agent.ava")).await.actor.unwrap().groups.is_empty());
}

#[tokio::test]
async fn removing_a_member_takes_its_name_and_its_own_bindings_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let (primary, _) = primary(dir.path()).await;
    add_identity_service(&primary).await;
    assert!(ask(&primary, "addis-id", actor_add("gg.addis.agent.ava")).await.ok);
    let own = Binding { actor: "gg.addis.agent.ava".parse().unwrap(), zone: ZoneMatch::Name("gg.addis.zone.*".parse().unwrap()), role: name("gg.addis.role.staff") };
    assert!(ask(&primary, "sami", change(PolicyChange::Bind { binding: own })).await.ok);
    assert!(ask(&primary, "addis-id", actor_remove("gg.addis.agent.ava")).await.ok);
    assert_eq!(refused(&ask(&primary, "addis-id", actor_show("gg.addis.agent.ava")).await), "not_found");
    let policy = ask(&primary, "sami", PrimaryRequest::PolicyShow).await.policy.unwrap().policy;
    assert!(!policy.bindings.iter().any(|binding| binding.actor.to_string() == "gg.addis.agent.ava"), "its own binding went with it");
    assert!(policy.bindings.iter().any(|binding| binding.actor.to_string() == "gg.addis.human.*"), "patterns stay");
    // Gone already: still ok, so a retry is safe. Added again, it starts with nothing.
    assert!(ask(&primary, "addis-id", actor_remove("gg.addis.agent.ava")).await.ok);
    assert!(ask(&primary, "addis-id", actor_add("gg.addis.agent.ava")).await.ok);
    assert!(ask(&primary, "addis-id", actor_show("gg.addis.agent.ava")).await.actor.unwrap().groups.is_empty());
    // An OS user still speaks as sami: removing him would lock the owner out.
    assert!(ask(&primary, "addis-id", actor_add("gg.addis.human.sami")).await.ok);
    assert_eq!(refused(&ask(&primary, "addis-id", actor_remove("gg.addis.human.sami")).await), "actor_in_use");
}

#[tokio::test]
async fn only_a_caller_allowed_actors_may_touch_the_registry() {
    let dir = tempfile::tempdir().unwrap();
    let (primary, _) = primary(dir.path()).await;
    add_site(&primary).await;
    add_identity_service(&primary).await;
    for request in [actor_add("gg.addis.agent.ava"), actor_show("gg.addis.agent.ava"), actor_remove("gg.addis.agent.ava")] {
        assert_eq!(refused(&ask(&primary, "site", request).await), "no_binding");
    }
    assert_eq!(refused(&ask(&primary, "mallory", actor_add("gg.addis.agent.ava")).await), "unknown_caller");
    // The registry is the primary's own entry, never a secret anyone reads.
    assert_eq!(refused(&ask(&primary, "sami", PrimaryRequest::Get { key: ACTORS_KEY.into() }).await), "reserved_key");
}

#[allow(clippy::too_many_arguments)]
fn signed_broker_request(
    seed: &[u8; crate::mldsa::SEED_BYTES],
    zone: &str,
    broker: &str,
    os_user: &str,
    actor: &str,
    audience: &str,
    scopes: &[&str],
    ts: u64,
    nonce: String,
    alg: Option<Alg>,
) -> SignedBrokerTokenRequest {
    let payload = harar::primary::BrokerTokenPayload {
        zone: name(zone),
        broker: name(broker),
        os_user: os_user.into(),
        actor: name(actor),
        ask: TokenAsk {
            audience: audience.into(),
            scopes: scopes.iter().map(|s| (*s).to_string()).collect(),
            ttl_seconds: None,
            act: None,
            alg,
        },
        ts,
        nonce,
        txn: Some(crate::broker::generate_txn()),
    };
    let canonical = payload.canonical_bytes();
    let signature = crate::mldsa::sign_deterministic(seed, &canonical, BROKER_TOKEN_CONTEXT).unwrap();
    SignedBrokerTokenRequest {
        payload,
        algorithm: crate::mldsa::ALGORITHM.into(),
        signature,
    }
}

#[tokio::test]
async fn broker_enrollment_and_ml_dsa_verification_mints_zone_scoped_jwt_and_audits() {
    let dir = tempfile::tempdir().unwrap();
    let (primary, _) = primary(dir.path()).await;

    // Generate an ML-DSA-65 machine keypair for `imac` and enroll it.
    let imac_seed = crate::mldsa::generate_seed();
    let imac_pk = crate::mldsa::public_key_hex(&imac_seed);
    let enrolled = ask(
        &primary,
        "sami",
        PrimaryRequest::BrokerEnroll {
            machine: "imac".into(),
            public_key: imac_pk.clone(),
            users: BTreeMap::new(),
        },
    )
    .await;
    assert!(enrolled.ok, "{enrolled:?}");
    let info = enrolled.broker.unwrap();
    assert_eq!(info.zone, name("gg.addis.zone.imac"));
    assert_eq!(info.broker, name("gg.addis.broker.imac"));
    assert_eq!(info.algorithm, "ml-dsa-65");
    assert!(!info.revoked);

    // Listing brokers returns the enrolled machine, and `harar:brokers` is never readable as a secret.
    let listed = ask(&primary, "sami", PrimaryRequest::BrokerList).await.brokers.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].public_key, imac_pk);
    assert_eq!(refused(&ask(&primary, "sami", PrimaryRequest::Get { key: BROKERS_KEY.into() }).await), "reserved_key");

    // Grant `gg.addis.agent.dalia` a git-forge token role ONLY in `gg.addis.zone.imac`.
    let role = Role {
        name: name("gg.addis.role.git-forge"),
        allows: vec![Permission {
            verb: Verb::Token,
            resource: "https://git.addisresearch.com".into(),
            scopes: vec!["git:read".into(), "git:push".into()],
        }],
    };
    assert!(ask(&primary, "sami", change(PolicyChange::SetRole { role })).await.ok);
    assert!(
        ask(
            &primary,
            "sami",
            change(PolicyChange::Bind {
                binding: Binding {
                    actor: "gg.addis.agent.dalia".parse().unwrap(),
                    zone: ZoneMatch::Name("gg.addis.zone.imac".parse().unwrap()),
                    role: name("gg.addis.role.git-forge"),
                },
            }),
        )
        .await
        .ok
    );

    // Dry-run Decide with explicit zone agrees.
    let decide_imac = ask(
        &primary,
        "sami",
        PrimaryRequest::Decide {
            actor: Some(name("gg.addis.agent.dalia")),
            zone: Some(name("gg.addis.zone.imac")),
            action: Action::Token {
                audience: "https://git.addisresearch.com".into(),
                scopes: vec!["git:push".into()],
            },
        },
    )
    .await;
    assert_eq!(decide_imac.decision.as_deref(), Some("allow by gg.addis.role.git-forge"));

    // Signed ES256 and EdDSA broker token requests succeed and carry org, zone, via, txn.
    for alg in [None, Some(Alg::EdDSA)] {
        let req = signed_broker_request(
            &imac_seed,
            "gg.addis.zone.imac",
            "gg.addis.broker.imac",
            "agent-dalia",
            "gg.addis.agent.dalia",
            "https://git.addisresearch.com",
            &["git:push"],
            now_epoch_seconds(),
            crate::broker::generate_nonce(),
            alg,
        );
        let expected_txn = req.payload.txn.clone().unwrap();
        let (status, resp) = primary.handle_broker_token(req).await;
        assert_eq!(status, 200, "{resp:?}");
        assert!(resp.ok);
        let token = resp.token.expect("token");
        let claims = oidc::verify_identity(
            &primary.issuer.jwks(),
            &token,
            "https://account.addis.gg",
            "https://git.addisresearch.com",
            now_epoch_seconds(),
        )
        .unwrap();
        assert_eq!(claims.sub, "gg.addis.agent.dalia");
        assert_eq!(claims.extra["org"], "gg.addis");
        assert_eq!(claims.extra["zone"], "gg.addis.zone.imac");
        assert_eq!(claims.extra["via"], "gg.addis.broker.imac");
        assert_eq!(claims.extra["txn"], expected_txn);
        assert!(claims.has_scope("git:push"));
        assert_eq!(claims.exp - claims.iat, DEFAULT_TOKEN_SECONDS);
    }

    // Audit log is hash-chained and verifies cleanly.
    let log = fs::read_to_string(dir.path().join("audit.log")).unwrap();
    assert!(crate::audit::verify_chain(&log).unwrap() >= 4);
}

#[tokio::test]
async fn broker_rejects_tamper_wrong_context_skew_replay_cross_zone_and_revocation() {
    let dir = tempfile::tempdir().unwrap();
    let (mut primary, _) = primary(dir.path()).await;

    let imac_seed = crate::mldsa::generate_seed();
    let imac_pk = crate::mldsa::public_key_hex(&imac_seed);
    let simien_seed = crate::mldsa::generate_seed();
    let simien_pk = crate::mldsa::public_key_hex(&simien_seed);

    // Enrolling the primary's own zone or malformed ML-DSA key is refused.
    assert_eq!(
        refused(&ask(&primary, "sami", PrimaryRequest::BrokerEnroll { machine: "bugsy".into(), public_key: imac_pk.clone(), users: BTreeMap::new() }).await),
        "primary_zone"
    );
    assert_eq!(
        refused(&ask(&primary, "sami", PrimaryRequest::BrokerEnroll { machine: "imac".into(), public_key: "deadbeef".into(), users: BTreeMap::new() }).await),
        "bad_public_key"
    );

    assert!(ask(&primary, "sami", PrimaryRequest::BrokerEnroll { machine: "imac".into(), public_key: imac_pk.clone(), users: BTreeMap::new() }).await.ok);
    // Duplicate enrollment is refused.
    assert_eq!(
        refused(&ask(&primary, "sami", PrimaryRequest::BrokerEnroll { machine: "imac".into(), public_key: imac_pk.clone(), users: BTreeMap::new() }).await),
        "already_enrolled"
    );

    // Enroll `simien` with a primary-side OS user allowlist.
    let mut simien_users = BTreeMap::new();
    simien_users.insert("agent-dalia".into(), name("gg.addis.agent.dalia"));
    assert!(
        ask(
            &primary,
            "sami",
            PrimaryRequest::BrokerEnroll {
                machine: "simien".into(),
                public_key: simien_pk,
                users: simien_users,
            },
        )
        .await
        .ok
    );

    let role = Role {
        name: name("gg.addis.role.git"),
        allows: vec![Permission {
            verb: Verb::Token,
            resource: "https://git.addisresearch.com".into(),
            scopes: vec!["git:push".into()],
        }],
    };
    assert!(ask(&primary, "sami", change(PolicyChange::SetRole { role })).await.ok);
    for zone in ["gg.addis.zone.imac", "gg.addis.zone.simien"] {
        assert!(
            ask(
                &primary,
                "sami",
                change(PolicyChange::Bind {
                    binding: Binding {
                        actor: "gg.addis.agent.*".parse().unwrap(),
                        zone: ZoneMatch::Name(zone.parse().unwrap()),
                        role: name("gg.addis.role.git"),
                    },
                }),
            )
            .await
            .ok
        );
    }

    let now = now_epoch_seconds();
    let fresh_nonce = crate::broker::generate_nonce();
    let valid = signed_broker_request(
        &imac_seed,
        "gg.addis.zone.imac",
        "gg.addis.broker.imac",
        "agent-dalia",
        "gg.addis.agent.dalia",
        "https://git.addisresearch.com",
        &["git:push"],
        now,
        fresh_nonce.clone(),
        None,
    );

    // 1. Tampered payload fails ML-DSA verification AND does NOT poison the replay cache.
    let mut tampered = valid.clone();
    tampered.payload.actor = name("gg.addis.agent.khalid");
    let (status, resp) = primary.handle_broker_token(tampered).await;
    assert_eq!((status, resp.error.as_deref()), (401, Some("invalid_signature")));

    // 2. Wrong FIPS 204 context fails ML-DSA verification.
    let mut wrong_ctx = valid.clone();
    wrong_ctx.signature = crate::mldsa::sign_deterministic(&imac_seed, &wrong_ctx.payload.canonical_bytes(), b"wrong.ctx").unwrap();
    let (status, resp) = primary.handle_broker_token(wrong_ctx).await;
    assert_eq!((status, resp.error.as_deref()), (401, Some("invalid_signature")));

    // 3. Wrong machine's key fails ML-DSA verification.
    let wrong_key = signed_broker_request(
        &simien_seed,
        "gg.addis.zone.imac",
        "gg.addis.broker.imac",
        "agent-dalia",
        "gg.addis.agent.dalia",
        "https://git.addisresearch.com",
        &["git:push"],
        now,
        crate::broker::generate_nonce(),
        None,
    );
    let (status, resp) = primary.handle_broker_token(wrong_key).await;
    assert_eq!((status, resp.error.as_deref()), (401, Some("invalid_signature")));

    // 4. Original untampered request with the same nonce STILL succeeds (cache not poisoned!).
    let (status, resp) = primary.handle_broker_token(valid.clone()).await;
    assert_eq!(status, 200, "{resp:?}");

    // 5. Replaying that exact valid request is rejected.
    let (status, resp) = primary.handle_broker_token(valid).await;
    assert_eq!((status, resp.error.as_deref()), (401, Some("replay_detected")));

    // 6. Timestamp skew > 30s (past or future) is rejected.
    let skew_now = now_epoch_seconds();
    for bad_ts in [
        skew_now - MAX_BROKER_TIMESTAMP_SKEW_SECONDS - 5,
        skew_now + MAX_BROKER_TIMESTAMP_SKEW_SECONDS + 5,
    ] {
        let skewed = signed_broker_request(
            &imac_seed,
            "gg.addis.zone.imac",
            "gg.addis.broker.imac",
            "agent-dalia",
            "gg.addis.agent.dalia",
            "https://git.addisresearch.com",
            &["git:push"],
            bad_ts,
            crate::broker::generate_nonce(),
            None,
        );
        let (status, resp) = primary.handle_broker_token(skewed).await;
        assert_eq!((status, resp.error.as_deref()), (401, Some("timestamp_skew")));
    }

    // 7. Cross-zone spoofing: `imac` broker cannot vouch for `bugsy` or `simien` zone!
    for other_zone in ["gg.addis.zone.bugsy", "gg.addis.zone.simien"] {
        let spoof = signed_broker_request(
            &imac_seed,
            other_zone,
            "gg.addis.broker.imac",
            "agent-dalia",
            "gg.addis.agent.dalia",
            "https://git.addisresearch.com",
            &["git:push"],
            now,
            crate::broker::generate_nonce(),
            None,
        );
        let (status, resp) = primary.handle_broker_token(spoof).await;
        assert_eq!((status, resp.error.as_deref()), (403, Some("wrong_broker")));
    }

    // 8. Unenrolled broker is rejected.
    let unknown = signed_broker_request(
        &imac_seed,
        "gg.addis.zone.ghost",
        "gg.addis.broker.ghost",
        "agent-dalia",
        "gg.addis.agent.dalia",
        "https://git.addisresearch.com",
        &["git:push"],
        now,
        crate::broker::generate_nonce(),
        None,
    );
    let (status, resp) = primary.handle_broker_token(unknown).await;
    assert_eq!((status, resp.error.as_deref()), (401, Some("unknown_broker")));

    // 9. Ungranted scope is refused by Policy::decide.
    let bad_scope = signed_broker_request(
        &imac_seed,
        "gg.addis.zone.imac",
        "gg.addis.broker.imac",
        "agent-dalia",
        "gg.addis.agent.dalia",
        "https://git.addisresearch.com",
        &["git:admin"],
        now,
        crate::broker::generate_nonce(),
        None,
    );
    let (status, resp) = primary.handle_broker_token(bad_scope).await;
    assert_eq!((status, resp.error.as_deref()), (403, Some("no_binding")));

    // 10. Primary-side OS user allowlist on `simien` enforces exact (os_user, actor).
    let simien_bad = signed_broker_request(
        &simien_seed,
        "gg.addis.zone.simien",
        "gg.addis.broker.simien",
        "agent-dalia",
        "gg.addis.agent.khalid",
        "https://git.addisresearch.com",
        &["git:push"],
        now,
        crate::broker::generate_nonce(),
        None,
    );
    let (status, resp) = primary.handle_broker_token(simien_bad).await;
    assert_eq!((status, resp.error.as_deref()), (403, Some("unmapped_os_user")));

    let simien_ok = signed_broker_request(
        &simien_seed,
        "gg.addis.zone.simien",
        "gg.addis.broker.simien",
        "agent-dalia",
        "gg.addis.agent.dalia",
        "https://git.addisresearch.com",
        &["git:push"],
        now,
        crate::broker::generate_nonce(),
        None,
    );
    let (status, resp) = primary.handle_broker_token(simien_ok).await;
    assert_eq!(status, 200, "{resp:?}");

    // 11. Revoking `imac` immediately stops its broker and revokes its zone.
    assert!(ask(&primary, "sami", PrimaryRequest::BrokerRevoke { machine: "imac".into() }).await.ok);
    let after_revoke = signed_broker_request(
        &imac_seed,
        "gg.addis.zone.imac",
        "gg.addis.broker.imac",
        "agent-dalia",
        "gg.addis.agent.dalia",
        "https://git.addisresearch.com",
        &["git:push"],
        now,
        crate::broker::generate_nonce(),
        None,
    );
    let (status, resp) = primary.handle_broker_token(after_revoke).await;
    assert_eq!((status, resp.error.as_deref()), (401, Some("broker_revoked")));
    // Re-enrolling a revoked machine name is refused.
    assert_eq!(
        refused(&ask(&primary, "sami", PrimaryRequest::BrokerEnroll { machine: "imac".into(), public_key: imac_pk, users: BTreeMap::new() }).await),
        "broker_revoked"
    );

    // Verify the entire hash-chained audit trail before forcing an audit write failure.
    let log = fs::read_to_string(dir.path().join("audit.log")).unwrap();
    assert!(crate::audit::verify_chain(&log).unwrap() > 10);

    // 12. Fail-closed audit: if audit.log cannot be written, no token is handed out.
    primary.audit_log = dir.path().join("missing/audit.log");
    let unrecorded = signed_broker_request(
        &simien_seed,
        "gg.addis.zone.simien",
        "gg.addis.broker.simien",
        "agent-dalia",
        "gg.addis.agent.dalia",
        "https://git.addisresearch.com",
        &["git:push"],
        now,
        crate::broker::generate_nonce(),
        None,
    );
    let (status, resp) = primary.handle_broker_token(unrecorded).await;
    assert_eq!((status, resp.error.as_deref()), (500, Some("audit_failed")));
    assert!(resp.token.is_none());
}

#[tokio::test]
async fn broker_cannot_bypass_cross_zone_check_on_brokerless_zone_or_reuse_keys() {
    let dir = tempfile::tempdir().unwrap();
    let (primary, _) = primary(dir.path()).await;

    let imac_seed = crate::mldsa::generate_seed();
    let imac_pk = crate::mldsa::public_key_hex(&imac_seed);
    assert!(
        ask(
            &primary,
            "sami",
            PrimaryRequest::BrokerEnroll {
                machine: "imac".into(),
                public_key: imac_pk.clone(),
                users: BTreeMap::new(),
            },
        )
        .await
        .ok
    );
    // Reusing an active ML-DSA-65 public key on another machine name is refused.
    assert_eq!(
        refused(
            &ask(
                &primary,
                "sami",
                PrimaryRequest::BrokerEnroll {
                    machine: "imac2".into(),
                    public_key: imac_pk.clone(),
                    users: BTreeMap::new(),
                },
            )
            .await
        ),
        "key_enrolled"
    );

    // Add a brokerless zone (`broker: None`) and bind `gg.addis.agent.dalia` to it.
    assert!(
        ask(
            &primary,
            "sami",
            change(PolicyChange::AddZone {
                zone: Zone {
                    name: name("gg.addis.zone.brokerless"),
                    kind: ZoneKind::Machine,
                    parent: None,
                    broker: None,
                    profile: None,
                    created_at: now_epoch_seconds(),
                    expires_at: None,
                    revoked: false,
                },
            }),
        )
        .await
        .ok
    );
    let role = Role {
        name: name("gg.addis.role.git"),
        allows: vec![Permission {
            verb: Verb::Token,
            resource: "https://git.addisresearch.com".into(),
            scopes: vec!["git:push".into()],
        }],
    };
    assert!(ask(&primary, "sami", change(PolicyChange::SetRole { role })).await.ok);
    assert!(
        ask(
            &primary,
            "sami",
            change(PolicyChange::Bind {
                binding: Binding {
                    actor: "gg.addis.agent.dalia".parse().unwrap(),
                    zone: ZoneMatch::Name("gg.addis.zone.brokerless".parse().unwrap()),
                    role: name("gg.addis.role.git"),
                },
            }),
        )
        .await
        .ok
    );

    // Enrolled `imac` broker MUST NOT be able to vouch for the brokerless zone.
    let spoof = signed_broker_request(
        &imac_seed,
        "gg.addis.zone.brokerless",
        "gg.addis.broker.imac",
        "agent-dalia",
        "gg.addis.agent.dalia",
        "https://git.addisresearch.com",
        &["git:push"],
        now_epoch_seconds(),
        crate::broker::generate_nonce(),
        None,
    );
    let (status, resp) = primary.handle_broker_token(spoof).await;
    assert_eq!((status, resp.error.as_deref()), (403, Some("wrong_broker")));

    // `Kind::User` is refused in step 1.
    let app_user = signed_broker_request(
        &imac_seed,
        "gg.addis.zone.imac",
        "gg.addis.broker.imac",
        "customer",
        "gg.addis.user.u-123",
        "https://git.addisresearch.com",
        &["git:push"],
        now_epoch_seconds(),
        crate::broker::generate_nonce(),
        None,
    );
    let (status, resp) = primary.handle_broker_token(app_user).await;
    assert_eq!((status, resp.error.as_deref()), (400, Some("bad_actor")));

    // Revoking `imac`'s zone via `PolicyChange::RevokeZone` syncs `harar:brokers` too.
    assert!(
        ask(
            &primary,
            "sami",
            change(PolicyChange::RevokeZone { name: name("gg.addis.zone.imac") }),
        )
        .await
        .ok
    );
    let brokers = ask(&primary, "sami", PrimaryRequest::BrokerList).await.brokers.unwrap();
    assert!(brokers.iter().any(|b| b.machine == "imac" && b.revoked));
    // Reusing a revoked ML-DSA-65 public key on another machine name is also refused.
    assert_eq!(
        refused(
            &ask(
                &primary,
                "sami",
                PrimaryRequest::BrokerEnroll {
                    machine: "imac-new".into(),
                    public_key: imac_pk,
                    users: BTreeMap::new(),
                },
            )
            .await
        ),
        "key_enrolled"
    );
}

#[tokio::test]
async fn unauthenticated_broker_floods_and_local_token_txn_audit() {
    let dir = tempfile::tempdir().unwrap();
    let (primary, _) = primary(dir.path()).await;

    // Local socket token issuance records both `txn` and `by_role` in the hash-chained audit log.
    let local_tok = ask(
        &primary,
        "sami",
        PrimaryRequest::Token(TokenAsk {
            audience: "https://git.addisresearch.com".into(),
            scopes: vec!["git:push".into()],
            ttl_seconds: None,
            act: None,
            alg: None,
        }),
    )
    .await;
    assert!(local_tok.ok);
    let local_txn = local_tok.claims.unwrap().extra["txn"].as_str().unwrap().to_string();
    let log_after_local = fs::read_to_string(dir.path().join("audit.log")).unwrap();
    let local_entry: serde_json::Value = serde_json::from_str(log_after_local.lines().last().unwrap()).unwrap();
    assert_eq!(local_entry["txn"], local_txn);
    assert_eq!(local_entry["by_role"], "gg.addis.role.owner");

    // 50 distinct unknown broker names share one fixed `_unknown` bucket and cannot flood audit.log or memory.
    // Dummy signature avoids expensive ML-DSA-65 signing (unknown_broker & broker_revoked fail pre-verify).
    let dummy_sig = "00".repeat(crate::mldsa::SIGNATURE_BYTES);
    let unsigned_req = |zone: String, broker: String| SignedBrokerTokenRequest {
        payload: harar::primary::BrokerTokenPayload {
            zone: name(&zone),
            broker: name(&broker),
            os_user: "agent-dalia".into(),
            actor: name("gg.addis.agent.dalia"),
            ask: TokenAsk {
                audience: "https://git.addisresearch.com".into(),
                scopes: vec!["git:push".into()],
                ttl_seconds: None,
                act: None,
                alg: None,
            },
            ts: now_epoch_seconds(),
            nonce: crate::broker::generate_nonce(),
            txn: Some(crate::broker::generate_txn()),
        },
        algorithm: crate::mldsa::ALGORITHM.into(),
        signature: dummy_sig.clone(),
    };

    let min_before_bogus = now_epoch_seconds() / 60;
    let lines_before = log_after_local.lines().count();
    for i in 0..50 {
        let req = unsigned_req(format!("gg.addis.zone.bogus{i}"), format!("gg.addis.broker.bogus{i}"));
        let (status, resp) = primary.handle_broker_token(req).await;
        assert_eq!((status, resp.error.as_deref()), (401, Some("unknown_broker")));
    }
    let min_after_bogus = now_epoch_seconds() / 60;
    let lines_after_bogus = fs::read_to_string(dir.path().join("audit.log")).unwrap().lines().count();
    if min_before_bogus == min_after_bogus {
        assert_eq!(lines_after_bogus - lines_before, UNAUTH_BROKER_LINES_PER_MINUTE as usize + 1);
    } else {
        assert!(lines_after_bogus - lines_before <= 2 * (UNAUTH_BROKER_LINES_PER_MINUTE as usize + 1));
    }
    assert_eq!(primary.unauth_broker_lines.lock().unwrap().per_bucket.len(), 1);

    // 50 unauthenticated calls naming a revoked broker are also bounded by UNAUTH_BROKER_LINES_PER_MINUTE + 1.
    let imac_seed = crate::mldsa::generate_seed();
    let imac_pk = crate::mldsa::public_key_hex(&imac_seed);
    assert!(ask(&primary, "sami", PrimaryRequest::BrokerEnroll { machine: "imac".into(), public_key: imac_pk, users: BTreeMap::new() }).await.ok);
    assert!(ask(&primary, "sami", PrimaryRequest::BrokerRevoke { machine: "imac".into() }).await.ok);
    let min_before_revoked = now_epoch_seconds() / 60;
    let lines_before_revoked = fs::read_to_string(dir.path().join("audit.log")).unwrap().lines().count();
    for _ in 0..50 {
        let req = unsigned_req("gg.addis.zone.imac".into(), "gg.addis.broker.imac".into());
        let (status, resp) = primary.handle_broker_token(req).await;
        assert_eq!((status, resp.error.as_deref()), (401, Some("broker_revoked")));
    }
    let min_after_revoked = now_epoch_seconds() / 60;
    let final_log = fs::read_to_string(dir.path().join("audit.log")).unwrap();
    if min_before_revoked == min_after_revoked {
        assert_eq!(final_log.lines().count() - lines_before_revoked, UNAUTH_BROKER_LINES_PER_MINUTE as usize + 1);
    } else {
        assert!(final_log.lines().count() - lines_before_revoked <= 2 * (UNAUTH_BROKER_LINES_PER_MINUTE as usize + 1));
    }
    assert!(crate::audit::verify_chain(&final_log).is_ok());
}

#[test]
fn unauth_broker_limiter_enforces_exact_per_bucket_and_global_caps_deterministically() {
    let mut limiter = UnauthBrokerLimiter::default();
    let minute = 100;

    // 50 unknown-broker calls emit exactly 20 reasons + 1 suppression note, and do not starve other buckets.
    let unknown_emitted: Vec<_> = (0..50)
        .filter_map(|_| limiter.record(minute, None, "unknown_broker"))
        .collect();
    assert_eq!(unknown_emitted.len(), UNAUTH_BROKER_LINES_PER_MINUTE as usize + 1);
    assert_eq!(unknown_emitted.last(), Some(&"more_unauth_broker_calls_this_minute_not_logged"));
    assert_eq!(limiter.per_bucket.len(), 1);

    // Another enrolled broker still gets its full per-bucket allowance (global counts emitted lines only).
    let imac_emitted: Vec<_> = (0..50)
        .filter_map(|_| limiter.record(minute, Some("gg.addis.broker.imac"), "broker_revoked"))
        .collect();
    assert_eq!(imac_emitted.len(), UNAUTH_BROKER_LINES_PER_MINUTE as usize + 1);
    assert_eq!(imac_emitted.last(), Some(&"more_unauth_broker_calls_this_minute_not_logged"));

    // Global cap stops emissions across many distinct enrolled brokers at UNAUTH_BROKER_GLOBAL_PER_MINUTE + 1.
    let mut total_emitted = unknown_emitted.len() + imac_emitted.len();
    for b in 0..20 {
        let name = format!("gg.addis.broker.b{b}");
        for _ in 0..30 {
            if limiter.record(minute, Some(&name), "invalid_signature").is_some() {
                total_emitted += 1;
            }
        }
    }
    assert_eq!(total_emitted, UNAUTH_BROKER_GLOBAL_PER_MINUTE as usize + 1);

    // Next minute resets cleanly.
    assert_eq!(limiter.record(minute + 1, None, "unknown_broker"), Some("unknown_broker"));
    assert_eq!(limiter.per_bucket.len(), 1);
}

#[tokio::test]
async fn broker_http_reader_rejects_framing_smuggling_variants() {
    let bad_requests: &[&[u8]] = &[
        // Bare LF double-newline smuggling hiding Transfer-Encoding before CRLFCRLF
        b"POST /v1/broker/token HTTP/1.1\r\nHost: x\r\nContent-Length: 2\n\nTransfer-Encoding: chunked\r\n\r\n{}",
        // Whitespace before colon (RFC 9112 §5.1)
        b"POST /v1/broker/token HTTP/1.1\r\nHost: x\r\nContent-Length : 2\r\n\r\n{}",
        // Plus sign in Content-Length (RFC 9110 1*DIGIT)
        b"POST /v1/broker/token HTTP/1.1\r\nHost: x\r\nContent-Length: +2\r\n\r\n{}",
        // Duplicate identical Content-Length headers
        b"POST /v1/broker/token HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
        // Transfer-Encoding header
        b"POST /v1/broker/token HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        // Bare CR inside header line
        b"POST /v1/broker/token HTTP/1.1\r\nHost: x\rfoo\r\nContent-Length: 2\r\n\r\n{}",
    ];
    for raw in bad_requests {
        let mut cursor = std::io::Cursor::new(*raw);
        assert!(
            matches!(read_http_with_body(&mut cursor, MAX_BROKER_BODY_BYTES).await, Err(HttpReadError::BadRequest)),
            "expected BadRequest for {:?}",
            String::from_utf8_lossy(raw)
        );
    }

    // Well-formed request parses cleanly.
    let good = b"POST /v1/broker/token HTTP/1.1\r\nHost: 127.0.0.1:8442\r\nContent-Length: 2\r\n\r\n{}";
    let mut cursor = std::io::Cursor::new(&good[..]);
    let (req, body) = read_http_with_body(&mut cursor, MAX_BROKER_BODY_BYTES).await.ok().unwrap();
    assert_eq!((req.method.as_str(), req.path.as_str(), body.as_slice()), ("POST", "/v1/broker/token", b"{}".as_slice()));
}
