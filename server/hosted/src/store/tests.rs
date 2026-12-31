//! Profile persistence, authentication, linked devices and replica synchronization.

use super::*;
use std::sync::atomic::Ordering::Relaxed;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

#[test]
fn defaults_are_safe_and_match_serde_defaults() {
    let c = ProfileConfig::default();
    assert!(c.enabled && c.exceptions_enabled && c.uncloak_cnames && c.block_rebinding && c.stop_bypasses);
    assert!(!c.log_enabled, "query logging must be off by default");
    assert_eq!(c.selected_lists, ["hagezi-pro", "hagezi-tif"]);
    assert_eq!((c.upstream, c.paused_until), (UpstreamChoice::Cloudflare, 0));
    assert_eq!(serde_json::from_str::<ProfileConfig>("{}").unwrap(), c);
}

#[test]
fn profile_ids_use_the_unambiguous_alphabet() {
    for _ in 0..500 {
        let id = new_profile_id();
        assert_eq!(id.len(), ID_LEN);
        assert!(is_valid_profile_id(&id));
        assert!(!id.contains(['i', 'l', 'o', '0', '1']), "{id}");
    }
}

#[test]
fn profile_id_validation() {
    assert!(is_valid_profile_id("abc234"));
    assert!(is_valid_profile_id("abcdefghijkl"));
    assert!(!is_valid_profile_id("abcde"));
    assert!(!is_valid_profile_id("abcdefghijklm"));
    assert!(!is_valid_profile_id("ABCDEF"));
    assert!(!is_valid_profile_id("abc-ef"));
    assert!(!is_valid_profile_id(""));
}

#[test]
fn admin_token_verifies_and_link_token_does_not() {
    let store = Store::open_in_memory().unwrap();
    let created = store.create_profile("Home").unwrap();
    assert!(is_valid_profile_id(&created.id));
    assert_eq!(created.config.name, "Home");
    assert!(store.verify_admin(&created.id, &created.admin_token).unwrap());
    assert!(!store.verify_admin(&created.id, &created.link_token).unwrap());
    assert!(!store.verify_admin(&created.id, "wrong").unwrap());
    assert!(!store.verify_admin("zzzzzz", &created.admin_token).unwrap());
    assert_eq!(store.profile_count().unwrap(), 1);
}

#[test]
fn config_updates_reach_memory_and_survive_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wdns.db");
    let (id, cfg) = {
        let store = Store::open(&path).unwrap();
        let created = store.create_profile("Kids").unwrap();
        let mut cfg = created.config.clone();
        cfg.log_enabled = true;
        cfg.blocked.push("ads.example.com".into());
        store.update_config(&created.id, cfg.clone()).unwrap();
        assert_eq!(*store.get_config(&created.id).unwrap(), cfg);
        (created.id, cfg)
    };
    let store = Store::open(&path).unwrap();
    assert_eq!(*store.get_config(&id).unwrap(), cfg);
    let record = store.get_profile(&id).unwrap().unwrap();
    assert_eq!(record.config, cfg);
    assert!(record.updated_at >= record.created_at);
}

#[test]
fn updating_a_missing_profile_is_not_found() {
    let store = Store::open_in_memory().unwrap();
    assert!(matches!(store.update_config("nope00", ProfileConfig::default()), Err(StoreError::NotFound)));
    assert!(matches!(store.link_ip("nope00", ip("192.0.2.1")), Err(StoreError::NotFound)));
    assert!(store.get_profile("nope00").unwrap().is_none());
}

#[test]
fn linking_keeps_the_newest_five_and_relinking_moves_to_newest() {
    let store = Store::open_in_memory().unwrap();
    let c = store.create_profile("Phone").unwrap();
    for i in 1..=5u8 {
        store.link_ip(&c.id, IpAddr::from([198, 51, 100, i])).unwrap();
    }
    store.link_ip(&c.id, ip("198.51.100.1")).unwrap(); // moves .1 to newest
    store.link_ip(&c.id, ip("198.51.100.6")).unwrap(); // evicts .2, the oldest

    assert_eq!(store.profile_for_ip(ip("198.51.100.2")), None);
    assert_eq!(store.profile_for_ip(ip("198.51.100.1")).as_deref(), Some(c.id.as_str()));
    let record = store.get_profile(&c.id).unwrap().unwrap();
    assert_eq!(record.linked_ips.len(), MAX_LINKED_IPS);
    assert!(!record.linked_ips.contains(&ip("198.51.100.2")));
    assert!(record.linked_ips.contains(&ip("198.51.100.6")));
}

#[test]
fn a_linked_ip_cannot_be_stolen_by_another_profile_until_unlinked() {
    let store = Store::open_in_memory().unwrap();
    let a = store.create_profile("A").unwrap();
    let b = store.create_profile("B").unwrap();
    store.link_ip(&a.id, ip("192.0.2.9")).unwrap();
    assert!(matches!(store.link_ip(&b.id, ip("192.0.2.9")), Err(StoreError::Conflict)));
    assert_eq!(store.profile_for_ip(ip("192.0.2.9")), Some(a.id.clone()));
    assert!(store.unlink_ip(&a.id, ip("192.0.2.9")).unwrap());
    store.link_ip(&b.id, ip("192.0.2.9")).unwrap();
    assert_eq!(store.profile_for_ip(ip("192.0.2.9")), Some(b.id.clone()));
    assert!(store.get_profile(&a.id).unwrap().unwrap().linked_ips.is_empty());
}

#[test]
fn link_token_unlink_and_delete_cascades_after_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wdns.db");
    let store = Store::open(&path).unwrap();
    let c = store.create_profile("Laptop").unwrap();

    assert_eq!(store.link_ip_by_token(&c.link_token, ip("203.0.113.7")).unwrap(), Some(c.id.clone()));
    assert_eq!(store.link_ip_by_token("not-a-token", ip("203.0.113.8")).unwrap(), None);
    assert_eq!(store.profile_for_ip(ip("203.0.113.7")), Some(c.id.clone()));
    assert!(store.unlink_ip(&c.id, ip("203.0.113.7")).unwrap());
    assert!(!store.unlink_ip(&c.id, ip("203.0.113.7")).unwrap());

    store.link_ip(&c.id, ip("203.0.113.9")).unwrap();
    assert!(store.delete_profile(&c.id).unwrap());
    assert!(!store.delete_profile(&c.id).unwrap());
    assert_eq!(store.profile_for_ip(ip("203.0.113.9")), None);
    assert!(store.get_config(&c.id).is_none());
    assert!(store.get_profile(&c.id).unwrap().is_none());
    assert_eq!(store.profile_count().unwrap(), 0);
    drop(store);

    // The rows went too, so a reopen doesn't resurrect the link.
    let reopened = Store::open(&path).unwrap();
    assert_eq!(reopened.profile_for_ip(ip("203.0.113.9")), None);
}

#[test]
fn old_schema_migrates_once_and_stale_addresses_are_reclaimable_before_cleanup() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("old.db");
    let old = Connection::open(&path).unwrap();
    old.execute_batch(SCHEMA).unwrap();
    let now = now_secs();
    old.execute("INSERT INTO profiles VALUES ('abc123', X'01', X'02', '{}', ?1, ?1)", [now]).unwrap();
    old.execute("INSERT INTO linked_ips VALUES ('192.0.2.1', 'abc123', ?1)", [now - 120]).unwrap();
    old.execute("INSERT INTO linked_ips VALUES ('192.0.2.2', 'abc123', ?1)", [now - 90]).unwrap();
    old.execute("INSERT INTO linked_ips VALUES ('192.0.2.3', 'abc123', ?1)", [now - 10]).unwrap();
    drop(old);

    let store = Store::open(&path).unwrap();
    store.set_link_ttl(60);
    let record = store.get_profile("abc123").unwrap().unwrap();
    assert!(!record.config.suspended);
    assert_eq!(record.linked_ips, [ip("192.0.2.3")]);
    let stale = ip("192.0.2.1");
    store.note_query(stale, "abc123");
    assert!(store.profile_for_ip(stale).is_none());
    let b = store.create_profile("new").unwrap();
    store.link_ip(&b.id, stale).unwrap();
    store.flush_links().unwrap();
    drop(store);

    let reopened = Store::open(&path).unwrap();
    assert_eq!(reopened.profile_for_ip(stale), Some(b.id));
    assert!(reopened.profile_for_ip(ip("192.0.2.2")).is_none());
    assert_eq!(reopened.linked.get(&ip("192.0.2.3")).unwrap().last_seen, now - 10);
}

#[test]
fn replica_activity_is_batched_and_never_recreates_an_unlinked_ip() {
    let primary = Store::open_in_memory().unwrap();
    primary.set_link_ttl(60);
    let id = primary.create_profile("home").unwrap().id;
    let addr = ip("192.0.2.7");
    primary.link_ip(&id, addr).unwrap();
    let earlier = now_secs() - 40;
    lock(&primary.conn).execute("UPDATE linked_ips SET updated_at=?1, last_seen=?1", [earlier]).unwrap();
    primary.reload_from_db().unwrap();
    let replica = Store::open_in_memory().unwrap();
    let delta = primary.changes_since(0, 0);
    let (epoch, seq) = (delta.epoch, delta.seq);
    replica.apply(serde_json::from_slice(&serde_json::to_vec(&delta).unwrap()).unwrap());
    assert_eq!(replica.link_ttl.load(Relaxed), 60);
    for _ in 0..100 {
        replica.note_query(addr, &id);
    }
    let batch = replica.pending_activity();
    assert_eq!(batch.len(), 1);
    primary.merge_activity(serde_json::from_slice(&serde_json::to_vec(&batch).unwrap()).unwrap());
    replica.mark_saved(&batch);
    assert!(replica.pending_activity().is_empty());
    let saved =
        || lock(&primary.conn).query_row("SELECT last_seen FROM linked_ips", [], |r| r.get::<_, u64>(0)).unwrap();
    assert_eq!(saved(), earlier);
    primary.flush_links().unwrap();
    assert!(saved() > earlier);
    assert_eq!(primary.changes_since(epoch, seq).links.len(), 1);
    let writes = lock(&primary.conn).total_changes();
    primary.flush_links().unwrap();
    assert_eq!(lock(&primary.conn).total_changes(), writes);
    primary.unlink_ip(&id, addr).unwrap();
    primary.merge_activity(batch);
    assert!(primary.profile_for_ip(addr).is_none());
}

#[test]
fn links_are_preloaded_on_open() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wdns.db");
    let id = {
        let store = Store::open(&path).unwrap();
        let c = store.create_profile("Desk").unwrap();
        store.link_ip(&c.id, ip("2001:db8::1")).unwrap();
        c.id
    };
    let store = Store::open(&path).unwrap();
    assert_eq!(store.profile_for_ip(ip("2001:db8::1")), Some(id));
}

#[test]
fn rotating_the_link_token_retires_the_old_one() {
    let store = Store::open_in_memory().unwrap();
    let c = store.create_profile("Phone").unwrap();
    let fresh = store.rotate_link_token(&c.id).unwrap();
    assert_ne!(fresh, c.link_token);
    assert_eq!(store.link_ip_by_token(&c.link_token, ip("192.0.2.20")).unwrap(), None);
    assert_eq!(store.link_ip_by_token(&fresh, ip("192.0.2.20")).unwrap(), Some(c.id.clone()));
    assert!(matches!(store.rotate_link_token("nope00"), Err(StoreError::NotFound)));
}

#[test]
fn token_comparison_is_exact() {
    assert!(ct_eq(b"same", b"same"));
    assert!(!ct_eq(b"same", b"sams"));
    assert!(!ct_eq(b"same", b"sam"));
}

#[test]
fn reload_from_db_picks_up_external_changes_and_removals() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("replica.db");
    let writer = Store::open(&path).unwrap();
    let reader = Store::open(&path).unwrap();

    let p1 = writer.create_profile("One").unwrap();
    let p2 = writer.create_profile("Two").unwrap();
    writer.link_ip(&p1.id, ip("198.51.100.10")).unwrap();
    assert!(reader.get_config(&p1.id).is_none());

    reader.reload_from_db().unwrap();
    assert_eq!(reader.get_config(&p1.id).unwrap().name, "One");
    assert_eq!(reader.profile_for_ip(ip("198.51.100.10")).as_deref(), Some(p1.id.as_str()));

    writer.delete_profile(&p2.id).unwrap();
    writer.unlink_ip(&p1.id, ip("198.51.100.10")).unwrap();
    reader.reload_from_db().unwrap();
    assert!(reader.get_config(&p2.id).is_none());
    assert_eq!(reader.profile_for_ip(ip("198.51.100.10")), None);
    assert_eq!(reader.profile_count_fast(), 1);
}

#[test]
fn a_replica_follows_edits_links_and_deletions() {
    let (primary, replica) = (Store::open_in_memory().unwrap(), Store::open_in_memory().unwrap());
    let kept = primary.create_profile("kept").unwrap().id;
    let gone = primary.create_profile("gone").unwrap().id;
    let (a, b): (IpAddr, IpAddr) = ("192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap());
    primary.link_ip(&kept, a).unwrap();
    primary.link_ip(&gone, b).unwrap();

    // A new replica asks with epoch 0 and gets everything.
    let first = primary.changes_since(0, 0);
    assert!(first.full);
    let (epoch, seq) = (first.epoch, first.seq);
    assert_eq!(replica.apply(first), Applied::default());
    assert_eq!(replica.profile_for_ip(a), Some(kept.clone()));
    assert_eq!(replica.profile_for_ip(b), Some(gone.clone()));

    // Nothing changed, nothing sent.
    let idle = primary.changes_since(epoch, seq);
    assert!(!idle.full && idle.profiles.is_empty() && idle.links.is_empty());

    // Only the edits come after that, and a deletion takes its links along.
    primary.update_config(&kept, ProfileConfig { log_enabled: true, ..Default::default() }).unwrap();
    primary.unlink_ip(&kept, a).unwrap();
    primary.delete_profile(&gone).unwrap();
    let delta = primary.changes_since(epoch, seq);
    assert!(!delta.full);
    assert_eq!((delta.profiles.len(), delta.links.len()), (2, 2));
    let seq = delta.seq;
    // It survives the trip as JSON.
    let delta: Delta = serde_json::from_str(&serde_json::to_string(&delta).unwrap()).unwrap();
    assert_eq!(replica.apply(delta).removed, [gone.clone()]);
    assert!(replica.get_config(&kept).unwrap().log_enabled);
    assert!(replica.get_config(&gone).is_none());
    assert!(replica.profile_for_ip(a).is_none() && replica.profile_for_ip(b).is_none());

    // Turning logging off is reported, so the replica drops its log.
    primary.update_config(&kept, ProfileConfig::default()).unwrap();
    assert_eq!(replica.apply(primary.changes_since(epoch, seq)).log_disabled, [kept.clone()]);

    // A restarted primary has another epoch: a full copy, and what it lacks goes.
    let restarted = Store::open_in_memory().unwrap();
    let full = restarted.changes_since(epoch, seq);
    assert!(full.full && full.epoch != epoch);
    assert_eq!(replica.apply(full).removed, [kept]);
    assert_eq!(replica.profile_count_fast(), 0);
}

#[test]
fn a_link_evicted_by_a_sixth_device_reaches_the_replica() {
    let (primary, replica) = (Store::open_in_memory().unwrap(), Store::open_in_memory().unwrap());
    let id = primary.create_profile("p").unwrap().id;
    let ip = |n: u8| IpAddr::from([192, 0, 2, n]);
    for n in 1..=5 {
        primary.link_ip(&id, ip(n)).unwrap();
    }
    let first = primary.changes_since(0, 0);
    let (epoch, seq) = (first.epoch, first.seq);
    replica.apply(first);
    primary.link_ip(&id, ip(6)).unwrap();
    replica.apply(primary.changes_since(epoch, seq));
    assert!(replica.profile_for_ip(ip(1)).is_none());
    assert_eq!(replica.profile_for_ip(ip(6)), Some(id));
}

#[test]
fn persisted_stats_survive_reopen_and_can_be_reset() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("profiles.db");
    let id = {
        let store = Store::open(&db).unwrap();
        let id = store.create_profile("Home").unwrap().id;
        store.add_stats(&[(id.clone(), 12, 5)]).unwrap();
        store.add_stats(&[(id.clone(), 3, 2)]).unwrap();
        assert_eq!(store.all_stats().unwrap().get(&id), Some(&(15, 7)));
        id
    };
    let reopened = Store::open(&db).unwrap();
    assert_eq!(reopened.all_stats().unwrap().get(&id), Some(&(15, 7)));
    let initial_since = reopened.get_profile(&id).unwrap().unwrap().stats_since;
    assert!(initial_since > 0);
    let reset_since = reopened.reset_stats(&id).unwrap();
    assert!(reset_since >= initial_since);
    assert_eq!(reopened.get_profile(&id).unwrap().unwrap().stats_since, reset_since);
    assert!(reopened.all_stats().unwrap().get(&id).is_none());
}
