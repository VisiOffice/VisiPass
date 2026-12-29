use rusqlite::Connection;
use std::path::PathBuf;
use vp_crypto::{KdfParams, Key, SecretKey};
use vp_store::{Rev, Store};

const CHEAP: KdfParams = KdfParams {
    m_kib: 65_536,
    t: 1,
    p: 1,
};

struct Fixture {
    _dir: tempfile::TempDir,
    db: PathBuf,
    sequence: PathBuf,
    secret: [u8; 16],
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        Self {
            db: dir.path().join("account.vpdb"),
            sequence: dir.path().join("sequence"),
            secret: [42; 16],
            _dir: dir,
        }
    }

    fn secret(&self) -> SecretKey {
        SecretKey::from_bytes(self.secret)
    }

    /// One vault with two items; the first has been saved twice.
    fn populated(&self) {
        let (mut store, mut unlocked) =
            Store::create(&self.db, &self.sequence, "hunter2!", &self.secret(), CHEAP).unwrap();
        store
            .create_vault(&mut unlocked, "V1", b"{\"name\":\"Private\"}")
            .unwrap();
        let a1 = store
            .put_item(&mut unlocked, "V1", "A", b"overview a1", b"secret a1", &[])
            .unwrap();
        store
            .put_item(&mut unlocked, "V1", "B", b"overview b1", b"secret b1", &[])
            .unwrap();
        let a2 = store
            .put_item(
                &mut unlocked,
                "V1",
                "A",
                b"overview a2",
                b"secret a2",
                &[a1],
            )
            .unwrap();
        assert_eq!(unlocked.heads("V1", "A"), vec![a2]);
    }

    fn store(&self) -> Store {
        Store::open(&self.db, &self.sequence).unwrap()
    }

    fn sql(&self, statement: &str) {
        Connection::open(&self.db)
            .unwrap()
            .execute_batch(statement)
            .unwrap();
    }

    fn unlock_error(&self) -> String {
        match self.store().unlock("hunter2!", &self.secret()) {
            Ok(_) => panic!("unlock should have failed"),
            Err(e) => e.0,
        }
    }
}

#[test]
fn items_round_trip_through_a_reopened_store() {
    let f = Fixture::new();
    f.populated();
    let store = f.store();
    let unlocked = store.unlock("hunter2!", &f.secret()).unwrap();
    let overviews = store.overviews(&unlocked, "V1").unwrap();
    assert_eq!(overviews.len(), 2);
    assert_eq!(&*overviews[0].plaintext, b"overview a2");
    let (a, b) = (&overviews[0].rev, &overviews[1].rev);
    assert_eq!(
        &*store.details(&unlocked, "V1", "A", a).unwrap(),
        b"secret a2"
    );
    assert_eq!(
        &*store.details(&unlocked, "V1", "B", b).unwrap(),
        b"secret b1"
    );
    let vaults = store.vaults(&unlocked).unwrap();
    assert_eq!(&*vaults[0].1, b"{\"name\":\"Private\"}");
}

#[test]
fn nothing_typed_by_a_human_is_in_the_file() {
    let f = Fixture::new();
    f.populated();
    let bytes = std::fs::read(&f.db).unwrap();
    for needle in [
        &b"secret a"[..],
        b"overview a",
        b"overview b",
        b"Private",
        b"hunter2",
    ] {
        assert!(
            !bytes.windows(needle.len()).any(|w| w == needle),
            "{} found in the file",
            String::from_utf8_lossy(needle)
        );
    }
}

#[test]
fn a_wrong_password_or_secret_key_does_not_unlock() {
    let f = Fixture::new();
    f.populated();
    let store = f.store();
    assert!(store.unlock("hunter3!", &f.secret()).is_err());
    let error = store
        .unlock("hunter2!", &SecretKey::from_bytes([1; 16]))
        .err()
        .unwrap();
    assert_eq!(error.0, "Wrong master password or Secret Key");
}

#[test]
fn replacing_an_item_with_its_older_version_is_detected() {
    let f = Fixture::new();
    f.populated();
    // Make A's first revision current again: a valid ciphertext, but rolled back.
    f.sql("UPDATE revision SET head = 1 - head WHERE item_id = 'A';");
    assert!(f.unlock_error().contains("integrity check"));
}

#[test]
fn swapping_ciphertexts_between_items_is_detected() {
    let f = Fixture::new();
    f.populated();
    let store = f.store();
    let unlocked = store.unlock("hunter2!", &f.secret()).unwrap();
    // While unlocked: B's row now carries A's details.
    f.sql("UPDATE revision SET details = (SELECT details FROM revision WHERE item_id = 'A' AND head = 1) WHERE item_id = 'B';");
    let b = unlocked.heads("V1", "B")[0];
    assert!(
        store
            .details(&unlocked, "V1", "B", &b)
            .unwrap_err()
            .0
            .contains("integrity check")
    );
    assert!(f.unlock_error().contains("integrity check"));
}

#[test]
fn deleting_a_row_is_detected() {
    let f = Fixture::new();
    f.populated();
    f.sql("DELETE FROM revision WHERE item_id = 'B';");
    assert!(f.unlock_error().contains("integrity check"));

    let g = Fixture::new();
    g.populated();
    g.sql("DELETE FROM revision WHERE head = 0;");
    assert!(g.unlock_error().contains("integrity check"));
}

#[test]
fn rolling_back_the_whole_file_is_detected() {
    let f = Fixture::new();
    let (mut store, mut unlocked) =
        Store::create(&f.db, &f.sequence, "hunter2!", &f.secret(), CHEAP).unwrap();
    store.create_vault(&mut unlocked, "V1", b"attrs").unwrap();
    drop(store);
    let backup = std::fs::read(&f.db).unwrap();
    let mut store = f.store();
    store
        .put_item(&mut unlocked, "V1", "A", b"o", b"d", &[])
        .unwrap();
    drop(store);
    std::fs::write(&f.db, backup).unwrap();
    assert!(f.unlock_error().contains("went backwards"));
}

#[test]
fn tampering_with_the_password_parameters_is_refused() {
    let f = Fixture::new();
    f.populated();
    f.sql("UPDATE account SET m_kib = 99999999;");
    assert!(f.unlock_error().contains("out of bounds"));
    let g = Fixture::new();
    g.populated();
    g.sql("UPDATE account SET t = 2;");
    assert!(g.unlock_error().contains("Wrong master password"));
}

#[test]
fn a_kept_account_key_reopens_the_vault_with_the_same_checks() {
    let f = Fixture::new();
    f.populated();
    let store = f.store();
    let key = store
        .unlock("hunter2!", &f.secret())
        .unwrap()
        .into_account_key();
    let unlocked = store.unlock_with_key(key).unwrap();
    assert_eq!(unlocked.vault_ids(), vec!["V1".to_string()]);
    let key = unlocked.into_account_key();

    f.sql("DELETE FROM revision WHERE item_id = 'B'");
    match f.store().unlock_with_key(key) {
        Ok(_) => panic!("a deleted row must still be caught"),
        Err(e) => assert!(e.0.contains("integrity check"), "{}", e.0),
    }
}

#[test]
fn an_account_key_from_another_vault_is_refused() {
    let (a, b) = (Fixture::new(), Fixture::new());
    a.populated();
    b.populated();
    let key = a
        .store()
        .unlock("hunter2!", &a.secret())
        .unwrap()
        .into_account_key();
    assert!(b.store().unlock_with_key(key).is_err());
}

#[test]
fn a_device_key_opens_the_vault_only_with_its_own_key_and_context() {
    let (f, other) = (Fixture::new(), Fixture::new());
    f.populated();
    other.populated();
    let wrap_key = Key::random();
    let wrapped = f
        .store()
        .unlock("hunter2!", &f.secret())
        .unwrap()
        .wrap_for_device(&wrap_key, b"expires 2026-11-24");

    let unlocked = f
        .store()
        .unlock_with_device_key(&wrap_key, b"expires 2026-11-24", &wrapped)
        .unwrap();
    assert_eq!(unlocked.vault_ids(), vec!["V1".to_string()]);

    let refused = |store: Store, key: &Key, context: &[u8]| match store
        .unlock_with_device_key(key, context, &wrapped)
    {
        Ok(_) => panic!("must be refused"),
        Err(e) => assert!(e.0.contains("master password"), "{}", e.0),
    };
    refused(f.store(), &Key::random(), b"expires 2026-11-24");
    // A context changed after wrapping (a later expiry, say) does not open it.
    refused(f.store(), &wrap_key, b"expires 2099-01-01");
    refused(other.store(), &wrap_key, b"expires 2026-11-24");
}

#[test]
fn a_write_must_name_the_current_revision_it_replaces() {
    let f = Fixture::new();
    f.populated();
    let mut store = f.store();
    let mut unlocked = store.unlock("hunter2!", &f.secret()).unwrap();
    let stale = Rev {
        device: unlocked.position().device,
        n: 1,
    };
    let error = store
        .put_item(&mut unlocked, "V1", "A", b"o", b"d", &[stale])
        .unwrap_err();
    assert!(error.0.contains("changed since it was read"), "{}", error.0);
    let error = store
        .put_item(&mut unlocked, "V1", "A", b"o", b"d", &[])
        .unwrap_err();
    assert!(error.0.contains("already exists"), "{}", error.0);
    // Nothing half-done is left behind: it still opens.
    drop(store);
    f.store().unlock("hunter2!", &f.secret()).unwrap();
}

/// A schema-1 file made by VisiPass 0.10.3: vault V1 with A (saved twice) and
/// B, and an empty vault V2. Password hunter2!, Secret Key all 42s.
#[test]
fn a_schema_1_vault_is_checked_backed_up_and_migrated() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("vault.vpdb");
    let sequence = dir.path().join("sequence");
    let fixture = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/v1.vpdb");
    std::fs::copy(fixture, &db).unwrap();
    let secret = SecretKey::from_bytes([42; 16]);

    // Tampering is still caught in the old format, before anything changes.
    Connection::open(&db)
        .unwrap()
        .execute_batch("UPDATE item SET item_version = 1 WHERE item_id = 'A';")
        .unwrap();
    let error = Store::open(&db, &sequence)
        .unwrap()
        .unlock("hunter2!", &secret)
        .err()
        .unwrap();
    assert!(error.0.contains("integrity check"), "{}", error.0);
    std::fs::copy(fixture, &db).unwrap();

    let store = Store::open(&db, &sequence).unwrap();
    let unlocked = store.unlock("hunter2!", &secret).unwrap();
    assert_eq!(
        unlocked.vault_ids(),
        vec!["V1".to_string(), "V2".to_string()]
    );
    let overviews = store.overviews(&unlocked, "V1").unwrap();
    assert_eq!(overviews.len(), 2);
    assert_eq!(&*overviews[0].plaintext, b"overview a2");
    assert_eq!(overviews[0].rev.n, 2);
    let a = overviews[0].rev;
    assert_eq!(
        &*store.details(&unlocked, "V1", "A", &a).unwrap(),
        b"secret a2"
    );
    let a1 = Rev {
        device: a.device,
        n: 1,
    };
    assert_eq!(
        &*store.details(&unlocked, "V1", "A", &a1).unwrap(),
        b"secret a1"
    );
    drop((store, unlocked));

    let mut backup = db.as_os_str().to_owned();
    backup.push(".schema1-backup");
    let original = Connection::open(std::path::PathBuf::from(backup)).unwrap();
    let rows: i64 = original
        .query_row("SELECT count(*) FROM history", [], |r| r.get(0))
        .unwrap();
    assert_eq!(rows, 1);

    // Migrated once; it opens as schema 2 from now on, with every check.
    let mut store = Store::open(&db, &sequence).unwrap();
    let mut unlocked = store.unlock("hunter2!", &secret).unwrap();
    store
        .put_item(&mut unlocked, "V1", "A", b"overview a3", b"secret a3", &[a])
        .unwrap();
    drop(store);
    Connection::open(&db)
        .unwrap()
        .execute_batch("DELETE FROM revision WHERE item_id = 'A' AND rev_n = 1;")
        .unwrap();
    let error = Store::open(&db, &sequence)
        .unwrap()
        .unlock("hunter2!", &secret)
        .err()
        .unwrap();
    assert!(error.0.contains("integrity check"), "{}", error.0);
}

#[test]
fn phones_are_sealed_kept_and_removed() {
    let f = Fixture::new();
    f.populated();
    let mut store = f.store();
    let mut unlocked = store.unlock("hunter2!", &f.secret()).unwrap();
    assert!(unlocked.phones().unwrap().is_empty());
    assert!(
        !store
            .set_phone(&mut unlocked, &[1; 16], Some(b"phone one SENTINEL"))
            .unwrap()
    );
    store
        .set_phone(&mut unlocked, &[2; 16], Some(b"phone two"))
        .unwrap();
    drop(store);

    // Sealed: the record is not in the file.
    let file = std::fs::read(&f.db).unwrap();
    assert!(!file.windows(8).any(|w| w == b"SENTINEL"));

    let mut store = f.store();
    let mut unlocked = store.unlock("hunter2!", &f.secret()).unwrap();
    let phones = unlocked.phones().unwrap();
    assert_eq!(phones.len(), 2);
    assert_eq!(
        (phones[0].0, &phones[0].1[..]),
        ([1; 16], &b"phone one SENTINEL"[..])
    );
    assert!(store.set_phone(&mut unlocked, &[1; 16], None).unwrap());
    assert!(!store.set_phone(&mut unlocked, &[1; 16], None).unwrap());
    store.set_phone(&mut unlocked, &[2; 16], None).unwrap();
    drop(store);
    let unlocked = f.store().unlock("hunter2!", &f.secret()).unwrap();
    assert!(unlocked.phones().unwrap().is_empty());
}

/// Anything running as the user can write the file, but not add a phone: an
/// older device state (before a phone was removed, or from before pairing)
/// fails the manifest.
#[test]
fn putting_back_a_phone_is_detected() {
    let f = Fixture::new();
    f.populated();
    let mut store = f.store();
    let mut unlocked = store.unlock("hunter2!", &f.secret()).unwrap();
    store
        .set_phone(&mut unlocked, &[1; 16], Some(b"the agent's phone"))
        .unwrap();
    let paired: Vec<u8> = Connection::open(&f.db)
        .unwrap()
        .query_row("SELECT device FROM account", [], |r| r.get(0))
        .unwrap();
    store.set_phone(&mut unlocked, &[1; 16], None).unwrap();
    drop(store);
    Connection::open(&f.db)
        .unwrap()
        .execute("UPDATE account SET device = ?1", [paired])
        .unwrap();
    assert!(f.unlock_error().contains("integrity check"));
}

#[test]
fn changing_password_rewraps_ak_and_adopts_only_newer_signed_records() {
    let f = Fixture::new();
    f.populated();
    let secret = f.secret();

    let mut store = f.store();
    let mut unlocked = store.unlock("hunter2!", &secret).unwrap();
    let before = store.account_record(&unlocked).unwrap();
    let old_salt: Vec<u8> = Connection::open(&f.db)
        .unwrap()
        .query_row("SELECT salt FROM account", [], |r| r.get(0))
        .unwrap();

    store
        .change_password(&mut unlocked, "brand-new-master-password", &secret)
        .unwrap();
    let after = store.account_record(&unlocked).unwrap();
    let new_salt: Vec<u8> = Connection::open(&f.db)
        .unwrap()
        .query_row("SELECT salt FROM account", [], |r| r.get(0))
        .unwrap();
    assert_ne!(old_salt, new_salt, "every re-wrap draws a fresh salt");

    // Replaying the older record is ignored; a tampered record is refused.
    assert!(!store.apply_account_record(&mut unlocked, &before).unwrap());
    let mut tampered = after.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(
        store
            .apply_account_record(&mut unlocked, &tampered)
            .is_err()
    );

    // Joining with the old password is refused when a newer signed record for
    // the same account is present (even if the older record is still there).
    let join_dir = tempfile::tempdir().unwrap();
    let join_db = join_dir.path().join("join.vpdb");
    let join_seq = join_dir.path().join("join.seq");
    let err = Store::join(
        &join_db,
        &join_seq,
        &[before.clone(), after.clone()],
        "hunter2!",
        &secret,
    )
    .err()
    .unwrap();
    assert_eq!(err.0, "This master password was changed; use the new one");
    assert!(!join_db.exists());

    // A forged record with a tampered signature cannot block joining with the
    // real password, while the valid new record joins cleanly.
    let (joined_store, _) = Store::join(
        &join_db,
        &join_seq,
        &[before, tampered, after],
        "brand-new-master-password",
        &secret,
    )
    .unwrap();
    drop(joined_store);
    drop(store);

    // Reopening rejects the old password and unlocks with the new one.
    let store = f.store();
    assert!(store.unlock("hunter2!", &secret).is_err());
    let unlocked = store.unlock("brand-new-master-password", &secret).unwrap();
    let heads = unlocked.heads("V1", "A");
    assert_eq!(
        &*store.details(&unlocked, "V1", "A", &heads[0]).unwrap(),
        b"secret a2"
    );
}
