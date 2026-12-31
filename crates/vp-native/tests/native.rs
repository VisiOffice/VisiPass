use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use vp_core::Failure;
use vp_core::backend::Backend;
use vp_core::model::{Destination, Field, Item, PasswordRequest, Scope, UrlEntry, VaultRef};
use vp_core::refs::SecretRef;
use vp_core::secret::Secret;
use vp_crypto::KdfParams;
use vp_native::{NativeBackend, Paths, Presence, SecretKeyStore, Unlock};

const CHEAP: KdfParams = KdfParams {
    m_kib: 65_536,
    t: 1,
    p: 1,
};
const PASSWORD: &str = "correct horse battery";
const SENTINEL: &str = "sentinel-secret-9f3a";

/// Answers the unlock prompt from a script, and counts how often it was asked.
#[derive(Clone)]
struct Scripted {
    answers: Arc<Vec<Option<&'static str>>>,
    asked: Arc<AtomicUsize>,
    presence: Arc<Mutex<Vec<Presence>>>,
    checked: Arc<AtomicUsize>,
}

impl Scripted {
    fn new(answers: Vec<Option<&'static str>>) -> Self {
        Self {
            answers: Arc::new(answers),
            asked: Arc::new(AtomicUsize::new(0)),
            presence: Arc::new(Mutex::new(Vec::new())),
            checked: Arc::new(AtomicUsize::new(0)),
        }
    }
    /// The presence checks' answers, in order.
    fn presence(self, answers: Vec<Presence>) -> Self {
        *self.presence.lock().unwrap() = answers.into_iter().rev().collect();
        self
    }
    fn checked(&self) -> usize {
        self.checked.load(Ordering::SeqCst)
    }
    fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }
}

impl Unlock for Scripted {
    async fn password(
        &self,
        _retry: bool,
        _purpose: Option<&str>,
    ) -> Result<Option<Secret>, Failure> {
        let n = self.asked.fetch_add(1, Ordering::SeqCst);
        Ok(self
            .answers
            .get(n)
            .copied()
            .flatten()
            .map(|p| Secret::new(p.into())))
    }

    async fn confirm_presence(&self) -> Presence {
        self.checked.fetch_add(1, Ordering::SeqCst);
        self.presence
            .lock()
            .unwrap()
            .pop()
            .unwrap_or(Presence::Unavailable)
    }
}

fn paths(dir: &tempfile::TempDir) -> Paths {
    Paths {
        vault: dir.path().join("data/vault.vpdb"),
        secret_key: dir.path().join("data/secret-key"),
        sequence: dir.path().join("state/sequence"),
        settings: dir.path().join("state/vault-settings.json"),
    }
}

fn field(id: &str, kind: &str, purpose: Option<&str>, value: &str) -> Field {
    Field {
        id: id.into(),
        label: Some(id.into()),
        kind: kind.into(),
        purpose: purpose.map(String::from),
        section: None,
        value: Some(Secret::new(value.into())),
        reference: None,
    }
}

fn login(id: &str, title: &str, vault: &VaultRef, password: &str) -> Item {
    Item {
        imported_passkeys: Vec::new(),
        passkeys: Vec::new(),
        id: id.into(),
        title: title.into(),
        category: "LOGIN".into(),
        vault: vault.clone(),
        tags: vec![],
        urls: vec![UrlEntry {
            href: "https://example.com".into(),
            label: None,
            primary: true,
        }],
        favorite: false,
        created_at: None,
        updated_at: None,
        sections: vec![],
        fields: vec![
            field("username", "STRING", Some("USERNAME"), "robert"),
            field("password", "CONCEALED", Some("PASSWORD"), password),
        ],
    }
}

fn private() -> VaultRef {
    VaultRef {
        id: "ces2xceuothnen6nav4z67rwjq".into(),
        name: "Private".into(),
    }
}

async fn created(dir: &tempfile::TempDir) -> NativeBackend<Scripted> {
    let backend = NativeBackend::with_params(paths(dir), Scripted::new(vec![]), CHEAP);
    let shown = backend.init(Secret::new(PASSWORD.into())).await.unwrap();
    assert!(shown.starts_with("VP1-"));
    let item = login(
        "o2kmam7av67ewmcgxllw2t7dda",
        "Example",
        &private(),
        SENTINEL,
    );
    assert_eq!(
        backend.import(&private(), vec![item]).await.unwrap(),
        (1, 0)
    );
    backend
}

#[tokio::test]
async fn imported_items_keep_their_ids_so_op_references_resolve() {
    let dir = tempfile::tempdir().unwrap();
    let backend = created(&dir).await;
    let refs = [
        "op://ces2xceuothnen6nav4z67rwjq/o2kmam7av67ewmcgxllw2t7dda/password",
        "op://Private/Example/password",
        "op://private/Example/username",
        "vp://Private/Example/password",
    ]
    .map(|r| SecretRef::parse(r).unwrap());
    let values = backend.resolve(&refs).await.unwrap();
    assert_eq!(values[0].expose(), SENTINEL);
    assert_eq!(values[1].expose(), SENTINEL);
    assert_eq!(values[2].expose(), "robert");
    assert_eq!(values[3].expose(), SENTINEL);
    assert!(
        backend
            .resolve(&[SecretRef::parse("op://Private/Nope/password").unwrap()])
            .await
            .is_err()
    );
}

#[tokio::test]
async fn listing_and_details_never_carry_values() {
    let dir = tempfile::tempdir().unwrap();
    let backend = created(&dir).await;
    let listed = backend.list(&Scope::default()).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(
        listed[0].summary.additional_information.as_deref(),
        Some("robert")
    );
    let details = backend.details(&listed, &Scope::default()).await.unwrap();
    let json = serde_json::to_string(&details).unwrap();
    assert!(!json.contains(SENTINEL));
    assert!(json.contains("vp://ces2xceuothnen6nav4z67rwjq/o2kmam7av67ewmcgxllw2t7dda/password"));
}

#[tokio::test]
async fn a_new_process_asks_for_the_password_once_and_retries_a_wrong_one() {
    let dir = tempfile::tempdir().unwrap();
    drop(created(&dir).await);
    let unlock = Scripted::new(vec![Some("wrong password!"), Some(PASSWORD)]);
    let backend = NativeBackend::with_params(paths(&dir), unlock.clone(), CHEAP);
    assert!(!backend.is_unlocked());
    assert_eq!(backend.list(&Scope::default()).await.unwrap().len(), 1);
    assert_eq!(unlock.asked(), 2);
    backend.list(&Scope::default()).await.unwrap();
    assert_eq!(unlock.asked(), 2, "stays unlocked");
    backend.lock();
    let failed = backend.list(&Scope::default()).await.unwrap_err();
    assert!(failed.0.contains("cancelled"), "{}", failed.0);
}

#[tokio::test]
async fn three_wrong_passwords_keep_it_locked() {
    let dir = tempfile::tempdir().unwrap();
    drop(created(&dir).await);
    let unlock = Scripted::new(vec![
        Some("a wrong one"),
        Some("another one"),
        Some("third wrong"),
        Some(PASSWORD),
    ]);
    let backend = NativeBackend::with_params(paths(&dir), unlock.clone(), CHEAP);
    let error = backend.list(&Scope::default()).await.unwrap_err();
    assert!(error.0.contains("Wrong master password"));
    assert_eq!(unlock.asked(), 3);
}

#[tokio::test]
async fn saves_are_verified_and_keep_history() {
    let dir = tempfile::tempdir().unwrap();
    let backend = created(&dir).await;
    let mut item = backend.item("Example", "Private").await.unwrap();
    item.fields[1].value = Some(Secret::new("new password".into()));
    let saved = backend.save_item(&item).await.unwrap();
    assert_eq!(
        saved.fields[1].value.as_ref().unwrap().expose(),
        "new password"
    );

    let mut fresh = login("", "Fresh", &private(), "pw");
    fresh.id.clear();
    let created = backend.save_item(&fresh).await.unwrap();
    assert_eq!(created.id.len(), 26);
    assert!(created.created_at.is_some());
    assert_eq!(backend.list(&Scope::default()).await.unwrap().len(), 2);
}

#[tokio::test]
async fn api_credentials_get_a_reference_and_titles_stay_unique() {
    let dir = tempfile::tempdir().unwrap();
    let backend = created(&dir).await;
    let destination = Destination {
        title: "Stripe Test Key".into(),
        vault: "Private".into(),
        account: None,
        url: None,
        notes: None,
    };
    let receipt = backend
        .create_api_credential(&destination, Secret::new(SENTINEL.into()))
        .await
        .unwrap();
    assert!(receipt.verified);
    let value = backend
        .resolve(&[SecretRef::parse(&receipt.reference).unwrap()])
        .await
        .unwrap();
    assert_eq!(value[0].expose(), SENTINEL);
    assert!(
        backend
            .create_api_credential(&destination, Secret::new("x".into()))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn password_compare_and_apply() {
    let dir = tempfile::tempdir().unwrap();
    let backend = created(&dir).await;
    let mut request = PasswordRequest {
        item: "Example".into(),
        vault: "Private".into(),
        account: None,
        apply: false,
        repair_imported_fields: false,
    };
    let compared = backend
        .password(&request, Secret::new(SENTINEL.into()))
        .await
        .unwrap();
    assert_eq!(compared.matches, Some(true));
    request.apply = true;
    let applied = backend
        .password(&request, Secret::new("rotated!".into()))
        .await
        .unwrap();
    assert_eq!(
        (applied.changed, applied.verified),
        (Some(true), Some(true))
    );
    let value = backend
        .resolve(&[SecretRef::parse("op://Private/Example/password").unwrap()])
        .await
        .unwrap();
    assert_eq!(value[0].expose(), "rotated!");
}

#[tokio::test]
async fn archiving_hides_and_importing_twice_skips() {
    let dir = tempfile::tempdir().unwrap();
    let backend = created(&dir).await;
    let again = login(
        "o2kmam7av67ewmcgxllw2t7dda",
        "Example",
        &private(),
        "different",
    );
    assert_eq!(
        backend.import(&private(), vec![again]).await.unwrap(),
        (0, 1)
    );
    let value = backend
        .resolve(&[SecretRef::parse("op://Private/Example/password").unwrap()])
        .await
        .unwrap();
    assert_eq!(value[0].expose(), SENTINEL, "an import never overwrites");
    backend.archive("Example", "Private").await.unwrap();
    assert!(backend.list(&Scope::default()).await.unwrap().is_empty());
    let archived = backend.archived(&Scope::default()).await.unwrap();
    assert_eq!(archived.len(), 1);
    assert_eq!(archived[0].title, "Example");
    assert_eq!(archived[0].id, "o2kmam7av67ewmcgxllw2t7dda");
    // Archived items can still be inspected, and saving one does not silently unarchive it.
    let mut detail = backend
        .item("o2kmam7av67ewmcgxllw2t7dda", "Private")
        .await
        .unwrap();
    detail.title = "Example (old)".into();
    backend.save_item(&detail).await.unwrap();
    assert!(backend.list(&Scope::default()).await.unwrap().is_empty());
    assert_eq!(backend.archived(&Scope::default()).await.unwrap().len(), 1);
    // Persists across a fresh process, then restores cleanly.
    drop(backend);
    let backend =
        NativeBackend::with_params(paths(&dir), Scripted::new(vec![Some(PASSWORD)]), CHEAP);
    let archived = backend.archived(&Scope::default()).await.unwrap();
    assert_eq!(archived.len(), 1);
    assert_eq!(archived[0].title, "Example (old)");
    backend
        .restore("o2kmam7av67ewmcgxllw2t7dda", "Private")
        .await
        .unwrap();
    assert!(
        backend
            .archived(&Scope::default())
            .await
            .unwrap()
            .is_empty()
    );
    let restored = backend.list(&Scope::default()).await.unwrap();
    assert_eq!(restored.len(), 1);
    assert_eq!(restored[0].summary.title, "Example (old)");
    let value = backend
        .resolve(&[SecretRef::parse("vp://Private/o2kmam7av67ewmcgxllw2t7dda/password").unwrap()])
        .await
        .unwrap();
    assert_eq!(value[0].expose(), SENTINEL);
    // Scoped archived lookup returns only the chosen vault.
    let other = backend.create_vault("Other").await.unwrap();
    backend
        .archive("o2kmam7av67ewmcgxllw2t7dda", "Private")
        .await
        .unwrap();
    assert!(
        backend
            .archived(&Scope {
                account: None,
                vault: Some(other.id),
            })
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        backend
            .archived(&Scope {
                account: None,
                vault: Some("Private".into()),
            })
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn the_vault_file_holds_no_plaintext() {
    let dir = tempfile::tempdir().unwrap();
    let backend = created(&dir).await;
    drop(backend);
    let bytes = std::fs::read(paths(&dir).vault).unwrap();
    for needle in [SENTINEL, "Example", "robert", "Private", "example.com"] {
        assert!(
            !bytes.windows(needle.len()).any(|w| w == needle.as_bytes()),
            "{needle} is in the vault file"
        );
    }
    #[cfg(unix)]
    {
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(paths(&dir).secret_key)
                .unwrap()
                .permissions(),
        );
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[tokio::test]
async fn init_refuses_an_existing_vault_and_short_passwords() {
    let dir = tempfile::tempdir().unwrap();
    let backend = created(&dir).await;
    assert!(backend.init(Secret::new(PASSWORD.into())).await.is_err());
    let other = tempfile::tempdir().unwrap();
    let fresh = NativeBackend::with_params(paths(&other), Scripted::new(vec![]), CHEAP);
    assert!(fresh.init(Secret::new("short".into())).await.is_err());
    let nothing = fresh.list(&Scope::default()).await.unwrap_err();
    assert!(nothing.0.contains("vp init"));
}

const HOURS_8: Duration = Duration::from_secs(8 * 3600);

#[tokio::test]
async fn auto_lock_is_kept_only_with_its_tag_and_loosening_takes_the_password() {
    use vp_native::AutoLock;
    let dir = tempfile::tempdir().unwrap();
    drop(created(&dir).await);
    let unlock = Scripted::new(vec![Some(PASSWORD), Some(PASSWORD)]);
    let backend = NativeBackend::with_params(paths(&dir), unlock.clone(), CHEAP);
    assert_eq!(backend.auto_lock(), AutoLock::DEFAULT);
    assert!(backend.locks_with_screen());

    let remote = AutoLock {
        minutes: 240,
        screen_lock: false,
    };
    // Open, but keeping it open longer still needs the password.
    backend.list(&Scope::default()).await.unwrap();
    let refused = backend.set_auto_lock(remote, None).await.unwrap_err();
    assert!(refused.0.contains("master password"));
    assert!(
        backend
            .set_auto_lock(remote, Some(Secret::new("wrong".into())))
            .await
            .is_err()
    );
    assert_eq!(backend.auto_lock(), AutoLock::DEFAULT);
    backend
        .set_auto_lock(remote, Some(Secret::new(PASSWORD.into())))
        .await
        .unwrap();
    assert_eq!(backend.auto_lock(), remote);
    assert!(!backend.locks_with_screen());
    // Tightening needs no password while the vault is open.
    let tighter = AutoLock {
        minutes: 60,
        screen_lock: false,
    };
    backend.set_auto_lock(tighter, None).await.unwrap();
    drop(backend);

    // A new daemon uses the default until an unlock checks the stored tag.
    let backend = NativeBackend::with_params(paths(&dir), unlock.clone(), CHEAP);
    assert_eq!(backend.auto_lock(), AutoLock::DEFAULT);
    backend.list(&Scope::default()).await.unwrap();
    assert_eq!(backend.auto_lock(), tighter);
    drop(backend);

    // Anything running as the user can write the file, but not the tag.
    let settings = paths(&dir).settings;
    let edited = std::fs::read_to_string(&settings)
        .unwrap()
        .replace("\"minutes\": 60", "\"minutes\": 480");
    assert!(edited.contains("480"));
    std::fs::write(&settings, edited).unwrap();
    let unlock = Scripted::new(vec![Some(PASSWORD)]);
    let backend = NativeBackend::with_params(paths(&dir), unlock, CHEAP);
    backend.list(&Scope::default()).await.unwrap();
    assert_eq!(backend.auto_lock(), AutoLock::DEFAULT);
}

#[tokio::test]
async fn the_auto_lock_password_also_unlocks_a_locked_vault() {
    use vp_native::AutoLock;
    let dir = tempfile::tempdir().unwrap();
    drop(created(&dir).await);
    let unlock = Scripted::new(vec![]);
    let backend = NativeBackend::with_params(paths(&dir), unlock.clone(), CHEAP);
    assert!(!backend.is_unlocked());
    let remote = AutoLock {
        minutes: 240,
        screen_lock: false,
    };
    assert!(
        backend
            .set_auto_lock(remote, Some(Secret::new("wrong".into())))
            .await
            .is_err()
    );
    assert!(!backend.is_unlocked());
    backend
        .set_auto_lock(remote, Some(Secret::new(PASSWORD.into())))
        .await
        .unwrap();
    assert!(backend.is_unlocked());
    assert_eq!(backend.auto_lock(), remote);
    backend.list(&Scope::default()).await.unwrap();
    assert_eq!(unlock.asked(), 0, "no second password");
}

#[tokio::test]
async fn the_computer_idle_for_the_auto_lock_time_locks_the_vault() {
    use std::time::Instant;
    let dir = tempfile::tempdir().unwrap();
    drop(created(&dir).await);
    let backend =
        NativeBackend::with_params(paths(&dir), Scripted::new(vec![Some(PASSWORD)]), CHEAP);
    backend.computer_idle_watched(true);
    backend.list(&Scope::default()).await.unwrap();
    backend.computer_idle(Some(Instant::now() - Duration::from_secs(5 * 60)));
    assert!(
        backend.is_unlocked(),
        "five minutes is under the default ten"
    );
    backend.computer_idle(None);
    backend.computer_idle(Some(Instant::now() - Duration::from_secs(11 * 60)));
    assert!(!backend.is_unlocked());
    // Unlocking remotely while the computer is still idle starts a fresh window.
    backend
        .confirm_password(Secret::new(PASSWORD.into()))
        .await
        .unwrap();
    assert!(backend.is_unlocked());
    assert_eq!(backend.list(&Scope::default()).await.unwrap().len(), 1);
}

#[tokio::test]
async fn without_quick_unlock_every_lock_needs_the_master_password() {
    let dir = tempfile::tempdir().unwrap();
    drop(created(&dir).await);
    let unlock =
        Scripted::new(vec![Some(PASSWORD), Some(PASSWORD)]).presence(vec![Presence::Confirmed]);
    let backend = NativeBackend::with_params(paths(&dir), unlock.clone(), CHEAP);
    backend.list(&Scope::default()).await.unwrap();
    backend.lock();
    backend.list(&Scope::default()).await.unwrap();
    assert_eq!((unlock.asked(), unlock.checked()), (2, 0));
    assert_eq!(backend.quick_unlock(), None);
}

#[tokio::test]
async fn quick_unlock_keeps_the_account_key_through_a_lock_but_not_a_full_one() {
    let dir = tempfile::tempdir().unwrap();
    drop(created(&dir).await);
    let unlock = Scripted::new(vec![Some(PASSWORD), Some(PASSWORD)])
        .presence(vec![Presence::Confirmed, Presence::Confirmed]);
    let backend = NativeBackend::with_params(paths(&dir), unlock.clone(), CHEAP);

    backend.set_quick_unlock(Some(HOURS_8)).await.unwrap();
    assert_eq!(unlock.asked(), 1, "turning it on takes the master password");
    let status = backend.quick_unlock().unwrap();
    assert_eq!(status.window, HOURS_8);
    assert!(status.remaining.unwrap() > Duration::from_secs(7 * 3600));

    backend.lock();
    assert!(!backend.is_unlocked());
    assert_eq!(backend.list(&Scope::default()).await.unwrap().len(), 1);
    assert_eq!(
        (unlock.asked(), unlock.checked()),
        (1, 1),
        "presence, not password"
    );

    backend.lock_fully();
    assert_eq!(backend.quick_unlock().unwrap().remaining, None);
    backend.list(&Scope::default()).await.unwrap();
    assert_eq!(
        (unlock.asked(), unlock.checked()),
        (2, 1),
        "a full lock ends the window"
    );
}

#[tokio::test]
async fn a_dismissed_check_cancels_and_an_unavailable_one_asks_for_the_password() {
    let dir = tempfile::tempdir().unwrap();
    drop(created(&dir).await);
    let unlock = Scripted::new(vec![Some(PASSWORD), Some(PASSWORD)]).presence(vec![
        Presence::Dismissed,
        Presence::Confirmed,
        Presence::Unavailable,
    ]);
    let backend = NativeBackend::with_quiet_after_cancel(
        paths(&dir),
        unlock.clone(),
        CHEAP,
        Duration::from_millis(200),
    );
    backend.set_quick_unlock(Some(HOURS_8)).await.unwrap();
    backend.lock();

    let error = backend.list(&Scope::default()).await.unwrap_err();
    assert!(error.0.contains("cancelled"), "{}", error.0);
    let quiet = backend.list(&Scope::default()).await.unwrap_err();
    assert!(quiet.0.contains("just cancelled"), "{}", quiet.0);
    assert_eq!(
        unlock.checked(),
        1,
        "no second prompt straight after a cancel"
    );
    tokio::time::sleep(Duration::from_millis(250)).await;
    backend.list(&Scope::default()).await.unwrap();
    assert_eq!(
        (unlock.asked(), unlock.checked()),
        (1, 2),
        "dismissing kept the key"
    );

    backend.lock();
    backend.list(&Scope::default()).await.unwrap();
    assert_eq!((unlock.asked(), unlock.checked()), (2, 3));
}

#[tokio::test]
async fn the_setting_survives_a_restart_and_turns_off() {
    let dir = tempfile::tempdir().unwrap();
    drop(created(&dir).await);
    let backend =
        NativeBackend::with_params(paths(&dir), Scripted::new(vec![Some(PASSWORD)]), CHEAP);
    assert!(
        backend
            .set_quick_unlock(Some(Duration::from_secs(25 * 3600)))
            .await
            .is_err()
    );
    backend.set_quick_unlock(Some(HOURS_8)).await.unwrap();
    drop(backend);

    let unlock = Scripted::new(vec![Some(PASSWORD)]).presence(vec![Presence::Confirmed]);
    let backend = NativeBackend::with_params(paths(&dir), unlock.clone(), CHEAP);
    let status = backend.quick_unlock().unwrap();
    assert_eq!((status.window, status.remaining), (HOURS_8, None));
    backend.list(&Scope::default()).await.unwrap();
    assert_eq!(
        (unlock.asked(), unlock.checked()),
        (1, 0),
        "a restarted daemon has no key to keep, so the window starts with the password"
    );

    backend.set_quick_unlock(None).await.unwrap();
    drop(backend);
    let backend = NativeBackend::with_params(paths(&dir), Scripted::new(vec![]), CHEAP);
    assert_eq!(backend.quick_unlock(), None);
}

#[tokio::test]
async fn a_cancelled_password_leaves_quick_unlock_as_it_was() {
    let dir = tempfile::tempdir().unwrap();
    drop(created(&dir).await);
    let backend = NativeBackend::with_params(paths(&dir), Scripted::new(vec![None]), CHEAP);
    assert!(backend.set_quick_unlock(Some(HOURS_8)).await.is_err());
    assert_eq!(backend.quick_unlock(), None);
    assert!(!paths(&dir).settings.exists());
}

#[tokio::test]
async fn requests_waiting_on_a_cancelled_unlock_do_not_each_prompt() {
    let dir = tempfile::tempdir().unwrap();
    drop(created(&dir).await);
    let unlock = Scripted::new(vec![None, Some(PASSWORD)]);
    let backend = NativeBackend::with_params(paths(&dir), unlock.clone(), CHEAP);
    let waiting: Vec<_> = (0..5)
        .map(|_| {
            let backend = backend.clone();
            tokio::spawn(async move { backend.list(&Scope::default()).await })
        })
        .collect();
    for request in waiting {
        assert!(request.await.unwrap().is_err());
    }
    assert_eq!(unlock.asked(), 1, "one prompt, not five");
}

#[tokio::test]
async fn two_devices_sync_through_a_folder_and_settle_a_conflict() {
    let (one, two, shared) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let a = NativeBackend::with_params(paths(&one), Scripted::new(vec![]), CHEAP);
    let shown = a.init(Secret::new(PASSWORD.into())).await.unwrap();
    let item = login("o2kmam7av67ewmcgxllw2t7dda", "Example", &private(), "first");
    a.import(&private(), vec![item]).await.unwrap();
    a.sync_setup(shared.path()).await.unwrap();
    assert!(a.sync_folder().is_some());

    let b = NativeBackend::with_params(paths(&two), Scripted::new(vec![]), CHEAP);
    let secret = vp_crypto::SecretKey::parse(&shown).unwrap();
    b.sync_join(shared.path(), secret, Secret::new(PASSWORD.into()))
        .await
        .unwrap();
    let password = |backend: &NativeBackend<Scripted>| {
        let backend = backend.clone();
        async move {
            backend
                .resolve(&[SecretRef::parse("op://Private/Example/password").unwrap()])
                .await
                .unwrap()[0]
                .expose()
                .to_string()
        }
    };
    assert_eq!(password(&b).await, "first");
    // Joining again, or on a device with a vault, is refused.
    let error = b
        .sync_join(
            shared.path(),
            vp_crypto::SecretKey::parse(&shown).unwrap(),
            Secret::new(PASSWORD.into()),
        )
        .await
        .unwrap_err();
    assert!(
        error.0.contains("already has a VisiPass vault"),
        "{}",
        error.0
    );

    // An edit on A reaches B.
    let mut edited = a.item("Example", "Private").await.unwrap();
    edited.fields[1].value = Some(Secret::new("second".into()));
    a.save_item(&edited).await.unwrap();
    a.sync_round().await.unwrap().unwrap();
    assert_eq!(b.sync_round().await.unwrap().unwrap().applied, 1);
    assert_eq!(password(&b).await, "second");

    // Both edit offline: a conflict on both, newest shown, nothing lost.
    for (backend, value) in [(&a, "from a"), (&b, "from b")] {
        let mut item = backend.item("Example", "Private").await.unwrap();
        item.fields[1].value = Some(Secret::new(value.into()));
        backend.save_item(&item).await.unwrap();
        backend.sync_round().await.unwrap().unwrap();
    }
    a.sync_round().await.unwrap().unwrap();
    let conflicts = a.conflicts().await.unwrap();
    assert_eq!(conflicts.len(), 1);
    let mut values: Vec<String> = conflicts[0]
        .iter()
        .map(|(_, item)| item.fields[1].value.as_ref().unwrap().expose().to_string())
        .collect();
    values.sort();
    assert_eq!(values, vec!["from a", "from b"]);
    assert_eq!(b.conflicts().await.unwrap().len(), 1);
    assert_eq!(a.sync_status()["conflicts"], 1);

    // Keep B's version on A; B follows.
    let keep = conflicts[0]
        .iter()
        .find(|(_, item)| item.fields[1].value.as_ref().unwrap().expose() == "from b")
        .unwrap()
        .0
        .clone();
    a.resolve_conflict("Example", "Private", &keep)
        .await
        .unwrap();
    assert!(a.conflicts().await.unwrap().is_empty());
    a.sync_round().await.unwrap().unwrap();
    b.sync_round().await.unwrap().unwrap();
    assert!(b.conflicts().await.unwrap().is_empty());
    assert_eq!(password(&b).await, "from b");
    assert_eq!(password(&a).await, "from b");

    // The folder holds no values or names.
    let mut stack = vec![shared.path().to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let bytes = std::fs::read(&path).unwrap();
            for needle in ["from b", "second", "Example", "robert", "Private"] {
                assert!(
                    !bytes.windows(needle.len()).any(|w| w == needle.as_bytes()),
                    "{needle} in {}",
                    path.display()
                );
            }
        }
    }

    b.sync_off().unwrap();
    assert!(b.sync_round().await.is_none());
}

/// A Secret Key kept in memory, as a platform keystore would keep it.
#[derive(Clone, Default)]
struct Held(Arc<Mutex<Option<String>>>);

impl SecretKeyStore for Held {
    fn read(&self) -> Result<Option<zeroize::Zeroizing<String>>, Failure> {
        Ok(self.0.lock().unwrap().clone().map(zeroize::Zeroizing::new))
    }
    fn create(&self, shown: &str) -> Result<(), Failure> {
        let mut held = self.0.lock().unwrap();
        if held.is_some() {
            return Err(Failure::new("already there"));
        }
        *held = Some(shown.into());
        Ok(())
    }
    fn remove(&self) {
        self.0.lock().unwrap().take();
    }
    fn location(&self) -> String {
        "in memory".into()
    }
}

#[tokio::test]
async fn the_secret_key_can_live_somewhere_other_than_a_file() {
    let dir = tempfile::tempdir().unwrap();
    let held = Held::default();
    let backend = NativeBackend::with_secret_key_store(
        paths(&dir),
        Scripted::new(vec![Some(PASSWORD)]),
        CHEAP,
        Duration::ZERO,
        held.clone(),
    );
    let shown = backend.init(Secret::new(PASSWORD.into())).await.unwrap();
    assert_eq!(held.0.lock().unwrap().as_deref(), Some(shown.as_str()));
    assert!(!paths(&dir).secret_key.exists());

    backend.lock_fully();
    backend.list(&Scope::default()).await.unwrap();
    assert!(backend.is_unlocked());

    held.remove();
    backend.lock_fully();
    let error = backend.list(&Scope::default()).await.unwrap_err();
    assert!(error.0.contains("no Secret Key in memory"), "{}", error.0);
}

#[tokio::test]
async fn a_device_key_unlocks_without_the_password_only_while_it_matches() {
    let dir = tempfile::tempdir().unwrap();
    drop(created(&dir).await);
    let unlock = Scripted::new(vec![Some(PASSWORD)]);
    let backend = NativeBackend::with_params(paths(&dir), unlock.clone(), CHEAP);
    let wrap_key = vp_crypto::Key::random();
    assert!(
        backend.wrap_for_device(&wrap_key, b"ctx").is_err(),
        "locked"
    );

    backend.list(&Scope::default()).await.unwrap();
    let wrapped = backend.wrap_for_device(&wrap_key, b"ctx").unwrap();
    assert!(!format!("{wrapped:?}").contains(SENTINEL));
    backend.lock_fully();

    let other = vp_crypto::Key::random();
    assert!(
        backend
            .unlock_with_device_key(other, b"ctx".to_vec(), wrapped.clone())
            .await
            .is_err()
    );
    assert!(
        backend
            .unlock_with_device_key(
                vp_crypto::Key::from_slice(wrap_key.expose()).unwrap(),
                b"other".to_vec(),
                wrapped.clone()
            )
            .await
            .is_err()
    );
    assert!(!backend.is_unlocked());

    backend
        .unlock_with_device_key(wrap_key, b"ctx".to_vec(), wrapped)
        .await
        .unwrap();
    assert!(backend.is_unlocked());
    assert_eq!(
        unlock.asked(),
        1,
        "the password was asked only the first time"
    );
}

#[tokio::test]
async fn a_device_key_unlock_takes_the_stored_auto_lock_like_a_password_unlock() {
    use vp_native::AutoLock;
    let dir = tempfile::tempdir().unwrap();
    drop(created(&dir).await);
    let backend =
        NativeBackend::with_params(paths(&dir), Scripted::new(vec![Some(PASSWORD)]), CHEAP);
    backend.list(&Scope::default()).await.unwrap();
    let remote = AutoLock {
        minutes: 240,
        screen_lock: false,
    };
    backend
        .set_auto_lock(remote, Some(Secret::new(PASSWORD.into())))
        .await
        .unwrap();
    let wrap_key = vp_crypto::Key::random();
    let wrapped = backend.wrap_for_device(&wrap_key, b"ctx").unwrap();
    drop(backend);

    let backend = NativeBackend::with_params(paths(&dir), Scripted::new(vec![]), CHEAP);
    assert_eq!(backend.auto_lock(), AutoLock::DEFAULT);
    backend
        .unlock_with_device_key(wrap_key, b"ctx".to_vec(), wrapped)
        .await
        .unwrap();
    assert_eq!(backend.auto_lock(), remote);
}

/// A folder reached through `set_sync_storage`, counting the files it writes.
struct Counted {
    folder: vp_sync::Folder,
    written: Arc<AtomicUsize>,
}

impl vp_sync::Storage for Counted {
    fn list(&self, dir: &str) -> vp_store::Result<Vec<String>> {
        self.folder.list(dir)
    }
    fn read(&self, path: &str) -> vp_store::Result<Option<Vec<u8>>> {
        self.folder.read(path)
    }
    fn create(&self, path: &str, bytes: &[u8]) -> vp_store::Result<vp_sync::Created> {
        self.written.fetch_add(1, Ordering::SeqCst);
        self.folder.create(path, bytes)
    }
    fn modified(&self, path: &str) -> Option<std::time::SystemTime> {
        self.folder.modified(path)
    }
}

#[tokio::test]
async fn a_device_can_sync_through_storage_its_program_supplies() {
    let (one, two, shared) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let a = NativeBackend::with_params(paths(&one), Scripted::new(vec![]), CHEAP);
    let shown = a.init(Secret::new(PASSWORD.into())).await.unwrap();
    let item = login("o2kmam7av67ewmcgxllw2t7dda", "Example", &private(), "first");
    a.import(&private(), vec![item]).await.unwrap();
    a.sync_setup(shared.path()).await.unwrap();

    let written = Arc::new(AtomicUsize::new(0));
    let (root, count) = (shared.path().to_path_buf(), written.clone());
    let storage: vp_native::SyncStorage = Arc::new(move || {
        Ok(Box::new(Counted {
            folder: vp_sync::Folder::new(&root),
            written: count.clone(),
        }) as Box<dyn vp_sync::Storage>)
    });
    let b = NativeBackend::with_params(paths(&two), Scripted::new(vec![]), CHEAP);
    b.sync_join_with(
        storage,
        vp_crypto::SecretKey::parse(&shown).unwrap(),
        Secret::new(PASSWORD.into()),
    )
    .await
    .unwrap();
    assert_eq!(b.sync_status()["external"], true);
    let value = |backend: &NativeBackend<Scripted>| {
        let backend = backend.clone();
        async move {
            backend
                .resolve(&[SecretRef::parse("op://Private/Example/password").unwrap()])
                .await
                .unwrap()[0]
                .expose()
                .to_string()
        }
    };
    assert_eq!(value(&b).await, "first");

    // An edit on B goes out through the supplied storage and reaches A.
    let before = written.load(Ordering::SeqCst);
    let mut edited = b.item("Example", "Private").await.unwrap();
    edited.fields[1].value = Some(Secret::new("from b".into()));
    b.save_item(&edited).await.unwrap();
    b.sync_round().await.unwrap().unwrap();
    assert!(written.load(Ordering::SeqCst) > before);
    assert_eq!(a.sync_round().await.unwrap().unwrap().applied, 1);
    assert_eq!(value(&a).await, "from b");

    // And back.
    let mut edited = a.item("Example", "Private").await.unwrap();
    edited.fields[1].value = Some(Secret::new("from a".into()));
    a.save_item(&edited).await.unwrap();
    a.sync_round().await.unwrap().unwrap();
    assert_eq!(b.sync_round().await.unwrap().unwrap().applied, 1);
    assert_eq!(value(&b).await, "from a");

    b.sync_off().unwrap();
    assert!(b.sync_round().await.is_none());
}

// ---- Phone unlock -------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phone {
    /// Gives back the key it was handed.
    Unlocks,
    /// Gives back some other key.
    WrongKey,
    Denies,
    /// Never answers.
    Silent,
}

type Handed = ([u8; 32], u64, usize);

/// A desk that never answers unless told to, and a phone that keeps what it is
/// handed as the vault locks.
#[derive(Clone)]
struct PhoneUnlocker {
    phone: Arc<Mutex<Phone>>,
    desk: Arc<Mutex<Option<&'static str>>>,
    asked: Arc<AtomicUsize>,
    /// What it was handed last: the key, until when, and how many phones.
    held: Arc<Mutex<Option<Handed>>>,
    phone_asked: Arc<AtomicUsize>,
}

impl PhoneUnlocker {
    fn new(phone: Phone) -> Self {
        Self {
            phone: Arc::new(Mutex::new(phone)),
            desk: Arc::default(),
            asked: Arc::default(),
            held: Arc::default(),
            phone_asked: Arc::default(),
        }
    }
}

impl Unlock for PhoneUnlocker {
    async fn password(
        &self,
        _retry: bool,
        _purpose: Option<&str>,
    ) -> Result<Option<Secret>, Failure> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        // Like the window: waits until someone types.
        loop {
            let typed = *self.desk.lock().unwrap();
            if let Some(password) = typed {
                return Ok(Some(Secret::new(password.into())));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    fn hand_off(&self, handoff: vp_native::Handoff<'_>) -> bool {
        *self.held.lock().unwrap() = Some((*handoff.key, handoff.until, handoff.phones.len()));
        true
    }

    async fn phone_unlock(&self, _purpose: Option<&str>) -> vp_native::PhoneUnlock {
        self.phone_asked.fetch_add(1, Ordering::SeqCst);
        let held = self.held.lock().unwrap().map(|(key, _, _)| key);
        let phone = *self.phone.lock().unwrap();
        match (phone, held) {
            (Phone::Unlocks, Some(key)) => vp_native::PhoneUnlock::Key(key.into()),
            (Phone::WrongKey, Some(_)) => vp_native::PhoneUnlock::Key([7; 32].into()),
            (Phone::Denies, _) => vp_native::PhoneUnlock::Denied,
            _ => std::future::pending().await,
        }
    }
}

/// A vault with one paired phone, phone unlock on for `days`, unlocked.
async fn with_phone_unlock(
    dir: &tempfile::TempDir,
    phone: Phone,
) -> (NativeBackend<PhoneUnlocker>, PhoneUnlocker) {
    drop(created(dir).await);
    let unlock = PhoneUnlocker::new(phone);
    let backend = NativeBackend::with_params(paths(dir), unlock.clone(), CHEAP);
    backend
        .set_phone_unlock(Some(7), Some(Secret::new(PASSWORD.into())))
        .await
        .unwrap();
    backend
        .set_phone(&[1; 16], Some(b"a pairing record"))
        .unwrap();
    (backend, unlock)
}

#[tokio::test]
async fn a_phone_unlocks_after_a_lock_with_the_key_it_was_handed() {
    let dir = tempfile::tempdir().unwrap();
    let (backend, unlock) = with_phone_unlock(&dir, Phone::Unlocks).await;
    let (days, until) = backend.phone_unlock().unwrap();
    assert_eq!(days, 7);
    let week = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 7 * 86_400;
    assert!(
        until.unwrap().abs_diff(week) < 60,
        "seven days from the password"
    );

    backend.lock();
    assert!(!backend.is_unlocked());
    let (_, handed_until, phones) = unlock.held.lock().unwrap().unwrap();
    assert_eq!((handed_until, phones), (until.unwrap(), 1));
    assert_eq!(backend.list(&Scope::default()).await.unwrap().len(), 1);
    assert_eq!(unlock.phone_asked.load(Ordering::SeqCst), 1);

    // Again after the next lock, with a new key; the days still count from the password.
    let first = unlock.held.lock().unwrap().unwrap().0;
    backend.lock();
    let (second, again, _) = unlock.held.lock().unwrap().unwrap();
    assert_ne!(first, second);
    assert_eq!(again, until.unwrap());
    backend.list(&Scope::default()).await.unwrap();
}

#[tokio::test]
async fn the_master_password_still_wins_when_typed_first() {
    let dir = tempfile::tempdir().unwrap();
    let (backend, unlock) = with_phone_unlock(&dir, Phone::Silent).await;
    backend.lock();
    *unlock.desk.lock().unwrap() = Some(PASSWORD);
    backend.list(&Scope::default()).await.unwrap();
    assert!(backend.is_unlocked());
    assert_eq!(unlock.phone_asked.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_full_lock_leaves_nothing_for_the_phone() {
    let dir = tempfile::tempdir().unwrap();
    let (backend, unlock) = with_phone_unlock(&dir, Phone::Unlocks).await;
    backend.lock_fully();
    *unlock.desk.lock().unwrap() = Some(PASSWORD);
    backend.list(&Scope::default()).await.unwrap();
    assert_eq!(unlock.phone_asked.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_wrong_key_unlocks_nothing_and_a_denial_cancels() {
    let dir = tempfile::tempdir().unwrap();
    let (backend, unlock) = with_phone_unlock(&dir, Phone::WrongKey).await;
    backend.lock();
    let typed = {
        let unlock = unlock.clone();
        async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert_eq!(unlock.phone_asked.load(Ordering::SeqCst), 1);
            *unlock.desk.lock().unwrap() = Some(PASSWORD);
        }
    };
    // The wrong key is no answer; the desk, asked again, decides.
    let (listed, ()) = tokio::join!(
        async {
            loop {
                match backend.list(&Scope::default()).await {
                    Ok(items) => break items,
                    Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                }
            }
        },
        typed
    );
    assert_eq!(listed.len(), 1);

    *unlock.phone.lock().unwrap() = Phone::Denies;
    *unlock.desk.lock().unwrap() = None;
    backend.lock();
    let denied = backend.list(&Scope::default()).await.unwrap_err();
    assert!(denied.0.contains("denied on the phone"), "{}", denied.0);
    assert!(!backend.is_unlocked());
}

#[tokio::test]
async fn phone_unlock_is_off_unless_turned_on_and_a_forged_setting_is_ignored() {
    let dir = tempfile::tempdir().unwrap();
    let (backend, unlock) = with_phone_unlock(&dir, Phone::Unlocks).await;
    backend.set_phone_unlock(None, None).await.unwrap();
    assert!(backend.phone_unlock().is_none());
    backend.lock();
    assert!(
        unlock.held.lock().unwrap().is_none(),
        "off: nothing handed over"
    );

    // Written by anything running as the user, without the account's keys.
    let settings = paths(&dir).settings;
    let mut json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&settings).unwrap()).unwrap();
    json["phoneUnlockDays"] = 30.into();
    json["phoneUnlockTag"] = "00".repeat(32).into();
    std::fs::write(&settings, json.to_string()).unwrap();
    let unlock = PhoneUnlocker::new(Phone::Unlocks);
    *unlock.desk.lock().unwrap() = Some(PASSWORD);
    let backend = NativeBackend::with_params(paths(&dir), unlock.clone(), CHEAP);
    backend.list(&Scope::default()).await.unwrap();
    assert!(backend.phone_unlock().is_none());
    backend.lock();
    assert!(unlock.held.lock().unwrap().is_none());

    assert!(
        backend
            .set_phone_unlock(Some(31), Some(Secret::new(PASSWORD.into())))
            .await
            .is_err()
    );
    assert!(
        backend.set_phone_unlock(Some(7), None).await.is_err(),
        "turning it on takes the master password"
    );
}

fn resolves(backend: &NativeBackend<Scripted>, reference: &str) -> impl Future<Output = bool> {
    let reference = SecretRef::parse(reference).unwrap();
    async move { backend.resolve(&[reference]).await.is_ok() }
}

#[tokio::test]
async fn a_renamed_vault_answers_to_its_old_name_until_released() {
    let dir = tempfile::tempdir().unwrap();
    let backend = created(&dir).await;
    let renamed = backend.rename_vault("Private", "Personal").await.unwrap();
    assert_eq!(renamed.id, private().id);
    assert_eq!(renamed.name, "Personal");
    assert!(resolves(&backend, "op://Personal/Example/password").await);
    assert!(
        resolves(&backend, "op://Private/Example/password").await,
        "references using the old name keep working"
    );
    let old_scope = Scope {
        vault: Some("private".into()),
        ..Scope::default()
    };
    assert_eq!(backend.list(&old_scope).await.unwrap().len(), 1);

    let taken = backend.create_vault("private").await.unwrap_err();
    assert!(
        taken
            .0
            .contains("old name of the vault now called \"Personal\""),
        "{}",
        taken.0
    );
    backend.create_vault("Work").await.unwrap();
    let clash = backend.rename_vault("Work", "Personal").await.unwrap_err();
    assert!(clash.0.contains("already exists"), "{}", clash.0);
    let clash = backend.rename_vault("Work", "Private").await.unwrap_err();
    assert!(clash.0.contains("old name"), "{}", clash.0);

    // It survives a restart.
    drop(backend);
    let backend =
        NativeBackend::with_params(paths(&dir), Scripted::new(vec![Some(PASSWORD)]), CHEAP);
    assert!(resolves(&backend, "op://Private/Example/password").await);
    let names: Vec<String> = backend
        .vaults(None)
        .await
        .unwrap()
        .into_iter()
        .map(|v| v.name)
        .collect();
    assert!(
        names.contains(&"Personal".to_string()) && !names.contains(&"Private".to_string()),
        "{names:?}"
    );

    assert_eq!(
        backend.release_vault_names("Personal").await.unwrap(),
        ["Private"]
    );
    assert!(!resolves(&backend, "op://Private/Example/password").await);
    assert!(
        backend
            .release_vault_names("Personal")
            .await
            .unwrap()
            .is_empty()
    );
    let other = backend.create_vault("Private").await.unwrap();
    assert_ne!(
        other.id,
        private().id,
        "a released name can go to another vault"
    );
}

#[tokio::test]
async fn renaming_back_and_forth_keeps_each_old_name_once() {
    let dir = tempfile::tempdir().unwrap();
    let backend = created(&dir).await;
    backend.rename_vault("Private", "Personal").await.unwrap();
    let back = backend.rename_vault("Personal", "Private").await.unwrap();
    assert_eq!(
        back.name, "Private",
        "a vault may take back its own old name"
    );
    backend.rename_vault("Private", "Home").await.unwrap();
    let mut released = backend.release_vault_names("Home").await.unwrap();
    released.sort();
    assert_eq!(released, ["Personal", "Private"]);
    let same = backend.rename_vault("Home", "Home").await.unwrap();
    assert_eq!(same.name, "Home");
    assert!(
        backend
            .release_vault_names("Home")
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn changing_the_master_password_checks_the_current_one_and_keeps_items() {
    let dir = tempfile::tempdir().unwrap();
    let backend = created(&dir).await;
    let new_pw = "a-different-master-passphrase";

    // Wrong current password or short new password leaves the vault unchanged.
    assert!(
        backend
            .change_password(
                Secret::new("wrong-password".into()),
                Secret::new(new_pw.into())
            )
            .await
            .is_err()
    );
    assert!(
        backend
            .change_password(Secret::new(PASSWORD.into()), Secret::new("short".into()))
            .await
            .is_err()
    );

    backend
        .change_password(Secret::new(PASSWORD.into()), Secret::new(new_pw.into()))
        .await
        .unwrap();
    drop(backend);

    // Reopening rejects the old password and opens with the new one.
    let bad = NativeBackend::with_params(paths(&dir), Scripted::new(vec![Some(PASSWORD)]), CHEAP);
    assert!(
        bad.confirm_password(Secret::new(PASSWORD.into()))
            .await
            .is_err()
    );

    let reopened =
        NativeBackend::with_params(paths(&dir), Scripted::new(vec![Some(new_pw)]), CHEAP);
    let value = reopened
        .resolve(&[SecretRef::parse("vp://Private/Example/password").unwrap()])
        .await
        .unwrap();
    assert_eq!(value[0].expose(), SENTINEL);
}

#[tokio::test]
async fn export_checks_the_password_and_honors_archived_and_passkey_options() {
    let dir = tempfile::tempdir().unwrap();
    let backend = created(&dir).await;
    // Add a second item (archived) and a passkey on the active item.
    let second = login(
        "o2kmam7av67ewmcgxllw2t7ddb",
        "Old Login",
        &private(),
        "old-pass",
    );
    backend.import(&private(), vec![second]).await.unwrap();
    backend
        .archive("o2kmam7av67ewmcgxllw2t7ddb", "Private")
        .await
        .unwrap();
    let pk = vp_core::passkey::Key::generate().unwrap();
    let imported_pk = vp_core::passkey::Imported {
        info: vp_core::model::PasskeyInfo {
            credential_id: "cred-export-1".into(),
            rp_id: "example.com".into(),
            user_name: "robert".into(),
            created_at: None,
        },
        user_handle: "dXNlcg".into(),
        user_display_name: "Robert".into(),
        key: Secret::new(pk.export().to_string()),
    };
    assert_eq!(
        backend
            .add_imported_passkeys(
                &private().id,
                "o2kmam7av67ewmcgxllw2t7dda",
                vec![imported_pk]
            )
            .await
            .unwrap(),
        1
    );

    // Wrong password is refused.
    assert!(
        backend
            .export(
                Secret::new("wrong-password".into()),
                vp_core::export::Options::default(),
            )
            .await
            .is_err()
    );

    // Default JSON export omits archived items and passkey private keys.
    let bundle = backend
        .export(
            Secret::new(PASSWORD.into()),
            vp_core::export::Options::default(),
        )
        .await
        .unwrap();
    let summary = bundle.summary(vp_core::export::Format::Json);
    assert_eq!(summary.vaults, 1);
    assert_eq!(summary.items, 1);
    assert_eq!(summary.archived, 0);
    assert_eq!(summary.archived_skipped, 1);
    assert_eq!(summary.passkeys_included, 0);
    assert_eq!(summary.passkeys_excluded, 1);
    let json_bytes = bundle.render(vp_core::export::Format::Json).unwrap();
    let json_text = std::str::from_utf8(&json_bytes).unwrap();
    assert!(json_text.contains(SENTINEL));
    assert!(!json_text.contains("old-pass"));
    assert!(!json_text.contains(&*pk.export()));

    // Opt-in flags include archived items and passkey private keys.
    let full = backend
        .export(
            Secret::new(PASSWORD.into()),
            vp_core::export::Options {
                vault: Some("Private".into()),
                format: vp_core::export::Format::Json,
                include_archived: true,
                include_passkeys: true,
            },
        )
        .await
        .unwrap();
    let full_summary = full.summary(vp_core::export::Format::Json);
    assert_eq!(full_summary.items, 2);
    assert_eq!(full_summary.archived, 1);
    assert_eq!(full_summary.archived_skipped, 0);
    assert_eq!(full_summary.passkeys_included, 1);
    assert_eq!(full_summary.passkeys_excluded, 0);
    let full_bytes = full.render(vp_core::export::Format::Json).unwrap();
    let full_text = std::str::from_utf8(&full_bytes).unwrap();
    assert!(full_text.contains("old-pass"));
    assert!(full_text.contains(&*pk.export()));
}
