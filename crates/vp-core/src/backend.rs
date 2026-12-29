use crate::Failure;
use crate::model::{
    Destination, Item, ItemDetail, ItemSummary, Listed, PasswordOutcome, PasswordRequest, Receipt,
    Scope, VaultRef,
};
use crate::refs::SecretRef;
use crate::secret::Secret;
use std::future::Future;

/// Where items live. M0 ships the 1Password (`op`) backend; the native store
/// arrives in M0.5 behind the same trait. Grants, approvals, masking and the
/// access log all sit above it, in the daemon.
///
/// Every call may prompt the human, so callers batch: one `list` + one
/// `details` per discovery command, one `resolve` per consumption command.
pub trait Backend: Send + Sync + 'static {
    fn name(&self) -> &'static str;

    /// The scheme of the references this backend hands out: `vp` for VisiPass's
    /// own vault, `op` for 1Password. Both spellings resolve on either.
    fn scheme(&self) -> &'static str {
        "op"
    }

    fn list(&self, scope: &Scope) -> impl Future<Output = Result<Vec<Listed>, Failure>> + Send;

    /// Metadata for many items in one call. Never returns values.
    fn details(
        &self,
        entries: &[Listed],
        scope: &Scope,
    ) -> impl Future<Output = Result<Vec<ItemDetail>, Failure>> + Send;

    /// One value per reference, in order, in one call.
    fn resolve(
        &self,
        refs: &[SecretRef],
    ) -> impl Future<Output = Result<Vec<Secret>, Failure>> + Send;

    /// Creates exactly once, then reads back and compares before claiming success.
    fn create_api_credential(
        &self,
        destination: &Destination,
        value: Secret,
    ) -> impl Future<Output = Result<Receipt, Failure>> + Send;

    /// Vaults the backend can reach.
    fn vaults(
        &self,
        account: Option<&str>,
    ) -> impl Future<Output = Result<Vec<VaultRef>, Failure>> + Send;

    /// Creates an empty vault, once, and confirms it exists. Refuses a name
    /// already in use (ignoring case), so a retry never makes a second one.
    fn create_vault(&self, name: &str) -> impl Future<Output = Result<VaultRef, Failure>> + Send;

    /// Renames a vault (by ID or name) and confirms it. Refuses a name another
    /// vault has or keeps reserved. In VisiPass's own vault the old name keeps
    /// reaching the vault, and no other vault may take it, until released.
    fn rename_vault(
        &self,
        vault: &str,
        name: &str,
    ) -> impl Future<Output = Result<VaultRef, Failure>> + Send;

    /// Frees the old names a vault keeps reserved, and returns them.
    fn release_vault_names(
        &self,
        vault: &str,
    ) -> impl Future<Output = Result<Vec<String>, Failure>> + Send;

    /// One item with its values. Human surfaces only.
    fn item(&self, id: &str, vault: &str) -> impl Future<Output = Result<Item, Failure>> + Send;

    /// Creates (empty `id`) or updates an item, then reads it back and compares.
    fn save_item(&self, item: &Item) -> impl Future<Output = Result<Item, Failure>> + Send;

    /// Marks or unmarks an item as a favourite, and confirms the change.
    fn set_favorite(
        &self,
        id: &str,
        vault: &str,
        favorite: bool,
    ) -> impl Future<Output = Result<(), Failure>> + Send;

    /// Moves an item to the archive. Never deletes.
    fn archive(&self, id: &str, vault: &str) -> impl Future<Output = Result<(), Failure>> + Send;

    /// Items in the archive. Human surfaces only.
    fn archived(
        &self,
        scope: &Scope,
    ) -> impl Future<Output = Result<Vec<ItemSummary>, Failure>> + Send;

    /// Moves an archived item back out of the archive.
    fn restore(&self, id: &str, vault: &str) -> impl Future<Output = Result<(), Failure>> + Send;

    /// Compares, or with `apply` updates and verifies, a login's password.
    fn password(
        &self,
        request: &PasswordRequest,
        value: Secret,
    ) -> impl Future<Output = Result<PasswordOutcome, Failure>> + Send;

    // ---- VisiPass's own vault, for backends that have one ----

    /// `Some` when this backend has a native vault.
    fn native_status(&self) -> Option<NativeStatus> {
        None
    }

    /// Creates the native vault. Returns the Secret Key's display form, which
    /// only ever goes to the human's window.
    fn native_init(
        &self,
        _password: Secret,
    ) -> impl Future<Output = Result<Secret, Failure>> + Send {
        async { Err(Failure::new(NO_NATIVE)) }
    }

    /// Erases the native vault's keys from memory. Without `full`, a quick-unlock
    /// window keeps the Account Key.
    fn native_lock(&self, _full: bool) {}

    /// Checks the master password afresh and returns the Emergency Kit's contents.
    fn native_emergency_kit(
        &self,
        _password: Secret,
    ) -> impl Future<Output = Result<EmergencyKit, Failure>> + Send {
        async { Err(Failure::new(NO_NATIVE)) }
    }

    /// Checks the master password afresh and exports the native vault's items.
    fn native_export(
        &self,
        _password: Secret,
        _options: crate::export::Options,
    ) -> impl Future<Output = Result<crate::export::Bundle, Failure>> + Send {
        async { Err(Failure::new(NO_NATIVE)) }
    }

    /// Changes when the vault locks by itself. `password` is the master
    /// password, needed when the vault is locked or the change keeps it open longer.
    fn native_set_auto_lock(
        &self,
        _auto_lock: AutoLock,
        _password: Option<Secret>,
    ) -> impl Future<Output = Result<(), Failure>> + Send {
        async { Err(Failure::new(NO_NATIVE)) }
    }

    /// Turns quick unlock on for `window` (after the master password) or off.
    fn native_quick_unlock(
        &self,
        _window: Option<std::time::Duration>,
    ) -> impl Future<Output = Result<(), Failure>> + Send {
        async { Err(Failure::new(NO_NATIVE)) }
    }

    /// Turns phone unlock on for `days` after each master-password unlock
    /// (`password` is the master password) or off.
    fn native_phone_unlock(
        &self,
        _days: Option<u32>,
        _password: Option<Secret>,
    ) -> impl Future<Output = Result<(), Failure>> + Send {
        async { Err(Failure::new(NO_NATIVE)) }
    }

    /// Unlocks with the master password typed in the person's own terminal
    /// (`vp unlock`); an unlocked vault just checks it. Either way phone
    /// unlock's days start again.
    fn native_unlock(&self, _password: Secret) -> impl Future<Output = Result<(), Failure>> + Send {
        async { Err(Failure::new(NO_NATIVE)) }
    }

    /// Re-wraps the Account Key under a new master password (§6.3 fast change),
    /// after verifying the current one afresh.
    fn native_change_password(
        &self,
        _current: Secret,
        _new_password: Secret,
    ) -> impl Future<Output = Result<(), Failure>> + Send {
        async { Err(Failure::new(NO_NATIVE)) }
    }

    /// Copies 1Password vaults (all, or the one named) into the native vault.
    fn native_import(
        &self,
        _vault: Option<String>,
    ) -> impl Future<Output = Result<serde_json::Value, Failure>> + Send {
        async { Err(Failure::new(NO_NATIVE)) }
    }

    /// Sync through the person's own storage (§11.1).
    fn native_sync(
        &self,
        _op: SyncOp,
    ) -> impl Future<Output = Result<serde_json::Value, Failure>> + Send {
        async { Err(Failure::new(NO_NATIVE)) }
    }

    /// Copies items into one native vault, creating it if needed and keeping
    /// their IDs; an ID already present is skipped. Returns (created, skipped).
    fn native_import_items(
        &self,
        _vault: &VaultRef,
        _items: Vec<Item>,
    ) -> impl Future<Output = Result<(usize, usize), Failure>> + Send {
        async { Err(Failure::new(NO_NATIVE)) }
    }

    /// Adds an export's passkeys to a login already in the native vault,
    /// leaving out any it holds. Returns how many it added.
    fn native_add_imported_passkeys(
        &self,
        _vault_id: &str,
        _item_id: &str,
        _passkeys: Vec<crate::passkey::Imported>,
    ) -> impl Future<Output = Result<usize, Failure>> + Send {
        async { Err(Failure::new(NO_NATIVE)) }
    }

    /// The passkeys saved for `rp_id`, outside the archive. No private key.
    fn native_passkeys(
        &self,
        _rp_id: &str,
    ) -> impl Future<Output = Result<Vec<crate::passkey::Found>, Failure>> + Send {
        async { Err(Failure::new(NO_NATIVE)) }
    }

    /// Makes a passkey, saves its key in the vault and returns the page's response.
    fn native_passkey_create(
        &self,
        _creation: &crate::passkey::Creation,
    ) -> impl Future<Output = Result<crate::passkey::Registration, Failure>> + Send {
        async { Err(Failure::new(NO_NATIVE)) }
    }

    /// Signs a sign-in with a saved passkey; the key never leaves the backend.
    fn native_passkey_sign(
        &self,
        _request: &crate::passkey::Request,
    ) -> impl Future<Output = Result<crate::passkey::Assertion, Failure>> + Send {
        async { Err(Failure::new(NO_NATIVE)) }
    }
}

/// What [`Backend::native_sync`] does.
pub enum SyncOp {
    /// `keys` when `place` is a bucket.
    Setup {
        place: crate::bucket::SyncPlace,
        keys: Option<crate::bucket::BucketKeys>,
    },
    /// `secret_key` is as the Emergency Kit prints it.
    Join {
        place: crate::bucket::SyncPlace,
        keys: Option<crate::bucket::BucketKeys>,
        secret_key: Secret,
        password: Secret,
    },
    /// A round now, then the status.
    Round,
    Status,
    Off,
    /// Every version of every item in conflict, values included: the app's.
    Conflicts,
    Resolve {
        id: String,
        vault: String,
        keep: String,
    },
}

/// What the Emergency Kit page shows. The Secret Key goes only to that page.
pub struct EmergencyKit {
    pub account_id: String,
    pub secret_key: Secret,
    pub vault_file: std::path::PathBuf,
}

/// The native vault, for `vp status`.
#[derive(Clone, Debug, Default)]
pub struct NativeStatus {
    pub exists: bool,
    pub unlocked: bool,
    /// When the vault locks by itself.
    pub auto_lock: AutoLock,
    /// Quick unlock's window, when it is on.
    pub quick_unlock: Option<std::time::Duration>,
    /// Time left in the open quick-unlock window.
    pub quick_unlock_remaining: Option<std::time::Duration>,
    /// Phone unlock's days after each master-password unlock, when it is on.
    pub phone_unlock_days: Option<u32>,
    /// Until when a paired phone may unlock (seconds since the Unix epoch).
    pub phone_unlock_until: Option<u64>,
}

/// When the native vault locks by itself, besides sleep and `vp lock`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AutoLock {
    /// After this many minutes without keyboard or mouse input (or, where the
    /// computer's idle time cannot be watched, without a request).
    pub minutes: u64,
    /// Also when the screen locks.
    pub screen_lock: bool,
}

impl AutoLock {
    /// As 1Password does: ten minutes, and with the screen.
    pub const DEFAULT: AutoLock = AutoLock {
        minutes: 10,
        screen_lock: true,
    };
    /// Eight hours: a working day, never "never".
    pub const MAX_MINUTES: u64 = 8 * 60;

    /// Whether this keeps the vault open in some case where `than` would lock it.
    pub fn looser_than(&self, than: &AutoLock) -> bool {
        self.minutes > than.minutes || (than.screen_lock && !self.screen_lock)
    }

    pub fn check(&self) -> Result<(), Failure> {
        if (1..=Self::MAX_MINUTES).contains(&self.minutes) {
            Ok(())
        } else {
            Err(Failure::new(
                "Choose an auto-lock time from 1 minute to 8 hours (480 minutes)",
            ))
        }
    }
}

impl Default for AutoLock {
    fn default() -> Self {
        Self::DEFAULT
    }
}

const NO_NATIVE: &str = "This visipassd has no native vault";
