//! visipassd: the one long-lived process that talks to the vault.
//!
//! It exists so approvals can be scoped to an agent and a project instead of a
//! shell. Discovery (find, inventory, audit) needs no VisiPass approval, though
//! the backend may still prompt. Anything that hands out a value or writes to
//! the vault needs a grant or a fresh human approval, and every request is
//! written to the access log.

pub mod approval;
mod combine;
pub mod grants;
pub mod kit;
pub mod log;
pub mod paths;
pub mod phones;
pub mod presence;
pub mod procinfo;
pub mod qr;
pub mod routed;
pub mod session;
pub mod tokens;

use approval::{Approver, Prompt};
use grants::{Decision, Grants, Need};
use log::{AccessLog, Entry};
use procinfo::Requester;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use vp_core::backend::{Backend, SyncOp};
use vp_core::ipc::{Envelope, Operation, PROTOCOL_VERSION, PasteMode, Request, Response, Usage};
use vp_core::{Failure, audit, find, passkey, time};

const MAX_REQUEST_BYTES: u64 = 4 * 1024 * 1024;

fn to_json<T: serde::Serialize>(value: &T) -> Value {
    serde_json::to_value(value).unwrap_or(Value::Null)
}

/// A login as the browser extension lists it: never a value.
fn browser_entry(s: &vp_core::model::ItemSummary, exact: bool) -> Value {
    json!({
        "id": s.id,
        "vault": s.vault.id,
        "vaultName": s.vault.name,
        "title": s.title,
        "username": s.additional_information,
        "host": s.urls.first().map(|u| find::saved_host(&u.href)),
        "category": s.category,
        "exact": exact,
    })
}

/// What matching and the prompt need from a full item.
fn summary_of(item: &vp_core::model::Item) -> vp_core::model::ItemSummary {
    vp_core::model::ItemSummary {
        id: item.id.clone(),
        title: item.title.clone(),
        category: item.category.clone(),
        vault: item.vault.clone(),
        tags: item.tags.clone(),
        urls: item
            .urls
            .iter()
            .map(|u| vp_core::model::Url {
                href: u.href.clone(),
            })
            .collect(),
        favorite: item.favorite,
        updated_at: None,
        additional_information: None,
    }
}

/// A Proton Pass export's JSON: the file itself, or `data.json` inside the
/// .zip Proton Pass saves.
fn read_export(path: &str) -> Result<Vec<u8>, Failure> {
    use std::io::Read;
    const MAX: u64 = 256 << 20;
    let file =
        std::fs::File::open(path).map_err(|_| Failure::new(format!("Could not open {path}")))?;
    let mut bytes = Vec::new();
    file.take(MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Failure::new(format!("Could not read {path}")))?;
    if bytes.len() as u64 > MAX {
        return Err(Failure::new(format!(
            "{path} is too large to be a Proton Pass export"
        )));
    }
    if !bytes.starts_with(b"PK") {
        return Ok(bytes);
    }
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(bytes))
        .map_err(|_| Failure::new(format!("{path} is not a readable .zip")))?;
    if zip.file_names().any(|n| n.ends_with(".pgp")) {
        return Err(Failure::new(
            "This Proton Pass export is encrypted. Export again and choose ZIP (or CSV)",
        ));
    }
    let name = zip
        .file_names()
        .find(|n| n.rsplit('/').next() == Some("data.json"))
        .map(String::from)
        .ok_or_else(|| {
            Failure::new("The .zip has no data.json. Export from Proton Pass and choose ZIP")
        })?;
    let entry = zip
        .by_name(&name)
        .map_err(|_| Failure::new(format!("Could not read {name} in the .zip")))?;
    let mut json = Vec::new();
    entry
        .take(MAX + 1)
        .read_to_end(&mut json)
        .map_err(|_| Failure::new(format!("Could not read {name} in the .zip")))?;
    if json.len() as u64 > MAX {
        return Err(Failure::new("The export is too large"));
    }
    Ok(json)
}

/// The built-in field with this purpose (`USERNAME`, `PASSWORD`).
fn field_value(item: &vp_core::model::Item, purpose: &str) -> Option<String> {
    item.fields
        .iter()
        .find(|f| f.purpose.as_deref() == Some(purpose))
        .and_then(|f| f.value.as_ref())
        .map(|v| v.expose().to_string())
}

/// Sets the built-in field with this purpose, adding it if the item has none.
fn set_field(fields: &mut Vec<vp_core::model::Field>, purpose: &str, value: &str) {
    let value = Some(vp_core::secret::Secret::new(value.to_string()));
    match fields
        .iter_mut()
        .find(|f| f.purpose.as_deref() == Some(purpose))
    {
        Some(field) => field.value = value,
        None => {
            if let Some(mut field) = vp_core::model::template("LOGIN")
                .into_iter()
                .find(|f| f.purpose.as_deref() == Some(purpose))
            {
                field.value = value;
                fields.push(field);
            }
        }
    }
}

/// Website, login and vault, for a prompt about one saved login.
fn login_details(page: &str, item: &vp_core::model::Item) -> Vec<(String, String)> {
    let username = field_value(item, "USERNAME").filter(|u| !u.is_empty());
    vec![
        ("Website".into(), page.to_string()),
        (
            "Login".into(),
            match username {
                Some(u) => format!("{}  ({u})", item.title),
                None => item.title.clone(),
            },
        ),
        ("Vault".into(), item.vault.name.clone()),
    ]
}

/// Writes a file readable only by this user, atomically.
pub fn write_private(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let dir = path.parent().unwrap_or(Path::new("."));
    let temporary = dir.join(format!(
        ".{}.{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("tmp"),
        std::process::id()
    ));
    let result = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        file.write_all(contents)?;
        file.sync_all()?;
        std::fs::rename(&temporary, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

pub struct Daemon<B, A> {
    backend: B,
    approver: A,
    grants: Mutex<Grants>,
    tokens: Mutex<tokens::Tokens>,
    log: Mutex<AccessLog>,
    /// One prompt at a time; a request queued behind a prompt re-checks grants first.
    approvals: tokio::sync::Mutex<()>,
    /// Requests waiting for the human, so one prompt can ask about several
    /// from the same agent session (`combine`).
    waiting: combine::Queue,
    socket: PathBuf,
    state: PathBuf,
    /// PIDs of the desktop app and the Quick Access palette this daemon launched.
    app: tokio::sync::Mutex<Option<u32>>,
    quick: tokio::sync::Mutex<Option<u32>>,
    /// Whether a requester is the extension's native-messaging host.
    browser_host: fn(u32) -> bool,
    /// Who a connecting process is.
    identify: fn(u32) -> Requester,
    /// Logins this daemon saved from a generated password, with the page they
    /// were made on: the extension may finish them (username, the password the
    /// form took) without asking, but only from the same site.
    drafts: Mutex<std::collections::HashMap<String, String>>,
    /// Phone approvals, with the native vault; the approver asks the same phones.
    phones: Option<Arc<phones::Phones>>,
}

/// Where a request arrived. Only `App`, the private socket pair visipassd
/// handed to the desktop app it launched, may make app-only requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Channel {
    Public,
    App,
}

const APP_LABEL: &str = "VisiPass app";

/// What to log about a request, and what it needs from the human.
struct Assessment {
    need: Option<Need>,
    refs: Vec<String>,
    detail: Option<String>,
    prompt: Option<Prompt>,
}

fn plural(n: usize, word: &str) -> String {
    format!("{n} {word}{}", if n == 1 { "" } else { "s" })
}

fn shell_words(command: &[String]) -> String {
    command
        .iter()
        .map(|w| {
            if !w.is_empty()
                && w.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_./=:@%+,".contains(c))
            {
                w.clone()
            } else {
                format!("'{}'", w.replace('\'', "'\\''"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn project_line(requester: &Requester) -> (String, String) {
    let p = &requester.project;
    let value = match &p.remote {
        Some(remote) => format!("{}  ({remote})", p.root),
        None => p.root.clone(),
    };
    ("Project".into(), value)
}

fn who(requester: &Requester) -> String {
    requester
        .agent
        .clone()
        .or_else(|| requester.origin.clone())
        .unwrap_or_else(|| "An unrecognised process".into())
}

/// What a grant to save new items covers: creating in that vault, nothing else.
fn creates_in(vault: &str) -> String {
    format!("create in {vault}")
}

/// The page's origin and the RP ID it may use, or why it may not.
fn passkey_page(url: &str, rp_id: &str) -> Result<(String, String), Failure> {
    let (origin, host) = passkey::origin_of(url)?;
    let rp_id = passkey::check_rp_id(&host, rp_id)?;
    Ok((origin, rp_id))
}

fn assess(request: &Request, requester: &Requester) -> Assessment {
    let none = |detail: Option<String>| Assessment {
        need: None,
        refs: vec![],
        detail,
        prompt: None,
    };
    match request {
        Request::Find { queries, .. } => none(Some(format!("{} queries", queries.len()))),
        Request::Resolve {
            refs,
            usage,
            purpose,
        } => {
            let refs_in = refs;
            let refs: Vec<String> = refs.iter().map(|r| r.to_string()).collect();
            let count = plural(refs.len(), "secret");
            let (action, mut details, detail) = match usage {
                Usage::Run { command } => {
                    let shown = shell_words(command);
                    (
                        format!("inject {count} into a command"),
                        vec![("Command".to_string(), shown.clone())],
                        Some(shown),
                    )
                }
                Usage::Materialize { target } => (
                    format!("write {count} to a plaintext file"),
                    vec![("File".to_string(), target.clone())],
                    Some(target.clone()),
                ),
                Usage::Reveal => (
                    if requester.agent.is_some() {
                        format!("print {count} where the agent can read them")
                    } else {
                        format!("print {count} to its output")
                    },
                    vec![],
                    None,
                ),
            };
            details.insert(0, project_line(requester));
            Assessment {
                need: Some(Need {
                    operation: usage.operation(),
                    // One spelling, so a grant made for op:// covers vp:// and back.
                    refs: refs_in
                        .iter()
                        .map(vp_core::refs::SecretRef::to_op)
                        .collect(),
                    vaults: BTreeSet::new(),
                }),
                prompt: Some(Prompt {
                    who: who(requester),
                    action,
                    details,
                    secrets: refs.clone(),
                    purpose: purpose.clone(),
                    timeout_secs: approval::TIMEOUT.as_secs(),
                    paste: None,
                    every_time: false,
                }),
                refs,
                detail,
            }
        }
        Request::CreateApiCredential {
            destination,
            purpose,
            ..
        } => Assessment {
            need: Some(Need {
                operation: Operation::Write,
                refs: BTreeSet::from([creates_in(&destination.vault)]),
                vaults: BTreeSet::from([destination.vault.clone()]),
            }),
            refs: vec![],
            detail: Some(format!(
                "create \"{}\" in {}",
                destination.title, destination.vault
            )),
            prompt: Some(Prompt {
                who: who(requester),
                action: format!(
                    "save a new API credential in the vault \"{}\"",
                    destination.vault
                ),
                details: vec![
                    project_line(requester),
                    ("Title".into(), destination.title.clone()),
                ],
                secrets: vec![],
                purpose: purpose.clone(),
                timeout_secs: approval::TIMEOUT.as_secs(),
                paste: None,
                every_time: false,
            }),
        },
        Request::Password {
            request, purpose, ..
        } => {
            let verb = if request.apply {
                "change the password of"
            } else {
                "check the password of"
            };
            Assessment {
                // This login only, and changing it is not checking it: a grant to
                // save new items, or to check one login, never covers changing another.
                need: Some(Need {
                    operation: Operation::Write,
                    refs: BTreeSet::from([format!(
                        "{} {}/{}",
                        if request.apply { "change" } else { "check" },
                        request.vault,
                        request.item
                    )]),
                    vaults: BTreeSet::from([request.vault.clone()]),
                }),
                refs: vec![],
                detail: Some(format!("{verb} \"{}\" in {}", request.item, request.vault)),
                prompt: Some(Prompt {
                    who: who(requester),
                    action: format!("{verb} a login in the vault \"{}\"", request.vault),
                    details: vec![
                        project_line(requester),
                        ("Item".into(), request.item.clone()),
                    ],
                    secrets: vec![],
                    purpose: purpose.clone(),
                    timeout_secs: approval::TIMEOUT.as_secs(),
                    paste: None,
                    every_time: false,
                }),
            }
        }
        Request::Item { id, .. }
        | Request::Archive { id, .. }
        | Request::Restore { id, .. }
        | Request::SetFavorite { id, .. } => none(Some(id.clone())),
        Request::Export { path, format, .. } => none(Some(format!(
            "export ({}) to {}",
            format.as_str(),
            std::path::Path::new(path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(path)
        ))),
        Request::Archived { .. } => none(None),
        Request::RenameVault { vault, name } => {
            none(Some(format!("rename vault {vault} to {name}")))
        }
        Request::ReleaseVaultNames { vault } => none(Some(format!("release old names of {vault}"))),
        Request::Duplicates { .. } => none(None),
        Request::MergeItems { merges } => none(Some(format!(
            "keep {}, archive {}",
            plural(merges.len(), "item"),
            merges.iter().map(|m| m.archive.len()).sum::<usize>()
        ))),
        Request::BrowserFill { url, id, .. } => Assessment {
            need: None,
            refs: vec![format!("{}#{id}", find::page_host(url))],
            detail: Some(format!("fill on {}", find::page_host(url))),
            prompt: None,
        },
        Request::CreateVault { name, purpose } => Assessment {
            need: Some(Need {
                operation: Operation::Write,
                refs: BTreeSet::from([format!("create vault {name}")]),
                vaults: BTreeSet::from([name.clone()]),
            }),
            refs: vec![],
            detail: Some(format!("create vault {name}")),
            prompt: Some(Prompt {
                who: who(requester),
                action: format!("create a new vault named \"{name}\""),
                details: vec![project_line(requester), ("Vault".into(), name.clone())],
                secrets: vec![],
                purpose: purpose.clone(),
                timeout_secs: approval::TIMEOUT.as_secs(),
                paste: None,
                every_time: false,
            }),
        },
        Request::BrowserSave { url, id, check, .. } => {
            let page = find::page_host(url);
            none(Some(match (check, id) {
                (true, _) => format!("check a login on {page}"),
                (false, None) => format!("save a new login from {page}"),
                (false, Some(id)) => format!("update {id} from {page}"),
            }))
        }
        Request::BrowserPasskeys { url, rp_id, .. } => none(Some(format!(
            "passkeys for {rp_id} on {}",
            find::page_host(url)
        ))),
        Request::BrowserPasskeyCreate {
            url, rp_id, item, ..
        } => none(Some(match item {
            Some(id) => format!(
                "add a passkey for {rp_id} to {id} on {}",
                find::page_host(url)
            ),
            None => format!(
                "save a new passkey for {rp_id} from {}",
                find::page_host(url)
            ),
        })),
        Request::BrowserPasskeyGet { url, rp_id, .. } => none(Some(format!(
            "sign in with a {rp_id} passkey on {}",
            find::page_host(url)
        ))),
        Request::BrowserAddTotp { url, id, .. } => Assessment {
            need: None,
            refs: vec![format!("{}#{id}", find::page_host(url))],
            detail: Some(format!("add a two-factor code on {}", find::page_host(url))),
            prompt: None,
        },
        Request::ImportEnv {
            vault,
            entries,
            purpose,
            ..
        } => {
            let names: Vec<String> = entries
                .iter()
                .map(|e| format!("{}  →  {}", e.name, e.title))
                .collect();
            Assessment {
                need: Some(Need {
                    operation: Operation::Write,
                    refs: BTreeSet::from([creates_in(vault)]),
                    vaults: BTreeSet::from([vault.clone()]),
                }),
                refs: vec![],
                detail: Some(format!(
                    "import {} into {vault}",
                    plural(entries.len(), "secret")
                )),
                prompt: Some(Prompt {
                    who: who(requester),
                    action: format!(
                        "move {} from a plaintext env file into the vault \"{vault}\"",
                        plural(entries.len(), "secret")
                    ),
                    details: vec![
                        project_line(requester),
                        ("Will create".into(), names.join("\n")),
                    ],
                    secrets: vec![],
                    purpose: purpose.clone(),
                    timeout_secs: approval::TIMEOUT.as_secs(),
                    paste: None,
                    every_time: false,
                }),
            }
        }
        Request::CheckRefs { refs } => Assessment {
            need: None,
            refs: refs.iter().map(|r| r.to_string()).collect(),
            detail: None,
            prompt: None,
        },
        Request::RequestSecret { destination, .. } => none(Some(format!(
            "request \"{}\" in {}",
            destination.title, destination.vault
        ))),
        Request::RequestFields {
            item,
            vault,
            fields,
            ..
        } => none(Some(format!(
            "request {} for \"{item}\" in {vault}",
            plural(fields.len(), "field")
        ))),
        Request::SaveItem { item } => none(Some(if item.id.is_empty() {
            format!("create \"{}\"", item.title)
        } else {
            format!("update {}", item.id)
        })),
        Request::ImportProton { path } => {
            none(Some(format!("import the Proton Pass export {path}")))
        }
        _ => none(None),
    }
}

impl<B: Backend, A: Approver> Daemon<B, A> {
    /// A bucket's keys, typed in the VisiPass window so they never pass
    /// through the caller, its arguments or its terminal. None for a folder.
    async fn bucket_keys(
        &self,
        place: &vp_core::bucket::SyncPlace,
        action: &str,
    ) -> Result<Option<vp_core::bucket::BucketKeys>, Failure> {
        use vp_core::secret::Secret;
        let vp_core::bucket::SyncPlace::Bucket { bucket } = place else {
            return Ok(None);
        };
        let window = |secret| Prompt {
            who: "VisiPass".into(),
            action: action.into(),
            details: vec![
                ("Bucket".into(), bucket.location()),
                ("Endpoint".into(), bucket.endpoint.clone()),
            ],
            secrets: vec![],
            purpose: None,
            timeout_secs: approval::TIMEOUT.as_secs(),
            every_time: false,
            paste: Some(vp_core::ipc::PasteSpec {
                field: None,
                mode: PasteMode::BucketKey { secret },
                ..Default::default()
            }),
        };
        let cancelled = || Failure::new("Cancelled; nothing was changed");
        let typed = |value: Secret| Secret::new(value.expose().trim().to_string());
        let access_key = self
            .approver
            .paste(&window(false))
            .await?
            .ok_or_else(cancelled)?;
        let secret_key = self
            .approver
            .paste(&window(true))
            .await?
            .ok_or_else(cancelled)?;
        Ok(Some(vp_core::bucket::BucketKeys {
            access_key: typed(access_key),
            secret_key: typed(secret_key),
        }))
    }

    pub fn new(backend: B, approver: A, state_dir: &Path, socket: PathBuf) -> Self {
        Self {
            backend,
            approver,
            grants: Mutex::new(Grants::load(state_dir.join("grants.json"))),
            tokens: Mutex::new(tokens::Tokens::load(state_dir.join("tokens.json"))),
            log: Mutex::new(AccessLog::open(state_dir.join("access.log"))),
            approvals: tokio::sync::Mutex::new(()),
            waiting: combine::Queue::default(),
            socket,
            state: state_dir.to_path_buf(),
            app: tokio::sync::Mutex::new(None),
            quick: tokio::sync::Mutex::new(None),
            browser_host: procinfo::started_by_browser,
            identify: procinfo::identify,
            drafts: Mutex::new(std::collections::HashMap::new()),
            phones: None,
        }
    }

    /// Lets the human pair phones, list and remove them. `phones` must be the
    /// service the approver asks (`phones::WithPhones`).
    pub fn with_phones(mut self, phones: Arc<phones::Phones>) -> Self {
        self.phones = Some(phones);
        self
    }

    fn phones(&self) -> Result<&Arc<phones::Phones>, Failure> {
        if !self.backend.native_status().is_some_and(|s| s.exists) {
            return Err(Failure::new(
                "Phone approvals need VisiPass's own vault, which keeps the pairing sealed: run `vp init`, or `vp import` from 1Password, first",
            ));
        }
        self.phones
            .as_ref()
            .ok_or_else(|| Failure::new("This visipassd cannot ask phones"))
    }

    /// Replaces the check that browser requests come from a browser's
    /// native-messaging host; for tests, whose host runs under the test.
    pub fn with_browser_host(mut self, check: fn(u32) -> bool) -> Self {
        self.browser_host = check;
        self
    }

    /// Replaces how a connecting process is identified; for tests, which must
    /// not depend on whether an agent happens to be running them.
    pub fn with_identify(mut self, identify: fn(u32) -> Requester) -> Self {
        self.identify = identify;
        self
    }

    fn grants(&self) -> std::sync::MutexGuard<'_, Grants> {
        self.grants.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Copies a Proton Pass export into the native vault, after asking. Each
    /// Proton vault goes into the VisiPass vault of the same name, or a new one.
    /// A login already saved here (same site, username and password) is
    /// skipped, and so is anything imported before (IDs come from Proton's).
    async fn import_proton(&self, path: &str, requester: &Requester) -> Result<Value, Failure> {
        let export = vp_core::proton::parse(&read_export(path)?)?;
        let existing = self.backend.vaults(None).await?;
        let listed = self.backend.list(&vp_core::model::Scope::default()).await?;
        let mut plan = Vec::new();
        let mut duplicates = 0;
        // Passkeys for logins already here, added to them after approval.
        let mut to_add = Vec::new();
        for proton in export.vaults {
            let target = existing
                .iter()
                .find(|v| v.id == proton.id || v.name.eq_ignore_ascii_case(&proton.name))
                .cloned();
            let new = target.is_none();
            let vault = target.unwrap_or(vp_core::model::VaultRef {
                id: proton.id.clone(),
                name: proton.name.clone(),
            });
            let mut items = Vec::new();
            for mut item in proton.items {
                if let Some((vault_id, item_id)) = self.already_saved(&item, &listed).await {
                    duplicates += 1;
                    if !item.imported_passkeys.is_empty() {
                        // Only the passkeys the saved login does not have yet.
                        let has = match self.backend.item(&item_id, &vault_id).await {
                            Ok(saved) => saved.passkeys,
                            Err(_) => Vec::new(),
                        };
                        let new: Vec<_> = std::mem::take(&mut item.imported_passkeys)
                            .into_iter()
                            .filter(|p| {
                                !has.iter().any(|h| {
                                    h.credential_id == p.info.credential_id
                                        && h.rp_id == p.info.rp_id
                                })
                            })
                            .collect();
                        if !new.is_empty() {
                            to_add.push((vault_id, item_id, new));
                        }
                    }
                    continue;
                }
                item.vault = vault.clone();
                items.push(item);
            }
            plan.push((vault, new, items));
        }
        let total: usize = plan.iter().map(|(_, _, items)| items.len()).sum();
        let new_passkeys: usize = plan
            .iter()
            .flat_map(|(_, _, items)| items)
            .map(|i| i.imported_passkeys.len())
            .sum();
        let existing_passkeys: usize = to_add.iter().map(|(_, _, p)| p.len()).sum();
        if total == 0 && existing_passkeys == 0 {
            return if duplicates == 0 {
                Err(Failure::new("The export has no items to import"))
            } else {
                Ok(json!({
                    "imported": [],
                    "duplicates": duplicates,
                    "next": "Everything in this export is already in VisiPass. Delete the export file: it holds every password in plain text",
                }))
            };
        }
        let into: Vec<String> = plan
            .iter()
            .filter(|(_, _, items)| !items.is_empty())
            .map(|(vault, new, items)| {
                format!(
                    "{}: {}{}",
                    vault.name,
                    plural(items.len(), "item"),
                    if *new { " (new vault)" } else { "" }
                )
            })
            .collect();
        let left = &export.left;
        let mut details = vec![("File".to_string(), path.to_string())];
        if !into.is_empty() {
            details.push(("Into".into(), into.join("\n")));
        }
        if new_passkeys + existing_passkeys > 0 {
            let mut lines = Vec::new();
            if new_passkeys > 0 {
                lines.push(format!(
                    "{} with the new logins",
                    plural(new_passkeys, "passkey")
                ));
            }
            if existing_passkeys > 0 {
                lines.push(format!(
                    "{} added to logins already in VisiPass",
                    plural(existing_passkeys, "passkey")
                ));
            }
            details.push(("Passkeys".into(), lines.join("\n")));
        }
        if duplicates > 0 {
            details.push((
                "Skipped".into(),
                format!(
                    "{} already in VisiPass (same site, username and password)",
                    plural(duplicates, "login")
                ),
            ));
        }
        let mut not = Vec::new();
        if left.trashed > 0 {
            not.push(format!(
                "{} in Proton's trash",
                plural(left.trashed, "item")
            ));
        }
        if left.aliases > 0 {
            not.push(format!(
                "{} (they stay in Proton)",
                plural(left.aliases, "email alias")
            ));
        }
        if left.unknown > 0 {
            not.push(format!(
                "{} of a kind VisiPass does not know",
                plural(left.unknown, "item")
            ));
        }
        if left.passkeys > 0 {
            not.push(format!(
                "{} of a kind VisiPass does not use (their logins come over)",
                plural(left.passkeys, "passkey")
            ));
        }
        if left.incomplete > 0 {
            not.push(format!(
                "{} (a CSV holds only their names; export as ZIP to bring them)",
                plural(left.incomplete, "card, identity or SSH key item")
            ));
        }
        if !not.is_empty() {
            details.push(("Not imported".into(), not.join("\n")));
        }
        let action = if total > 0 {
            format!("import {} from Proton Pass", plural(total, "item"))
        } else {
            format!(
                "add {} from Proton Pass to saved logins",
                plural(existing_passkeys, "passkey")
            )
        };
        self.ask_each_time(&Prompt {
            who: who(requester),
            action,
            details,
            secrets: vec![],
            purpose: None,
            timeout_secs: approval::TIMEOUT.as_secs(),
            paste: None,
            every_time: false,
        })
        .await?;
        let mut report = Vec::new();
        for (vault, _, items) in plan {
            if items.is_empty() {
                continue;
            }
            let count = items.len();
            let (created, skipped) = self.backend.native_import_items(&vault, items).await?;
            report.push(json!({ "vault": vault.name, "items": count, "created": created, "skipped": skipped }));
        }
        let mut added = 0;
        for (vault_id, item_id, passkeys) in to_add {
            added += self
                .backend
                .native_add_imported_passkeys(&vault_id, &item_id, passkeys)
                .await?;
        }
        Ok(json!({
            "imported": report,
            "duplicates": duplicates,
            "passkeys": {
                "withNewLogins": new_passkeys,
                "addedToSavedLogins": added,
                // For a login VisiPass matched in 1Password, which keeps its own.
                "notAdded": existing_passkeys - added,
            },
            "notImported": {
                "trashed": left.trashed,
                "aliases": left.aliases,
                "unknown": left.unknown,
                "passkeys": left.passkeys,
                "incomplete": left.incomplete,
            },
            "next": "Delete the export file: it holds every password in plain text",
        }))
    }

    /// Logins saved more than once, exact copies first. Each group's items are
    /// fetched here to compare passwords; only "A"/"B" labels leave.
    async fn duplicates(&self, scope: &vp_core::model::Scope) -> Result<Value, Failure> {
        use vp_core::dedupe;
        let summaries: Vec<_> = self
            .backend
            .list(scope)
            .await?
            .into_iter()
            .map(|l| l.summary)
            .collect();
        let mut groups = Vec::new();
        for (site, username, members) in dedupe::candidates(&summaries) {
            let mut items = Vec::new();
            for i in members {
                let s = &summaries[i];
                items.push(self.backend.item(&s.id, &s.vault.id).await?);
            }
            groups.push(dedupe::group(site, username, &items));
        }
        groups.sort_by(|a, b| {
            b.same_password
                .cmp(&a.same_password)
                .then(a.site.cmp(&b.site))
        });
        let same = groups.iter().filter(|g| g.same_password).count();
        Ok(json!({
            "groups": groups,
            "samePassword": same,
            "differentPasswords": groups.len() - same,
        }))
    }

    /// Values for named fields of one item, pasted by the human one window at
    /// a time, then saved in one write that is read back and compared. The
    /// item is found by title in the vault, or created. A field it already has
    /// is changed only when the agent said `replace`, and the window says so.
    async fn request_fields(
        &self,
        requester: &Requester,
        title: &str,
        vault: &str,
        names: Vec<String>,
        replace: bool,
        purpose: Option<String>,
    ) -> Result<Value, Failure> {
        let (title, vault) = (title.trim(), vault.trim());
        if title.is_empty() || vault.is_empty() {
            return Err(Failure::new(
                "An item title and an explicit vault are required",
            ));
        }
        let names: Vec<String> = names.iter().map(|n| n.trim().to_string()).collect();
        if names.is_empty() || names.len() > 20 {
            return Err(Failure::new("Name 1 to 20 fields"));
        }
        for (i, name) in names.iter().enumerate() {
            if name.is_empty()
                || name.chars().count() > 64
                || name.chars().any(|c| c.is_control() || c == '/')
            {
                return Err(Failure::new(format!(
                    "\"{name}\" is not a field name: use 1 to 64 characters, no slashes"
                )));
            }
            if names[..i].iter().any(|n| n.eq_ignore_ascii_case(name)) {
                return Err(Failure::new(format!("The field \"{name}\" is named twice")));
            }
        }
        let vault_ref = self
            .backend
            .vaults(None)
            .await?
            .into_iter()
            .find(|v| v.id == vault || v.name.eq_ignore_ascii_case(vault))
            .ok_or_else(|| {
                Failure::new(format!(
                    "No vault named \"{vault}\". Ask the human which vault to use, or create it with vp vault create"
                ))
            })?;
        let scope = vp_core::model::Scope {
            account: None,
            vault: Some(vault_ref.id.clone()),
        };
        let matches: Vec<_> = self
            .backend
            .list(&scope)
            .await?
            .into_iter()
            .filter(|l| l.summary.title.trim().eq_ignore_ascii_case(title))
            .collect();
        let mut item = match matches.as_slice() {
            [] => vp_core::model::Item {
                id: String::new(),
                title: title.to_string(),
                category: "API_CREDENTIAL".into(),
                vault: vault_ref.clone(),
                tags: Vec::new(),
                urls: Vec::new(),
                favorite: false,
                created_at: None,
                updated_at: None,
                sections: Vec::new(),
                fields: Vec::new(),
                passkeys: Vec::new(),
                imported_passkeys: Vec::new(),
            },
            [one] => self.backend.item(&one.summary.id, &vault_ref.id).await?,
            _ => {
                return Err(Failure::new(format!(
                    "Several items in \"{}\" are titled \"{title}\". Ask the human which one, and to rename the others",
                    vault_ref.name
                )));
            }
        };
        let existing = !item.id.is_empty();
        // Where each name goes: an existing field (by label), or a new one.
        let mut targets = Vec::new();
        for name in &names {
            let found: Vec<usize> = item
                .fields
                .iter()
                .enumerate()
                .filter(|(_, f)| f.display_label().eq_ignore_ascii_case(name))
                .map(|(i, _)| i)
                .collect();
            match found.as_slice() {
                [] => targets.push(None),
                [i] if replace => targets.push(Some(*i)),
                [_] => {
                    return Err(Failure::new(format!(
                        "\"{title}\" already has a field \"{name}\". Nothing was asked or changed. To replace its value, ask again with replace (the human is told)"
                    )));
                }
                _ => {
                    return Err(Failure::new(format!(
                        "\"{title}\" has several fields named \"{name}\". Ask the human to rename them first"
                    )));
                }
            }
        }

        let replaced: Vec<&str> = names
            .iter()
            .zip(&targets)
            .filter(|(_, t)| t.is_some())
            .map(|(n, _)| n.as_str())
            .collect();
        let mut details = vec![
            project_line(requester),
            (
                "Item".into(),
                if existing {
                    title.to_string()
                } else {
                    format!("{title} (new)")
                },
            ),
            ("Fields".into(), names.join(", ")),
        ];
        if !replaced.is_empty() {
            details.push(("Replaces".into(), replaced.join(", ")));
        }
        let mut values = Vec::new();
        // Fields whose paste had spaces or line breaks at an end, dropped.
        let mut trimmed = Vec::new();
        {
            // One window per value, in a row, before anything is written.
            let _turn = self.approvals.lock().await;
            for (i, name) in names.iter().enumerate() {
                let prompt = Prompt {
                    who: who(requester),
                    action: if existing {
                        format!("add to \"{title}\" in the vault \"{}\"", vault_ref.name)
                    } else {
                        format!("add a new item to the vault \"{}\"", vault_ref.name)
                    },
                    details: details.clone(),
                    secrets: vec![],
                    purpose: purpose.clone(),
                    timeout_secs: approval::TIMEOUT.as_secs(),
                    every_time: true,
                    paste: Some(vp_core::ipc::PasteSpec {
                        title: title.to_string(),
                        vault: vault_ref.name.clone(),
                        mode: Default::default(),
                        field: Some(vp_core::ipc::PasteField {
                            name: name.clone(),
                            number: i + 1,
                            count: names.len(),
                            replaces: targets[i].is_some(),
                            names: names.clone(),
                        }),
                    }),
                };
                let value = self.approver.paste(&prompt).await?.ok_or_else(|| {
                    Failure::new(
                        "The human cancelled, so nothing was saved. Do not ask again; ask them how to proceed",
                    )
                })?;
                let (value, was_trimmed) = value.trimmed();
                if value.is_blank() {
                    return Err(Failure::new(format!(
                        "The value pasted for \"{name}\" was empty, so nothing was saved. Ask the human how to proceed"
                    )));
                }
                if was_trimmed {
                    trimmed.push(name.clone());
                }
                values.push(value);
            }
        }

        let mut next = item.fields.len();
        for ((name, target), value) in names.iter().zip(&targets).zip(values) {
            match target {
                Some(i) => item.fields[*i].value = Some(value),
                None => {
                    // An ID no field has; the label is the name the agent uses.
                    let id = loop {
                        next += 1;
                        let id = format!("custom{next}");
                        if !item.fields.iter().any(|f| f.id == id) {
                            break id;
                        }
                    };
                    item.fields.push(vp_core::model::Field {
                        id,
                        label: Some(name.clone()),
                        kind: "CONCEALED".into(),
                        purpose: None,
                        section: None,
                        value: Some(value),
                        reference: None,
                    });
                }
            }
        }
        let saved = self.backend.save_item(&item).await?;
        let scheme = self.backend.scheme();
        let mut refs = serde_json::Map::new();
        for name in &names {
            let field = saved
                .fields
                .iter()
                .find(|f| f.display_label().eq_ignore_ascii_case(name))
                .ok_or_else(|| {
                    Failure::new(format!(
                        "Saved, but \"{name}\" was not found when read back. Do not retry; check the item"
                    ))
                })?;
            let reference = match field.section.as_ref().and_then(|s| s.id.as_deref()) {
                Some(section) if !section.is_empty() => format!(
                    "{scheme}://{}/{}/{section}/{}",
                    saved.vault.id, saved.id, field.id
                ),
                _ => format!("{scheme}://{}/{}/{}", saved.vault.id, saved.id, field.id),
            };
            refs.insert(name.clone(), Value::String(reference));
        }
        Ok(json!({
            "item": saved.title,
            "vault": saved.vault.name,
            "created": !existing,
            "replaced": replaced,
            "trimmed": trimmed,
            "refs": refs,
            "verified": true,
        }))
    }

    /// Keeps one item of each merge, with what only the others had copied onto
    /// it (saved and read back), then archives the others. Stops at the first
    /// failure; what was done before it stays done.
    async fn merge_items(&self, merges: Vec<vp_core::ipc::Merge>) -> Result<Value, Failure> {
        let mut added = vp_core::dedupe::Added::default();
        let (mut kept, mut archived) = (0, 0);
        for merge in merges {
            if merge.archive.iter().any(|a| a.id == merge.keep.id) {
                return Err(Failure::new("An item cannot be kept and archived at once"));
            }
            let keep = self.backend.item(&merge.keep.id, &merge.keep.vault).await?;
            let mut others = Vec::new();
            for key in &merge.archive {
                others.push(self.backend.item(&key.id, &key.vault).await?);
            }
            // A passkey's key cannot move between items: the site knows it by
            // its ID alone, so archiving its item would lose the sign-in.
            if let Some(other) = others.iter().find(|o| !o.passkeys.is_empty()) {
                return Err(Failure::new(format!(
                    "\"{}\" has a passkey; keep that one and archive the others (merged {kept} before this)",
                    other.title
                )));
            }
            let (merged, more) = vp_core::dedupe::merge(keep, &others);
            if more != vp_core::dedupe::Added::default() {
                self.backend.save_item(&merged).await.map_err(|e| {
                    Failure::new(format!(
                        "{} (merged {kept} before this; nothing archived for \"{}\")",
                        e.0, merged.title
                    ))
                })?;
            }
            added.passwords += more.passwords;
            added.urls += more.urls;
            added.codes += more.codes;
            added.notes += more.notes;
            added.fields += more.fields;
            kept += 1;
            for key in &merge.archive {
                self.backend.archive(&key.id, &key.vault).await?;
                archived += 1;
            }
        }
        Ok(json!({ "kept": kept, "archived": archived, "added": added }))
    }

    /// The saved item this one already is, as (vault ID, item ID): imported
    /// before, or a login with the same site, username and password.
    async fn already_saved(
        &self,
        item: &vp_core::model::Item,
        listed: &[vp_core::model::Listed],
    ) -> Option<(String, String)> {
        let at =
            |l: &vp_core::model::Listed| Some((l.summary.vault.id.clone(), l.summary.id.clone()));
        // Imported from this export before.
        if let Some(l) = listed.iter().find(|l| l.summary.id == item.id) {
            return at(l);
        }
        if item.category != "LOGIN" {
            return None;
        }
        let (Some(url), Some(password)) = (item.urls.first(), field_value(item, "PASSWORD")) else {
            return None;
        };
        let username = field_value(item, "USERNAME").unwrap_or_default();
        for found in listed.iter().filter(|l| {
            l.summary.category == "LOGIN"
                && find::page_match(&url.href, &l.summary).is_some()
                && l.summary
                    .additional_information
                    .as_deref()
                    .unwrap_or_default()
                    .trim()
                    .eq_ignore_ascii_case(username.trim())
        }) {
            if let Ok(saved) = self
                .backend
                .item(&found.summary.id, &found.summary.vault.id)
                .await
                && field_value(&saved, "PASSWORD").as_deref() == Some(password.as_str())
            {
                return at(found);
            }
        }
        None
    }

    /// Asks the human, every time, and never records a grant: for changes to a
    /// saved login that would be lost if a page could make them unasked.
    async fn ask_each_time(&self, prompt: &Prompt) -> Result<(), Failure> {
        let prompt = Prompt {
            every_time: true,
            ..prompt.clone()
        };
        let decision = {
            let _turn = self.approvals.lock().await;
            self.approver.ask(&prompt).await?
        };
        if decision == Decision::Deny {
            return Err(Failure::new(
                "The human denied this request. Do not retry it; ask them how to proceed",
            ));
        }
        Ok(())
    }

    /// Whether the login saved for this site and username already has this
    /// password. Only the answer leaves the daemon.
    async fn compare_login(
        &self,
        url: &str,
        username: &str,
        password: &vp_core::secret::Secret,
    ) -> Result<Value, Failure> {
        let listed = self.backend.list(&vp_core::model::Scope::default()).await?;
        let mut candidates: Vec<(u32, vp_core::model::ItemSummary)> = listed
            .into_iter()
            .filter(|l| l.summary.category == "LOGIN")
            .filter_map(|l| find::page_match(url, &l.summary).map(|score| (score, l.summary)))
            .filter(|(_, s)| {
                s.additional_information
                    .as_deref()
                    .unwrap_or_default()
                    .trim()
                    .eq_ignore_ascii_case(username)
            })
            .collect();
        candidates.sort_by_key(|c| std::cmp::Reverse(c.0));
        let Some((_, login)) = candidates.into_iter().next() else {
            return Ok(json!({ "status": "new" }));
        };
        let item = self.backend.item(&login.id, &login.vault.id).await?;
        let same = field_value(&item, "PASSWORD").as_deref() == Some(password.expose());
        Ok(json!({
            "status": if same { "same" } else { "changed" },
            "id": item.id,
            "vault": item.vault.id,
            "vaultName": item.vault.name,
            "title": item.title,
        }))
    }

    /// `vp phone pair`: the human's own act, confirmed with the master password,
    /// a QR code only they see, and a code compared on both screens.
    async fn pair_phone(
        &self,
        requester: &Requester,
        endpoint: Option<String>,
    ) -> Result<Value, Failure> {
        if requester.agent.is_some() {
            return Err(Failure::new(
                "Only the human can pair a phone: ask them to run `vp phone pair` in their own terminal",
            ));
        }
        let phones = self.phones()?.clone();
        // With no endpoint, the phone reaches this computer through the relay,
        // whose address needs the unlocked vault: it is found below.
        let endpoint = match endpoint {
            Some(endpoint) if endpoint.trim() == "tailscale" => {
                Some(phones::tailscale_endpoint().await.ok_or_else(|| {
                    Failure::new(
                        "Could not find this computer's Tailscale name. Start Tailscale, or pass the address your phone reaches this computer at: `vp phone pair --endpoint https://...`",
                    )
                })?)
            }
            Some(endpoint) => {
                let endpoint = endpoint.trim().trim_end_matches('/').to_string();
                if !endpoint.starts_with("https://") || endpoint.len() > 256 {
                    return Err(Failure::new(
                        "The endpoint must be an https:// address the phone can reach, or `tailscale`",
                    ));
                }
                Some(endpoint)
            }
            None => None,
        };
        {
            let _turn = self.approvals.lock().await;
            let purpose = "pair a phone to approve requests";
            let prompt = Prompt {
                who: "VisiPass".into(),
                action: purpose.into(),
                details: vec![],
                secrets: vec![],
                purpose: None,
                timeout_secs: approval::TIMEOUT.as_secs(),
                every_time: false,
                paste: Some(vp_core::ipc::PasteSpec {
                    field: None,
                    mode: PasteMode::Unlock {
                        retry: false,
                        purpose: Some(purpose.into()),
                    },
                    ..Default::default()
                }),
            };
            let password = self
                .approver
                .paste(&prompt)
                .await?
                .ok_or_else(|| Failure::new("Pairing was cancelled"))?;
            phones.confirm_password(password).await?;
        }
        let port = phones.listen().await?;
        let via_relay = endpoint.is_none();
        let endpoint = match endpoint {
            Some(endpoint) => endpoint,
            None => phones
                .relay_endpoint()
                .ok_or_else(|| Failure::new("VisiPass is locked"))?,
        };
        let invite = phones.open_window(endpoint.clone(), phones::computer_name());
        let result = async {
            if via_relay && !phones.wait_for_tunnel(std::time::Duration::from_secs(15)).await {
                return Err(Failure::new(
                    "Could not reach the VisiPass relay. Check this computer is online, or pair through Tailscale: `vp phone pair --endpoint tailscale`",
                ));
            }
            let page = phones::pairing_page(&invite, port)?;
            self.approver.show_page(&page).await?;
            let (phone, code) = phones.revealed(&invite.pairing_id).await?;
            let name = vp_core::ipc::clean_text(&phone.name, false, 64);
            let mut details = vec![("Code on the phone".into(), code.clone())];
            // Pairing the same phone again replaces it: say so before the yes.
            for old in phones.replaced_by(&phone)? {
                details.push((
                    "Replaces".into(),
                    format!(
                        "{}, paired {}",
                        vp_core::ipc::clean_text(&old.name, false, 64),
                        &vp_core::time::rfc3339(old.created)[..10]
                    ),
                ));
            }
            let prompt = Prompt {
                who: "VisiPass".into(),
                action: format!("pair the phone \"{name}\" to approve requests"),
                details,
                secrets: vec![],
                purpose: None,
                timeout_secs: approval::TIMEOUT.as_secs(),
                every_time: true,
                paste: None,
            };
            let decision = {
                let _turn = self.approvals.lock().await;
                // Never a phone: the phone being paired, or another, does not
                // decide whether a phone is paired.
                self.approver.ask_at_computer(&prompt).await?
            };
            if decision == Decision::Deny {
                return Err(Failure::new("Pairing was cancelled"));
            }
            let replaced = phones.keep(&invite.pairing_id, &phone)?;
            let mut result = if via_relay {
                json!({
                    "paired": name,
                    "endpoint": endpoint,
                    "next": "Your phone is asked alongside this computer from now on, through the VisiPass relay",
                })
            } else {
                json!({
                    "paired": name,
                    "endpoint": endpoint,
                    "serve": format!("tailscale serve --bg http://127.0.0.1:{port}"),
                    "next": "Your phone is asked alongside this computer from now on. Tailscale must be running on the phone, and `serve` on this computer",
                })
            };
            if !replaced.is_empty() {
                result["replaced"] = json!(replaced);
            }
            Ok(result)
        }
        .await;
        if result.is_err() {
            phones.close_window();
        }
        result
    }

    async fn authorize(
        &self,
        requester: &Requester,
        need: &Need,
        prompt: &Prompt,
    ) -> Result<String, Failure> {
        // A token is checked, never prompted for: there is no human to ask.
        if let Some(token) = &requester.token {
            return if token.covers(need) {
                Ok(format!("token:{}", token.id))
            } else {
                Err(Failure::new(format!(
                    "The agent token \"{}\" does not allow this. It covers {:?} in the vaults {:?}. Ask the human for a token with that scope",
                    token.name, token.operations, token.vaults
                )))
            };
        }
        if let Some(id) = self.grants().find(requester, need) {
            return Ok(id);
        }
        let Some(key) = combine::Key::of(requester, prompt) else {
            let _turn = self.approvals.lock().await;
            if let Some(id) = self.grants().find(requester, need) {
                return Ok(id);
            }
            let decision = self.approver.ask(prompt).await?;
            let phone = self.approver.answered_by();
            return self.granted(requester, need, decision, phone.as_deref());
        };
        // Queue, so whichever request gets the turn can ask about this one too.
        let me = std::sync::Arc::new(combine::Waiting {
            key,
            requester: requester.clone(),
            need: need.clone(),
            prompt: prompt.clone(),
            answer: std::sync::Mutex::new(None),
        });
        self.waiting.push(me.clone());
        let _leave = combine::Leave(&self.waiting, me.clone());
        let _turn = self.approvals.lock().await;
        if let Some(answer) = me.take_answer() {
            return answer;
        }
        if let Some(id) = self.grants().find(requester, need) {
            return Ok(id);
        }
        // Let the rest of a session's burst arrive, then ask about it all at once.
        tokio::time::sleep(combine::GATHER).await;
        let mut asking = vec![me.clone()];
        for other in self.waiting.take_with(&me).into_iter().skip(1) {
            match self.grants().find(&other.requester, &other.need) {
                Some(id) => other.set_answer(Ok(id)),
                None => asking.push(other),
            }
        }
        let prompts: Vec<&Prompt> = asking.iter().map(|w| &w.prompt).collect();
        let decision = match self.approver.ask(&combine::prompt(&prompts)).await {
            Ok(decision) => decision,
            Err(failure) => {
                for other in &asking[1..] {
                    other.set_answer(Err(failure.clone()));
                }
                return Err(failure);
            }
        };
        let phone = self.approver.answered_by();
        for other in &asking[1..] {
            other.set_answer(self.granted(
                &other.requester,
                &other.need,
                decision,
                phone.as_deref(),
            ));
        }
        self.granted(requester, need, decision, phone.as_deref())
    }

    /// The human's answer for one request: a grant recorded as they chose, or
    /// the refusal.
    fn granted(
        &self,
        requester: &Requester,
        need: &Need,
        decision: Decision,
        phone: Option<&str>,
    ) -> Result<String, Failure> {
        if decision == Decision::Deny {
            return Err(combine::denied());
        }
        let id = self
            .grants()
            .record(requester, need, decision)
            .map_err(|_| Failure::new("Approved, but the grant could not be saved"))?;
        let id = id.unwrap_or_else(|| "once".into());
        Ok(match phone {
            Some(phone) => format!("{id} (on the phone \"{phone}\")"),
            None => id,
        })
    }

    async fn execute(
        &self,
        request: Request,
        requester: &Requester,
        assessment: &Assessment,
        grant: &mut Option<String>,
    ) -> Result<Value, Failure> {
        // Creating a vault checks the name before asking, below.
        if let (Some(need), Some(prompt)) = (&assessment.need, &assessment.prompt)
            && !matches!(request, Request::CreateVault { .. })
        {
            *grant = Some(self.authorize(requester, need, prompt).await?);
        }
        match request {
            Request::Status => Ok(json!({
                "visipassd": env!("CARGO_PKG_VERSION"),
                "pid": std::process::id(),
                "backend": self.backend.name(),
                "approvals": self.approver.method(),
                "socket": self.socket,
                "grants": self.grants().list().len(),
                "vault": self.backend.native_status().map(|status| {
                    let mut vault = json!({
                        "exists": status.exists,
                        "unlocked": status.unlocked,
                        "autoLock": {
                            "minutes": status.auto_lock.minutes,
                            "screenLock": status.auto_lock.screen_lock,
                        },
                    });
                    if let Some(window) = status.quick_unlock {
                        vault["quickUnlock"] = json!({
                            "hours": window.as_secs_f64() / 3600.0,
                            "minutesLeft": status.quick_unlock_remaining.map(|r| r.as_secs() / 60),
                        });
                    }
                    if let Some(days) = status.phone_unlock_days {
                        vault["phoneUnlock"] = json!({
                            "days": days,
                            "until": status.phone_unlock_until.map(vp_core::time::rfc3339),
                        });
                    }
                    vault
                }),
            })),
            Request::InitVault => {
                match self.backend.native_status() {
                    None => return Err(Failure::new("This visipassd has no native vault")),
                    Some(status) if status.exists => {
                        return Err(Failure::new("You already have a VisiPass vault"));
                    }
                    Some(_) => {}
                }
                let window = |mode| Prompt {
                    who: "VisiPass".into(),
                    action: "create your vault".into(),
                    details: vec![],
                    secrets: vec![],
                    purpose: None,
                    timeout_secs: approval::TIMEOUT.as_secs(),
                    every_time: false,
                    paste: Some(vp_core::ipc::PasteSpec {
                        field: None,
                        mode,
                        ..Default::default()
                    }),
                };
                let cancelled =
                    || Failure::new("Creating the vault was cancelled; nothing was created");
                // The master password and the Secret Key go between the window and
                // visipassd only, never to the caller.
                let _turn = self.approvals.lock().await;
                let first = self
                    .approver
                    .paste(&window(PasteMode::NewPassword { confirm: false }))
                    .await?
                    .ok_or_else(cancelled)?;
                if first.expose().chars().count() < 10 {
                    return Err(Failure::new(
                        "Choose a master password of at least 10 characters; nothing was created. Run vp init again",
                    ));
                }
                let second = self
                    .approver
                    .paste(&window(PasteMode::NewPassword { confirm: true }))
                    .await?
                    .ok_or_else(cancelled)?;
                if first.expose() != second.expose() {
                    return Err(Failure::new(
                        "The two passwords did not match; nothing was created. Run vp init again",
                    ));
                }
                let key = self.backend.native_init(first).await?;
                let _ = self
                    .approver
                    .paste(&window(PasteMode::ShowKey { key }))
                    .await;
                Ok(json!({
                    "created": true,
                    "secretKey": "saved on this device, next to the vault, and shown once in the VisiPass window",
                    "next": "Run `vp import op` to copy your 1Password items in. Until then VisiPass serves an empty vault",
                }))
            }
            Request::ChangePassword => {
                if !self.backend.native_status().is_some_and(|s| s.exists) {
                    return Err(Failure::new(
                        "There is no VisiPass vault yet. Run `vp init` to create one",
                    ));
                }
                if requester.agent.is_some() || !requester.seated {
                    return Err(Failure::new(
                        "Only the human can change the master password: run `vp change-password` yourself in your own terminal",
                    ));
                }
                let window = |mode| Prompt {
                    who: who(requester),
                    action: "change your master password".into(),
                    details: vec![],
                    secrets: vec![],
                    purpose: None,
                    timeout_secs: approval::TIMEOUT.as_secs(),
                    every_time: false,
                    paste: Some(vp_core::ipc::PasteSpec {
                        field: None,
                        mode,
                        ..Default::default()
                    }),
                };
                let cancelled =
                    || Failure::new("Changing the password was cancelled; nothing was changed");
                // Passwords travel only between the VisiPass window and visipassd.
                let _turn = self.approvals.lock().await;
                let current = self
                    .approver
                    .paste(&window(PasteMode::Unlock {
                        retry: false,
                        purpose: Some("change your master password".into()),
                    }))
                    .await?
                    .ok_or_else(cancelled)?;
                // Verify the current password before asking for the new one twice.
                self.backend.native_unlock(current.clone()).await?;
                let first = self
                    .approver
                    .paste(&window(PasteMode::ChangePassword { confirm: false }))
                    .await?
                    .ok_or_else(cancelled)?;
                if first.expose().chars().count() < 10 {
                    return Err(Failure::new(
                        "Choose a master password of at least 10 characters; nothing was changed",
                    ));
                }
                let second = self
                    .approver
                    .paste(&window(PasteMode::ChangePassword { confirm: true }))
                    .await?
                    .ok_or_else(cancelled)?;
                if first.expose() != second.expose() {
                    return Err(Failure::new(
                        "The two passwords did not match; nothing was changed",
                    ));
                }
                self.backend.native_change_password(current, first).await?;
                Ok(json!({
                    "changed": true,
                    "secretKey": "unchanged (your existing Emergency Kit still opens this vault)",
                    "note": "This protects future copies of your vault; anyone who already holds an older copy of the vault file or sync account record and your old password can still open that copy. If sync is on, other devices adopt the new password on their next sync round",
                }))
            }
            Request::LockVault { full } => {
                self.backend.native_lock(full);
                Ok(json!({ "locked": true, "full": full }))
            }
            Request::EmergencyKit => {
                if !self.backend.native_status().is_some_and(|s| s.exists) {
                    return Err(Failure::new(
                        "There is no VisiPass vault yet. Run `vp init` to create one",
                    ));
                }
                let _turn = self.approvals.lock().await;
                let prompt = Prompt {
                    who: "VisiPass".into(),
                    action: "show your Emergency Kit".into(),
                    details: vec![],
                    secrets: vec![],
                    purpose: None,
                    timeout_secs: approval::TIMEOUT.as_secs(),
                    every_time: false,
                    paste: Some(vp_core::ipc::PasteSpec {
                        field: None,
                        mode: PasteMode::Unlock {
                            retry: false,
                            purpose: Some("show your Emergency Kit".into()),
                        },
                        ..Default::default()
                    }),
                };
                let password = self
                    .approver
                    .paste(&prompt)
                    .await?
                    .ok_or_else(|| Failure::new("Showing the Emergency Kit was cancelled"))?;
                let details = self.backend.native_emergency_kit(password).await?;
                let date = vp_core::time::now_rfc3339();
                let page = kit::page(&details, date.get(..10).unwrap_or(&date));
                self.approver.show_page(&page).await?;
                Ok(json!({
                    "opened": true,
                    "where": "your browser, from a file in memory that is deleted in 10 minutes",
                    "next": "Print it or write the Secret Key down, and keep it apart from your master password",
                }))
            }
            Request::Export {
                path,
                format,
                vault,
                include_archived,
                include_passkeys,
            } => {
                if !self.backend.native_status().is_some_and(|s| s.exists) {
                    return Err(Failure::new("Export your vaults in 1Password"));
                }
                if requester.agent.is_some() || !requester.seated {
                    return Err(Failure::new(
                        "Only the human can export the vault: run `vp export <file>` yourself in your own terminal",
                    ));
                }
                if include_passkeys && format == vp_core::export::Format::Csv {
                    return Err(Failure::new(
                        "CSV cannot carry passkey private keys; use `--format json --include-passkeys`",
                    ));
                }
                let target = std::path::PathBuf::from(&path);
                check_export_target(&target)?;
                let filename = target.file_name().and_then(|n| n.to_str()).unwrap_or(&path);
                let scope_note = match vault.as_deref() {
                    Some(v) => format!("vault \"{v}\""),
                    None => "your vault".into(),
                };
                let passkey_note = if include_passkeys {
                    ", including passkey private keys,"
                } else {
                    ""
                };
                let purpose = format!(
                    "export {scope_note}{passkey_note} to \"{filename}\" (unencrypted {})",
                    format.as_str().to_uppercase()
                );
                let _turn = self.approvals.lock().await;
                let prompt = Prompt {
                    who: who(requester),
                    action: purpose.clone(),
                    details: vec![("File".into(), path.clone())],
                    secrets: vec![],
                    purpose: None,
                    timeout_secs: approval::TIMEOUT.as_secs(),
                    every_time: false,
                    paste: Some(vp_core::ipc::PasteSpec {
                        field: None,
                        mode: PasteMode::Unlock {
                            retry: false,
                            purpose: Some(purpose),
                        },
                        ..Default::default()
                    }),
                };
                let password = self
                    .approver
                    .paste(&prompt)
                    .await?
                    .ok_or_else(|| Failure::new("Exporting the vault was cancelled"))?;
                let bundle = self
                    .backend
                    .native_export(
                        password,
                        vp_core::export::Options {
                            vault,
                            format,
                            include_archived,
                            include_passkeys,
                        },
                    )
                    .await?;
                let summary = bundle.summary(format);
                let bytes = bundle.render(format)?;
                write_export_file(&target, &bytes)?;
                let mut result = json!({
                    "exported": true,
                    "file": path,
                    "format": summary.format,
                    "vaults": summary.vaults,
                    "items": summary.items,
                    "archived": summary.archived,
                    "archivedSkipped": summary.archived_skipped,
                    "passkeysIncluded": summary.passkeys_included,
                    "passkeysExcluded": summary.passkeys_excluded,
                    "note": "This file is unencrypted (mode 0600); delete it once you have imported or backed it up",
                });
                if summary.passkeys_excluded > 0 && format == vp_core::export::Format::Json {
                    result["passkeysNote"] = json!(
                        "Passkey private keys were left out by default; pass --include-passkeys to include them"
                    );
                }
                Ok(result)
            }
            Request::PhonePair { endpoint } => self.pair_phone(requester, endpoint).await,
            Request::PhoneUnlock { days, off } => {
                let Some(status) = self.backend.native_status().filter(|s| s.exists) else {
                    return Err(Failure::new(
                        "There is no VisiPass vault yet. Run `vp init` to create one",
                    ));
                };
                let shown = |days: Option<u32>, until: Option<u64>| {
                    json!({
                        "phoneUnlock": days.is_some(),
                        "days": days,
                        "until": until.map(vp_core::time::rfc3339),
                    })
                };
                if days.is_none() && !off {
                    return Ok(shown(status.phone_unlock_days, status.phone_unlock_until));
                }
                // What unlocks the vault is the human's choice, never an agent's.
                if requester.agent.is_some() {
                    return Err(Failure::new(
                        "Only the human can change phone unlock: ask them to run `vp phone unlock` in their own terminal",
                    ));
                }
                if off {
                    self.backend.native_phone_unlock(None, None).await?;
                    return Ok(shown(None, None));
                }
                let days = days.unwrap_or(7);
                if !(1..=vp_native::PHONE_UNLOCK_MAX_DAYS).contains(&days) {
                    return Err(Failure::new(format!(
                        "Choose 1 to {} days",
                        vp_native::PHONE_UNLOCK_MAX_DAYS
                    )));
                }
                let _turn = self.approvals.lock().await;
                let purpose = format!(
                    "let your paired phones unlock VisiPass with Face ID, for {days} day{} after each time you type the master password",
                    if days == 1 { "" } else { "s" }
                );
                let prompt = Prompt {
                    who: "VisiPass".into(),
                    action: purpose.clone(),
                    details: vec![],
                    secrets: vec![],
                    purpose: None,
                    timeout_secs: approval::TIMEOUT.as_secs(),
                    every_time: false,
                    paste: Some(vp_core::ipc::PasteSpec {
                        mode: PasteMode::Unlock {
                            retry: false,
                            purpose: Some(purpose),
                        },
                        ..Default::default()
                    }),
                };
                let password = self
                    .approver
                    .paste(&prompt)
                    .await?
                    .ok_or_else(|| Failure::new("Turning on phone unlock was cancelled"))?;
                self.backend
                    .native_phone_unlock(Some(days), Some(password))
                    .await?;
                let until = self
                    .backend
                    .native_status()
                    .and_then(|s| s.phone_unlock_until);
                let mut result = shown(Some(days), until);
                result["note"] = json!(
                    "When VisiPass locks, your paired phones get the way back in. Unlock with Face ID on the phone or the master password here, whichever comes first. A restart, sleep or `vp lock --full` needs the master password: here, or `vp unlock` over SSH"
                );
                Ok(result)
            }
            Request::Unlock { password } => {
                // Typed in a terminal a person is at, never one an agent drives:
                // a password typed where an agent reads the screen is the agent's.
                if requester.agent.is_some() || !requester.seated {
                    return Err(Failure::new(
                        "Run `vp unlock` yourself, in your own terminal (SSH is fine); agents cannot unlock VisiPass",
                    ));
                }
                self.backend.native_unlock(password).await?;
                let until = self
                    .backend
                    .native_status()
                    .and_then(|s| s.phone_unlock_until);
                Ok(json!({
                    "unlocked": true,
                    "phoneUnlockUntil": until.map(vp_core::time::rfc3339),
                }))
            }
            Request::Phones => {
                let phones = self.phones()?;
                let pairings = phones.pairings()?.ok_or_else(|| {
                    Failure::new("VisiPass is locked; unlock it to see the paired phones")
                })?;
                let port = if pairings.is_empty() {
                    None
                } else {
                    Some(phones.listen().await?)
                };
                Ok(json!({
                    "phones": pairings
                        .iter()
                        .map(|p| json!({
                            "name": p.name,
                            "id": phones::hex(&p.pairing_id),
                            "paired": vp_core::time::rfc3339(p.created),
                        }))
                        .collect::<Vec<_>>(),
                    "listening": port.map(|port| format!("127.0.0.1:{port}")),
                    "relay": phones.tunnel_open(),
                }))
            }
            Request::PhoneRemove { phone } => {
                if requester.agent.is_some() {
                    return Err(Failure::new(
                        "Only the human can remove a phone: ask them to run `vp phone remove` in their own terminal",
                    ));
                }
                let name = self.phones()?.remove(&phone)?;
                Ok(json!({ "removed": name }))
            }
            Request::AutoLock {
                minutes,
                screen_lock,
            } => {
                let Some(status) = self.backend.native_status().filter(|s| s.exists) else {
                    return Err(Failure::new(
                        "There is no VisiPass vault yet. Run `vp init` to create one",
                    ));
                };
                let current = status.auto_lock;
                let shown = |a: vp_core::backend::AutoLock| {
                    json!({
                        "minutes": a.minutes,
                        "screenLock": a.screen_lock,
                    })
                };
                if minutes.is_none() && screen_lock.is_none() {
                    return Ok(json!({ "autoLock": shown(current) }));
                }
                // How long the vault stays open is the human's choice: an agent
                // that could lengthen it could keep every grant usable unwatched.
                if requester.agent.is_some() {
                    return Err(Failure::new(
                        "Only the human can change when VisiPass locks: ask them to run `vp auto-lock` in their own terminal",
                    ));
                }
                let wanted = vp_core::backend::AutoLock {
                    minutes: minutes.unwrap_or(current.minutes),
                    screen_lock: screen_lock.unwrap_or(current.screen_lock),
                };
                wanted.check()?;
                let _turn = self.approvals.lock().await;
                let password = if wanted.looser_than(&current) || !status.unlocked {
                    let purpose = format!(
                        "let VisiPass stay unlocked until {} minutes without keyboard or mouse{}",
                        wanted.minutes,
                        if wanted.screen_lock {
                            ""
                        } else {
                            ", and through screen locks"
                        }
                    );
                    let prompt = Prompt {
                        who: "VisiPass".into(),
                        action: purpose.clone(),
                        details: vec![],
                        secrets: vec![],
                        purpose: None,
                        timeout_secs: approval::TIMEOUT.as_secs(),
                        every_time: false,
                        paste: Some(vp_core::ipc::PasteSpec {
                            field: None,
                            mode: PasteMode::Unlock {
                                retry: false,
                                purpose: Some(purpose),
                            },
                            ..Default::default()
                        }),
                    };
                    Some(
                        self.approver
                            .paste(&prompt)
                            .await?
                            .ok_or_else(|| Failure::new("Changing auto-lock was cancelled"))?,
                    )
                } else {
                    None
                };
                self.backend.native_set_auto_lock(wanted, password).await?;
                Ok(json!({ "autoLock": shown(wanted) }))
            }
            Request::QuickUnlock { hours } => {
                // Turning it on lowers what unlocks the vault, so it is the human's
                // own act: never an agent's, and the password window says what it is for.
                if hours.is_some() && requester.agent.is_some() {
                    return Err(Failure::new(
                        "Only the human can turn on quick unlock: ask them to run `vp quick-unlock on` in their own terminal",
                    ));
                }
                let window = hours.map(|h| std::time::Duration::from_secs(h.saturating_mul(3600)));
                let _turn = self.approvals.lock().await;
                self.backend.native_quick_unlock(window).await?;
                Ok(match hours {
                    Some(hours) => json!({
                        "quickUnlock": true,
                        "hours": hours,
                        "note": "After a lock, unlocking within the window asks for your fingerprint or login password. Sleep, `vp lock --full` and the window's end need the master password again",
                    }),
                    None => json!({ "quickUnlock": false }),
                })
            }
            Request::SyncSetup { place } => {
                // Where the vault's files go is the human's choice, never an agent's.
                if requester.agent.is_some() {
                    return Err(Failure::new(
                        "Only the human can turn on sync: ask them to run `vp sync setup <folder>` in their own terminal",
                    ));
                }
                let _turn = self.approvals.lock().await;
                let keys = self
                    .bucket_keys(&place, "turn on sync through this bucket")
                    .await?;
                self.backend
                    .native_sync(SyncOp::Setup { place, keys })
                    .await
            }
            Request::SyncJoin { place } => {
                if requester.agent.is_some() {
                    return Err(Failure::new(
                        "Only the human can join this device to a vault: ask them to run `vp sync join <folder>` in their own terminal",
                    ));
                }
                if self.backend.native_status().is_some_and(|s| s.exists) {
                    return Err(Failure::new(
                        "This device already has a VisiPass vault; joining makes a new one, so it was refused",
                    ));
                }
                // The Secret Key and master password go between the window and
                // visipassd only, never to the caller.
                let window = |mode| Prompt {
                    who: "VisiPass".into(),
                    action: "open your vault on this device".into(),
                    details: vec![("Sync from".into(), place.describe())],
                    secrets: vec![],
                    purpose: None,
                    timeout_secs: approval::TIMEOUT.as_secs(),
                    every_time: false,
                    paste: Some(vp_core::ipc::PasteSpec {
                        field: None,
                        mode,
                        ..Default::default()
                    }),
                };
                let cancelled = || Failure::new("Joining was cancelled; nothing was changed");
                let _turn = self.approvals.lock().await;
                let keys = self
                    .bucket_keys(&place, "open your vault on this device")
                    .await?;
                let secret_key = self
                    .approver
                    .paste(&window(PasteMode::SecretKey))
                    .await?
                    .ok_or_else(cancelled)?;
                let password = self
                    .approver
                    .paste(&window(PasteMode::Unlock {
                        retry: false,
                        purpose: Some("open your vault on this device".into()),
                    }))
                    .await?
                    .ok_or_else(cancelled)?;
                self.backend
                    .native_sync(SyncOp::Join {
                        place,
                        keys,
                        secret_key,
                        password,
                    })
                    .await
            }
            Request::Sync { now } => {
                self.backend
                    .native_sync(if now { SyncOp::Round } else { SyncOp::Status })
                    .await
            }
            Request::SyncOff => {
                if requester.agent.is_some() {
                    return Err(Failure::new(
                        "Only the human can turn off sync: ask them to run `vp sync off`",
                    ));
                }
                self.backend.native_sync(SyncOp::Off).await
            }
            Request::Conflicts => self.backend.native_sync(SyncOp::Conflicts).await,
            Request::ResolveConflict { id, vault, keep } => {
                self.backend
                    .native_sync(SyncOp::Resolve { id, vault, keep })
                    .await
            }
            Request::ImportOp { vault } => self.backend.native_import(vault).await,
            Request::ImportProton { path } => {
                let result = self.import_proton(&path, requester).await;
                if result.is_ok() {
                    *grant = Some("once".into());
                }
                result
            }
            Request::Find { queries, scope } => {
                if queries.is_empty() {
                    return Err(Failure::new("Give at least one query"));
                }
                let listed = self.backend.list(&scope).await?;
                let searches = find::plan(&queries, &listed);
                let wanted: Vec<_> = find::wanted(&searches, listed.len())
                    .into_iter()
                    .map(|i| listed[i].clone())
                    .collect();
                let details = self.backend.details(&wanted, &scope).await?;
                Ok(to_json(&find::assemble(&searches, &listed, &details)))
            }
            Request::Inventory { scope } => {
                let listed = self.backend.list(&scope).await?;
                let details = self.backend.details(&listed, &scope).await?;
                Ok(json!({ "items": audit::inventory(&details) }))
            }
            Request::Audit { scope } => {
                let listed = self.backend.list(&scope).await?;
                let details = self.backend.details(&listed, &scope).await?;
                Ok(to_json(&audit::audit(
                    &audit::inventory(&details),
                    &time::now_rfc3339(),
                )))
            }
            Request::Resolve { refs, .. } => {
                if refs.is_empty() {
                    return Err(Failure::new("Give at least one secret reference"));
                }
                let values = self.backend.resolve(&refs).await?;
                Ok(json!({ "values": values }))
            }
            Request::CreateApiCredential {
                destination, value, ..
            } => Ok(to_json(
                &self
                    .backend
                    .create_api_credential(&destination, value)
                    .await?,
            )),
            Request::Password { request, value, .. } => {
                Ok(to_json(&self.backend.password(&request, value).await?))
            }
            Request::Grants => Ok(json!({ "grants": self.grants().list() })),
            Request::Revoke { id, all } => {
                if id.is_none() && !all {
                    return Err(Failure::new("Give a grant ID, or --all"));
                }
                let removed = self
                    .grants()
                    .revoke(id.as_deref())
                    .map_err(|_| Failure::new("Could not save the grants file"))?;
                if removed == 0 && id.is_some() {
                    return Err(Failure::new(
                        "No grant has that ID; list them with vp grant list",
                    ));
                }
                Ok(json!({ "revoked": removed }))
            }
            Request::Log { limit } => Ok(self
                .log
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .tail(limit)),
            Request::Vaults { account } => Ok(json!({
                "vaults": self.backend.vaults(account.as_deref()).await?
            })),
            Request::Items { scope } => {
                let listed = self.backend.list(&scope).await?;
                let items: Vec<_> = listed.into_iter().map(|l| l.summary).collect();
                Ok(json!({ "items": items }))
            }
            Request::Item { id, vault } => Ok(to_json(&self.backend.item(&id, &vault).await?)),
            Request::SaveItem { item } => Ok(to_json(&self.backend.save_item(&item).await?)),
            Request::Archive { id, vault } => {
                self.backend.archive(&id, &vault).await?;
                Ok(json!({ "archived": id }))
            }
            Request::Archived { scope } => Ok(json!({
                "items": self.backend.archived(&scope).await?
            })),
            Request::Restore { id, vault } => {
                self.backend.restore(&id, &vault).await?;
                Ok(json!({ "restored": id }))
            }
            Request::SetFavorite {
                id,
                vault,
                favorite,
            } => {
                self.backend.set_favorite(&id, &vault, favorite).await?;
                Ok(json!({ "id": id, "favorite": favorite }))
            }
            Request::RenameVault { vault, name } => {
                let name = name.trim();
                vault_name_ok(name)?;
                let vault = self.backend.rename_vault(&vault, name).await?;
                Ok(json!({ "renamed": true, "vault": { "id": vault.id, "name": vault.name } }))
            }
            Request::ReleaseVaultNames { vault } => {
                let released = self.backend.release_vault_names(&vault).await?;
                // A released name may go to another vault: standing permissions
                // that named it must not follow it there.
                let grants = self
                    .grants()
                    .forget_vault_names(&released)
                    .map_err(|_| Failure::new("Could not save the grants file"))?;
                let tokens = self
                    .tokens
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .forget_vault_names(&released)
                    .map_err(|_| Failure::new("Could not save the tokens file"))?;
                Ok(
                    json!({ "released": released, "grantsRevoked": grants, "tokensNarrowed": tokens }),
                )
            }
            Request::Duplicates { scope } => self.duplicates(&scope).await,
            Request::MergeItems { merges } => self.merge_items(merges).await,
            Request::RequestSecret {
                destination,
                purpose,
            } => {
                if destination.title.trim().is_empty() || destination.vault.trim().is_empty() {
                    return Err(Failure::new("A title and an explicit vault are required"));
                }
                let prompt = Prompt {
                    who: who(requester),
                    action: format!("add a new secret to the vault \"{}\"", destination.vault),
                    details: vec![
                        project_line(requester),
                        ("Title".into(), destination.title.clone()),
                    ],
                    secrets: vec![],
                    purpose,
                    timeout_secs: approval::TIMEOUT.as_secs(),
                    every_time: false,
                    paste: Some(vp_core::ipc::PasteSpec {
                        field: None,
                        title: destination.title.clone(),
                        vault: destination.vault.clone(),
                        mode: Default::default(),
                    }),
                };
                // The paste window is the approval; one prompt at a time.
                let pasted = {
                    let _turn = self.approvals.lock().await;
                    self.approver.paste(&prompt).await?
                };
                let value = pasted.ok_or_else(|| {
                    Failure::new("The human cancelled. Do not ask again; ask them how to proceed")
                })?;
                let (value, trimmed) = value.trimmed();
                if value.is_blank() {
                    return Err(Failure::new(
                        "The pasted value was empty, so nothing was saved. Ask the human how to proceed",
                    ));
                }
                let mut receipt = to_json(
                    &self
                        .backend
                        .create_api_credential(&destination, value)
                        .await?,
                );
                if trimmed && let Some(receipt) = receipt.as_object_mut() {
                    receipt.insert("trimmed".into(), Value::Bool(true));
                }
                Ok(receipt)
            }
            Request::RequestFields {
                item,
                vault,
                fields,
                replace,
                purpose,
            } => {
                self.request_fields(requester, &item, &vault, fields, replace, purpose)
                    .await
            }
            Request::ImportEnv {
                vault,
                account,
                entries,
                ..
            } => {
                if entries.is_empty() {
                    return Err(Failure::new("Nothing to import"));
                }
                let mut imported = Vec::new();
                let mut failed = Vec::new();
                // One at a time, each verified; a failure never stops the rest
                // and is never retried.
                for entry in entries {
                    let destination = vp_core::model::Destination {
                        title: entry.title.clone(),
                        vault: vault.clone(),
                        account: account.clone(),
                        url: None,
                        notes: Some(format!("Imported by vp env import ({})", entry.name)),
                    };
                    match self.backend.create_api_credential(&destination, entry.value).await {
                        Ok(receipt) => imported.push(json!({ "name": entry.name, "title": entry.title, "ref": receipt.reference })),
                        Err(e) => failed.push(json!({ "name": entry.name, "title": entry.title, "error": e.0 })),
                    }
                }
                Ok(json!({ "imported": imported, "failed": failed }))
            }
            Request::CheckRefs { refs } => {
                if refs.is_empty() {
                    return Ok(json!({ "ok": [], "unresolved": [] }));
                }
                // Values are resolved here and dropped; only names leave the daemon.
                if self.backend.resolve(&refs).await.is_ok() {
                    return Ok(json!({ "ok": refs, "unresolved": [] }));
                }
                let mut ok = Vec::new();
                let mut unresolved = Vec::new();
                for reference in refs {
                    match self.backend.resolve(std::slice::from_ref(&reference)).await {
                        Ok(_) => ok.push(reference),
                        Err(_) => unresolved.push(reference),
                    }
                }
                Ok(json!({ "ok": ok, "unresolved": unresolved }))
            }
            Request::CreateToken {
                name,
                vaults,
                operations,
                days,
                purpose,
            } => {
                if requester.token.is_some() {
                    return Err(Failure::new(
                        "An agent token cannot create tokens. Ask the human",
                    ));
                }
                let name = name.trim().to_string();
                if name.is_empty() || vaults.is_empty() {
                    return Err(Failure::new("A token needs a name and at least one vault"));
                }
                let operations: BTreeSet<Operation> = if operations.is_empty() {
                    BTreeSet::from([Operation::Run])
                } else {
                    operations.into_iter().collect()
                };
                let vaults: BTreeSet<String> = vaults.into_iter().collect();
                let ops: Vec<&str> = operations.iter().map(|o| o.describe()).collect();
                let prompt = Prompt {
                    who: who(requester),
                    action: format!(
                        "create an agent token \"{name}\" that works without asking you"
                    ),
                    details: vec![
                        project_line(requester),
                        ("Allows".into(), ops.join(", ")),
                        (
                            "Vaults".into(),
                            vaults.iter().cloned().collect::<Vec<_>>().join(", "),
                        ),
                        (
                            "Expires".into(),
                            days.map(|d| format!("in {d} days"))
                                .unwrap_or_else(|| "never".into()),
                        ),
                        ("Shown to".into(), format!("{}, once", who(requester))),
                    ],
                    secrets: vec![],
                    purpose,
                    timeout_secs: approval::TIMEOUT.as_secs(),
                    paste: None,
                    every_time: true,
                };
                let decision = {
                    let _turn = self.approvals.lock().await;
                    self.approver.ask(&prompt).await?
                };
                if decision == Decision::Deny {
                    return Err(Failure::new(
                        "The human denied this request. Do not retry it; ask them how to proceed",
                    ));
                }
                let (record, secret) = self
                    .tokens
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .create(&name, vaults, operations, days)
                    .map_err(|_| Failure::new("Could not save the token"))?;
                let mut view = record.view();
                view["token"] = json!(secret);
                view["note"] = json!(
                    "Shown once. Set it as VISIPASS_TOKEN where the agent runs; vp strips it from commands it runs."
                );
                Ok(view)
            }
            Request::Tokens => Ok(
                json!({ "tokens": self.tokens.lock().unwrap_or_else(|e| e.into_inner()).list() }),
            ),
            Request::RevokeToken { id } => {
                let removed = self
                    .tokens
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .revoke(&id)
                    .map_err(|_| Failure::new("Could not save the tokens file"))?;
                if removed {
                    Ok(json!({ "revoked": id }))
                } else {
                    Err(Failure::new(
                        "No token has that ID; list them with vp agent list",
                    ))
                }
            }
            Request::BrowserMatch { url, unlock } => {
                if !unlock
                    && self
                        .backend
                        .native_status()
                        .is_some_and(|s| s.exists && !s.unlocked)
                {
                    return Ok(json!({
                        "host": find::page_host(&url),
                        "logins": [],
                        "locked": true,
                    }));
                }
                let listed = self.backend.list(&vp_core::model::Scope::default()).await?;
                // Only what signs in: an API key or token saved with a website is
                // not a login, so it is never offered on a sign-in form.
                let mut scored: Vec<(u32, vp_core::model::ItemSummary)> = listed
                    .into_iter()
                    .filter(|l| matches!(l.summary.category.as_str(), "LOGIN" | "PASSWORD"))
                    .filter_map(|l| {
                        find::page_match(&url, &l.summary).map(|score| (score, l.summary))
                    })
                    .collect();
                scored.sort_by(|a, b| {
                    b.0.cmp(&a.0)
                        .then_with(|| a.1.title.to_lowercase().cmp(&b.1.title.to_lowercase()))
                });
                let logins: Vec<Value> = scored
                    .into_iter()
                    .take(20)
                    .map(|(score, s)| browser_entry(&s, score == 3))
                    .collect();
                Ok(json!({
                    "host": find::page_host(&url),
                    "site": find::site_of(&url),
                    "logins": logins,
                }))
            }
            Request::BrowserSearch { query } => {
                let listed = self.backend.list(&vp_core::model::Scope::default()).await?;
                let mut scored: Vec<(u32, vp_core::model::ItemSummary)> = listed
                    .into_iter()
                    .filter(|l| matches!(l.summary.category.as_str(), "LOGIN" | "PASSWORD"))
                    .filter_map(|l| find::rank(&query, &l.summary).map(|score| (score, l.summary)))
                    .collect();
                scored.sort_by_key(|s| std::cmp::Reverse(s.0));
                let logins: Vec<Value> = scored
                    .into_iter()
                    .take(20)
                    .map(|(_, s)| browser_entry(&s, false))
                    .collect();
                Ok(json!({ "logins": logins }))
            }
            Request::BrowserFill {
                url,
                id,
                vault,
                force,
            } => {
                let page = find::page_host(&url);
                if page.is_empty() || !(url.starts_with("https://") || url.starts_with("http://")) {
                    return Err(Failure::new(
                        "VisiPass only fills web pages (http and https)",
                    ));
                }
                let item = self.backend.item(&id, &vault).await?;
                let summary = summary_of(&item);
                let matches_page = find::page_match(&url, &summary).is_some();
                let saved_for: Vec<String> = item
                    .urls
                    .iter()
                    .map(|u| find::saved_host(&u.href))
                    .collect();
                // Phishing guard: a login only fills on its own site unless the human overrides.
                if !matches_page && !force {
                    return Err(Failure::new(format!(
                        "This login is saved for {}, not {page}. VisiPass will not fill it here unless you choose to",
                        if saved_for.is_empty() {
                            "no website".to_string()
                        } else {
                            saved_for.join(", ")
                        }
                    )));
                }
                let field = |purpose: &str, fallback: &str| {
                    item.fields
                        .iter()
                        .find(|f| f.purpose.as_deref() == Some(purpose) || f.id == fallback)
                        .and_then(|f| f.value.as_ref())
                        .map(|v| v.expose().to_string())
                        .filter(|v| !v.is_empty())
                };
                let username = field("USERNAME", "username");
                let mut details = vec![
                    ("Website".to_string(), page.clone()),
                    (
                        "Login".to_string(),
                        format!(
                            "{}{}",
                            item.title,
                            username
                                .as_ref()
                                .map(|u| format!("  ({u})"))
                                .unwrap_or_default()
                        ),
                    ),
                    ("Vault".to_string(), item.vault.name.clone()),
                ];
                // On its own site the person's click on the menu or popup is the
                // approval, as in other password managers: the browser is served
                // only to a host it started, and the extension acts only on
                // trusted input with its menu visible (invariant 13).
                if !matches_page {
                    details.push((
                        "Warning".to_string(),
                        format!("This login is saved for {}, not this site. Only continue if you are sure.", saved_for.join(", ")),
                    ));
                    let prompt = Prompt {
                        who: who(requester),
                        action: format!("fill your \"{}\" login on {page}", item.title),
                        details,
                        secrets: vec![],
                        purpose: None,
                        timeout_secs: approval::TIMEOUT.as_secs(),
                        paste: None,
                        every_time: true,
                    };
                    // An override is asked every time and never becomes a standing grant.
                    let decision = {
                        let _turn = self.approvals.lock().await;
                        self.approver.ask(&prompt).await?
                    };
                    if decision == Decision::Deny {
                        return Err(Failure::new("Not filled: you declined"));
                    }
                    *grant = Some("once".into());
                }
                let totp = item
                    .fields
                    .iter()
                    .filter(|f| f.kind == "OTP")
                    .find_map(|f| vp_core::totp::Totp::parse(f.value.as_ref()?.expose()).ok())
                    .map(|t| t.now().0);
                Ok(json!({
                    "username": username,
                    "password": field("PASSWORD", "password"),
                    "totp": totp,
                    "title": item.title,
                }))
            }
            Request::CreateVault { name, .. } => {
                let name = name.trim();
                vault_name_ok(name)?;
                if self
                    .backend
                    .vaults(None)
                    .await?
                    .iter()
                    .any(|v| v.name.eq_ignore_ascii_case(name))
                {
                    return Err(Failure::new(format!(
                        "A vault named \"{name}\" already exists; use it with --vault \"{name}\""
                    )));
                }
                if let (Some(need), Some(prompt)) = (&assessment.need, &assessment.prompt) {
                    *grant = Some(self.authorize(requester, need, prompt).await?);
                }
                let vault = self.backend.create_vault(name).await?;
                Ok(json!({ "created": true, "vault": { "id": vault.id, "name": vault.name } }))
            }
            Request::BrowserGenerate { recipe } => {
                let recipe = recipe.unwrap_or(vp_core::generate::Recipe::Random {
                    length: 20,
                    digits: true,
                    symbols: true,
                    avoid_ambiguous: true,
                });
                if let vp_core::generate::Recipe::Memorable { separator, .. } = &recipe
                    && separator.chars().count() > 3
                {
                    return Err(Failure::new("A separator has at most 3 characters"));
                }
                let password = vp_core::generate::generate(&recipe)?;
                Ok(json!({ "password": password.expose() }))
            }
            Request::BrowserPasskeys {
                url,
                rp_id,
                allow,
                unlock,
            } => {
                let (_, rp_id) = passkey_page(&url, &rp_id)?;
                if !unlock
                    && self
                        .backend
                        .native_status()
                        .is_some_and(|s| s.exists && !s.unlocked)
                {
                    return Ok(json!({ "passkeys": [], "locked": true }));
                }
                let found: Vec<passkey::Found> = self
                    .backend
                    .native_passkeys(&rp_id)
                    .await?
                    .into_iter()
                    .filter(|f| allow.is_empty() || allow.contains(&f.passkey.credential_id))
                    .collect();
                Ok(json!({ "rp_id": rp_id, "passkeys": found }))
            }
            Request::BrowserPasskeyCreate {
                url,
                rp_id,
                challenge,
                user_handle,
                user_name,
                user_display_name,
                exclude,
                vault,
                item,
            } => {
                let (origin, rp_id) = passkey_page(&url, &rp_id)?;
                let handle = passkey::unb64(&user_handle)?;
                if handle.is_empty() || handle.len() > 64 {
                    return Err(Failure::new("The site sent an invalid user ID"));
                }
                passkey::unb64(&challenge)?;
                let text = |t: String| -> String {
                    t.chars().filter(|c| !c.is_control()).take(256).collect()
                };
                if !exclude.is_empty()
                    && self
                        .backend
                        .native_passkeys(&rp_id)
                        .await?
                        .iter()
                        .any(|f| exclude.contains(&f.passkey.credential_id))
                {
                    return Ok(json!({ "excluded": true }));
                }
                let registration = self
                    .backend
                    .native_passkey_create(&passkey::Creation {
                        origin,
                        top_origin: None,
                        rp_id,
                        challenge,
                        user_handle,
                        user_name: text(user_name),
                        user_display_name: text(user_display_name),
                        vault,
                        item,
                    })
                    .await?;
                Ok(json!(registration))
            }
            Request::BrowserPasskeyGet {
                url,
                rp_id,
                credential_id,
                challenge,
            } => {
                let (origin, rp_id) = passkey_page(&url, &rp_id)?;
                passkey::unb64(&challenge)?;
                if !self
                    .backend
                    .native_passkeys(&rp_id)
                    .await?
                    .iter()
                    .any(|f| f.passkey.credential_id == credential_id)
                {
                    return Err(Failure::new("That passkey is not in VisiPass"));
                }
                // As filling the password beside it: the person's click, on the
                // passkey's own site only (passkey_page), with no prompt.
                let assertion = self
                    .backend
                    .native_passkey_sign(&passkey::Request {
                        origin,
                        top_origin: None,
                        rp_id,
                        challenge,
                        credential_id,
                    })
                    .await?;
                Ok(json!(assertion))
            }
            Request::BrowserVaults => {
                let vaults = self.backend.vaults(None).await?;
                Ok(json!({
                    "vaults": vaults
                        .iter()
                        .map(|v| json!({ "id": v.id, "name": v.name }))
                        .collect::<Vec<_>>(),
                }))
            }
            Request::BrowserSave {
                url,
                username,
                password,
                check,
                id,
                vault,
            } => {
                let page = find::page_host(&url);
                let Some(website) = find::page_website(&url) else {
                    return Err(Failure::new(
                        "VisiPass only saves logins from web pages (http and https)",
                    ));
                };
                if password.is_blank() {
                    return Err(Failure::new("There is no password to save"));
                }
                let username = username.trim().to_string();
                if check {
                    return self.compare_login(&url, &username, &password).await;
                }
                let saved = match id {
                    None => {
                        let wanted = vault
                            .ok_or_else(|| Failure::new("Choose a vault to save the login in"))?;
                        let vault = self
                            .backend
                            .vaults(None)
                            .await?
                            .into_iter()
                            .find(|v| v.id == wanted || v.name == wanted)
                            .ok_or_else(|| {
                                Failure::new(format!("There is no vault \"{wanted}\""))
                            })?;
                        let mut fields = vp_core::model::template("LOGIN");
                        set_field(&mut fields, "USERNAME", &username);
                        set_field(&mut fields, "PASSWORD", password.expose());
                        let item = vp_core::model::Item {
                            imported_passkeys: Vec::new(),
                            passkeys: Vec::new(),
                            id: String::new(),
                            title: page.clone(),
                            category: "LOGIN".into(),
                            vault,
                            tags: vec![],
                            urls: vec![vp_core::model::UrlEntry {
                                href: website,
                                label: None,
                                primary: true,
                            }],
                            favorite: false,
                            created_at: None,
                            updated_at: None,
                            sections: vec![],
                            fields,
                        };
                        let saved = self.backend.save_item(&item).await?;
                        if let Ok(mut drafts) = self.drafts.lock() {
                            drafts.insert(saved.id.clone(), url.clone());
                        }
                        saved
                    }
                    Some(id) => {
                        let vault =
                            vault.ok_or_else(|| Failure::new("Missing the login's vault"))?;
                        let mut item = self.backend.item(&id, &vault).await?;
                        let drafted = self
                            .drafts
                            .lock()
                            .ok()
                            .and_then(|d| d.get(&id).cloned())
                            .is_some_and(|made_on| find::same_site(&made_on, &url));
                        if !drafted {
                            if find::page_match(&url, &summary_of(&item)).is_none() {
                                return Err(Failure::new(format!(
                                    "\"{}\" is not saved for {page}, so VisiPass will not change it from here",
                                    item.title
                                )));
                            }
                            let old_username = field_value(&item, "USERNAME").unwrap_or_default();
                            let mut details = login_details(&page, &item);
                            if !username.is_empty() && username != old_username {
                                details.push(("New username".into(), username.clone()));
                            }
                            let prompt = Prompt {
                                who: who(requester),
                                action: format!(
                                    "change the password of your \"{}\" login to the one you just used on {page}",
                                    item.title
                                ),
                                details,
                                secrets: vec![],
                                purpose: None,
                                timeout_secs: approval::TIMEOUT.as_secs(),
                                paste: None,
                                every_time: false,
                            };
                            self.ask_each_time(&prompt).await?;
                            *grant = Some("once".into());
                        }
                        if !username.is_empty() {
                            set_field(&mut item.fields, "USERNAME", &username);
                        }
                        set_field(&mut item.fields, "PASSWORD", password.expose());
                        self.backend.save_item(&item).await?
                    }
                };
                Ok(json!({
                    "saved": true,
                    "id": saved.id,
                    "vault": saved.vault.id,
                    "vaultName": saved.vault.name,
                    "title": saved.title,
                }))
            }
            Request::BrowserAddTotp {
                url,
                id,
                vault,
                image,
                key,
            } => {
                let page = find::page_host(&url);
                if page.is_empty() {
                    return Err(Failure::new("Open the site's two-factor setup page first"));
                }
                let (secret, from) = match (key, image) {
                    (Some(key), _) if !key.is_blank() => (key, "the setup key you pasted"),
                    (_, Some(image)) => (qr::otpauth_in(&image)?, "the QR code on the page"),
                    _ => {
                        return Err(Failure::new(
                            "Paste the setup key, or scan the QR code on the page",
                        ));
                    }
                };
                let totp = vp_core::totp::Totp::parse(secret.expose())?;
                let mut item = self.backend.item(&id, &vault).await?;
                if find::page_match(&url, &summary_of(&item)).is_none() {
                    return Err(Failure::new(format!(
                        "\"{}\" is not saved for {page}. Add the code to the login for this site",
                        item.title
                    )));
                }
                let mut details = login_details(&page, &item);
                details.push(("From".into(), from.into()));
                if item.fields.iter().any(|f| f.kind == "OTP") {
                    details.push((
                        "Warning".into(),
                        "This replaces the two-factor code already saved on this login.".into(),
                    ));
                }
                let prompt = Prompt {
                    who: who(requester),
                    action: format!(
                        "add a two-factor code to your \"{}\" login on {page}",
                        item.title
                    ),
                    details,
                    secrets: vec![],
                    purpose: None,
                    timeout_secs: approval::TIMEOUT.as_secs(),
                    paste: None,
                    every_time: false,
                };
                self.ask_each_time(&prompt).await?;
                *grant = Some("once".into());
                item.fields.retain(|f| f.kind != "OTP");
                item.fields.push(vp_core::model::Field {
                    id: format!("TOTP_{}", vp_native::new_id()),
                    label: Some("one-time password".into()),
                    kind: "OTP".into(),
                    purpose: None,
                    section: None,
                    value: Some(secret),
                    reference: None,
                });
                let saved = self.backend.save_item(&item).await?;
                // The site asks for a code to finish turning two-factor on.
                Ok(json!({ "saved": true, "title": saved.title, "code": totp.now().0 }))
            }
            Request::OpenApp { .. } => Err(Failure::new("visipassd could not open the app")),
        }
    }

    pub async fn handle(
        &self,
        request: Request,
        requester: &Requester,
        channel: Channel,
    ) -> Response {
        let name = request.name();
        let mut assessment = assess(&request, requester);
        // A vault made in the app is the human's own click, like saving an
        // item there: nothing to approve.
        if channel == Channel::App && matches!(request, Request::CreateVault { .. }) {
            assessment.need = None;
            assessment.prompt = None;
        }
        // Everything is logged except reading VisiPass's own state, a page load
        // asking which logins it has (titles only, never an unlock), and the
        // app's own browsing, which would bury everything else.
        let quiet = matches!(
            request,
            Request::Status
                | Request::Sync { now: false }
                | Request::Grants
                | Request::Log { .. }
                | Request::BrowserMatch { unlock: false, .. }
                | Request::BrowserPasskeys { unlock: false, .. }
                | Request::BrowserGenerate { .. }
                | Request::BrowserVaults
        ) || (channel == Channel::App
            && matches!(
                request,
                Request::Vaults { .. } | Request::Items { .. } | Request::Archived { .. }
            ));
        let writes = matches!(
            request,
            Request::CreateApiCredential { .. }
                | Request::Password { .. }
                | Request::ImportEnv { .. }
                | Request::ImportOp { .. }
                | Request::ImportProton { .. }
                | Request::SaveItem { .. }
                | Request::Archive { .. }
                | Request::Restore { .. }
                | Request::SetFavorite { .. }
                | Request::RenameVault { .. }
                | Request::ReleaseVaultNames { .. }
                | Request::MergeItems { .. }
                | Request::ResolveConflict { .. }
                | Request::SyncJoin { .. }
                | Request::ChangePassword
                | Request::RequestSecret { .. }
                | Request::RequestFields { .. }
                | Request::BrowserSave { check: false, .. }
                | Request::CreateVault { .. }
                | Request::BrowserAddTotp { .. }
                | Request::BrowserPasskeyCreate { .. }
        );
        let mut grant = None;
        // The extension's popup is a human surface like the app: it may open,
        // edit, add and archive items, but only through the browser-started host.
        let popup = matches!(
            request,
            Request::Item { .. }
                | Request::SaveItem { .. }
                | Request::Archive { .. }
                | Request::SetFavorite { .. }
        );
        let result = if channel == Channel::Public
            && request.app_only()
            && !(popup && (self.browser_host)(requester.pid))
        {
            Err(Failure::new(
                "Only the VisiPass app can do this. Use vp find, vp run or vp read instead",
            ))
        } else if channel == Channel::Public
            && matches!(
                request,
                Request::BrowserMatch { .. }
                    | Request::BrowserSearch { .. }
                    | Request::BrowserFill { .. }
                    | Request::BrowserGenerate { .. }
                    | Request::BrowserVaults
                    | Request::BrowserSave { .. }
                    | Request::BrowserAddTotp { .. }
                    | Request::BrowserPasskeys { .. }
                    | Request::BrowserPasskeyCreate { .. }
                    | Request::BrowserPasskeyGet { .. }
            )
            && !(self.browser_host)(requester.pid)
        {
            // A fill hands back the password itself, so only the extension's
            // host, started by the browser, may ask for one; an agent sending
            // the same request over the socket is refused.
            Err(Failure::new(
                "Only the VisiPass browser extension can ask for this. Use vp run or vp read instead",
            ))
        } else {
            self.execute(request, requester, &assessment, &mut grant)
                .await
        };
        if !quiet {
            let entry = Entry {
                at: time::now_rfc3339(),
                agent: requester.agent_label().to_string(),
                pid: requester.pid,
                project: requester.project.root.clone(),
                request: name.to_string(),
                operation: assessment.need.as_ref().map(|n| n.operation),
                refs: assessment.refs,
                detail: assessment.detail,
                grant,
                outcome: match &result {
                    Ok(_) => "ok".into(),
                    Err(e) => format!("failed: {e}"),
                },
            };
            if self
                .log
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .append(&entry)
                .is_err()
            {
                // A vault change has happened by now: saying it did not would
                // invite a retry and a duplicate.
                return Response::err(if writes && result.is_ok() {
                    "The change was made, but the access log could not be written. Do not retry; check the vault"
                } else {
                    "The access log could not be written, so the request was not completed"
                });
            }
        }
        match result {
            Ok(value) => Response::ok(value),
            Err(e) => Response::err(e.0),
        }
    }

    async fn connection(self: Arc<Self>, stream: UnixStream) {
        let Ok(credentials) = stream.peer_cred() else {
            return;
        };
        // Same-user only; the socket's directory is 0700 as well.
        if credentials.uid() != unsafe { libc::getuid() } {
            return;
        }
        let pid = credentials
            .pid()
            .and_then(|p| u32::try_from(p).ok())
            .unwrap_or(0);
        let (read, mut write) = stream.into_split();
        let mut line = String::new();
        let response = match BufReader::new(read.take(MAX_REQUEST_BYTES))
            .read_line(&mut line)
            .await
        {
            Err(_) | Ok(0) => return,
            Ok(_) => match serde_json::from_str::<Envelope>(&line) {
                Ok(envelope) if envelope.version != PROTOCOL_VERSION => Response::err(
                    "vp and visipassd are different versions; restart the daemon with `vp daemon --restart`",
                ),
                Ok(Envelope {
                    request: Request::OpenApp { quick },
                    ..
                }) => match Arc::clone(&self).open_app(quick).await {
                    Ok(value) => Response::ok(value),
                    Err(e) => Response::err(e.0),
                },
                Ok(envelope) => {
                    let identify = self.identify;
                    let mut requester = tokio::task::spawn_blocking(move || identify(pid))
                        .await
                        .unwrap_or_else(|_| procinfo::identify(0));
                    match envelope.token.map(|t| {
                        self.tokens
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .verify(t.expose())
                    }) {
                        Some(None) => Response::err(
                            "The agent token is not valid, was revoked, or has expired",
                        ),
                        Some(Some(record)) => {
                            requester.agent = Some(format!("token {}", record.name));
                            requester.token = Some(record);
                            self.handle(envelope.request, &requester, Channel::Public)
                                .await
                        }
                        None => {
                            self.handle(envelope.request, &requester, Channel::Public)
                                .await
                        }
                    }
                }
                Err(_) => Response::err("visipassd could not read the request"),
            },
        };
        line.clear();
        if let Ok(mut text) = serde_json::to_string(&response) {
            text.push('\n');
            let _ = write.write_all(text.as_bytes()).await;
        }
    }

    /// Launches the desktop app with one end of a private socket pair as fd 3.
    /// An agent may ask for this; it opens a window the agent cannot read.
    // Boxed with an explicit Send bound: the app channel can call this, and
    // this spawns an app channel, so the compiler needs the cycle cut here.
    fn open_app(
        self: Arc<Self>,
        quick: bool,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Value, Failure>> + Send>> {
        Box::pin(self.open_app_inner(quick))
    }

    async fn open_app_inner(self: Arc<Self>, quick: bool) -> Result<Value, Failure> {
        use std::os::fd::AsRawFd;
        use std::os::unix::process::CommandExt;
        let mut running = if quick {
            self.quick.lock().await
        } else {
            self.app.lock().await
        };
        if let Some(pid) = *running
            && unsafe { libc::kill(pid as libc::pid_t, 0) } == 0
        {
            return Ok(json!({ "running": true }));
        }
        // Never from PATH: the app gets the private socket that serves app-only requests.
        let program = approval::trusted_program("visipass-app")
            .ok_or_else(|| Failure::new("visipass-app is not installed next to visipassd"))?;
        let failed = || Failure::new("Could not start the VisiPass app");
        let (ours, theirs) = std::os::unix::net::UnixStream::pair().map_err(|_| failed())?;
        let fd = theirs.as_raw_fd();
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.state.join("visipass-app.log"))
            .ok();
        let mut command = std::process::Command::new(program);
        if quick {
            command.arg("--quick");
        }
        command
            .env("VISIPASS_APP_FD", "3")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(
                log.map(std::process::Stdio::from)
                    .unwrap_or(std::process::Stdio::null()),
            );
        unsafe {
            command.pre_exec(move || {
                // dup2 leaves the copy without close-on-exec, so fd 3 survives exec.
                if fd == 3 {
                    let flags = libc::fcntl(3, libc::F_GETFD);
                    libc::fcntl(3, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
                } else if libc::dup2(fd, 3) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.spawn().map_err(|_| failed())?;
        drop(theirs);
        let pid = child.id();
        *running = Some(pid);
        std::thread::spawn(move || child.wait());
        ours.set_nonblocking(true).map_err(|_| failed())?;
        let stream = UnixStream::from_std(ours).map_err(|_| failed())?;
        tokio::spawn(Arc::clone(&self).app_channel(stream, pid, quick));
        Ok(json!({ "opened": true }))
    }

    /// Serves the app's private connection: one request per line, in order.
    async fn app_channel(self: Arc<Self>, stream: UnixStream, pid: u32, quick: bool) {
        let requester = Requester {
            pid,
            agent: Some(APP_LABEL.into()),
            origin: None,
            task: None,
            seated: true,
            project: procinfo::Project {
                root: "(desktop app)".into(),
                remote: None,
            },
            token: None,
        };
        let (read, mut write) = stream.into_split();
        let mut lines = BufReader::new(read).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let response = match serde_json::from_str::<Envelope>(&line) {
                Ok(envelope) if envelope.version != PROTOCOL_VERSION => {
                    Response::err("The app and visipassd are different versions; restart both")
                }
                // Quick Access may hand over to the full app.
                Ok(Envelope {
                    request: Request::OpenApp { quick: false },
                    ..
                }) => match Arc::clone(&self).open_app(false).await {
                    Ok(value) => Response::ok(value),
                    Err(e) => Response::err(e.0),
                },
                Ok(Envelope {
                    request: Request::OpenApp { quick: true },
                    ..
                }) => Response::ok(json!({ "running": true })),
                Ok(envelope) => {
                    self.handle(envelope.request, &requester, Channel::App)
                        .await
                }
                Err(_) => Response::err("visipassd could not read the request"),
            };
            let Ok(mut text) = serde_json::to_string(&response) else {
                break;
            };
            text.push('\n');
            if write.write_all(text.as_bytes()).await.is_err() {
                break;
            }
        }
        let mut running = if quick {
            self.quick.lock().await
        } else {
            self.app.lock().await
        };
        if *running == Some(pid) {
            *running = None;
        }
    }

    pub async fn serve(self: Arc<Self>, listener: UnixListener) {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    tokio::spawn(Arc::clone(&self).connection(stream));
                }
                Err(_) => tokio::time::sleep(std::time::Duration::from_millis(50)).await,
            }
        }
    }
}

/// A vault name a person typed: 1 to 100 characters, none of them control
/// characters.
fn vault_name_ok(name: &str) -> Result<(), Failure> {
    if name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
        return Err(Failure::new(
            "A vault name needs 1 to 100 characters and no control characters",
        ));
    }
    Ok(())
}

fn check_export_target(target: &std::path::Path) -> Result<(), Failure> {
    if !target.is_absolute() {
        return Err(Failure::new("Choose an absolute path for the export file"));
    }
    if target.file_name().is_none() {
        return Err(Failure::new("Choose a file path for the export"));
    }
    if target.symlink_metadata().is_ok() {
        return Err(Failure::new(
            "Refusing to overwrite an existing file; choose a new path",
        ));
    }
    let Some(parent) = target.parent() else {
        return Err(Failure::new("Choose a file path for the export"));
    };
    if !parent.is_dir() {
        return Err(Failure::new(format!(
            "The destination directory {} does not exist",
            parent.display()
        )));
    }
    Ok(())
}

/// Writes an unencrypted export atomically with mode 0600, refusing to
/// overwrite an existing file or symlink.
fn write_export_file(target: &std::path::Path, bytes: &[u8]) -> Result<(), Failure> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    check_export_target(target)?;
    let parent = target
        .parent()
        .ok_or_else(|| Failure::new("Choose a file path for the export"))?;
    let tag: [u8; 8] = vp_crypto::random();
    let suffix: String = tag.iter().map(|b| format!("{b:02x}")).collect();
    let tmp = parent.join(format!(
        ".visipass-export-{}-{suffix}.tmp",
        std::process::id(),
    ));
    let written = (|| -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()
    })();
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(Failure::new(format!(
            "Could not write {}: {}",
            target.display(),
            e.kind()
        )));
    }
    let placed = match std::fs::hard_link(&tmp, target) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(Failure::new(
            "Refusing to overwrite an existing file; choose a new path",
        )),
        Err(_) => {
            if target.symlink_metadata().is_ok() {
                Err(Failure::new(
                    "Refusing to overwrite an existing file; choose a new path",
                ))
            } else {
                std::fs::rename(&tmp, target).map_err(|e| {
                    Failure::new(format!(
                        "Could not write {}: {}",
                        target.display(),
                        e.kind()
                    ))
                })
            }
        }
    };
    let _ = std::fs::remove_file(&tmp);
    placed
}
