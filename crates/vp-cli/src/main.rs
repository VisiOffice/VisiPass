//! vp: find, use and save secrets without exposing them.
//!
//! This file only parses flags, calls visipassd, and prints JSON. Results go to
//! stdout, notices to stderr, and expected errors print `visipass: <message>`
//! with exit code 1. Secrets reach stdout only from `read` and `inject` without
//! `--output`.

mod client;
mod doctor;
mod input;
mod mcp;
mod native_host;
mod run;

use clap::{Args, Parser, Subcommand};
use serde_json::Value;
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use vp_core::env::{self, Assignment};
use vp_core::ipc::{Operation, Request, Usage};
use vp_core::model::{Destination, PasswordRequest, Scope};
use vp_core::refs::SecretRef;
use vp_core::secret::Secret;
use vp_core::{Failure, template};

#[derive(Parser)]
#[command(
    name = "vp",
    version,
    about = "Find, use and save secrets without exposing them to coding agents"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Args)]
struct ScopeArgs {
    /// Limit results to a vault
    #[arg(long)]
    vault: Option<String>,
    /// 1Password account
    #[arg(long)]
    account: Option<String>,
}

impl From<ScopeArgs> for Scope {
    fn from(a: ScopeArgs) -> Self {
        Scope {
            account: a.account,
            vault: a.vault,
        }
    }
}

#[derive(Args)]
struct Purpose {
    /// Why you need it, shown to the human in the approval prompt
    #[arg(long)]
    purpose: Option<String>,
}

#[derive(Args)]
struct SourceArgs {
    /// Read the clipboard without printing or clearing it
    #[arg(long)]
    clipboard: bool,
    /// Read piped stdin, never an argument
    #[arg(long)]
    stdin: bool,
}

#[derive(Subcommand)]
enum PhoneCommands {
    /// Pair your phone to approve requests from it. Asks for the master password,
    /// shows a QR code to scan with the VisiPass app, then asks you to confirm the
    /// code both screens show. Agents cannot pair a phone
    Pair {
        /// How your phone reaches this computer: by default through the VisiPass
        /// relay, which carries only sealed messages; `tailscale` for this computer's
        /// Tailscale name (run `tailscale serve --bg http://127.0.0.1:7473`), or
        /// another https:// address that forwards to that port
        #[arg(long)]
        endpoint: Option<String>,
    },
    /// The phones paired with this computer
    List,
    /// Unpair a phone, by its name or ID from `vp phone list`
    Remove { phone: String },
    /// Let your paired phones unlock this computer's vault with Face ID, alongside
    /// the master password, for some days after each time you type it. With no
    /// subcommand, shows it. Agents cannot change it
    Unlock {
        #[command(subcommand)]
        command: Option<PhoneUnlockCommands>,
    },
}

#[derive(Subcommand)]
enum PhoneUnlockCommands {
    /// Turn it on. Asks for the master password, which starts the first stretch of days
    On {
        /// Days a phone may unlock after each master-password unlock, from 1 to 30
        #[arg(long, default_value_t = 7, value_parser = clap::value_parser!(u32).range(1..=30))]
        days: u32,
    },
    /// Turn it off: the next unlock needs the master password
    Off,
}

#[derive(Subcommand)]
enum QuickUnlockCommands {
    /// Turn it on. Asks for the master password, which starts the first window
    On {
        /// How long each window lasts, from 1 to 24
        #[arg(long, default_value_t = 8, value_parser = clap::value_parser!(u64).range(1..=24))]
        hours: u64,
    },
    /// Turn it off; the vault locks and the next unlock needs the master password
    Off,
}

#[derive(clap::Args)]
struct BucketFlags {
    /// The S3 endpoint, for anything but AWS: https://<account>.r2.cloudflarestorage.com,
    /// https://s3.<region>.backblazeb2.com, your MinIO
    #[arg(long)]
    endpoint: Option<String>,
    /// The bucket's region; AWS needs it, others are usually worked out from the endpoint
    #[arg(long)]
    region: Option<String>,
}

#[derive(Subcommand)]
enum SyncCommands {
    /// Sync on this device (the default)
    Status,
    /// Sync now instead of at the next check
    Now,
    /// Turn sync on through a folder your sync service keeps on every device
    /// (Dropbox, iCloud Drive, Google Drive, OneDrive, Syncthing) or an
    /// S3-compatible bucket (s3://bucket/path; asks for its keys in the VisiPass
    /// window). Only encrypted, signed files go there; VisiPass runs no server
    Setup {
        /// A folder, or s3://bucket[/path]
        folder: PathBuf,
        #[command(flatten)]
        bucket: BucketFlags,
    },
    /// Open your vault on this device from that folder or bucket: asks for your
    /// Secret Key and master password in the VisiPass window
    Join {
        /// A folder, or s3://bucket[/path]
        folder: PathBuf,
        #[command(flatten)]
        bucket: BucketFlags,
    },
    /// Stop syncing on this device; the folder's files stay
    Off,
}

#[derive(Subcommand)]
enum ImportCommands {
    /// From 1Password, through `op`: every vault, or one. Items keep their IDs, so
    /// op:// references keep working; items already imported are skipped
    Op {
        /// Only this vault (name or ID)
        #[arg(long)]
        vault: Option<String>,
    },
    /// From a Proton Pass export: Settings → Export, choose ZIP (or CSV, which leaves
    /// out cards, identities and SSH keys). Takes the .zip, the data.json in it, or
    /// the .csv. Asks you first; importing again skips what is there
    Proton {
        /// The export file
        file: std::path::PathBuf,
    },
}

#[derive(Subcommand)]
enum Commands {
    /// Find secret references without revealing values; many queries, one approval
    Find {
        /// One or more title or tag queries; quote queries containing spaces
        #[arg(required = true)]
        queries: Vec<String>,
        #[command(flatten)]
        scope: ScopeArgs,
    },
    /// List item and field metadata without revealing values
    Inventory {
        #[command(flatten)]
        scope: ScopeArgs,
    },
    /// Report organisation issues without revealing values
    Audit {
        #[command(flatten)]
        scope: ScopeArgs,
    },
    /// Run a command with secret references injected into its environment
    Run {
        /// NAME=vp://reference; repeat for each secret
        #[arg(long = "env", required = true)]
        env: Vec<String>,
        /// Show injected values in the command's output instead of masking them
        #[arg(long)]
        no_mask: bool,
        #[command(flatten)]
        purpose: Purpose,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Create, resolve, and use env files of secret references
    #[command(subcommand)]
    Env(EnvCommands),
    /// Fill {{ vp://... }} references in a template file
    Inject {
        /// Template file
        #[arg(short, long)]
        input: PathBuf,
        /// Write the result here (mode 0600); without it the result goes to stdout
        #[arg(short, long)]
        output: Option<PathBuf>,
        #[command(flatten)]
        purpose: Purpose,
    },
    /// Explicitly write one secret value to stdout. Last resort; prefer run
    Read {
        reference: String,
        #[command(flatten)]
        purpose: Purpose,
    },
    /// Create a new credential from private input
    #[command(subcommand)]
    Create(CreateCommands),
    /// Generate a strong random password, memorable passphrase, or PIN locally
    Generate {
        /// Generate a memorable EFF wordlist passphrase instead of random characters
        #[arg(long, conflicts_with = "pin")]
        memorable: bool,
        /// Generate a numeric PIN instead of random characters
        #[arg(long, conflicts_with = "memorable")]
        pin: bool,
        /// Character length (8..=128, default 24) or PIN digits (4..=12, default 6)
        #[arg(short, long, conflicts_with = "memorable")]
        length: Option<usize>,
        /// Omit digits from a random password
        #[arg(long, conflicts_with_all = ["memorable", "pin"])]
        no_digits: bool,
        /// Omit symbols from a random password
        #[arg(long, conflicts_with_all = ["memorable", "pin"])]
        no_symbols: bool,
        /// Allow visually ambiguous characters (0, O, 1, l, I) in a random password
        #[arg(long, conflicts_with_all = ["memorable", "pin"])]
        allow_ambiguous: bool,
        /// Number of words for --memorable (3..=12, default 4)
        #[arg(short, long, default_value_t = 4, requires = "memorable")]
        words: usize,
        /// Word separator for --memorable (default "-")
        #[arg(short, long, default_value = "-", requires = "memorable")]
        separator: String,
        /// Keep words lowercase for --memorable
        #[arg(long, requires = "memorable")]
        no_capitalize: bool,
        /// Omit the digit added to one word for --memorable
        #[arg(long, requires = "memorable")]
        no_number: bool,
        /// Print only the generated password (for piping into `vp create ... --stdin`)
        #[arg(long)]
        raw: bool,
    },
    /// Ask the human to paste a secret that does not exist yet, or values for
    /// named fields of one item (--field); returns only references
    Request {
        /// Non-secret item title, e.g. "Stripe Live Key"; with --field, the item
        /// to add the fields to (created if the vault has none by that title)
        #[arg(long)]
        title: String,
        /// Destination vault name or ID; required, no implicit default
        #[arg(long)]
        vault: String,
        #[arg(long)]
        account: Option<String>,
        /// Optional non-secret website URL
        #[arg(long)]
        url: Option<String>,
        /// Optional non-secret notes
        #[arg(long)]
        notes: Option<String>,
        /// A field to fill, by name; repeat for each (at most 20). The human
        /// pastes each value in its own window
        #[arg(long = "field", value_name = "NAME")]
        fields: Vec<String>,
        /// With --field: allow replacing the value of a field the item already
        /// has (the human is told)
        #[arg(long, requires = "fields")]
        replace: bool,
        #[command(flatten)]
        purpose: Purpose,
    },
    /// Compare, or update and verify, a login password from private input
    Password {
        item: String,
        #[arg(long)]
        vault: String,
        #[arg(long)]
        account: Option<String>,
        #[command(flatten)]
        source: SourceArgs,
        /// Update and verify; otherwise only compare
        #[arg(long)]
        apply: bool,
        /// Preserve unnamed imported fields under concealed labels; requires --apply
        #[arg(long)]
        repair_imported_fields: bool,
        #[command(flatten)]
        purpose: Purpose,
    },
    /// Scoped tokens for agents with no human at hand (creating one asks the human)
    #[command(subcommand)]
    Agent(AgentCommands),
    /// List or revoke the standing grants the human has given
    #[command(subcommand)]
    Grant(GrantCommands),
    /// Create a vault (asks the human)
    #[command(subcommand)]
    Vault(VaultCommands),
    /// Show the access log (never contains values)
    Log {
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Open the VisiPass desktop app to browse, add and edit items
    App,
    /// Open Quick Access: search and copy, then get out of the way. Bind it to a key
    Quick,
    /// Show whether visipassd is running and how it asks for approval
    Status,
    /// Create your VisiPass vault. The master password is typed in the VisiPass window, never here
    Init,
    /// Unlock with the master password, typed here in your own terminal (SSH is
    /// fine): after a restart, or when phone unlock's days are over. Agents cannot
    Unlock,
    /// Lock the VisiPass vault now: its keys are erased from memory
    Lock {
        /// Also end quick unlock's window, so the next unlock needs the master password
        #[arg(long)]
        full: bool,
    },
    /// Secrets for a Kamal deploy, as `kamal secrets fetch` prints them. In .kamal/secrets:
    ///   SECRETS=$(vp kamal-fetch --from "vp://Vault/Item" RAILS_MASTER_KEY POSTGRES_PASSWORD)
    ///   RAILS_MASTER_KEY=$(kamal secrets extract RAILS_MASTER_KEY $SECRETS)
    /// One approval per deploy; a missing or empty secret stops the deploy
    KamalFetch {
        /// The item whose fields the bare names are, e.g. "vp://Vault/Item"
        #[arg(long)]
        from: Option<String>,
        /// A NAME that may be blank in the vault; repeat for each
        #[arg(long = "allow-empty", value_name = "NAME", num_args = 1)]
        allow_empty: Vec<String>,
        /// NAME (a field of --from) or NAME=vp://vault/item/field
        #[arg(required = true)]
        secrets: Vec<String>,
        #[command(flatten)]
        purpose: Purpose,
    },
    /// Open your printable Emergency Kit (Secret Key and account ID) in the browser.
    /// Asks for the master password; the kit is never printed here
    EmergencyKit,
    /// Change your VisiPass vault's master password in the VisiPass window. Agents cannot
    ChangePassword,
    /// Unlock with your fingerprint or login password after a lock, for some hours
    /// after each master-password unlock
    #[command(subcommand)]
    QuickUnlock(QuickUnlockCommands),
    /// Approve agents' requests from your phone, alongside this computer
    #[command(subcommand)]
    Phone(PhoneCommands),
    /// Show or change when the vault locks by itself. With no options, shows it.
    /// Keeping it open longer asks for the master password; agents cannot change it
    AutoLock {
        /// Lock after this many minutes without keyboard or mouse (1 to 480; default 10)
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=480))]
        minutes: Option<u64>,
        /// Whether a screen lock also locks the vault (default on). Off suits a
        /// computer you drive from elsewhere, whose screen locks while you work
        #[arg(long, value_parser = ["on", "off"])]
        screen_lock: Option<String>,
    },
    /// Copy items into your VisiPass vault from another password manager
    #[command(subcommand)]
    Import(ImportCommands),
    /// Keep your vault in step across devices through your own synced folder or bucket
    Sync {
        #[command(subcommand)]
        command: Option<SyncCommands>,
    },
    /// Check the setup without authenticating or prompting; safe to paste into an issue
    Doctor,
    /// Serve VisiPass to an agent over MCP (stdio). No tool ever returns a secret value
    Mcp,
    /// Connect the browser extension (registers the native-messaging host)
    #[command(subcommand)]
    Browser(BrowserCommands),
    /// Run visipassd in this terminal, so approvals can be answered here
    Daemon {
        /// Stop the running daemon
        #[arg(long, conflicts_with = "restart")]
        stop: bool,
        /// Stop the running daemon, then run a new one here
        #[arg(long)]
        restart: bool,
    },
}

#[derive(Subcommand)]
enum EnvCommands {
    /// Replace an env file with secret references
    Write {
        file: PathBuf,
        /// NAME=vp://reference, one per variable
        #[arg(required = true)]
        assignments: Vec<String>,
    },
    /// Run a command from a reference-based env file; one approval for every reference
    Run {
        file: PathBuf,
        #[arg(long)]
        no_mask: bool,
        #[command(flatten)]
        purpose: Purpose,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Move plaintext secrets from an env file into the vault and rewrite them to references
    Import {
        file: PathBuf,
        /// Destination vault name or ID; required, no implicit default
        #[arg(long)]
        vault: String,
        #[arg(long)]
        account: Option<String>,
        /// Item title prefix; defaults to the project (git repository) name
        #[arg(long)]
        prefix: Option<String>,
        /// Import exactly these variables (comma-separated), instead of the secret-looking ones
        #[arg(long, value_delimiter = ',')]
        only: Vec<String>,
        /// Leave these variables as they are (comma-separated)
        #[arg(long, value_delimiter = ',')]
        except: Vec<String>,
        /// Import every plaintext value, not only the secret-looking ones
        #[arg(long, conflicts_with = "only")]
        all: bool,
        /// Show what would be imported (names only) and change nothing
        #[arg(long)]
        dry_run: bool,
        #[command(flatten)]
        purpose: Purpose,
    },
    /// Check that every reference in an env file resolves, without revealing any value
    Check { file: PathBuf },
    /// Materialise references into a plaintext env file (mode 0600)
    Resolve {
        file: PathBuf,
        #[arg(
            long,
            conflicts_with = "in_place",
            required_unless_present = "in_place"
        )]
        output: Option<PathBuf>,
        #[arg(long)]
        in_place: bool,
        #[command(flatten)]
        purpose: Purpose,
    },
}

#[derive(Subcommand)]
enum CreateCommands {
    /// Create and verify an API Credential without revealing its value
    ApiCredential {
        /// Non-secret item title, e.g. "Example API Key"
        #[arg(long)]
        title: String,
        /// Destination vault name or ID; required, no implicit default
        #[arg(long)]
        vault: String,
        #[arg(long)]
        account: Option<String>,
        #[command(flatten)]
        source: SourceArgs,
        /// Optional non-secret website URL
        #[arg(long)]
        url: Option<String>,
        /// Optional non-secret notes
        #[arg(long)]
        notes: Option<String>,
        #[command(flatten)]
        purpose: Purpose,
    },
}

#[derive(Subcommand)]
enum BrowserCommands {
    /// Register VisiPass with Chrome, Chromium and Brave, and show where the extension is
    Install,
}

#[derive(Subcommand)]
enum AgentCommands {
    /// Create a token; the human approves it, and it is shown once
    Create {
        /// A name for the token, e.g. "nightly-deploy"
        name: String,
        /// Vaults the token may use; repeat for several
        #[arg(long = "vault", required = true)]
        vaults: Vec<String>,
        /// What it may do: run, materialize, reveal, write (comma-separated; default run)
        #[arg(long, value_delimiter = ',')]
        ops: Vec<String>,
        /// Expire after this many days
        #[arg(long)]
        days: Option<u64>,
        #[command(flatten)]
        purpose: Purpose,
    },
    /// List live tokens (never their secrets)
    List,
    /// Revoke a token by ID
    Revoke { id: String },
}

#[derive(Subcommand)]
enum VaultCommands {
    /// Create an empty vault; refuses a name already in use
    Create {
        /// The new vault's name
        name: String,
        #[command(flatten)]
        purpose: Purpose,
    },
}

#[derive(Subcommand)]
enum GrantCommands {
    /// List active grants
    List,
    /// Revoke a grant, or all of them
    Revoke {
        #[arg(required_unless_present = "all")]
        id: Option<String>,
        #[arg(long)]
        all: bool,
    },
}

// Parsed here rather than by clap, whose errors echo the rejected value: a
// mistyped --env may hold a pasted secret.
fn assignments(inputs: &[String]) -> Result<Vec<Assignment>, Failure> {
    inputs.iter().map(|i| env::parse_assignment(i)).collect()
}

/// Reads a password from the terminal with echo off; never from argv or a pipe.
fn read_password(prompt: &str) -> Result<Secret, Failure> {
    use std::io::BufRead;
    use std::os::fd::AsRawFd;
    let no_terminal =
        || Failure::new("`vp unlock` asks in a terminal; run it yourself in one (SSH is fine)");
    let tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|_| no_terminal())?;
    let fd = tty.as_raw_fd();
    let mut original: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(fd, &mut original) } != 0 {
        return Err(no_terminal());
    }
    let mut silent = original;
    silent.c_lflag &= !libc::ECHO;
    let mut out = &tty;
    let _ = out.write_all(prompt.as_bytes()).and_then(|_| out.flush());
    unsafe { libc::tcsetattr(fd, libc::TCSANOW, &silent) };
    let mut line = String::new();
    let read = std::io::BufReader::new(&tty).read_line(&mut line);
    unsafe { libc::tcsetattr(fd, libc::TCSANOW, &original) };
    let _ = out.write_all(b"\n");
    while line.ends_with(['\r', '\n']) {
        line.pop();
    }
    // Moved, not copied, so the only copy is the one Secret erases.
    let password = Secret::new(line);
    read.map_err(|_| no_terminal())?;
    if password.is_blank() {
        return Err(Failure::new("No password typed; VisiPass stays locked"));
    }
    Ok(password)
}

fn print(value: &Value) -> Result<i32, Failure> {
    let text = serde_json::to_string_pretty(value)
        .map_err(|_| Failure::new("Could not encode the result"))?;
    println!("{text}");
    Ok(0)
}

fn absolute(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

fn read_text(path: &Path) -> Result<String, Failure> {
    std::fs::read_to_string(path)
        .map_err(|e| Failure::new(format!("Could not read {}: {}", path.display(), e.kind())))
}

/// Resolves references through the daemon, which checks grants or asks the human.
fn resolve(
    refs: &[SecretRef],
    usage: Usage,
    purpose: Option<String>,
) -> Result<HashMap<SecretRef, Secret>, Failure> {
    if refs.is_empty() {
        return Ok(HashMap::new());
    }
    let result = client::call(Request::Resolve {
        refs: refs.to_vec(),
        usage,
        purpose,
    })?;
    let values: Vec<Secret> =
        serde_json::from_value(result.get("values").cloned().unwrap_or(Value::Null))
            .map_err(|_| Failure::new("visipassd returned an invalid secret batch"))?;
    if values.len() != refs.len() {
        return Err(Failure::new("visipassd returned an invalid secret batch"));
    }
    Ok(refs.iter().cloned().zip(values).collect())
}

/// Writes plaintext atomically with mode 0600.
fn write_private(target: &Path, contents: &Secret) -> Result<(), Failure> {
    use std::os::unix::fs::OpenOptionsExt;
    let dir = target
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("secret");
    let temporary = dir.join(format!(".{name}.{}.tmp", std::process::id()));
    let result = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        file.write_all(contents.expose().as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&temporary, target)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result.map_err(|e| {
        Failure::new(format!(
            "Could not write {}: {}",
            target.display(),
            e.kind()
        ))
    })
}

fn execute(command: Commands) -> Result<i32, Failure> {
    match command {
        Commands::Find { queries, scope } => print(&client::call(Request::Find {
            queries,
            scope: scope.into(),
        })?),
        Commands::Inventory { scope } => print(&client::call(Request::Inventory {
            scope: scope.into(),
        })?),
        Commands::Audit { scope } => print(&client::call(Request::Audit {
            scope: scope.into(),
        })?),
        Commands::Run {
            env,
            no_mask,
            purpose,
            command,
        } => {
            let env = assignments(&env)?;
            let refs = unique(env.iter().map(|a| a.reference.clone()));
            let values = resolve(
                &refs,
                Usage::Run {
                    command: command.clone(),
                },
                purpose.purpose,
            )?;
            let injected: Vec<(String, Secret)> = env
                .iter()
                .map(|a| (a.name.clone(), values[&a.reference].clone()))
                .collect();
            run::run(&command, &injected, !no_mask)
        }
        Commands::Env(EnvCommands::Write {
            file,
            assignments: inputs,
        }) => {
            let assignments = assignments(&inputs)?;
            std::fs::write(&file, env::render_env(&assignments)).map_err(|e| {
                Failure::new(format!("Could not write {}: {}", file.display(), e.kind()))
            })?;
            eprintln!(
                "Wrote {} secret references to {}",
                assignments.len(),
                file.display()
            );
            Ok(0)
        }
        Commands::Env(EnvCommands::Run {
            file,
            no_mask,
            purpose,
            command,
        }) => {
            let lines = env::parse_env(&read_text(&file)?);
            let refs = env::references(&lines);
            let values = resolve(
                &refs,
                Usage::Run {
                    command: command.clone(),
                },
                purpose.purpose,
            )?;
            let injected = env::environment(&lines, &values)?;
            // Literal assignments in the file are not secrets; mask only resolved references.
            let secret_names: Vec<String> = lines
                .iter()
                .filter_map(|l| match l {
                    env::EnvLine::Reference { name, .. } => Some(name.clone()),
                    _ => None,
                })
                .collect();
            let (secrets, literals): (Vec<_>, Vec<_>) = injected
                .into_iter()
                .partition(|(name, _)| secret_names.contains(name));
            let code = run::run_with_literals(&command, &secrets, &literals, !no_mask)?;
            Ok(code)
        }
        Commands::Env(EnvCommands::Import {
            file,
            vault,
            account,
            prefix,
            only,
            except,
            all,
            dry_run,
            purpose,
        }) => {
            let options = ImportOptions {
                vault,
                account,
                prefix,
                only,
                except,
                all,
                dry_run,
                purpose: purpose.purpose,
            };
            print(&env_import(&file, options)?)
        }
        Commands::Env(EnvCommands::Check { file }) => {
            let refs = env::references(&env::parse_env(&read_text(&file)?));
            let result = client::call(Request::CheckRefs { refs })?;
            let unresolved = result["unresolved"]
                .as_array()
                .map(|a| a.len())
                .unwrap_or(0);
            print(&result)?;
            if unresolved > 0 {
                eprintln!(
                    "visipass: {unresolved} reference{} did not resolve",
                    if unresolved == 1 { "" } else { "s" }
                );
                return Ok(1);
            }
            Ok(0)
        }
        Commands::Env(EnvCommands::Resolve {
            file,
            output,
            in_place,
            purpose,
        }) => {
            let target = absolute(if in_place {
                &file
            } else {
                output.as_deref().unwrap_or(&file)
            });
            let lines = env::parse_env(&read_text(&file)?);
            let refs = env::references(&lines);
            let values = resolve(
                &refs,
                Usage::Materialize {
                    target: target.display().to_string(),
                },
                purpose.purpose,
            )?;
            let (content, count) = env::resolve_env(&lines, &values)?;
            write_private(&target, &content)?;
            eprintln!(
                "Resolved {count} secret references into {}; this file now contains plaintext secrets",
                target.display()
            );
            Ok(0)
        }
        Commands::Inject {
            input,
            output,
            purpose,
        } => {
            let text = read_text(&input)?;
            let refs = template::references(&text)?;
            let usage = match &output {
                Some(path) => Usage::Materialize {
                    target: absolute(path).display().to_string(),
                },
                None => Usage::Reveal,
            };
            let values = resolve(&refs, usage, purpose.purpose)?;
            let rendered = template::render(&text, &values)?;
            match output {
                Some(path) => {
                    write_private(&absolute(&path), &rendered)?;
                    eprintln!(
                        "Injected {} secret references into {}; this file now contains plaintext secrets",
                        refs.len(),
                        path.display()
                    );
                }
                None => {
                    let mut stdout = std::io::stdout().lock();
                    let _ = stdout
                        .write_all(rendered.expose().as_bytes())
                        .and_then(|_| stdout.flush());
                }
            }
            Ok(0)
        }
        Commands::Read { reference, purpose } => {
            let reference = SecretRef::parse(&reference)?;
            let values = resolve(
                std::slice::from_ref(&reference),
                Usage::Reveal,
                purpose.purpose,
            )?;
            let mut stdout = std::io::stdout().lock();
            let _ = stdout
                .write_all(values[&reference].expose().as_bytes())
                .and_then(|_| stdout.flush());
            Ok(0)
        }
        Commands::Generate {
            memorable,
            pin,
            length,
            no_digits,
            no_symbols,
            allow_ambiguous,
            words,
            separator,
            no_capitalize,
            no_number,
            raw,
        } => {
            let recipe = if memorable {
                vp_core::generate::Recipe::Memorable {
                    words,
                    separator,
                    capitalize: !no_capitalize,
                    number: !no_number,
                }
            } else if pin {
                vp_core::generate::Recipe::Pin {
                    length: length.unwrap_or(6),
                }
            } else {
                vp_core::generate::Recipe::Random {
                    length: length.unwrap_or(24),
                    digits: !no_digits,
                    symbols: !no_symbols,
                    avoid_ambiguous: !allow_ambiguous,
                }
            };
            let password = vp_core::generate::generate(&recipe)?;
            if raw {
                let mut stdout = std::io::stdout().lock();
                stdout
                    .write_all(password.expose().as_bytes())
                    .and_then(|_| stdout.write_all(b"\n"))
                    .map_err(|_| Failure::new("Could not write generated password"))?;
                Ok(0)
            } else {
                let entropy = vp_core::generate::entropy(&recipe).round() as u64;
                print(&serde_json::json!({
                    "password": password,
                    "entropyBits": entropy,
                    "recipe": recipe,
                }))
            }
        }
        Commands::Create(CreateCommands::ApiCredential {
            title,
            vault,
            account,
            source,
            url,
            notes,
            purpose,
        }) => {
            if title.trim().is_empty() || vault.trim().is_empty() {
                return Err(Failure::new(
                    "A non-empty --title and explicit --vault are required",
                ));
            }
            let source = input::source(source.clipboard, source.stdin)?;
            let raw = input::read(source, "credential", "nothing was created")?;
            // Strip one terminal line ending for pipe/clipboard convenience; other whitespace may be meaningful.
            let value = raw.expose();
            let value = Secret::new(
                value
                    .strip_suffix('\n')
                    .map(|v| v.strip_suffix('\r').unwrap_or(v))
                    .unwrap_or(value)
                    .to_string(),
            );
            let destination = Destination {
                title: title.trim().into(),
                vault: vault.trim().into(),
                account,
                url,
                notes,
            };
            print(&client::call(Request::CreateApiCredential {
                destination,
                value,
                purpose: purpose.purpose,
            })?)
        }
        Commands::Request {
            title,
            vault,
            account,
            url,
            notes,
            fields,
            replace,
            purpose,
        } => {
            if !fields.is_empty() {
                if url.is_some() || notes.is_some() || account.is_some() {
                    return Err(Failure::new(
                        "--url, --notes and --account go with a single secret, not --field",
                    ));
                }
                return print(&client::call(Request::RequestFields {
                    item: title.trim().into(),
                    vault: vault.trim().into(),
                    fields,
                    replace,
                    purpose: purpose.purpose,
                })?);
            }
            let destination = Destination {
                title: title.trim().into(),
                vault: vault.trim().into(),
                account,
                url,
                notes,
            };
            print(&client::call(Request::RequestSecret {
                destination,
                purpose: purpose.purpose,
            })?)
        }
        Commands::Password {
            item,
            vault,
            account,
            source,
            apply,
            repair_imported_fields,
            purpose,
        } => {
            if repair_imported_fields && !apply {
                return Err(Failure::new("--repair-imported-fields requires --apply"));
            }
            let source = input::source(source.clipboard, source.stdin)?;
            // Passwords are exact strings: unlike API credentials, never trim a newline.
            let value = input::read(source, "password", "nothing was changed")?;
            let request = PasswordRequest {
                item,
                vault,
                account,
                apply,
                repair_imported_fields,
            };
            print(&client::call(Request::Password {
                request,
                value,
                purpose: purpose.purpose,
            })?)
        }
        Commands::Agent(AgentCommands::Create {
            name,
            vaults,
            ops,
            days,
            purpose,
        }) => {
            let operations = ops
                .iter()
                .map(|o| match o.trim() {
                    "run" => Ok(Operation::Run),
                    "materialize" => Ok(Operation::Materialize),
                    "reveal" => Ok(Operation::Reveal),
                    "write" => Ok(Operation::Write),
                    other => Err(Failure::new(format!(
                        "Unknown operation \"{other}\"; use run, materialize, reveal or write"
                    ))),
                })
                .collect::<Result<Vec<_>, _>>()?;
            print(&client::call(Request::CreateToken {
                name,
                vaults,
                operations,
                days,
                purpose: purpose.purpose,
            })?)
        }
        Commands::Agent(AgentCommands::List) => print(&client::call(Request::Tokens)?),
        Commands::Agent(AgentCommands::Revoke { id }) => {
            print(&client::call(Request::RevokeToken { id })?)
        }
        Commands::Grant(GrantCommands::List) => print(&client::call(Request::Grants)?),
        Commands::Grant(GrantCommands::Revoke { id, all }) => {
            print(&client::call(Request::Revoke { id, all })?)
        }
        Commands::Vault(VaultCommands::Create { name, purpose }) => {
            print(&client::call(Request::CreateVault {
                name,
                purpose: purpose.purpose,
            })?)
        }
        Commands::Log { limit } => print(&client::call(Request::Log { limit })?),
        Commands::Quick => {
            let result = client::call(Request::OpenApp { quick: true })?;
            if result.get("running").and_then(Value::as_bool) == Some(true) {
                vp_core::paths::focus_app_window();
            }
            print(&result)
        }
        Commands::App => {
            let result = client::call(Request::OpenApp { quick: false })?;
            if result.get("running").and_then(Value::as_bool) == Some(true) {
                vp_core::paths::focus_app_window();
            }
            print(&result)
        }
        Commands::Status => match client::connect(false) {
            Ok(stream) => print(&client::call_with(stream, Request::Status)?),
            Err(_) => print(&serde_json::json!({ "running": false })),
        },
        Commands::Init => print(&client::call(Request::InitVault)?),
        Commands::Unlock => {
            let password = read_password("VisiPass master password: ")?;
            print(&client::call(Request::Unlock { password })?)
        }
        Commands::Lock { full } => match client::connect(false) {
            Ok(stream) => print(&client::call_with(stream, Request::LockVault { full })?),
            Err(_) => print(&serde_json::json!({ "locked": true, "full": true })),
        },
        Commands::EmergencyKit => print(&client::call(Request::EmergencyKit)?),
        Commands::ChangePassword => print(&client::call(Request::ChangePassword)?),
        Commands::KamalFetch {
            from,
            allow_empty,
            secrets,
            purpose,
        } => {
            let planned = vp_core::kamal::plan(from.as_deref(), &secrets)?;
            vp_core::kamal::check_allowed(&planned, &allow_empty)?;
            let refs: Vec<SecretRef> = planned.iter().map(|(_, r)| r.clone()).collect();
            let values = resolve(
                &refs,
                Usage::Reveal,
                Some(purpose.purpose.unwrap_or_else(|| "Kamal deploy".into())),
            )?;
            let pairs: Vec<(&str, &str)> = planned
                .iter()
                .map(|(name, reference)| (name.as_str(), values[reference].expose()))
                .collect();
            vp_core::kamal::check_empty(&pairs, &allow_empty)?;
            let output = vp_core::kamal::fetch_output(&pairs);
            let mut stdout = std::io::stdout().lock();
            let _ = stdout
                .write_all(output.as_bytes())
                .and_then(|_| stdout.write_all(b"\n"))
                .and_then(|_| stdout.flush());
            Ok(0)
        }
        Commands::AutoLock {
            minutes,
            screen_lock,
        } => print(&client::call(Request::AutoLock {
            minutes,
            screen_lock: screen_lock.map(|s| s == "on"),
        })?),
        Commands::Phone(command) => print(&client::call(match command {
            PhoneCommands::Pair { endpoint } => Request::PhonePair { endpoint },
            PhoneCommands::List => Request::Phones,
            PhoneCommands::Remove { phone } => Request::PhoneRemove { phone },
            PhoneCommands::Unlock { command } => match command {
                None => Request::PhoneUnlock {
                    days: None,
                    off: false,
                },
                Some(PhoneUnlockCommands::On { days }) => Request::PhoneUnlock {
                    days: Some(days),
                    off: false,
                },
                Some(PhoneUnlockCommands::Off) => Request::PhoneUnlock {
                    days: None,
                    off: true,
                },
            },
        })?),
        Commands::QuickUnlock(command) => {
            let hours = match command {
                QuickUnlockCommands::On { hours } => Some(hours),
                QuickUnlockCommands::Off => None,
            };
            print(&client::call(Request::QuickUnlock { hours })?)
        }
        Commands::Import(ImportCommands::Op { vault }) => {
            print(&client::call(Request::ImportOp { vault })?)
        }
        Commands::Import(ImportCommands::Proton { file }) => {
            let path = std::path::absolute(&file)
                .map_err(|_| Failure::new(format!("{} is not a usable path", file.display())))?;
            print(&client::call(Request::ImportProton {
                path: path.to_string_lossy().into_owned(),
            })?)
        }
        Commands::Sync { command } => {
            let place = |folder: PathBuf, flags: BucketFlags| {
                use vp_core::bucket::{BucketConfig, SyncPlace};
                let text = folder.to_string_lossy();
                if text.starts_with("s3://") {
                    return BucketConfig::parse(
                        &text,
                        flags.endpoint.as_deref(),
                        flags.region.as_deref(),
                    )
                    .map(|bucket| SyncPlace::Bucket { bucket })
                    .map_err(Failure::new);
                }
                if flags.endpoint.is_some() || flags.region.is_some() {
                    return Err(Failure::new(
                        "--endpoint and --region are for an s3://bucket address",
                    ));
                }
                std::path::absolute(&folder)
                    .map(|p| SyncPlace::Folder {
                        path: p.to_string_lossy().into_owned(),
                    })
                    .map_err(|_| Failure::new(format!("{} is not a usable path", folder.display())))
            };
            print(&client::call(
                match command.unwrap_or(SyncCommands::Status) {
                    SyncCommands::Status => Request::Sync { now: false },
                    SyncCommands::Now => Request::Sync { now: true },
                    SyncCommands::Setup { folder, bucket } => Request::SyncSetup {
                        place: place(folder, bucket)?,
                    },
                    SyncCommands::Join { folder, bucket } => Request::SyncJoin {
                        place: place(folder, bucket)?,
                    },
                    SyncCommands::Off => Request::SyncOff,
                },
            )?)
        }
        Commands::Doctor => print(&doctor::doctor()),
        Commands::Mcp => mcp::serve(),
        Commands::Browser(BrowserCommands::Install) => print(&native_host::install()?),
        Commands::Daemon { stop, restart } => daemon(stop, restart),
    }
}

pub struct ImportOptions {
    pub vault: String,
    pub account: Option<String>,
    pub prefix: Option<String>,
    pub only: Vec<String>,
    pub except: Vec<String>,
    pub all: bool,
    pub dry_run: bool,
    pub purpose: Option<String>,
}

/// Moves secret-looking plaintext values into the vault and rewrites them as
/// references. Shared by `vp env import` and the MCP server. Never returns values.
pub fn env_import(file: &Path, o: ImportOptions) -> Result<Value, Failure> {
    let content = read_text(file)?;
    let lines = env::parse_env(&content);
    let prefix = o.prefix.unwrap_or_else(|| project_name(&absolute(file)));
    let mut chosen: Vec<(String, Secret)> = Vec::new();
    let mut kept = Vec::new();
    for line in &lines {
        if let env::EnvLine::Literal {
            var: Some((name, value)),
            ..
        } = line
        {
            let wanted = if !o.only.is_empty() {
                o.only.contains(name)
            } else {
                o.all || env::looks_secret(name, value)
            } && !o.except.contains(name)
                && !value.trim().is_empty();
            if wanted && !chosen.iter().any(|(n, _)| n == name) {
                chosen.push((name.clone(), Secret::new(value.clone())));
            } else if !wanted {
                kept.push(name.clone());
            }
        }
    }
    let titled: Vec<(String, String)> = chosen
        .iter()
        .map(|(n, _)| (n.clone(), format!("{prefix} {n}")))
        .collect();
    if o.dry_run || chosen.is_empty() {
        let would: Vec<Value> = titled
            .iter()
            .map(|(n, t)| serde_json::json!({ "name": n, "title": t }))
            .collect();
        return Ok(
            serde_json::json!({ "vault": o.vault, "wouldImport": would, "kept": kept, "dryRun": true }),
        );
    }
    let entries = chosen
        .into_iter()
        .zip(&titled)
        .map(|((name, value), (_, title))| vp_core::ipc::ImportEntry {
            name,
            title: title.clone(),
            value,
        })
        .collect();
    let result = client::call(Request::ImportEnv {
        vault: o.vault,
        account: o.account,
        entries,
        purpose: o.purpose,
    })?;
    let mut replacements = HashMap::new();
    for done in result["imported"].as_array().into_iter().flatten() {
        if let (Some(name), Some(reference)) = (done["name"].as_str(), done["ref"].as_str()) {
            replacements.insert(name.to_string(), SecretRef::parse(reference)?);
        }
    }
    if !replacements.is_empty() {
        write_keeping_mode(file, &env::rewrite(&content, &replacements))?;
    }
    eprintln!(
        "Moved {} secret{} into the vault and rewrote them as references in {}. Run commands with: vp env run {} -- <command>",
        replacements.len(),
        if replacements.len() == 1 { "" } else { "s" },
        file.display(),
        file.display()
    );
    Ok(
        serde_json::json!({ "imported": result["imported"], "failed": result["failed"], "kept": kept }),
    )
}

/// The git repository's name for a file, else its directory's name.
fn project_name(file: &Path) -> String {
    let dir = file.parent().unwrap_or(Path::new("."));
    dir.ancestors()
        .find(|d| d.join(".git").exists())
        .unwrap_or(dir)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("project")
        .to_string()
}

/// Replaces a file atomically, keeping its permissions.
fn write_keeping_mode(target: &Path, contents: &str) -> Result<(), Failure> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(target)
        .map(|m| m.permissions().mode())
        .unwrap_or(0o600);
    let dir = target
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = target.file_name().and_then(|n| n.to_str()).unwrap_or("env");
    let temporary = dir.join(format!(".{name}.{}.tmp", std::process::id()));
    let result = (|| {
        std::fs::write(&temporary, contents)?;
        std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(mode))?;
        std::fs::rename(&temporary, target)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result.map_err(|e| {
        Failure::new(format!(
            "Could not rewrite {}: {}",
            target.display(),
            e.kind()
        ))
    })
}

fn unique(refs: impl Iterator<Item = SecretRef>) -> Vec<SecretRef> {
    let mut out: Vec<SecretRef> = Vec::new();
    for r in refs {
        if !out.contains(&r) {
            out.push(r);
        }
    }
    out
}

fn daemon(stop: bool, restart: bool) -> Result<i32, Failure> {
    if stop || restart {
        if let Ok(stream) = client::connect(false) {
            let status = client::call_with(stream, Request::Status)?;
            let pid = status
                .get("pid")
                .and_then(Value::as_i64)
                .ok_or_else(|| Failure::new("visipassd did not report its PID"))?;
            unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while client::connect(false).is_ok() && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            eprintln!("Stopped visipassd");
        }
        if stop {
            return Ok(0);
        }
    }
    use std::os::unix::process::CommandExt;
    let error = std::process::Command::new(client::daemon_program()).exec();
    Err(Failure::new(format!(
        "Could not run visipassd: {}",
        error.kind()
    )))
}

fn main() {
    // Chrome starts native-messaging hosts with the extension's origin as the only argument.
    if let Some(origin) = std::env::args()
        .nth(1)
        .filter(|a| a.starts_with("chrome-extension://"))
    {
        std::process::exit(native_host::serve(&origin));
    }
    let cli = Cli::parse();
    let code = match execute(cli.command) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("visipass: {e}");
            1
        }
    };
    std::process::exit(code);
}
