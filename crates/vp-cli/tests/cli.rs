//! End to end: the real `vp` binary against an in-process visipassd, a
//! scripted approver and a fake `op`. Every test asserts that the fictional
//! sentinel secrets never reach stdout, stderr, op's argv or the access log
//! unless the command's purpose is to deliver them.

#[path = "../../vp-sync/tests/support/fake_s3.rs"]
mod fake_s3;

use std::collections::VecDeque;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use vp_core::Failure;
use vp_daemon::Daemon;
use vp_daemon::approval::{Approver, Prompt};
use vp_daemon::grants::Decision;
use vp_daemon::routed::{Routed, WindowUnlock};
use vp_op::OpBackend;

const OPENAI: &str = "sentinel-openai-1234567890";
const STRIPE: &str = "sentinel-stripe-abcdefghij";
const NEW_KEY: &str = "sentinel-new-key-zyxwvuts";
const LOGIN: &str = "sentinel-login-password-42";
const SENTINELS: [&str; 4] = [OPENAI, STRIPE, NEW_KEY, LOGIN];

const FAKE_OP: &str = r#"#!/usr/bin/env python3
import json, os, sys
DIR = "__DIR__"
args = sys.argv[1:]
stdin = sys.stdin.read() if not sys.stdin.isatty() else ""
with open(os.path.join(DIR, "calls.jsonl"), "a") as f:
    f.write(json.dumps({"args": args, "stdin": stdin}) + "\n")
V = {"id": "vvvvvvvvvvvvvvvvvvvvvvvvvv", "name": "Dev"}
def item(i, title, value):
    return {"id": i * 26, "title": title, "category": "API_CREDENTIAL", "vault": V, "tags": [],
            "fields": [{"id": "credential", "type": "CONCEALED", "label": "credential", "value": value,
                        "reference": "op://Dev/" + title + "/credential"}]}
ITEMS = [item("o", "OpenAI API Key", "__OPENAI__"), item("s", "Stripe API Key", "__STRIPE__")]
ITEMS[1]["urls"] = [{"href": "https://dashboard.stripe.com", "primary": True}]  # a key saved with a website
ITEMS.append({"id": "l" * 26, "title": "Stripe Dashboard", "category": "LOGIN", "vault": V, "tags": [],
              "urls": [{"href": "https://dashboard.stripe.com/login", "primary": True}],
              "additional_information": "me@example.com",
              "fields": [{"id": "username", "type": "STRING", "purpose": "USERNAME", "label": "username", "value": "me@example.com"},
                         {"id": "password", "type": "CONCEALED", "purpose": "PASSWORD", "label": "password", "value": "__LOGIN__",
                          "reference": "op://Dev/Stripe Dashboard/password"}]})
VALUES = {f["reference"]: f["value"] for it in ITEMS for f in it["fields"] if "reference" in f}
store = os.path.join(DIR, "created.json")
if args[:2] == ["item", "list"]:
    listed = [{k: it[k] for k in ("id", "title", "category", "vault", "tags", "urls", "additional_information") if k in it} for it in ITEMS]
    if os.path.exists(store):
        c = json.load(open(store))
        listed.append({k: c[k] for k in ("id", "title", "category", "vault")})
    print(json.dumps(listed))
elif args[:2] == ["vault", "list"]:
    vaults = os.path.join(DIR, "vaults.json")
    print(json.dumps([V] + (json.load(open(vaults)) if os.path.exists(vaults) else [])))
elif args[:2] == ["vault", "create"]:
    vaults = os.path.join(DIR, "vaults.json")
    made = json.load(open(vaults)) if os.path.exists(vaults) else []
    vault = {"id": "n" * 26, "name": args[2], "content_version": 1}
    json.dump(made + [vault], open(vaults, "w"))
    print(json.dumps(vault))
elif args[:3] == ["item", "get", "-"]:
    wanted = {e["id"] for e in json.loads(stdin)}
    for it in ITEMS:
        if it["id"] in wanted:
            print(json.dumps(it))
elif args[0] == "run":
    n = int(args[-1])
    refs = [os.environ["VISIPASS_SECRET_%d" % i] for i in range(n)]
    if any(r not in VALUES for r in refs):
        sys.stderr.write("fake op: could not resolve a reference")
        sys.exit(1)
    print(json.dumps([VALUES[r] for r in refs]), end="")
elif args[:2] == ["item", "create"]:
    t = json.loads(stdin)
    t.update({"id": "c" * 26, "vault": V})
    json.dump(t, open(store, "w"))
    print(json.dumps({k: t[k] for k in ("id", "title", "category", "vault")}))
elif args[:2] == ["item", "get"] and "--reveal" in args:
    known = [it for it in ITEMS if it["id"] == args[2]]
    print(json.dumps(known[0] if known else json.load(open(store))))
else:
    sys.stderr.write("fake op: unexpected " + " ".join(args))
    sys.exit(2)
"#;

/// Answers prompts from a script and counts them; keeps the pages it was asked to show.
#[derive(Clone)]
struct Scripted(
    Arc<Mutex<(VecDeque<Decision>, usize)>>,
    Arc<Mutex<Vec<String>>>,
    /// What the next pastes type, before falling back to NEW_KEY.
    Arc<Mutex<VecDeque<String>>>,
    /// Every approval prompt shown, in order.
    Arc<Mutex<Vec<Prompt>>>,
);

impl Scripted {
    fn asked(&self) -> usize {
        self.0.lock().unwrap().1
    }
}

impl Approver for Scripted {
    fn method(&self) -> &'static str {
        "scripted"
    }
    async fn ask(&self, prompt: &Prompt) -> Result<Decision, Failure> {
        self.3.lock().unwrap().push(prompt.clone());
        let mut state = self.0.lock().unwrap();
        state.1 += 1;
        Ok(state.0.pop_front().unwrap_or(Decision::Deny))
    }
    // Pastes NEW_KEY when the next scripted decision allows, nothing when it denies.
    async fn paste(&self, prompt: &Prompt) -> Result<Option<vp_core::secret::Secret>, Failure> {
        self.3.lock().unwrap().push(prompt.clone());
        let mut state = self.0.lock().unwrap();
        state.1 += 1;
        Ok(match state.0.pop_front() {
            Some(Decision::Deny) | None => None,
            Some(_) => Some(vp_core::secret::Secret::new(
                self.2
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or_else(|| NEW_KEY.to_string()),
            )),
        })
    }
    async fn show_page(&self, html: &str) -> Result<(), Failure> {
        self.1.lock().unwrap().push(html.to_string());
        Ok(())
    }
    // Quick unlock's presence check: allowed, dismissed when denied, unavailable when unscripted.
    async fn confirm_presence(&self) -> vp_native::Presence {
        let mut state = self.0.lock().unwrap();
        state.1 += 1;
        match state.0.pop_front() {
            Some(Decision::Deny) => vp_native::Presence::Dismissed,
            Some(_) => vp_native::Presence::Confirmed,
            None => vp_native::Presence::Unavailable,
        }
    }
}

/// The requester as the human at a terminal would be, whoever runs the tests.
fn as_human(pid: u32) -> vp_daemon::procinfo::Requester {
    let mut requester = vp_daemon::procinfo::identify(pid);
    requester.agent = None;
    requester.seated = true;
    // Under a real agent (these tests often run in one) the project was the agent's.
    if let Some(cwd) = vp_daemon::procinfo::working_dir(pid) {
        requester.project = vp_daemon::procinfo::project_of(&cwd);
    }
    requester
}

fn as_agent(pid: u32) -> vp_daemon::procinfo::Requester {
    let mut requester = vp_daemon::procinfo::identify(pid);
    requester.agent = Some("Claude Code".into());
    requester.origin = None;
    requester
}

fn as_detached(pid: u32) -> vp_daemon::procinfo::Requester {
    let mut requester = vp_daemon::procinfo::identify(pid);
    requester.agent = None;
    requester.seated = false;
    requester.origin = None;
    requester
}

struct World {
    dir: tempfile::TempDir,
    approver: Scripted,
}

impl World {
    fn new(decisions: &[Decision]) -> Self {
        Self::start_as(decisions, false, false, as_human)
    }

    /// With VisiPass's own vault in front of the fake 1Password.
    fn native(decisions: &[Decision]) -> Self {
        Self::start_as(decisions, true, false, as_human)
    }

    /// Where the test stands in for the browser that starts the extension's host.
    fn browser(decisions: &[Decision]) -> Self {
        Self::start_as(decisions, false, true, as_human)
    }

    /// Both: VisiPass's own vault, and the browser.
    fn native_browser(decisions: &[Decision]) -> Self {
        Self::start_as(decisions, true, true, as_human)
    }

    /// The fake 1Password, asked by a coding agent.
    fn agent(decisions: &[Decision]) -> Self {
        Self::start_as(decisions, false, false, as_agent)
    }

    /// VisiPass's own vault, asked by a coding agent.
    fn native_agent(decisions: &[Decision]) -> Self {
        Self::start_as(decisions, true, false, as_agent)
    }

    /// VisiPass's own vault, asked by a detached process (no terminal seat, no known agent).
    fn native_detached(decisions: &[Decision]) -> Self {
        Self::start_as(decisions, true, false, as_detached)
    }

    fn start_as(
        decisions: &[Decision],
        native: bool,
        browser: bool,
        identify: fn(u32) -> vp_daemon::procinfo::Requester,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let op = dir.path().join("op");
        let script = FAKE_OP
            .replace("__DIR__", dir.path().to_str().unwrap())
            .replace("__OPENAI__", OPENAI)
            .replace("__STRIPE__", STRIPE)
            .replace("__LOGIN__", LOGIN);
        std::fs::write(&op, script).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&op, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::create_dir(dir.path().join("state")).unwrap();

        let approver = Scripted(
            Arc::new(Mutex::new((decisions.iter().copied().collect(), 0))),
            Arc::default(),
            Arc::default(),
            Arc::default(),
        );
        let socket = dir.path().join("vp.sock");
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let state = dir.path().join("state");
        let daemon_approver = approver.clone();
        let data = dir.path().join("data");
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Runtime::new().unwrap();
            runtime.block_on(async move {
                let listener = vp_ipc::Listener::bind(&vp_ipc::Address(socket.clone())).unwrap();
                let op = OpBackend::with_program(op, vec!["helper".into()]);
                if native {
                    let paths = vp_native::Paths {
                        vault: data.join("vault.vpdb"),
                        secret_key: data.join("secret-key"),
                        sequence: state.join("sequence"),
                        settings: state.join("vault-settings.json"),
                    };
                    let native = vp_native::NativeBackend::with_params(
                        paths,
                        WindowUnlock(daemon_approver.clone()),
                        vp_crypto::KdfParams {
                            m_kib: 65_536,
                            t: 1,
                            p: 1,
                        },
                    );
                    // Never the real relay.
                    let phones = vp_daemon::phones::Phones::with_relay(
                        native.clone(),
                        0,
                        "https://relay.invalid".into(),
                    );
                    let backend = Routed { op, native };
                    let daemon = Arc::new(
                        Daemon::new(backend, daemon_approver, &state, socket)
                            .with_browser_host(if browser { |_| true } else { |_| false })
                            .with_identify(identify)
                            .with_phones(phones),
                    );
                    ready_tx.send(()).unwrap();
                    daemon.serve(listener).await;
                } else {
                    let daemon = Arc::new(
                        Daemon::new(op, daemon_approver, &state, socket)
                            .with_browser_host(if browser { |_| true } else { |_| false })
                            .with_identify(identify),
                    );
                    ready_tx.send(()).unwrap();
                    daemon.serve(listener).await;
                }
            });
        });
        ready_rx.recv().unwrap();
        World { dir, approver }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn vp(&self, args: &[&str], stdin: Option<&str>) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_vp"))
            .args(args)
            .current_dir(self.dir.path())
            .env("VISIPASS_SOCKET", self.path("vp.sock"))
            .env("VISIPASS_STATE_DIR", self.path("state"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut pipe = child.stdin.take().unwrap();
        pipe.write_all(stdin.unwrap_or("").as_bytes()).unwrap();
        drop(pipe);
        child.wait_with_output().unwrap()
    }

    fn calls(&self) -> Vec<serde_json::Value> {
        std::fs::read_to_string(self.path("calls.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    /// No sentinel in op's argv, ever, or in the access log.
    fn assert_contained(&self) {
        for call in self.calls() {
            let args = call["args"].to_string();
            for s in SENTINELS {
                assert!(!args.contains(s), "secret in op argv: {args}");
            }
        }
        let log = std::fs::read_to_string(self.path("state/access.log")).unwrap_or_default();
        for s in SENTINELS {
            assert!(!log.contains(s), "secret in access log");
        }
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn clean(output: &Output) {
    for s in SENTINELS {
        assert!(
            !text(&output.stdout).contains(s),
            "secret on stdout: {}",
            text(&output.stdout)
        );
        assert!(
            !text(&output.stderr).contains(s),
            "secret on stderr: {}",
            text(&output.stderr)
        );
    }
}

fn json(output: &Output) -> serde_json::Value {
    assert!(
        output.status.success(),
        "vp failed: {}",
        text(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn find_batches_into_one_listing_and_one_detail_fetch() {
    let world = World::new(&[]);
    let out = world.vp(&["find", "openai", "strpe"], None);
    clean(&out);
    let result = json(&out);
    assert_eq!(
        result["matches"][0]["ref"],
        "op://Dev/OpenAI API Key/credential"
    );
    assert_eq!(result["suggestions"][0]["title"], "Stripe API Key");
    let calls = world.calls();
    assert_eq!(calls.len(), 2, "{calls:?}");
    assert_eq!(
        world.approver.asked(),
        0,
        "discovery needs no VisiPass approval"
    );
    world.assert_contained();
}

#[test]
fn the_log_names_the_process_and_project_that_asked() {
    // The daemon learns both from the socket peer, which differs per platform.
    let world = World::new(&[]);
    // Its own project, whatever the temporary directory sits in.
    std::fs::create_dir(world.path(".git")).unwrap();
    json(&world.vp(&["find", "openai"], None));
    let log = std::fs::read_to_string(world.path("state/access.log")).unwrap();
    let entry: serde_json::Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
    assert_ne!(entry["pid"], 0, "{entry}");
    let root = world.dir.path().canonicalize().unwrap();
    assert_eq!(entry["project"], root.to_str().unwrap(), "{entry}");
}

#[test]
fn run_masks_output_and_a_standing_grant_skips_the_prompt() {
    let world = World::new(&[Decision::Always]);
    let args = [
        "run",
        "--env",
        "KEY=op://Dev/OpenAI API Key/credential",
        "--",
        "sh",
        "-c",
        "echo key=$KEY; echo err=$KEY >&2",
    ];
    let out = world.vp(&args, None);
    assert!(out.status.success(), "{}", text(&out.stderr));
    clean(&out);
    assert_eq!(text(&out.stdout), "key=<vp:KEY>\n");
    assert_eq!(text(&out.stderr), "err=<vp:KEY>\n");
    assert_eq!(world.approver.asked(), 1);

    let again = world.vp(&args, None);
    clean(&again);
    assert_eq!(world.approver.asked(), 1, "covered by the grant");

    // vp:// spells the same reference, so the grant covers it too.
    let spelled = world.vp(
        &[
            "run",
            "--env",
            "KEY=vp://Dev/OpenAI API Key/credential",
            "--",
            "true",
        ],
        None,
    );
    assert!(spelled.status.success(), "{}", text(&spelled.stderr));
    assert_eq!(
        world.approver.asked(),
        1,
        "vp:// is covered by the op:// grant"
    );

    let grants = json(&world.vp(&["grant", "list"], None));
    assert_eq!(grants["grants"].as_array().unwrap().len(), 1);
    assert_eq!(grants["grants"][0]["operations"][0], "run");

    // A new reference is outside the grant, so the human is asked again (and denies).
    let other = world.vp(
        &[
            "run",
            "--env",
            "S=op://Dev/Stripe API Key/credential",
            "--",
            "true",
        ],
        None,
    );
    assert!(!other.status.success());
    assert!(text(&other.stderr).contains("denied"));
    assert_eq!(world.approver.asked(), 2);
    world.assert_contained();
}

/// Starts `vp run` for each reference at once, as an agent session starting
/// several MCP servers does, and waits for them all.
fn runs_at_once(world: &World, refs: &[&str]) -> Vec<Output> {
    let children: Vec<_> = refs
        .iter()
        .map(|r| {
            Command::new(env!("CARGO_BIN_EXE_vp"))
                .args(["run", "--env", &format!("K={r}"), "--", "true"])
                .current_dir(world.dir.path())
                .env("VISIPASS_SOCKET", world.path("vp.sock"))
                .env("VISIPASS_STATE_DIR", world.path("state"))
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    children
        .into_iter()
        .map(|c| c.wait_with_output().unwrap())
        .collect()
}

const OPENAI_REF: &str = "op://Dev/OpenAI API Key/credential";
const STRIPE_REF: &str = "op://Dev/Stripe API Key/credential";
const LOGIN_REF: &str = "op://Dev/Stripe Dashboard/password";

#[test]
fn one_agent_sessions_requests_at_once_share_one_prompt() {
    let world = World::agent(&[Decision::Task]);
    let outs = runs_at_once(&world, &[OPENAI_REF, STRIPE_REF, LOGIN_REF]);
    for out in &outs {
        assert!(out.status.success(), "{}", text(&out.stderr));
        clean(out);
    }
    assert_eq!(world.approver.asked(), 1, "one prompt for the three");
    let prompt = world.approver.3.lock().unwrap()[0].clone();
    assert_eq!(prompt.action, "inject 3 secrets into 3 commands");
    assert_eq!(prompt.secrets.len(), 3);
    assert_eq!(
        prompt
            .details
            .iter()
            .filter(|(l, _)| l.starts_with("Command "))
            .count(),
        3,
        "every command shown: {:?}",
        prompt.details
    );
    // Each got its own grant, covering only its own reference.
    let grants = json(&world.vp(&["grant", "list"], None));
    let grants = grants["grants"].as_array().unwrap();
    assert_eq!(grants.len(), 3);
    assert!(
        grants
            .iter()
            .all(|g| g["refs"].as_array().unwrap().len() == 1)
    );
    // Each request is its own log entry.
    let log = std::fs::read_to_string(world.path("state/access.log")).unwrap();
    assert_eq!(
        log.lines().filter(|l| l.contains("\"run\"")).count(),
        3,
        "{log}"
    );
    world.assert_contained();
}

#[test]
fn denying_a_shared_prompt_denies_every_request_in_it() {
    let world = World::agent(&[Decision::Deny]);
    let outs = runs_at_once(&world, &[OPENAI_REF, STRIPE_REF]);
    for out in &outs {
        assert!(!out.status.success());
        assert!(
            text(&out.stderr).contains("denied"),
            "{}",
            text(&out.stderr)
        );
    }
    assert_eq!(world.approver.asked(), 1);
    assert_eq!(
        json(&world.vp(&["grant", "list"], None))["grants"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
}

#[test]
fn the_persons_own_commands_are_asked_about_one_at_a_time() {
    let world = World::new(&[Decision::Once, Decision::Once]);
    let outs = runs_at_once(&world, &[OPENAI_REF, STRIPE_REF]);
    for out in &outs {
        assert!(out.status.success(), "{}", text(&out.stderr));
    }
    assert_eq!(
        world.approver.asked(),
        2,
        "no agent session to share a prompt"
    );
}

#[test]
fn run_passes_the_exit_code_and_strips_tokens() {
    let world = World::new(&[Decision::Once]);
    let out = Command::new(env!("CARGO_BIN_EXE_vp"))
        .args([
            "run",
            "--env",
            "KEY=op://Dev/OpenAI API Key/credential",
            "--",
            "sh",
            "-c",
            "test -z \"$OP_SERVICE_ACCOUNT_TOKEN$OP_SESSION_my\" && exit 7",
        ])
        .env("VISIPASS_SOCKET", world.path("vp.sock"))
        .env("OP_SERVICE_ACCOUNT_TOKEN", "ops_fake")
        .env("OP_SESSION_my", "session_fake")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(7), "{}", text(&out.stderr));
}

#[test]
fn denied_read_reveals_nothing() {
    let world = World::new(&[Decision::Deny]);
    let out = world.vp(&["read", "op://Dev/OpenAI API Key/credential"], None);
    assert_eq!(out.status.code(), Some(1));
    clean(&out);
    assert!(text(&out.stderr).starts_with("visipass: The human denied"));
    assert!(
        world.calls().is_empty(),
        "op is never called before approval"
    );
    let log = json(&world.vp(&["log"], None));
    assert_eq!(log["intact"], true);
    assert!(
        log["entries"][0]["outcome"]
            .as_str()
            .unwrap()
            .contains("denied")
    );
}

#[test]
fn read_is_the_explicit_way_to_see_a_value() {
    let world = World::new(&[Decision::Once]);
    let out = world.vp(
        &[
            "read",
            "op://Dev/OpenAI API Key/credential",
            "--purpose",
            "debug",
        ],
        None,
    );
    assert_eq!(text(&out.stdout), OPENAI);
    world.assert_contained();
}

#[test]
fn env_files_resolve_with_one_approval() {
    let world = World::new(&[Decision::Once, Decision::Once]);
    let template = world.path("app.env.tpl");
    let w = world.vp(
        &[
            "env",
            "write",
            template.to_str().unwrap(),
            "A=op://Dev/OpenAI API Key/credential",
            "B=op://Dev/Stripe API Key/credential",
        ],
        None,
    );
    assert!(w.status.success());
    std::fs::OpenOptions::new()
        .append(true)
        .open(&template)
        .unwrap()
        .write_all(b"PLAIN=visible\n")
        .unwrap();

    let run = world.vp(
        &[
            "env",
            "run",
            template.to_str().unwrap(),
            "--",
            "sh",
            "-c",
            "echo $A $B $PLAIN",
        ],
        None,
    );
    clean(&run);
    assert_eq!(text(&run.stdout), "<vp:A> <vp:B> visible\n");

    let target = world.path(".env");
    let resolved = world.vp(
        &[
            "env",
            "resolve",
            template.to_str().unwrap(),
            "--output",
            target.to_str().unwrap(),
        ],
        None,
    );
    clean(&resolved);
    assert!(text(&resolved.stderr).contains("plaintext"));
    let content = std::fs::read_to_string(&target).unwrap();
    assert!(content.contains(&format!("A=\"{OPENAI}\"")));
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        world.approver.asked(),
        2,
        "one prompt per command, not per reference"
    );
    let runs = world
        .calls()
        .iter()
        .filter(|c| c["args"][0] == "run")
        .count();
    assert_eq!(runs, 2, "one op run per command");
    world.assert_contained();
}

#[test]
fn create_sends_the_value_on_stdin_only_and_verifies() {
    let world = World::new(&[Decision::Once]);
    let out = world.vp(
        &[
            "create",
            "api-credential",
            "--title",
            "New Key",
            "--vault",
            "Dev",
            "--stdin",
        ],
        Some(&format!("{NEW_KEY}\n")),
    );
    clean(&out);
    let receipt = json(&out);
    assert_eq!(receipt["verified"], true);
    assert_eq!(
        receipt["ref"],
        format!("op://{}/{}/credential", "v".repeat(26), "c".repeat(26))
    );
    let create = world
        .calls()
        .into_iter()
        .find(|c| c["args"][1] == "create")
        .unwrap();
    assert!(
        create["stdin"].as_str().unwrap().contains(NEW_KEY),
        "value travels on stdin"
    );
    let stored: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(world.path("created.json")).unwrap())
            .unwrap();
    assert_eq!(
        stored["fields"][0]["value"], NEW_KEY,
        "one trailing newline stripped"
    );
    world.assert_contained();

    let duplicate = world.vp(
        &[
            "create",
            "api-credential",
            "--title",
            "new key",
            "--vault",
            "Dev",
            "--stdin",
        ],
        Some("other-value-123"),
    );
    assert!(!duplicate.status.success());
}

#[test]
fn create_refuses_a_value_as_an_argument_or_from_a_missing_source() {
    let world = World::new(&[]);
    let out = world.vp(
        &["create", "api-credential", "--title", "T", "--vault", "Dev"],
        None,
    );
    assert!(text(&out.stderr).contains("exactly one of --clipboard or --stdin"));
    let out = world.vp(
        &["run", "--env", &format!("K={OPENAI}"), "--", "true"],
        None,
    );
    assert!(!out.status.success());
    clean(&out);
}

#[test]
fn app_only_requests_are_refused_on_the_public_socket() {
    use std::io::{BufRead, BufReader};
    let world = World::new(&[]);
    for request in [
        serde_json::json!({"type": "item", "id": "o".repeat(26), "vault": "Dev"}),
        serde_json::json!({"type": "items"}),
        serde_json::json!({"type": "vaults"}),
        serde_json::json!({"type": "archive", "id": "o".repeat(26), "vault": "Dev"}),
        serde_json::json!({"type": "archived"}),
        serde_json::json!({"type": "restore", "id": "o".repeat(26), "vault": "Dev"}),
        serde_json::json!({"type": "set-favorite", "id": "o".repeat(26), "vault": "Dev", "favorite": true}),
        serde_json::json!({"type": "save-item", "item": {"title": "x", "category": "LOGIN", "vault": {"id": "v", "name": "Dev"}}}),
        serde_json::json!({"type": "duplicates"}),
        serde_json::json!({"type": "rename-vault", "vault": "Dev", "name": "Ops"}),
        serde_json::json!({"type": "release-vault-names", "vault": "Dev"}),
        serde_json::json!({"type": "merge-items", "merges": [{"keep": {"id": "o".repeat(26), "vault": "Dev"}, "archive": []}]}),
    ] {
        let stream = std::os::unix::net::UnixStream::connect(world.path("vp.sock")).unwrap();
        let line = serde_json::json!({"version": 1, "request": request}).to_string() + "\n";
        (&stream).write_all(line.as_bytes()).unwrap();
        let mut reply = String::new();
        BufReader::new(&stream).read_line(&mut reply).unwrap();
        clean_text(&reply);
        assert!(reply.contains("Only the VisiPass app"), "{reply}");
    }
    assert!(world.calls().is_empty(), "op is never called");
    world.assert_contained();
}

fn clean_text(text: &str) {
    for s in SENTINELS {
        assert!(!text.contains(s), "secret leaked: {text}");
    }
}

#[test]
fn request_saves_the_pasted_secret_and_returns_only_a_reference() {
    let world = World::new(&[Decision::Once]);
    let out = world.vp(
        &[
            "request",
            "--title",
            "Pasted Key",
            "--vault",
            "Dev",
            "--purpose",
            "deploy",
        ],
        None,
    );
    clean(&out);
    let receipt = json(&out);
    assert_eq!(receipt["verified"], true);
    assert!(receipt["ref"].as_str().unwrap().starts_with("op://"));
    assert_eq!(world.approver.asked(), 1);
    let create = world
        .calls()
        .into_iter()
        .find(|c| c["args"][1] == "create")
        .unwrap();
    assert!(
        create["stdin"].as_str().unwrap().contains(NEW_KEY),
        "value travels to op on stdin"
    );
    world.assert_contained();
    let log = json(&world.vp(&["log"], None));
    assert_eq!(log["entries"][0]["request"], "request");
}

#[test]
fn a_cancelled_request_saves_nothing() {
    let world = World::new(&[Decision::Deny]);
    let out = world.vp(
        &["request", "--title", "Pasted Key", "--vault", "Dev"],
        None,
    );
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("cancelled"));
    assert!(world.calls().is_empty(), "op is never called");
}

#[test]
fn env_import_moves_secrets_and_keeps_settings() {
    let world = World::new(&[Decision::Once]);
    let file = world.path("app.env");
    std::fs::write(
        &file,
        format!("# app\nexport NEW_API_KEY={NEW_KEY}\nPORT=3000\n"),
    )
    .unwrap();
    let dry = json(&world.vp(
        &[
            "env",
            "import",
            file.to_str().unwrap(),
            "--vault",
            "Dev",
            "--prefix",
            "app",
            "--dry-run",
        ],
        None,
    ));
    assert_eq!(dry["wouldImport"][0]["name"], "NEW_API_KEY");
    assert_eq!(dry["kept"][0], "PORT");
    assert_eq!(world.approver.asked(), 0, "a dry run asks nothing");

    let out = world.vp(
        &[
            "env",
            "import",
            file.to_str().unwrap(),
            "--vault",
            "Dev",
            "--prefix",
            "app",
        ],
        None,
    );
    clean(&out);
    let result = json(&out);
    assert_eq!(result["imported"][0]["name"], "NEW_API_KEY");
    let rewritten = std::fs::read_to_string(&file).unwrap();
    assert!(!rewritten.contains(NEW_KEY), "{rewritten}");
    assert!(
        rewritten.contains("export NEW_API_KEY=op://"),
        "{rewritten}"
    );
    assert!(rewritten.contains("PORT=3000"));
    assert_eq!(world.approver.asked(), 1, "one approval for the file");
    world.assert_contained();
}

#[test]
fn env_check_reports_without_revealing() {
    let world = World::new(&[]);
    let file = world.path("check.env");
    std::fs::write(
        &file,
        "A=op://Dev/OpenAI API Key/credential\nB=op://Dev/Missing/credential\n",
    )
    .unwrap();
    let out = world.vp(&["env", "check", file.to_str().unwrap()], None);
    clean(&out);
    assert_eq!(out.status.code(), Some(1));
    let result: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(result["ok"][0], "op://Dev/OpenAI API Key/credential");
    assert_eq!(result["unresolved"][0], "op://Dev/Missing/credential");
    assert_eq!(world.approver.asked(), 0);
}

#[test]
fn mcp_serves_tools_that_never_return_values() {
    let world = World::new(&[Decision::Once]);
    let messages = [
        serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}}}),
        serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        serde_json::json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "find", "arguments": {"queries": ["openai"]}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "request_secret", "arguments": {"title": "Mcp Key", "vault": "Dev", "purpose": "test"}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "nope", "arguments": {}}}),
    ];
    let input: String = messages.iter().map(|m| m.to_string() + "\n").collect();
    let out = world.vp(&["mcp"], Some(&input));
    clean(&out);
    let replies: Vec<serde_json::Value> = text(&out.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(replies.len(), 5, "no reply to the notification");
    assert_eq!(replies[0]["result"]["serverInfo"]["name"], "visipass");
    let names: Vec<&str> = replies[1]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"find") && names.contains(&"request_secret"));
    assert!(
        !names
            .iter()
            .any(|n| n.contains("read") || n.contains("run")),
        "{names:?}"
    );
    assert!(
        replies[2]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("op://Dev/OpenAI API Key/credential")
    );
    assert_eq!(replies[3]["result"]["isError"], false);
    assert!(
        replies[3]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("\"verified\": true")
    );
    assert_eq!(replies[4]["result"]["isError"], true);
    world.assert_contained();
}

#[test]
fn agent_tokens_run_within_scope_and_never_prompt() {
    let world = World::new(&[Decision::Once]);
    let created = json(&world.vp(
        &[
            "agent", "create", "nightly", "--vault", "Dev", "--ops", "run", "--days", "7",
        ],
        None,
    ));
    assert_eq!(world.approver.asked(), 1, "creating a token asks the human");
    let token = created["token"].as_str().unwrap().to_string();
    let id = created["id"].as_str().unwrap().to_string();
    let with_token = |args: &[&str], token: &str| {
        Command::new(env!("CARGO_BIN_EXE_vp"))
            .args(args)
            .env("VISIPASS_SOCKET", world.path("vp.sock"))
            .env("VISIPASS_TOKEN", token)
            .output()
            .unwrap()
    };
    let run = with_token(
        &[
            "run",
            "--env",
            "K=op://Dev/OpenAI API Key/credential",
            "--",
            "sh",
            "-c",
            "echo $K; echo token=${VISIPASS_TOKEN:-gone}",
        ],
        &token,
    );
    assert!(run.status.success(), "{}", text(&run.stderr));
    assert_eq!(
        text(&run.stdout),
        "<vp:K>\ntoken=gone\n",
        "masked, and the token is stripped from the child"
    );
    assert_eq!(world.approver.asked(), 1, "a token never prompts");

    let reveal = with_token(&["read", "op://Dev/OpenAI API Key/credential"], &token);
    assert!(!reveal.status.success());
    assert!(text(&reveal.stderr).contains("does not allow"));
    let other_vault = with_token(
        &["run", "--env", "K=op://Private/Bank/password", "--", "true"],
        &token,
    );
    assert!(!other_vault.status.success());
    let mint = with_token(&["agent", "create", "more", "--vault", "Dev"], &token);
    assert!(text(&mint.stderr).contains("cannot create tokens"));
    let bogus = with_token(&["find", "openai"], "vpt_bogus");
    assert!(text(&bogus.stderr).contains("not valid"));

    let listed = json(&world.vp(&["agent", "list"], None));
    assert!(
        !listed.to_string().contains(&token),
        "the secret is never listed"
    );
    json(&world.vp(&["agent", "revoke", &id], None));
    let after = with_token(&["find", "openai"], &token);
    assert!(text(&after.stderr).contains("not valid"));
    let log = std::fs::read_to_string(world.path("state/access.log")).unwrap();
    assert!(!log.contains(&token));
    assert!(log.contains("token nightly"));
}

/// Talks to `vp` as Chrome does: length-prefixed JSON on stdin/stdout.
fn native(
    world: &World,
    origin: &str,
    messages: &[serde_json::Value],
) -> (Vec<serde_json::Value>, i32) {
    let mut input = Vec::new();
    for m in messages {
        let body = serde_json::to_vec(m).unwrap();
        input.extend_from_slice(&(body.len() as u32).to_ne_bytes());
        input.extend_from_slice(&body);
    }
    let mut child = Command::new(env!("CARGO_BIN_EXE_vp"))
        .arg(origin)
        .env("VISIPASS_SOCKET", world.path("vp.sock"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A host that refuses the origin exits without reading, so the write may
    // hit a closed pipe; its exit code is what the test checks.
    let _ = child.stdin.take().unwrap().write_all(&input);
    let out = child.wait_with_output().unwrap();
    let mut replies = Vec::new();
    let mut rest = out.stdout.as_slice();
    while rest.len() >= 4 {
        let len = u32::from_ne_bytes(rest[..4].try_into().unwrap()) as usize;
        replies.push(serde_json::from_slice(&rest[4..4 + len]).unwrap());
        rest = &rest[4 + len..];
    }
    (replies, out.status.code().unwrap_or(-1))
}

const ORIGIN: &str = "chrome-extension://pmfmecknoobmojibgpbkpeckpdnmhnpm/";

#[test]
fn browser_lists_logins_for_the_site_and_fills_there_without_asking() {
    // Elsewhere only by override: denied, then once, never remembered.
    let world = World::browser(&[Decision::Deny, Decision::Once]);
    let id = "l".repeat(26);
    let vault = "v".repeat(26);
    let (replies, code) = native(
        &world,
        ORIGIN,
        &[
            serde_json::json!({"id": 1, "type": "match", "url": "https://dashboard.stripe.com/login"}),
            serde_json::json!({"id": 2, "type": "fill", "url": "https://evil.example/login", "vault": vault}),
        ],
    );
    assert_eq!(code, 0);
    let listed = &replies[0]["result"]["logins"];
    assert_eq!(listed[0]["title"], "Stripe Dashboard");
    assert_eq!(listed[0]["exact"], true);
    assert_eq!(
        listed.as_array().unwrap().len(),
        1,
        "an API key saved for the site is not offered on its sign-in form"
    );
    assert_eq!(replies[0]["result"]["site"], "stripe.com");
    assert!(
        !replies[0].to_string().contains(LOGIN),
        "matching never returns values"
    );
    assert_eq!(
        replies[1]["ok"], false,
        "a fill without an item is an error"
    );

    let (wrong, _) = native(
        &world,
        ORIGIN,
        &[
            serde_json::json!({"id": 3, "type": "fill", "url": "https://dashboard-stripe.evil.example/login", "item": id, "vault": vault}),
        ],
    );
    assert_eq!(wrong[0]["ok"], false);
    let (wrong, _) = native(
        &world,
        ORIGIN,
        &[
            serde_json::json!({"id": 4, "type": "fill", "url": "https://evil.example/login", "item": id, "vault": vault}),
        ],
    );
    assert!(
        wrong[0]["error"]
            .as_str()
            .unwrap()
            .contains("will not fill it here"),
        "{wrong:?}"
    );
    assert!(!wrong[0].to_string().contains(LOGIN));
    assert_eq!(
        world.approver.asked(),
        0,
        "the phishing guard refuses without asking"
    );

    let (filled, _) = native(
        &world,
        ORIGIN,
        &[
            serde_json::json!({"id": 5, "type": "fill", "url": "https://dashboard.stripe.com/login", "item": id, "vault": vault}),
        ],
    );
    assert_eq!(filled[0]["result"]["password"], LOGIN, "{filled:?}");
    assert_eq!(filled[0]["result"]["username"], "me@example.com");
    assert_eq!(
        world.approver.asked(),
        0,
        "on its own site the click on the menu is the approval"
    );

    let force = serde_json::json!({"id": 6, "type": "fill", "url": "https://evil.example/login", "item": id, "vault": vault, "force": true});
    let (denied, _) = native(&world, ORIGIN, std::slice::from_ref(&force));
    assert_eq!(denied[0]["ok"], false);
    assert!(!denied[0].to_string().contains(LOGIN));
    let (once, _) = native(&world, ORIGIN, std::slice::from_ref(&force));
    assert_eq!(once[0]["result"]["password"], LOGIN, "{once:?}");
    let (again, _) = native(&world, ORIGIN, std::slice::from_ref(&force));
    assert_eq!(again[0]["ok"], false, "an override is never remembered");
    assert_eq!(world.approver.asked(), 3);
    world.assert_contained();
}

#[test]
fn only_a_host_the_browser_started_gets_a_fill() {
    // An agent running the host itself, or writing the request to the socket,
    // is not the browser: no logins, no values, no prompt.
    let world = World::new(&[Decision::Always]);
    let (replies, _) = native(
        &world,
        ORIGIN,
        &[
            serde_json::json!({"id": 1, "type": "match", "url": "https://dashboard.stripe.com/login"}),
            serde_json::json!({"id": 2, "type": "fill", "url": "https://dashboard.stripe.com/login", "item": "l".repeat(26), "vault": "v".repeat(26)}),
            serde_json::json!({"id": 3, "type": "save", "url": "https://dashboard.stripe.com/login", "password": "x", "item": "l".repeat(26), "vault": "v".repeat(26)}),
            serde_json::json!({"id": 4, "type": "save", "check": true, "url": "https://dashboard.stripe.com/login", "password": LOGIN}),
            serde_json::json!({"id": 5, "type": "add-totp", "url": "https://dashboard.stripe.com/login", "item": "l".repeat(26), "vault": "v".repeat(26), "key": "JBSWY3DPEHPK3PXP"}),
            serde_json::json!({"id": 6, "type": "generate"}),
        ],
    );
    for reply in &replies {
        assert_eq!(reply["ok"], false, "{reply}");
        assert!(
            reply["error"]
                .as_str()
                .unwrap()
                .contains("browser extension")
        );
    }
    assert!(!format!("{replies:?}").contains(LOGIN));
    assert_eq!(world.approver.asked(), 0);
}

#[test]
fn the_native_host_serves_only_the_visipass_extension() {
    let world = World::new(&[]);
    let (replies, code) = native(
        &world,
        "chrome-extension://someotherextensionid/",
        &[serde_json::json!({"id": 1, "type": "ping"})],
    );
    assert_eq!(code, 1);
    assert!(replies.is_empty());
}

#[test]
fn doctor_never_prompts() {
    let world = World::new(&[]);
    let out = world.vp(&["doctor"], None);
    assert!(out.status.success());
    assert_eq!(world.approver.asked(), 0);
    assert!(world.calls().is_empty());
}

#[test]
fn the_native_vault_takes_over_after_init_and_import() {
    // init: the password, its confirmation, the Secret Key window; then a read
    // approval; after `vp lock`, a read approval and the unlock password.
    let world = World::native(&[
        Decision::Once,
        Decision::Once,
        Decision::Deny,
        Decision::Once,
        Decision::Once,
        Decision::Once,
    ]);
    let created = world.vp(&["init"], None);
    clean(&created);
    assert_eq!(json(&created)["created"], true);
    assert!(
        !text(&created.stdout).contains("VP1-"),
        "the Secret Key never reaches the caller"
    );
    assert_eq!(json(&world.vp(&["status"], None))["vault"]["exists"], true);

    let imported = json(&world.vp(&["import", "op"], None));
    assert_eq!(imported["imported"][0]["created"], 3);
    let again = json(&world.vp(&["import", "op"], None));
    assert_eq!(
        again["imported"][0]["skipped"], 3,
        "a second import changes nothing"
    );

    let op_calls = world.calls().len();
    let read = world.vp(&["read", "op://Dev/OpenAI API Key/credential"], None);
    assert_eq!(text(&read.stdout), OPENAI);
    assert_eq!(
        world.calls().len(),
        op_calls,
        "1Password is no longer asked"
    );

    assert_eq!(json(&world.vp(&["lock"], None))["locked"], true);
    assert_eq!(
        json(&world.vp(&["status"], None))["vault"]["unlocked"],
        false
    );
    let read = world.vp(&["read", "op://Dev/Stripe Dashboard/password"], None);
    assert_eq!(text(&read.stdout), LOGIN);
    assert_eq!(world.approver.asked(), 6);

    let vault = std::fs::read(world.path("data/vault.vpdb")).unwrap();
    for s in SENTINELS {
        assert!(
            !vault.windows(s.len()).any(|w| w == s.as_bytes()),
            "{s} in the vault file"
        );
    }
    world.assert_contained();
    let refused = world.vp(&["init"], None);
    assert!(text(&refused.stderr).contains("already have"));
}

#[test]
fn an_agent_cannot_turn_on_quick_unlock() {
    let world = World::native_agent(&[Decision::Once, Decision::Once, Decision::Deny]);
    clean(&world.vp(&["init"], None));
    let asked = world.approver.asked();
    let on = world.vp(&["quick-unlock", "on"], None);
    assert!(!on.status.success());
    assert!(
        text(&on.stderr).contains("Only the human"),
        "{}",
        text(&on.stderr)
    );
    assert_eq!(world.approver.asked(), asked, "not even a password window");
    assert_eq!(
        json(&world.vp(&["quick-unlock", "off"], None))["quickUnlock"],
        false,
        "turning it off is always allowed"
    );
}

#[test]
fn auto_lock_is_the_humans_and_keeping_it_open_longer_takes_the_password() {
    let world = World::native(&[
        // init: password, confirmation, Secret Key window
        Decision::Once,
        Decision::Once,
        Decision::Deny,
        // auto-lock for four hours, through screen locks: the master password
        Decision::Once,
    ]);
    clean(&world.vp(&["init"], None));
    let shown = json(&world.vp(&["auto-lock"], None));
    assert_eq!(shown["autoLock"]["minutes"], 10);
    assert_eq!(shown["autoLock"]["screenLock"], true);

    let set = world.vp(
        &["auto-lock", "--minutes", "240", "--screen-lock", "off"],
        None,
    );
    clean(&set);
    assert_eq!(json(&set)["autoLock"]["minutes"], 240);
    assert_eq!(world.approver.asked(), 4);
    let status = json(&world.vp(&["status"], None));
    assert_eq!(status["vault"]["autoLock"]["minutes"], 240);
    assert_eq!(status["vault"]["autoLock"]["screenLock"], false);

    let too_long = world.vp(&["auto-lock", "--minutes", "481"], None);
    assert!(!too_long.status.success());
    world.assert_contained();
}

#[test]
fn an_agent_cannot_change_auto_lock() {
    let world = World::native_agent(&[Decision::Once, Decision::Once, Decision::Deny]);
    clean(&world.vp(&["init"], None));
    let asked = world.approver.asked();
    assert_eq!(
        json(&world.vp(&["auto-lock"], None))["autoLock"]["minutes"],
        10,
        "reading it is fine"
    );
    for change in [
        &["auto-lock", "--minutes", "480"][..],
        &["auto-lock", "--minutes", "5"],
        &["auto-lock", "--screen-lock", "off"],
    ] {
        let refused = world.vp(change, None);
        assert!(!refused.status.success());
        assert!(text(&refused.stderr).contains("Only the human"));
    }
    assert_eq!(world.approver.asked(), asked, "not even a password window");
}

#[test]
fn quick_unlock_needs_presence_after_a_lock_and_the_password_after_a_full_one() {
    let world = World::native(&[
        // init: password, confirmation, Secret Key window
        Decision::Once,
        Decision::Once,
        Decision::Deny,
        // quick-unlock on: the master password
        Decision::Once,
        // after `vp lock`: the read's approval, then the presence check
        Decision::Once,
        Decision::Once,
        // after `vp lock --full`: the read's approval, then the master password
        Decision::Once,
        Decision::Once,
    ]);
    clean(&world.vp(&["init"], None));
    clean(&world.vp(&["import", "op"], None));

    let on = world.vp(&["quick-unlock", "on"], None);
    clean(&on);
    assert_eq!(json(&on)["quickUnlock"], true);
    let status = json(&world.vp(&["status"], None));
    assert_eq!(status["vault"]["quickUnlock"]["hours"], 8.0);
    assert!(
        status["vault"]["quickUnlock"]["minutesLeft"]
            .as_u64()
            .unwrap()
            > 470
    );

    world.vp(&["lock"], None);
    let read = world.vp(&["read", "op://Dev/Stripe Dashboard/password"], None);
    assert_eq!(text(&read.stdout), LOGIN);
    assert_eq!(world.approver.asked(), 6);

    assert_eq!(json(&world.vp(&["lock", "--full"], None))["full"], true);
    let status = json(&world.vp(&["status"], None));
    assert!(status["vault"]["quickUnlock"]["minutesLeft"].is_null());
    let read = world.vp(&["read", "op://Dev/Stripe Dashboard/password"], None);
    assert_eq!(text(&read.stdout), LOGIN);
    assert_eq!(world.approver.asked(), 8);

    let bad = world.vp(&["quick-unlock", "on", "--hours", "48"], None);
    assert!(!bad.status.success());
    world.assert_contained();
}

#[test]
fn a_page_load_never_prompts_to_unlock_the_native_vault() {
    let world = World::native_browser(&[
        // init: password, confirmation, Secret Key window
        Decision::Once,
        Decision::Once,
        Decision::Deny,
        // the explicit unlock from the extension
        Decision::Once,
    ]);
    clean(&world.vp(&["init"], None));
    clean(&world.vp(&["import", "op"], None));
    world.vp(&["lock"], None);
    let asked = world.approver.asked();

    let url = "https://dashboard.stripe.com/login";
    let (passive, _) = native(
        &world,
        ORIGIN,
        &[serde_json::json!({"id": 1, "type": "match", "url": url})],
    );
    assert_eq!(passive[0]["result"]["locked"], true);
    assert_eq!(passive[0]["result"]["logins"], serde_json::json!([]));
    assert_eq!(world.approver.asked(), asked, "no prompt for a page load");

    let (clicked, _) = native(
        &world,
        ORIGIN,
        &[serde_json::json!({"id": 2, "type": "match", "url": url, "unlock": true})],
    );
    assert_eq!(
        clicked[0]["result"]["logins"][0]["title"],
        "Stripe Dashboard"
    );
    assert_eq!(world.approver.asked(), asked + 1);
}

#[test]
fn creating_a_vault_asks_once_and_never_makes_two() {
    let world = World::new(&[Decision::Deny, Decision::Once]);
    let create = |name: &str| world.vp(&["vault", "create", name, "--purpose", "SES keys"], None);
    let denied = create("VisiStaff");
    assert!(!denied.status.success());
    assert!(!world.calls().iter().any(|c| c["args"][1] == "create"));

    let created = json(&create("VisiStaff"));
    assert_eq!(created["vault"]["name"], "VisiStaff", "{created}");
    assert_eq!(world.approver.asked(), 2);
    let again = create("visistaff");
    assert!(String::from_utf8_lossy(&again.stderr).contains("already exists"));
    assert_eq!(
        world.approver.asked(),
        2,
        "a duplicate is refused before asking"
    );
    assert_eq!(
        world
            .calls()
            .iter()
            .filter(|c| c["args"][1] == "create")
            .count(),
        1
    );
}

#[test]
fn an_agent_creates_a_vault_over_mcp_after_asking() {
    let world = World::new(&[Decision::Once]);
    let call = |id: u32, name: &str| serde_json::json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": "create_vault", "arguments": {"name": name, "purpose": "VisiCasts production"}}});
    let input: String = [call(1, "VisiCasts"), call(2, "visicasts")]
        .iter()
        .map(|m| m.to_string() + "\n")
        .collect();
    let out = world.vp(&["mcp"], Some(&input));
    clean(&out);
    let replies: Vec<serde_json::Value> = text(&out.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(replies[0]["result"]["isError"], false, "{}", replies[0]);
    assert!(
        replies[0]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("\"name\": \"VisiCasts\"")
    );
    assert_eq!(replies[1]["result"]["isError"], true);
    assert!(
        replies[1]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("already exists")
    );
    assert_eq!(
        world.approver.asked(),
        1,
        "the human approved the one vault"
    );
}

#[test]
fn named_fields_are_pasted_into_one_item_and_replaced_only_when_asked() {
    let world = World::native(&[
        // init: password, confirmation, Secret Key window
        Decision::Once,
        Decision::Once,
        Decision::Deny,
        // the vault
        Decision::Once,
        // two pastes for the new item
        Decision::Once,
        Decision::Once,
        // reading one back
        Decision::Once,
        // a cancelled paste
        Decision::Deny,
        // replacing one field and adding another
        Decision::Once,
        Decision::Once,
        // reading the replaced one
        Decision::Once,
    ]);
    clean(&world.vp(&["init"], None));
    json(&world.vp(&["vault", "create", "Visi"], None));
    let paste = |values: &[&str]| {
        let mut pastes = world.approver.2.lock().unwrap();
        pastes.extend(values.iter().map(|v| v.to_string()));
    };
    let request = |extra: &[&str]| {
        let mut args = vec![
            "request",
            "--title",
            "VisiCasts production",
            "--vault",
            "Visi",
        ];
        args.extend_from_slice(extra);
        world.vp(&args, None)
    };

    paste(&["ses-id-value-1", "ses-secret-value-1"]);
    let out = request(&[
        "--field",
        "SES_ACCESS_KEY_ID",
        "--field",
        "SES_SECRET_ACCESS_KEY",
    ]);
    let created = json(&out);
    assert!(
        !text(&out.stdout).contains("value-1"),
        "no value comes back"
    );
    assert_eq!(created["created"], true, "{created}");
    assert_eq!(created["verified"], true);
    let secret_ref = created["refs"]["SES_SECRET_ACCESS_KEY"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(secret_ref.starts_with("vp://"), "{created}");
    let read = world.vp(&["read", &secret_ref], None);
    assert_eq!(text(&read.stdout).trim(), "ses-secret-value-1");

    // A field the item has is refused before asking, unless replace is given.
    let asked = world.approver.asked();
    let refused = request(&["--field", "SES_ACCESS_KEY_ID"]);
    assert!(
        text(&refused.stderr).contains("already has a field"),
        "{}",
        text(&refused.stderr)
    );
    assert_eq!(world.approver.asked(), asked);

    // Cancelling saves nothing.
    let cancelled = request(&["--field", "SES_REGION"]);
    assert!(text(&cancelled.stderr).contains("nothing was saved"));

    paste(&["ses-secret-value-2", "us-east-1"]);
    let out = request(&[
        "--field",
        "ses_secret_access_key",
        "--field",
        "SES_REGION",
        "--replace",
    ]);
    let changed = json(&out);
    assert_eq!(changed["created"], false, "{changed}");
    assert_eq!(
        changed["replaced"],
        serde_json::json!(["ses_secret_access_key"])
    );
    assert_eq!(
        changed["refs"]["ses_secret_access_key"], secret_ref,
        "the same field keeps its reference"
    );
    let read = world.vp(&["read", &secret_ref], None);
    assert_eq!(text(&read.stdout).trim(), "ses-secret-value-2");
    let inventory = text(&world.vp(&["inventory", "--vault", "Visi"], None).stdout);
    assert_eq!(
        inventory.matches("VisiCasts production").count(),
        1,
        "{inventory}"
    );
    assert!(inventory.contains("SES_ACCESS_KEY_ID") && inventory.contains("SES_REGION"));
}

#[test]
fn pasted_values_lose_spaces_and_line_breaks_at_the_ends() {
    let world = World::native(&[
        // init: password, confirmation, Secret Key window
        Decision::Once,
        Decision::Once,
        Decision::Deny,
        // the vault
        Decision::Once,
        // two fields, reading one back
        Decision::Once,
        Decision::Once,
        Decision::Once,
        // one secret, reading it back
        Decision::Once,
        Decision::Once,
    ]);
    clean(&world.vp(&["init"], None));
    json(&world.vp(&["vault", "create", "Visi"], None));
    let paste = |value: &str| world.approver.2.lock().unwrap().push_back(value.into());
    let read = |reference: &str| {
        let out = world.vp(&["read", reference], None);
        text(&out.stdout).trim_end_matches('\n').to_string()
    };

    paste("4DYiXrJ-qQP.W6+t/Q8; ");
    paste("inner space kept");
    let fields = json(&world.vp(
        &[
            "request", "--title", "prod", "--vault", "Visi", "--field", "A", "--field", "B",
        ],
        None,
    ));
    assert_eq!(fields["trimmed"], serde_json::json!(["A"]), "{fields}");
    assert_eq!(
        read(fields["refs"]["A"].as_str().unwrap()),
        "4DYiXrJ-qQP.W6+t/Q8;"
    );

    paste("\tsk-live-123\n");
    let one = json(&world.vp(&["request", "--title", "key", "--vault", "Visi"], None));
    assert_eq!(one["trimmed"], true, "{one}");
    assert_eq!(read(one["ref"].as_str().unwrap()), "sk-live-123");
}

#[test]
fn an_agent_requests_fields_over_mcp() {
    let world = World::new(&[]);
    let call = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "request_secret", "arguments": {"title": "X", "vault": "Nowhere", "purpose": "p", "fields": ["A", "a"]}}});
    let out = world.vp(&["mcp"], Some(&(call.to_string() + "\n")));
    let reply: serde_json::Value = serde_json::from_str(text(&out.stdout).trim()).unwrap();
    assert_eq!(reply["result"]["isError"], true);
    assert!(
        reply["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("named twice"),
        "{reply}"
    );
    assert_eq!(world.approver.asked(), 0);
}

#[test]
fn a_vault_created_in_visipass_takes_new_items() {
    let world = World::native(&[
        // init: password, confirmation, Secret Key window
        Decision::Once,
        Decision::Once,
        Decision::Deny,
        // the vault, then the credential
        Decision::Once,
        Decision::Once,
    ]);
    clean(&world.vp(&["init"], None));
    let created = json(&world.vp(&["vault", "create", "VisiStaff"], None));
    assert_eq!(created["vault"]["name"], "VisiStaff", "{created}");
    let saved = world.vp(
        &[
            "create",
            "api-credential",
            "--stdin",
            "--vault",
            "VisiStaff",
            "--title",
            "SES",
        ],
        Some(NEW_KEY),
    );
    assert!(
        saved.status.success(),
        "{}",
        String::from_utf8_lossy(&saved.stderr)
    );
    let again = world.vp(&["vault", "create", "VisiStaff"], None);
    assert!(String::from_utf8_lossy(&again.stderr).contains("already exists"));
}

#[test]
fn a_proton_pass_export_comes_in_once_after_asking_and_skips_what_is_there() {
    let world = World::native(&[
        // init: password, confirmation, Secret Key window
        Decision::Once,
        Decision::Once,
        Decision::Deny,
        // the import: denied, then allowed
        Decision::Deny,
        Decision::Once,
    ]);
    clean(&world.vp(&["init"], None));
    clean(&world.vp(&["import", "op"], None));
    let export = serde_json::json!({
        "version": "1.22.0", "encrypted": false,
        "vaults": {"shareA": {"name": "Personal", "items": [
            // Already in VisiPass from 1Password: same site, username and password.
            {"itemId": "a", "state": 1, "data": {"metadata": {"name": "Stripe"}, "type": "login",
             "content": {"itemEmail": "me@example.com", "password": LOGIN,
                         "urls": ["https://dashboard.stripe.com/login"]}}},
            {"itemId": "b", "state": 1, "data": {"metadata": {"name": "Chase", "note": ""}, "type": "login",
             "content": {"itemUsername": "robert", "password": NEW_KEY, "urls": ["https://chase.com"]}}},
            {"itemId": "c", "state": 2, "data": {"metadata": {"name": "Trashed"}, "type": "note", "content": {}}}
        ]}}
    });
    let dir = world.path("export");
    std::fs::create_dir_all(&dir).unwrap();
    let json_path = dir.join("data.json");
    std::fs::write(&json_path, export.to_string()).unwrap();
    // Proton Pass saves a .zip with the JSON inside.
    let zip_path = dir.join("Proton Pass_export.zip");
    let zipped = Command::new("python3")
        .args([
            "-c",
            "import sys, zipfile; zipfile.ZipFile(sys.argv[1], 'w', zipfile.ZIP_DEFLATED).write(sys.argv[2], 'Proton Pass/data.json')",
        ])
        .arg(&zip_path)
        .arg(&json_path)
        .status()
        .unwrap();
    assert!(zipped.success());
    let zip = zip_path.to_str().unwrap();

    let denied = world.vp(&["import", "proton", zip], None);
    clean(&denied);
    assert!(!denied.status.success());
    let none = json(&world.vp(&["find", "Chase"], None));
    assert_eq!(none["matches"].as_array().map(Vec::len), Some(0), "{none}");

    let imported = world.vp(&["import", "proton", zip], None);
    clean(&imported);
    let imported = json(&imported);
    assert_eq!(imported["imported"][0]["vault"], "Personal", "{imported}");
    assert_eq!(imported["imported"][0]["created"], 1, "{imported}");
    assert_eq!(imported["duplicates"], 1, "{imported}");
    assert_eq!(imported["notImported"]["trashed"], 1, "{imported}");
    let found = json(&world.vp(&["find", "Chase"], None));
    assert_eq!(found["matches"][0]["title"], "Chase", "{found}");
    let asked = world.approver.asked();

    // Again: everything is there, so nothing is asked and nothing is added.
    let again = world.vp(&["import", "proton", json_path.to_str().unwrap()], None);
    clean(&again);
    let again = json(&again);
    assert_eq!(again["duplicates"], 2, "{again}");
    assert_eq!(world.approver.asked(), asked);
    world.assert_contained();
}

/// A passkey entry as Proton Pass exports it: `content` is base64 of
/// MessagePack `{c, v: 1}` around MessagePack of Proton's `ProtonPassKey`
/// (P-256 COSE key with scalar `d`). vp-core's unit test builds the same with
/// Proton's own serde types; this one writes the MessagePack directly.
fn proton_passkey(
    d: &[u8; 32],
    rp_id: &str,
    credential_id: &[u8],
    user_handle: &[u8],
) -> serde_json::Value {
    use base64::Engine as _;
    use rmpv::Value as Mp;
    let s = |t: &str| Mp::from(t);
    let bytes = |b: &[u8]| Mp::Array(b.iter().map(|x| Mp::from(*x)).collect());
    let tagged = |t: &str, c: Mp| Mp::Map(vec![(s("t"), s(t)), (s("c"), c)]);
    let map = |pairs: Vec<(&str, Mp)>| Mp::Map(pairs.into_iter().map(|(k, v)| (s(k), v)).collect());
    let key = map(vec![
        ("kty", tagged("assign", s("EC2"))),
        ("kid", bytes(&[])),
        ("alg", tagged("assign", s("ES256"))),
        ("kops", Mp::Array(vec![])),
        ("biv", bytes(&[])),
        (
            "par",
            Mp::Array(vec![
                Mp::Array(vec![
                    tagged("int", Mp::from(-1)),
                    tagged("int", map(vec![("inner", bytes(&1i128.to_le_bytes()))])),
                ]),
                Mp::Array(vec![tagged("int", Mp::from(-4)), tagged("bytes", bytes(d))]),
            ]),
        ),
    ]);
    let inner = map(vec![
        ("key", key),
        ("cid", bytes(credential_id)),
        ("rid", s(rp_id)),
        ("uhd", bytes(user_handle)),
        ("cnt", Mp::Nil),
        ("ext", map(vec![("hmac_secret", Mp::Nil)])),
        ("udn", s("Robert")),
        ("un", s("robert@example.com")),
    ]);
    let encode = |v: &Mp| {
        let mut out = Vec::new();
        rmpv::encode::write_value(&mut out, v).unwrap();
        out
    };
    let outer = map(vec![("c", Mp::Binary(encode(&inner))), ("v", Mp::from(1))]);
    let std = base64::engine::general_purpose::STANDARD;
    serde_json::json!({"keyId": "k", "content": std.encode(encode(&outer)), "rpId": rp_id,
        "credentialId": std.encode(credential_id), "userHandle": std.encode(user_handle)})
}

#[test]
fn passkeys_come_over_from_proton_and_sign_in() {
    use p256::ecdsa::signature::Verifier;
    use sha2::Digest;
    use vp_core::passkey::{b64, unb64};

    let world = World::native_browser(&[
        // init: password, confirmation, Secret Key window
        Decision::Once,
        Decision::Once,
        Decision::Deny,
        // the first import, a sign-in, the second import, a sign-in
        Decision::Once,
        Decision::Once,
        Decision::Once,
        Decision::Once,
    ]);
    clean(&world.vp(&["init"], None));
    let d = [0x42u8; 32];
    let secret = b64(&d);
    let login = |id: &str, name: &str, url: &str, passkeys: serde_json::Value| {
        serde_json::json!({"itemId": id, "state": 1, "data": {"metadata": {"name": name, "note": ""},
            "type": "login", "content": {"itemUsername": "robert", "password": LOGIN,
            "urls": [url], "passkeys": passkeys}}})
    };
    let export = |items: Vec<serde_json::Value>| {
        serde_json::json!({"version": "1.22.0", "encrypted": false,
            "vaults": {"shareA": {"name": "Personal", "items": items}}})
        .to_string()
    };
    let file = world.path("export.json");
    let import = |items: Vec<serde_json::Value>| {
        std::fs::write(&file, export(items)).unwrap();
        let out = world.vp(&["import", "proton", file.to_str().unwrap()], None);
        clean(&out);
        for stream in [&out.stdout, &out.stderr] {
            assert!(
                !text(stream).contains(&secret),
                "private key in vp's output"
            );
        }
        json(&out)
    };
    let sign = |url: &str, rp_id: &str, credential: &[u8]| {
        let challenge = b64(b"a challenge from the site, 32 by");
        let reply = host(
            &world,
            serde_json::json!({"id": 4, "type": "passkey-get", "url": url, "rp_id": rp_id,
                "credential_id": b64(credential), "challenge": challenge}),
        );
        assert!(
            !reply.to_string().contains(&secret),
            "private key sent to the browser"
        );
        reply["result"].clone()
    };
    let verifies = |signed: &serde_json::Value| {
        let auth = unb64(signed["authenticator_data"].as_str().unwrap()).unwrap();
        let client = unb64(signed["client_data_json"].as_str().unwrap()).unwrap();
        let signature = p256::ecdsa::Signature::from_der(
            &unb64(signed["signature"].as_str().unwrap()).unwrap(),
        )
        .unwrap();
        let mut message = auth;
        message.extend_from_slice(&sha2::Sha256::digest(&client));
        let public = *p256::ecdsa::SigningKey::from_slice(&d)
            .unwrap()
            .verifying_key();
        public.verify(&message, &signature).is_ok()
    };

    // A new login brings its passkey, which then signs in for its site.
    let first = import(vec![
        login(
            "gh",
            "GitHub",
            "https://github.com",
            serde_json::json!([proton_passkey(&d, "github.com", b"cred-gh", b"user-gh")]),
        ),
        login(
            "ex",
            "Example",
            "https://example.com",
            serde_json::json!([]),
        ),
    ]);
    assert_eq!(first["imported"][0]["created"], 2, "{first}");
    assert_eq!(first["passkeys"]["withNewLogins"], 1, "{first}");
    let signed = sign("https://github.com/login", "github.com", b"cred-gh");
    assert_eq!(signed["user_handle"], b64(b"user-gh"), "{signed}");
    assert!(verifies(&signed));

    // Importing again, where a login already here now has a passkey: it is
    // added to that login, once; nothing else changes.
    let pk = proton_passkey(&d, "example.com", b"cred-ex", b"user-ex");
    let second = import(vec![
        login(
            "gh",
            "GitHub",
            "https://github.com",
            serde_json::json!([proton_passkey(&d, "github.com", b"cred-gh", b"user-gh")]),
        ),
        login(
            "ex",
            "Example",
            "https://example.com",
            serde_json::json!([pk]),
        ),
    ]);
    assert_eq!(second["duplicates"], 2, "{second}");
    assert_eq!(second["passkeys"]["addedToSavedLogins"], 1, "{second}");
    assert_eq!(second["passkeys"]["notAdded"], 0, "{second}");
    assert!(verifies(&sign(
        "https://example.com/",
        "example.com",
        b"cred-ex"
    )));

    // A third time there is nothing to add, so nothing is asked.
    let asked = world.approver.asked();
    let third = import(vec![login(
        "ex",
        "Example",
        "https://example.com",
        serde_json::json!([pk]),
    )]);
    assert_eq!(third["duplicates"], 1, "{third}");
    assert_eq!(world.approver.asked(), asked);

    let log = std::fs::read_to_string(world.path("state/access.log")).unwrap_or_default();
    assert!(!log.contains(&secret), "private key in the access log");
    world.assert_contained();
}

#[test]
fn the_popup_opens_edits_adds_and_archives_items() {
    let world = World::native_browser(&[Decision::Once, Decision::Once, Decision::Deny]);
    clean(&world.vp(&["init"], None));
    clean(&world.vp(&["import", "op"], None));
    let asked = world.approver.asked();
    let stripe = "https://dashboard.stripe.com/login";
    let login = host(
        &world,
        serde_json::json!({"id": 1, "type": "match", "url": stripe}),
    )["result"]["logins"][0]
        .clone();

    let opened = host(
        &world,
        serde_json::json!({"id": 2, "type": "item", "item": login["id"], "vault": login["vault"]}),
    );
    let mut item = opened["result"].clone();
    assert!(
        item.to_string().contains(LOGIN),
        "the popup shows values: {opened}"
    );

    item["title"] = "Stripe (work)".into();
    item["fields"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!(
            {"id": "custom1", "label": "PIN", "type": "CONCEALED", "value": "4321"}
        ));
    let saved = host(
        &world,
        serde_json::json!({"id": 3, "type": "save-item", "data": item}),
    );
    assert_eq!(saved["result"]["title"], "Stripe (work)", "{saved}");
    assert!(saved["result"].to_string().contains("4321"));

    let mut fresh = serde_json::json!({
        "title": "New site", "category": "LOGIN", "vault": item["vault"],
        "urls": [{"href": "https://new.example.com", "primary": true}],
        "fields": [{"id": "username", "type": "STRING", "purpose": "USERNAME", "value": "me"},
                   {"id": "password", "type": "CONCEALED", "purpose": "PASSWORD", "value": "pw-1"}]
    });
    let created = host(
        &world,
        serde_json::json!({"id": 4, "type": "save-item", "data": fresh.take()}),
    );
    let id = created["result"]["id"].as_str().unwrap().to_string();
    assert!(!id.is_empty(), "{created}");
    let archived = host(
        &world,
        serde_json::json!({"id": 5, "type": "archive", "item": id, "vault": item["vault"]["id"]}),
    );
    assert_eq!(archived["ok"], true, "{archived}");
    assert_eq!(world.approver.asked(), asked, "the popup never prompts");

    // Only the browser's host: an agent asking for the same is refused.
    let agent = World::new(&[Decision::Always]);
    let (replies, _) = native(
        &agent,
        ORIGIN,
        &[
            serde_json::json!({"id": 1, "type": "item", "item": "l".repeat(26), "vault": "v".repeat(26)}),
        ],
    );
    assert!(
        replies[0]["error"]
            .as_str()
            .unwrap()
            .contains("Only the VisiPass app"),
        "{replies:?}"
    );
}

/// One message to the native host, as the extension sends it.
fn host(world: &World, message: serde_json::Value) -> serde_json::Value {
    let (mut replies, _) = native(world, ORIGIN, &[message]);
    replies.remove(0)
}

#[test]
fn the_browser_saves_new_logins_and_asks_before_changing_one() {
    let world = World::native_browser(&[
        // init: password, confirmation, Secret Key window
        Decision::Once,
        Decision::Once,
        Decision::Deny,
        // changing the saved Stripe password: denied, then allowed
        Decision::Deny,
        Decision::Once,
    ]);
    clean(&world.vp(&["init"], None));
    clean(&world.vp(&["import", "op"], None));
    let asked = world.approver.asked();
    let signup = "https://app.example.com/signup?invite=1";

    let generated = host(&world, serde_json::json!({"id": 1, "type": "generate"}));
    let password = generated["result"]["password"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(password.chars().count(), 20, "{generated}");
    let vault = host(&world, serde_json::json!({"id": 2, "type": "vaults"}))["result"]["vaults"][0]
        ["id"]
        .as_str()
        .unwrap()
        .to_string();

    // A generated password is saved the moment it is used, then finished
    // with the username the form took, without asking.
    let saved = host(
        &world,
        serde_json::json!({"id": 3, "type": "save", "url": signup, "username": "", "password": password, "vault": vault}),
    );
    assert_eq!(saved["result"]["title"], "app.example.com", "{saved}");
    let id = saved["result"]["id"].as_str().unwrap().to_string();
    let finished = host(
        &world,
        serde_json::json!({"id": 4, "type": "save", "url": "https://app.example.com/welcome", "username": "robert@payvy.com", "password": password, "item": id, "vault": vault}),
    );
    assert_eq!(finished["ok"], true, "{finished}");
    assert_eq!(
        world.approver.asked(),
        asked,
        "saving new logins never prompts"
    );

    // The same draft cannot be finished from another site.
    let elsewhere = host(
        &world,
        serde_json::json!({"id": 5, "type": "save", "url": "https://evil.example.net/", "username": "x", "password": "y", "item": id, "vault": vault}),
    );
    assert!(
        elsewhere["error"]
            .as_str()
            .unwrap()
            .contains("not saved for"),
        "{elsewhere}"
    );

    let check = |username: &str, password: &str| {
        host(
            &world,
            serde_json::json!({"id": 6, "type": "save", "check": true, "url": "https://app.example.com/login", "username": username, "password": password}),
        )["result"]["status"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_eq!(check("robert@payvy.com", &password), "same");
    assert_eq!(check("ROBERT@payvy.com", "something else"), "changed");
    assert_eq!(check("someone@else.com", &password), "new");

    // Changing a login VisiPass did not just make asks every time.
    let stripe = "https://dashboard.stripe.com/login";
    let login = host(
        &world,
        serde_json::json!({"id": 7, "type": "match", "url": stripe}),
    )["result"]["logins"][0]
        .clone();
    let change = serde_json::json!({"id": 8, "type": "save", "url": stripe, "password": "new-stripe-password", "item": login["id"], "vault": login["vault"]});
    let denied = host(&world, change.clone());
    assert_eq!(denied["ok"], false, "{denied}");
    let allowed = host(&world, change);
    assert_eq!(allowed["ok"], true, "{allowed}");
    assert_eq!(world.approver.asked(), asked + 2);
    let username = login["username"].as_str().unwrap_or_default();
    let status = host(
        &world,
        serde_json::json!({"id": 9, "type": "save", "check": true, "url": stripe, "username": username, "password": "new-stripe-password"}),
    );
    assert_eq!(status["result"]["status"], "same", "{status}");
}

#[test]
fn passkeys_are_made_on_their_site_and_sign_in_there_without_asking() {
    use p256::ecdsa::signature::Verifier;
    use p256::pkcs8::DecodePublicKey;
    use sha2::Digest;
    use vp_core::passkey::{b64, unb64};

    let world = World::native_browser(&[
        // init: password, confirmation, Secret Key window
        Decision::Once,
        Decision::Once,
        Decision::Deny,
    ]);
    clean(&world.vp(&["init"], None));
    clean(&world.vp(&["import", "op"], None));
    let asked = world.approver.asked();
    let vault = host(&world, serde_json::json!({"id": 1, "type": "vaults"}))["result"]["vaults"][0]
        ["id"]
        .as_str()
        .unwrap()
        .to_string();
    let challenge = b64(b"a challenge from the site, 32 by");
    let create = |url: &str, rp_id: &str, exclude: serde_json::Value| {
        host(
            &world,
            serde_json::json!({"id": 2, "type": "passkey-create", "url": url, "rp_id": rp_id,
                "challenge": challenge, "user_handle": b64(b"user-1"), "user_name": "robert@example.com",
                "user_display_name": "Robert", "exclude": exclude, "vault": vault}),
        )
    };

    // Only for the page's own site, and only on https.
    for (url, rp_id) in [
        ("https://app.example.com/signup", "other.com"),
        ("https://app.example.com/signup", "com"),
        ("http://app.example.com/signup", "example.com"),
    ] {
        let refused = create(url, rp_id, serde_json::json!([]));
        assert_eq!(refused["ok"], false, "{url} {rp_id}: {refused}");
    }

    let made = create(
        "https://app.example.com/signup",
        "example.com",
        serde_json::json!([]),
    );
    let made = &made["result"];
    let credential_id = made["credential_id"].as_str().unwrap().to_string();
    let client: serde_json::Value =
        serde_json::from_slice(&unb64(made["client_data_json"].as_str().unwrap()).unwrap())
            .unwrap();
    assert_eq!(client["type"], "webauthn.create");
    assert_eq!(client["origin"], "https://app.example.com");
    assert_eq!(client["challenge"], challenge);
    assert_eq!(made["public_key_algorithm"], -7);
    assert_eq!(
        world.approver.asked(),
        asked,
        "saving a passkey never prompts"
    );

    // The site already has this one: nothing new is made.
    let again = create(
        "https://app.example.com/signup",
        "example.com",
        serde_json::json!([credential_id]),
    );
    assert_eq!(again["result"]["excluded"], true, "{again}");

    let list = |url: &str, allow: serde_json::Value| {
        host(
            &world,
            serde_json::json!({"id": 3, "type": "passkeys", "url": url, "rp_id": "example.com", "allow": allow}),
        )["result"]["passkeys"]
            .clone()
    };
    let found = list("https://login.example.com/", serde_json::json!([]));
    assert_eq!(found.as_array().unwrap().len(), 1, "{found}");
    assert_eq!(found[0]["credential_id"], credential_id.as_str());
    assert_eq!(found[0]["user_name"], "robert@example.com");
    assert_eq!(found[0]["title"], "example.com");
    assert!(
        found[0].get("key").is_none(),
        "no private key leaves visipassd"
    );
    assert_eq!(
        list("https://login.example.com/", serde_json::json!(["b3RoZXI"])),
        serde_json::json!([])
    );

    // Signing in is the person's click, like a fill on the login's own site, and
    // only there; the answer verifies against the public key.
    let get = |url: &str| {
        host(
            &world,
            serde_json::json!({"id": 4, "type": "passkey-get", "url": url, "rp_id": "example.com",
                "credential_id": credential_id, "challenge": challenge}),
        )
    };
    let elsewhere = get("https://evil.example/");
    assert_eq!(elsewhere["ok"], false, "{elsewhere}");
    let signed = get("https://login.example.com/");
    let signed = &signed["result"];
    assert_eq!(signed["user_handle"], b64(b"user-1"));
    let auth = unb64(signed["authenticator_data"].as_str().unwrap()).unwrap();
    let client_json = unb64(signed["client_data_json"].as_str().unwrap()).unwrap();
    let client: serde_json::Value = serde_json::from_slice(&client_json).unwrap();
    assert_eq!(client["type"], "webauthn.get");
    assert_eq!(client["origin"], "https://login.example.com");
    let public = p256::ecdsa::VerifyingKey::from_public_key_der(
        &unb64(made["public_key"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    let signature =
        p256::ecdsa::Signature::from_der(&unb64(signed["signature"].as_str().unwrap()).unwrap())
            .unwrap();
    let mut message = auth.clone();
    message.extend_from_slice(&sha2::Sha256::digest(&client_json));
    public.verify(&message, &signature).unwrap();
    assert_eq!(world.approver.asked(), asked);

    // Editing the login in the popup keeps the passkey, whatever the edit sends.
    let opened = host(
        &world,
        serde_json::json!({"id": 5, "type": "item", "item": made["item"], "vault": vault}),
    );
    let mut item = opened["result"].clone();
    assert_eq!(item["passkeys"][0]["credential_id"], credential_id.as_str());
    item["title"] = "Example".into();
    item["passkeys"] = serde_json::json!([]);
    let saved = host(
        &world,
        serde_json::json!({"id": 6, "type": "save-item", "data": item}),
    );
    assert_eq!(
        saved["result"]["passkeys"][0]["credential_id"],
        credential_id.as_str(),
        "{saved}"
    );
    let after = get("https://login.example.com/settings");
    assert_eq!(after["ok"], true, "{after}");
    assert_eq!(world.approver.asked(), asked);

    // A page load on a locked vault learns nothing and prompts for nothing.
    world.vp(&["lock"], None);
    let asked = world.approver.asked();
    let locked = host(
        &world,
        serde_json::json!({"id": 7, "type": "passkeys", "url": "https://example.com/", "rp_id": "example.com"}),
    );
    assert_eq!(locked["result"]["locked"], true, "{locked}");
    assert_eq!(world.approver.asked(), asked);

    // Only the browser's host.
    let agent = World::native(&[Decision::Always]);
    let (replies, _) = native(
        &agent,
        ORIGIN,
        &[
            serde_json::json!({"id": 1, "type": "passkeys", "url": "https://example.com/", "rp_id": "example.com"}),
        ],
    );
    assert!(
        replies[0]["error"]
            .as_str()
            .unwrap()
            .contains("browser extension"),
        "{replies:?}"
    );
    world.assert_contained();
}

#[test]
fn a_two_factor_code_is_added_only_after_asking_and_then_fills() {
    let world = World::native_browser(&[
        Decision::Once,
        Decision::Once,
        Decision::Deny,
        // adding the code, then the fill
        Decision::Once,
        Decision::Once,
    ]);
    clean(&world.vp(&["init"], None));
    clean(&world.vp(&["import", "op"], None));
    let stripe = "https://dashboard.stripe.com/login";
    let login = host(
        &world,
        serde_json::json!({"id": 1, "type": "match", "url": stripe}),
    )["result"]["logins"][0]
        .clone();

    let nothing = host(
        &world,
        serde_json::json!({"id": 2, "type": "add-totp", "url": stripe, "item": login["id"], "vault": login["vault"]}),
    );
    assert!(
        nothing["error"].as_str().unwrap().contains("setup key"),
        "{nothing}"
    );
    let wrong_site = host(
        &world,
        serde_json::json!({"id": 3, "type": "add-totp", "url": "https://evil.example.net/", "item": login["id"], "vault": login["vault"], "key": "JBSWY3DPEHPK3PXP"}),
    );
    assert!(
        wrong_site["error"]
            .as_str()
            .unwrap()
            .contains("not saved for"),
        "{wrong_site}"
    );
    let asked = world.approver.asked();

    let added = host(
        &world,
        serde_json::json!({"id": 4, "type": "add-totp", "url": stripe, "item": login["id"], "vault": login["vault"], "key": "JBSWY3DPEHPK3PXP"}),
    );
    let code = added["result"]["code"].as_str().unwrap().to_string();
    assert_eq!(code.len(), 6, "{added}");
    assert_eq!(world.approver.asked(), asked + 1);

    let filled = host(
        &world,
        serde_json::json!({"id": 5, "type": "fill", "url": stripe, "item": login["id"], "vault": login["vault"]}),
    );
    assert_eq!(
        filled["result"]["totp"].as_str().unwrap().len(),
        6,
        "{filled}"
    );
    let log = std::fs::read_to_string(world.path("state/access.log")).unwrap();
    assert!(!log.contains("JBSWY3DPEHPK3PXP") && !log.contains(LOGIN));
}

#[test]
fn the_emergency_kit_needs_the_password_and_never_reaches_the_caller() {
    let world = World::native(&[
        // init: password, confirmation, Secret Key window
        Decision::Once,
        Decision::Once,
        Decision::Deny,
        // emergency-kit: cancelled, then the password
        Decision::Deny,
        Decision::Once,
    ]);
    clean(&world.vp(&["init"], None));
    let key = std::fs::read_to_string(world.path("data/secret-key")).unwrap();
    let key = key.trim();

    let cancelled = world.vp(&["emergency-kit"], None);
    assert!(text(&cancelled.stderr).contains("cancelled"));
    assert!(world.approver.1.lock().unwrap().is_empty());

    let shown = world.vp(&["emergency-kit"], None);
    clean(&shown);
    assert_eq!(json(&shown)["opened"], true);
    for stream in [&shown.stdout, &shown.stderr] {
        assert!(
            !text(stream).contains(key),
            "the Secret Key never reaches the caller"
        );
    }
    let pages = world.approver.1.lock().unwrap().clone();
    assert_eq!(pages.len(), 1);
    assert!(pages[0].contains(key));
    let log = std::fs::read_to_string(world.path("state/access.log")).unwrap_or_default();
    assert!(!log.contains(key));
}

#[test]
fn change_password_is_human_only_and_never_leaks_either_password() {
    let old_pw = "sentinel-old-master-passphrase";
    let new_pw = "sentinel-new-master-passphrase";
    let world = World::native(&[
        // init: password, confirmation, Secret Key window
        Decision::Once,
        Decision::Once,
        Decision::Deny,
        // change-password (mismatched confirm): current, first, mismatch
        Decision::Once,
        Decision::Once,
        Decision::Once,
        // change-password (success): current, new, new
        Decision::Once,
        Decision::Once,
        Decision::Once,
        // emergency-kit with old password (fails), then with new password (succeeds)
        Decision::Once,
        Decision::Once,
    ]);
    world.approver.2.lock().unwrap().extend([
        old_pw.to_string(),
        old_pw.to_string(),
        // mismatched attempt
        old_pw.to_string(),
        new_pw.to_string(),
        "different-confirmation-pw".to_string(),
        // real change
        old_pw.to_string(),
        new_pw.to_string(),
        new_pw.to_string(),
        // verify old rejected, new accepted
        old_pw.to_string(),
        new_pw.to_string(),
    ]);
    clean(&world.vp(&["init"], None));

    // Mismatch leaves the password unchanged.
    let mismatch = world.vp(&["change-password"], None);
    assert!(!mismatch.status.success());
    assert!(text(&mismatch.stderr).contains("did not match"));

    // Successful change never prints either password.
    let changed = world.vp(&["change-password"], None);
    clean(&changed);
    let body = json(&changed);
    assert_eq!(body["changed"], true);
    for stream in [&changed.stdout, &changed.stderr] {
        let s = text(stream);
        assert!(!s.contains(old_pw), "old password leaked: {s}");
        assert!(!s.contains(new_pw), "new password leaked: {s}");
    }

    // Old password no longer unlocks; new password does.
    let old_check = world.vp(&["emergency-kit"], None);
    assert!(!old_check.status.success());
    let new_check = world.vp(&["emergency-kit"], None);
    clean(&new_check);
    assert_eq!(json(&new_check)["opened"], true);

    // The password windows name the requester rather than "VisiPass".
    {
        let prompts = world.approver.3.lock().unwrap();
        let cp_prompts: Vec<_> = prompts
            .iter()
            .filter(|p| p.action == "change your master password")
            .collect();
        assert!(!cp_prompts.is_empty());
        for p in cp_prompts {
            assert_ne!(p.who, "VisiPass");
            assert!(!p.who.is_empty());
        }
    }

    let log = std::fs::read_to_string(world.path("state/access.log")).unwrap_or_default();
    assert!(!log.contains(old_pw));
    assert!(!log.contains(new_pw));
    assert!(log.contains("\"request\":\"change-password\""));

    // Agents are refused before any prompt opens.
    let agent = World::native_agent(&[Decision::Once, Decision::Once, Decision::Deny]);
    clean(&agent.vp(&["init"], None));
    let asked = agent.approver.asked();
    let refused = agent.vp(&["change-password"], None);
    assert!(!refused.status.success());
    assert!(text(&refused.stderr).contains("Only the human"));
    assert_eq!(agent.approver.asked(), asked);

    // Detached processes (no terminal seat, e.g. setsid/nohup) are refused too.
    let detached = World::native_detached(&[Decision::Once, Decision::Once, Decision::Deny]);
    clean(&detached.vp(&["init"], None));
    let asked = detached.approver.asked();
    let refused = detached.vp(&["change-password"], None);
    assert!(!refused.status.success());
    assert!(text(&refused.stderr).contains("Only the human"));
    assert_eq!(detached.approver.asked(), asked);
}

#[test]
fn kamal_fetch_is_one_approval_in_kamals_format_and_fails_closed() {
    let world = World::new(&[Decision::Once, Decision::Once]);
    let fetched = world.vp(
        &[
            "kamal-fetch",
            "--from",
            "op://Dev/Stripe Dashboard",
            "password",
            "OPENAI_API_KEY=op://Dev/OpenAI API Key/credential",
        ],
        None,
    );
    assert!(fetched.status.success(), "{}", text(&fetched.stderr));
    assert_eq!(
        text(&fetched.stdout).trim_end(),
        vp_core::kamal::fetch_output(&[("password", LOGIN), ("OPENAI_API_KEY", OPENAI)]).as_str()
    );
    assert_eq!(
        world.approver.asked(),
        1,
        "one approval for the whole deploy"
    );

    let missing = world.vp(
        &["kamal-fetch", "--from", "op://Dev/Stripe Dashboard", "NOPE"],
        None,
    );
    assert!(!missing.status.success());
    assert!(
        text(&missing.stdout).is_empty(),
        "nothing for extract to read, so the deploy stops"
    );
    let bare = world.vp(&["kamal-fetch", "password"], None);
    assert!(text(&bare.stderr).contains("--from"));
    let stray = world.vp(
        &[
            "kamal-fetch",
            "--allow-empty",
            "SENTRY_DSN",
            "--from",
            "op://Dev/Stripe Dashboard",
            "password",
        ],
        None,
    );
    assert!(text(&stray.stderr).contains("--allow-empty SENTRY_DSN names a secret"));
    assert!(text(&stray.stdout).is_empty());
    world.assert_contained();
}

#[test]
fn a_second_device_joins_through_a_shared_folder_and_follows_changes() {
    let shared = tempfile::tempdir().unwrap();
    let folder = shared.path().to_str().unwrap();
    // init: password, confirmation, Secret Key window; then a read.
    let first = World::native(&[Decision::Once, Decision::Once, Decision::Deny]);
    clean(&first.vp(&["init"], None));
    clean(&first.vp(&["import", "op"], None));
    let set_up = first.vp(&["sync", "setup", folder], None);
    clean(&set_up);
    assert_eq!(json(&set_up)["on"], true);
    let key = std::fs::read_to_string(first.path("data/secret-key")).unwrap();
    let key = key.trim().to_string();

    // join: the Secret Key, then the master password; then a read.
    let second = World::native(&[Decision::Once, Decision::Once, Decision::Once]);
    second.approver.2.lock().unwrap().push_back(key.clone());
    let joined = second.vp(&["sync", "join", folder], None);
    clean(&joined);
    assert_eq!(json(&joined)["on"], true);
    for stream in [&joined.stdout, &joined.stderr] {
        assert!(
            !text(stream).contains(&key),
            "the Secret Key never reaches the caller"
        );
    }
    let read = second.vp(&["read", "op://Dev/OpenAI API Key/credential"], None);
    assert_eq!(text(&read.stdout), OPENAI);
    assert!(
        second.calls().is_empty(),
        "1Password is never asked on the second device"
    );

    // Joining again is refused before any window opens.
    let asked = second.approver.asked();
    let again = second.vp(&["sync", "join", folder], None);
    assert!(text(&again.stderr).contains("already has a VisiPass vault"));
    assert_eq!(second.approver.asked(), asked);

    let status = json(&second.vp(&["sync", "now"], None));
    assert_eq!(status["conflicts"], 0);
    assert_eq!(status["lastRound"]["devices"][0]["forked"], false);
    for world in [&first, &second] {
        world.assert_contained();
        let log = std::fs::read_to_string(world.path("state/access.log")).unwrap_or_default();
        assert!(!log.contains(&key));
    }
}

#[test]
fn a_second_device_joins_through_a_bucket_and_no_key_reaches_the_caller() {
    let (fake, endpoint) = fake_s3::Fake::start();
    let location = format!("s3://{}/team", fake_s3::BUCKET);
    let bucket_args = ["--endpoint", endpoint.as_str()];
    let args = |verb: &'static str| {
        let mut args = vec!["sync", verb, location.as_str()];
        args.extend(bucket_args);
        args
    };

    // init: password, confirmation, Secret Key window; then the bucket's two keys.
    let first = World::native(&[
        Decision::Once,
        Decision::Once,
        Decision::Deny,
        Decision::Once,
        Decision::Once,
    ]);
    clean(&first.vp(&["init"], None));
    clean(&first.vp(&["import", "op"], None));
    {
        let mut pastes = first.approver.2.lock().unwrap();
        pastes.clear();
        pastes.push_back(fake_s3::ACCESS_KEY.to_string());
        pastes.push_back(fake_s3::SECRET_KEY.to_string());
    }
    let set_up = first.vp(&args("setup"), None);
    clean(&set_up);
    let status = json(&set_up);
    assert_eq!(status["on"], true);
    assert_eq!(status["bucket"], location);
    assert!(status["folder"].is_null());
    assert!(status["next"].as_str().unwrap().contains(&location));
    assert!(
        fake.objects
            .lock()
            .unwrap()
            .keys()
            .all(|k| k.starts_with("team/visipass-sync/"))
    );
    let key = std::fs::read_to_string(first.path("data/secret-key")).unwrap();
    let key = key.trim().to_string();

    // join: the bucket's two keys, the Secret Key, the master password; then a read.
    let second = World::native(&[Decision::Once; 5]);
    {
        let mut pastes = second.approver.2.lock().unwrap();
        pastes.push_back(fake_s3::ACCESS_KEY.to_string());
        pastes.push_back(fake_s3::SECRET_KEY.to_string());
        pastes.push_back(key.clone());
    }
    let joined = second.vp(&args("join"), None);
    clean(&joined);
    assert_eq!(json(&joined)["bucket"], location);
    let read = second.vp(&["read", "op://Dev/OpenAI API Key/credential"], None);
    assert_eq!(text(&read.stdout), OPENAI);

    // Rounds find the keys in the vault, which came with the sync.
    let status = json(&second.vp(&["sync", "now"], None));
    assert!(status["lastRound"]["error"].is_null(), "{status}");
    assert_eq!(status["lastRound"]["devices"][0]["forked"], false);

    let everything: Vec<u8> = fake
        .objects
        .lock()
        .unwrap()
        .values()
        .flatten()
        .copied()
        .collect();
    let in_bucket = String::from_utf8_lossy(&everything);
    assert!(
        !in_bucket.contains(fake_s3::SECRET_KEY),
        "the storage holds ciphertext only"
    );
    for world in [&first, &second] {
        world.assert_contained();
        let log = std::fs::read_to_string(world.path("state/access.log")).unwrap_or_default();
        let settings =
            std::fs::read_to_string(world.path("state/vault-settings.json")).unwrap_or_default();
        assert!(settings.contains("syncBucket"), "{settings}");
        for place in [log, settings] {
            assert!(!place.contains(fake_s3::SECRET_KEY));
            assert!(!place.contains(fake_s3::ACCESS_KEY));
        }
    }
    for output in [&set_up, &joined] {
        for stream in [&output.stdout, &output.stderr] {
            assert!(!text(stream).contains(fake_s3::SECRET_KEY));
            assert!(!text(stream).contains(fake_s3::ACCESS_KEY));
        }
    }
}

#[test]
fn a_device_syncing_through_a_folder_moves_to_a_bucket_with_its_files() {
    let shared = tempfile::tempdir().unwrap();
    let (fake, endpoint) = fake_s3::Fake::start();
    let location = format!("s3://{}", fake_s3::BUCKET);
    let world = World::native(&[
        Decision::Once,
        Decision::Once,
        Decision::Deny,
        Decision::Once,
        Decision::Once,
    ]);
    clean(&world.vp(&["init"], None));
    clean(&world.vp(&["import", "op"], None));
    clean(&world.vp(&["sync", "setup", shared.path().to_str().unwrap()], None));
    {
        let mut pastes = world.approver.2.lock().unwrap();
        pastes.clear();
        pastes.push_back(fake_s3::ACCESS_KEY.to_string());
        pastes.push_back(fake_s3::SECRET_KEY.to_string());
    }
    let moved = world.vp(&["sync", "setup", &location, "--endpoint", &endpoint], None);
    clean(&moved);
    let status = json(&moved);
    assert_eq!(status["bucket"], location);
    assert!(status["folder"].is_null(), "{status}");
    assert!(
        fake.objects
            .lock()
            .unwrap()
            .keys()
            .any(|k| k.contains("/snapshots/"))
    );

    let off = world.vp(&["sync", "off"], None);
    clean(&off);
    assert_eq!(json(&world.vp(&["sync"], None))["on"], false);
    world.assert_contained();
}

#[test]
fn a_bucket_must_be_reached_over_https_and_is_the_humans_to_choose() {
    let world = World::native(&[]);
    let plain = world.vp(
        &[
            "sync",
            "setup",
            "s3://vault-sync",
            "--endpoint",
            "http://storage.example.com",
        ],
        None,
    );
    assert!(
        text(&plain.stderr).contains("must be https"),
        "{}",
        text(&plain.stderr)
    );
    assert_eq!(world.approver.asked(), 0);

    let agents = World::native_agent(&[Decision::Once, Decision::Once, Decision::Deny]);
    clean(&agents.vp(&["init"], None));
    let asked = agents.approver.asked();
    let agent = agents.vp(
        &[
            "sync",
            "setup",
            "s3://vault-sync",
            "--endpoint",
            "https://storage.example.com",
        ],
        None,
    );
    assert!(
        text(&agent.stderr).contains("Only the human"),
        "{}",
        text(&agent.stderr)
    );
    assert_eq!(
        agents.approver.asked(),
        asked,
        "no window opens for an agent"
    );
}

#[test]
fn an_agent_cannot_turn_on_sync_or_join() {
    let shared = tempfile::tempdir().unwrap();
    let folder = shared.path().to_str().unwrap();
    let world = World::native_agent(&[Decision::Once, Decision::Once, Decision::Deny]);
    clean(&world.vp(&["init"], None));
    let asked = world.approver.asked();
    for args in [["sync", "setup", folder], ["sync", "join", folder]] {
        let refused = world.vp(&args, None);
        assert!(
            text(&refused.stderr).contains("Only the human"),
            "{}",
            text(&refused.stderr)
        );
    }
    assert_eq!(world.approver.asked(), asked, "no window opened");
    assert!(std::fs::read_dir(shared.path()).unwrap().next().is_none());
    assert_eq!(json(&world.vp(&["sync"], None))["on"], false);
}

/// Chrome shows the extension's own version; keep it the release's.
#[test]
fn the_extension_says_the_release_version() {
    let manifest: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../extension/manifest.json"
        ))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        manifest["version"],
        env!("CARGO_PKG_VERSION"),
        "bump extension/manifest.json with Cargo.toml"
    );
}

#[test]
fn browser_install_registers_the_host_where_chrome_keeps_its_profile() {
    let home = tempfile::tempdir().unwrap();
    let chrome = if cfg!(target_os = "macos") {
        home.path()
            .join("Library/Application Support/Google/Chrome")
    } else {
        home.path().join(".config/google-chrome")
    };
    std::fs::create_dir_all(&chrome).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_vp"))
        .args(["browser", "install"])
        .env("HOME", home.path())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let manifest = chrome.join("NativeMessagingHosts/com.visioffice.visipass.json");
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&manifest).unwrap()).unwrap();
    assert_eq!(
        manifest["allowed_origins"][0],
        "chrome-extension://pmfmecknoobmojibgpbkpeckpdnmhnpm/"
    );
}

#[test]
fn an_agent_cannot_pair_or_remove_a_phone() {
    // init: password, confirmation, Secret Key window
    let world = World::native_agent(&[Decision::Once, Decision::Once, Decision::Deny]);
    clean(&world.vp(&["init"], None));
    let asked = world.approver.asked();
    for args in [
        &["phone", "pair"][..],
        &[
            "phone",
            "pair",
            "--endpoint",
            "https://desk.tail1234.ts.net",
        ],
        &["phone", "remove", "anything"],
    ] {
        let refused = world.vp(args, None);
        assert!(!refused.status.success());
        assert!(
            text(&refused.stderr).contains("Only the human"),
            "{}",
            text(&refused.stderr)
        );
    }
    assert_eq!(world.approver.asked(), asked, "not even a password window");
    // Listing is allowed: names and IDs only.
    assert_eq!(
        json(&world.vp(&["phone", "list"], None))["phones"],
        serde_json::json!([])
    );
    world.assert_contained();
}

#[test]
fn pairing_a_phone_needs_the_native_vault_and_an_https_endpoint() {
    let world = World::new(&[]);
    let refused = world.vp(
        &[
            "phone",
            "pair",
            "--endpoint",
            "https://desk.tail1234.ts.net",
        ],
        None,
    );
    assert!(
        text(&refused.stderr).contains("own vault"),
        "{}",
        text(&refused.stderr)
    );

    let world = World::native(&[Decision::Once, Decision::Once, Decision::Deny]);
    clean(&world.vp(&["init"], None));
    let asked = world.approver.asked();
    let refused = world.vp(&["phone", "pair", "--endpoint", "http://desk.local"], None);
    assert!(
        text(&refused.stderr).contains("https://"),
        "{}",
        text(&refused.stderr)
    );
    assert_eq!(
        world.approver.asked(),
        asked,
        "no password asked for a bad endpoint"
    );
    let refused = world.vp(&["phone", "remove", "nobody"], None);
    assert!(
        text(&refused.stderr).contains("No phone named"),
        "{}",
        text(&refused.stderr)
    );
}

/// One request straight to the socket, as `vp` would send it; the reply line.
fn raw(world: &World, request: serde_json::Value) -> String {
    use std::io::{BufRead, BufReader};
    let stream = std::os::unix::net::UnixStream::connect(world.path("vp.sock")).unwrap();
    let line = serde_json::json!({"version": 1, "request": request}).to_string() + "\n";
    (&stream).write_all(line.as_bytes()).unwrap();
    let mut reply = String::new();
    BufReader::new(&stream).read_line(&mut reply).unwrap();
    reply
}

#[test]
fn phone_unlock_is_the_humans_and_vp_unlock_takes_the_password_from_their_terminal() {
    let world = World::native(&[
        // init: password, confirmation, Secret Key window
        Decision::Once,
        Decision::Once,
        Decision::Deny,
        // phone unlock on: the master password
        Decision::Once,
    ]);
    clean(&world.vp(&["init"], None));
    assert_eq!(
        json(&world.vp(&["phone", "unlock"], None))["phoneUnlock"],
        false
    );

    let on = world.vp(&["phone", "unlock", "on", "--days", "3"], None);
    clean(&on);
    let on = json(&on);
    assert_eq!(on["phoneUnlock"], true);
    assert_eq!(on["days"], 3);
    assert!(on["until"].is_string(), "{on}");
    assert_eq!(world.approver.asked(), 4);
    let status = json(&world.vp(&["status"], None));
    assert_eq!(status["vault"]["phoneUnlock"]["days"], 3);
    let too_many = world.vp(&["phone", "unlock", "on", "--days", "31"], None);
    assert!(!too_many.status.success());

    // `vp unlock`, as the human typed it in their own terminal.
    clean(&world.vp(&["lock"], None));
    assert_eq!(
        json(&world.vp(&["status"], None))["vault"]["unlocked"],
        false
    );
    let wrong = raw(
        &world,
        serde_json::json!({"type": "unlock", "password": "not it"}),
    );
    assert!(wrong.contains("Wrong master password"), "{wrong}");
    let unlocked = raw(
        &world,
        serde_json::json!({"type": "unlock", "password": NEW_KEY}),
    );
    assert!(unlocked.contains("\"unlocked\":true"), "{unlocked}");
    clean_text(&unlocked);
    assert_eq!(
        json(&world.vp(&["status"], None))["vault"]["unlocked"],
        true
    );
    assert_eq!(
        world.approver.asked(),
        4,
        "no window: typed in the terminal"
    );

    assert_eq!(
        json(&world.vp(&["phone", "unlock", "off"], None))["phoneUnlock"],
        false
    );
    let log = std::fs::read_to_string(world.path("state/access.log")).unwrap();
    assert!(log.contains("vault-unlock"));
    assert!(!log.contains(NEW_KEY), "the password is never logged");
    world.assert_contained();
}

#[test]
fn an_agent_cannot_turn_on_phone_unlock_or_unlock_the_vault() {
    let world = World::native_agent(&[Decision::Once, Decision::Once, Decision::Deny]);
    clean(&world.vp(&["init"], None));
    let asked = world.approver.asked();
    let on = world.vp(&["phone", "unlock", "on"], None);
    assert!(!on.status.success());
    assert!(
        text(&on.stderr).contains("Only the human"),
        "{}",
        text(&on.stderr)
    );
    assert_eq!(world.approver.asked(), asked, "not even a password window");

    clean(&world.vp(&["lock"], None));
    let refused = raw(
        &world,
        serde_json::json!({"type": "unlock", "password": NEW_KEY}),
    );
    assert!(refused.contains("Run `vp unlock` yourself"), "{refused}");
    clean_text(&refused);
    assert_eq!(
        json(&world.vp(&["status"], None))["vault"]["unlocked"],
        false
    );
}

#[test]
fn export_is_human_only_writes_0600_and_never_leaks_secrets() {
    use std::os::unix::fs::PermissionsExt;

    let world = World::native(&[
        // init: password, confirmation, Secret Key window
        Decision::Once,
        Decision::Once,
        Decision::Deny,
        // export json: password
        Decision::Once,
        // export csv: password
        Decision::Once,
    ]);
    clean(&world.vp(&["init"], None));
    clean(&world.vp(&["import", "op"], None));

    let json_out = world.path("backup.json");
    let exported = world.vp(&["export", json_out.to_str().unwrap()], None);
    clean(&exported);
    let receipt = json(&exported);
    assert_eq!(receipt["exported"], true);
    assert_eq!(receipt["format"], "json");
    assert!(receipt["items"].as_u64().unwrap() >= 2);
    let mode = std::fs::metadata(&json_out).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let file_contents = std::fs::read_to_string(&json_out).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&file_contents).unwrap();
    assert_eq!(parsed["format"], "visipass-export");
    assert_eq!(parsed["version"], 1);
    assert!(file_contents.contains(OPENAI));

    // Refuses to overwrite an existing file before asking for the password.
    let asked_before = world.approver.asked();
    let overwrite = world.vp(&["export", json_out.to_str().unwrap()], None);
    assert!(!overwrite.status.success());
    assert!(text(&overwrite.stderr).contains("Refusing to overwrite"));
    assert_eq!(world.approver.asked(), asked_before);

    // CSV export works and refuses --include-passkeys.
    let csv_out = world.path("backup.csv");
    let bad_csv = world.vp(
        &[
            "export",
            csv_out.to_str().unwrap(),
            "--format",
            "csv",
            "--include-passkeys",
        ],
        None,
    );
    assert!(!bad_csv.status.success());
    assert!(text(&bad_csv.stderr).contains("CSV cannot carry passkey"));

    let exported_csv = world.vp(
        &["export", csv_out.to_str().unwrap(), "--format", "csv"],
        None,
    );
    clean(&exported_csv);
    assert_eq!(json(&exported_csv)["format"], "csv");
    let csv_mode = std::fs::metadata(&csv_out).unwrap().permissions().mode();
    assert_eq!(csv_mode & 0o777, 0o600);
    let csv_text = std::fs::read_to_string(&csv_out).unwrap();
    assert!(
        csv_text.starts_with("title,url,username,password,otpauth,notes,vault,category,tags\n")
    );
    assert!(csv_text.contains(OPENAI));

    // The export password window names the requester rather than "VisiPass".
    {
        let prompts = world.approver.3.lock().unwrap();
        let export_prompt = prompts
            .iter()
            .find(|p| p.action.starts_with("export "))
            .expect("export prompt recorded");
        assert_ne!(export_prompt.who, "VisiPass");
        assert!(!export_prompt.who.is_empty());
    }

    // Access log records the export and never contains any secret.
    let log = std::fs::read_to_string(world.path("state/access.log")).unwrap_or_default();
    assert!(log.contains("\"request\":\"vault-export\""));
    clean_text(&log);

    // Agents are refused before any password prompt opens.
    let agent = World::native_agent(&[Decision::Once, Decision::Once, Decision::Deny]);
    clean(&agent.vp(&["init"], None));
    let asked = agent.approver.asked();
    let agent_out = agent.path("agent.json");
    let refused = agent.vp(&["export", agent_out.to_str().unwrap()], None);
    assert!(!refused.status.success());
    assert!(text(&refused.stderr).contains("Only the human"));
    assert_eq!(agent.approver.asked(), asked);
    assert!(!agent_out.exists());

    // Detached processes (no terminal seat, e.g. setsid/nohup) are refused too.
    let detached = World::native_detached(&[Decision::Once, Decision::Once, Decision::Deny]);
    clean(&detached.vp(&["init"], None));
    let asked = detached.approver.asked();
    let detached_out = detached.path("detached.json");
    let refused = detached.vp(&["export", detached_out.to_str().unwrap()], None);
    assert!(!refused.status.success());
    assert!(text(&refused.stderr).contains("Only the human"));
    assert_eq!(detached.approver.asked(), asked);
    assert!(!detached_out.exists());
}
