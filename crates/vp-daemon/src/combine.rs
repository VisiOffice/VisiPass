//! Combined approvals: requests from one agent session, in one project, that
//! wait for the human at the same moment are asked about in one prompt.
//!
//! A new agent session often starts several tools at once (MCP servers, each
//! through `vp run` with its own secret). Asking about each in turn makes the
//! person answer the same question several times. Instead, every request that
//! will prompt joins a queue; the one that gets the approvals turn waits a
//! moment ([`GATHER`]), takes every queued request with the same key, and shows
//! one prompt listing each of them in full. The one answer applies to all, and
//! each still gets its own grant, covering exactly its own references.
//!
//! Only requests from a known agent with a task (the agent process) merge, so
//! "This task" keeps meaning the session that asked. Detached processes, the
//! person's own terminal, every-time prompts and paste prompts never merge.

use crate::grants::Need;
use crate::procinfo::{ProcessId, Requester};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use vp_core::Failure;
use vp_core::ipc::ApprovalPrompt as Prompt;

/// How long the first request waits for others from the same session.
pub const GATHER: Duration = Duration::from_millis(250);

/// At most this many requests in one prompt (the prompt shows at most 12
/// details: the project and one per request, with room to spare).
pub const MAX: usize = 10;

/// Which requests may share a prompt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Key {
    agent: String,
    project: String,
    task: ProcessId,
}

impl Key {
    /// `None` for a request that is always asked about alone.
    pub fn of(requester: &Requester, prompt: &Prompt) -> Option<Self> {
        if prompt.every_time || prompt.paste.is_some() || requester.token.is_some() {
            return None;
        }
        Some(Self {
            agent: requester.agent.clone()?,
            project: requester.project.root.clone(),
            task: requester.task?,
        })
    }
}

/// A request waiting for the human.
pub struct Waiting {
    pub key: Key,
    pub requester: Requester,
    pub need: Need,
    pub prompt: Prompt,
    /// Set by the request that asked on its behalf: the grant ID, or why not.
    pub answer: Mutex<Option<Result<String, Failure>>>,
}

impl Waiting {
    pub fn take_answer(&self) -> Option<Result<String, Failure>> {
        self.answer.lock().unwrap_or_else(|e| e.into_inner()).take()
    }

    pub fn set_answer(&self, answer: Result<String, Failure>) {
        *self.answer.lock().unwrap_or_else(|e| e.into_inner()) = Some(answer);
    }
}

/// The requests waiting to be asked about.
#[derive(Default)]
pub struct Queue(Mutex<Vec<Arc<Waiting>>>);

impl Queue {
    fn list(&self) -> std::sync::MutexGuard<'_, Vec<Arc<Waiting>>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn push(&self, waiting: Arc<Waiting>) {
        self.list().push(waiting);
    }

    /// Takes `first` and up to `MAX - 1` others with its key, oldest first.
    pub fn take_with(&self, first: &Arc<Waiting>) -> Vec<Arc<Waiting>> {
        let mut list = self.list();
        let mut taken = vec![first.clone()];
        list.retain(|w| {
            if Arc::ptr_eq(w, first) {
                return false;
            }
            if w.key == first.key && taken.len() < MAX {
                taken.push(w.clone());
                return false;
            }
            true
        });
        taken
    }

    /// Removes one that was answered some other way (a grant now covers it).
    pub fn remove(&self, waiting: &Arc<Waiting>) {
        self.list().retain(|w| !Arc::ptr_eq(w, waiting));
    }
}

/// Takes a request out of the queue when its caller stops waiting (the agent
/// went away), so a later prompt never lists it. Removing one already taken
/// does nothing.
pub struct Leave<'a>(pub &'a Queue, pub Arc<Waiting>);

impl Drop for Leave<'_> {
    fn drop(&mut self) {
        self.0.remove(&self.1);
    }
}

/// One prompt for several requests: what they add up to, then each in full.
pub fn prompt(prompts: &[&Prompt]) -> Prompt {
    let first = prompts[0];
    if prompts.len() == 1 {
        return first.clone();
    }
    let n = prompts.len();
    let mut secrets: Vec<String> = Vec::new();
    for p in prompts {
        for s in &p.secrets {
            if !secrets.contains(s) {
                secrets.push(s.clone());
            }
        }
    }
    let all_commands = prompts.iter().all(|p| p.action.starts_with("inject "));
    let action = if all_commands {
        format!(
            "inject {} into {n} commands",
            plural(secrets.len(), "secret")
        )
    } else {
        format!("make {n} requests")
    };
    let mut details: Vec<(String, String)> = first
        .details
        .iter()
        .filter(|(label, _)| label == "Project")
        .cloned()
        .collect();
    for (i, p) in prompts.iter().enumerate() {
        let mut lines: Vec<String> = Vec::new();
        if !all_commands {
            lines.push(p.action.clone());
        }
        let mut label = "Request".to_string();
        for (j, (l, value)) in p.details.iter().filter(|(l, _)| l != "Project").enumerate() {
            if j == 0 {
                label = l.clone();
                lines.push(value.clone());
            } else {
                lines.push(format!("{l}: {value}"));
            }
        }
        if !p.secrets.is_empty() {
            lines.push(format!("→ {}", p.secrets.join(", ")));
        }
        details.push((format!("{label} {}", i + 1), lines.join("\n")));
    }
    let mut purposes: Vec<String> = Vec::new();
    for p in prompts {
        if let Some(purpose) = p.purpose.as_ref().filter(|p| !p.trim().is_empty())
            && !purposes.contains(purpose)
        {
            purposes.push(purpose.clone());
        }
    }
    Prompt {
        who: first.who.clone(),
        action,
        details,
        secrets,
        purpose: (!purposes.is_empty()).then(|| purposes.join("\n")),
        timeout_secs: first.timeout_secs,
        paste: None,
        every_time: false,
    }
}

fn plural(n: usize, word: &str) -> String {
    format!("{n} {word}{}", if n == 1 { "" } else { "s" })
}

/// The decision as each request in the prompt reports it.
pub fn denied() -> Failure {
    Failure::new("The human denied this request. Do not retry it; ask them how to proceed")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(command: &str, secret: &str) -> Prompt {
        Prompt {
            who: "Claude Code".into(),
            action: "inject 1 secret into a command".into(),
            details: vec![
                ("Project".into(), "/home/me/app".into()),
                ("Command".into(), command.into()),
            ],
            secrets: vec![secret.into()],
            purpose: None,
            timeout_secs: 120,
            paste: None,
            every_time: false,
        }
    }

    #[test]
    fn one_prompt_lists_every_command_and_its_secret() {
        let a = run("deno run mail", "vp://a");
        let b = run("python3 cal.py", "vp://b");
        let c = run("python3 cal.py", "vp://a");
        let p = prompt(&[&a, &b, &c]);
        assert_eq!(p.action, "inject 2 secrets into 3 commands");
        assert_eq!(p.details[0], ("Project".into(), "/home/me/app".into()));
        assert_eq!(
            p.details[1],
            ("Command 1".into(), "deno run mail\n→ vp://a".into())
        );
        assert_eq!(
            p.details[3],
            ("Command 3".into(), "python3 cal.py\n→ vp://a".into())
        );
        assert_eq!(p.secrets, vec!["vp://a", "vp://b"]);
        assert!(!p.every_time);
    }

    #[test]
    fn one_request_is_its_own_prompt() {
        let a = run("deno run mail", "vp://a");
        assert_eq!(prompt(&[&a]).action, a.action);
    }
}
