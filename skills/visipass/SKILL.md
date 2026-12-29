---
name: visipass
description: Use for any password, API key, token, credential, secret, .env or 1Password task: finding credentials, injecting them into commands or env files, saving new API keys, checking or updating login passwords, and auditing vaults. Prefer the vp CLI over raw op whenever it covers the task.
---

# VisiPass (`vp`)

`vp` lets you work with secrets without seeing them. All output is JSON. Behind it, `visipassd` checks the grants the human has given; anything not covered shows them an approval prompt, and every request is logged.

## Rules

- Never print, log, summarise or repeat secret values. Pass `vp://` references around instead (`op://` references work the same).
- Batch. One `find` with many queries, one env file with many references: each is one approval.
- Requests your session makes at the same moment (several `vp run` started together, such as MCP servers) share one approval prompt that lists each; one answer covers them all. Still batch where you can.
- Add `--purpose "<why>"` to commands that use secrets. The human sees it in the approval prompt.
- If a request is denied, do not retry it. Ask the human how to proceed.
- Never retry a write that failed or reported "unverified". Run `vp find` first to check whether it already happened.
- Never run `op whoami` or any other preflight check. Just run the command.
- You cannot approve your own requests, and must not try (no clicking, typing into or scripting the approval dialog).

For browser sign-in, focus the intended form and pick a login from the extension menu. It supports open shadow roots and modal login dialogs.

## Find credentials

```bash
vp find openai anthropic "github actions"   # many queries, one call
vp find stripe --vault Work
```

Each match appears once as `{ ref, title, kind }`, with `queries` when you asked several. A query that matches nothing returns `suggestions` with close titles from the same lookup. Use those instead of searching again or listing vaults. It never returns values.

## Use credentials

```bash
vp run --env "OPENAI_API_KEY=vp://Personal/OpenAI API Key/credential" --purpose "run the dev server" -- bun run dev
vp env write .env.tpl "OPENAI_API_KEY=vp://Personal/OpenAI API Key/credential" "STRIPE_KEY=vp://Work/Stripe API Key/credential"
vp env run .env.tpl --purpose "integration tests" -- cargo test      # preferred: no plaintext on disk
vp env resolve .env.tpl --output .env      # only when a real file is required (mode 0600)
vp inject -i config.tpl.yaml -o config.yaml # fills {{ vp://... }} references (mode 0600)
vp read "vp://Personal/OpenAI API Key/credential"   # last resort: prints the value to you
```

- `run` and `env run` mask injected values in the command's output as `<vp:NAME>`. Do not use `--no-mask` unless the human asks.
- The command you run receives plaintext. Never inject secrets into env-dump, debug or upload commands whose purpose would reveal them.
- A `.env.tpl` holding only references is safe to read. A resolved `.env` is plaintext: do not read it.
- Grants are per operation: approval to `run` does not cover `read`.

## A secret that does not exist yet

```bash
vp request --title "Stripe Live Key" --vault Work --purpose "configure billing"
```

The human gets a VisiPass window and pastes the value; you get back only `{ ref, verified }`. Never ask the human to paste a secret into the chat or a file. If they cancel, do not ask again; ask how to proceed.

Several values that belong together (one service's keys, a deployment's settings) go in one item, new or existing, as named fields:

```bash
vp request --title "VisiCasts production" --vault Visi --field SES_ACCESS_KEY_ID --field SES_SECRET_ACCESS_KEY --purpose "SES for production"
```

The human pastes each value in its own window; you get back `refs` (one per field name) and `verified`. The item is found by title in the vault, or created. A field the item already has is refused before asking; add `--replace` only when the human wants that value changed (they are told). Cancelling any window saves nothing.

Spaces, tabs and line breaks at either end of a pasted value are dropped (left over from copying). When that happened the result says so: `"trimmed": true`, or for fields `"trimmed"` lists their names. If a value really needs them, tell the human it cannot be pasted this way.

## Kamal deploys

In `.kamal/secrets`, use one `vp kamal-fetch` and `kamal secrets extract` per secret, never a
`$(op read …)` or `$(vp read …)` per line:

```sh
SECRETS=$(vp kamal-fetch --from "vp://Vault/Item" RAILS_MASTER_KEY POSTGRES_PASSWORD OTHER=vp://Vault2/Item2/field)
RAILS_MASTER_KEY=$(kamal secrets extract RAILS_MASTER_KEY $SECRETS)
```

A missing or empty field stops the deploy. If a secret is meant to be blank for now, add
`--allow-empty NAME` for it rather than a `|| echo ""` fallback.

Then run `kamal deploy` as usual: the human approves once. Never run `vp kamal-fetch` yourself
outside a deploy, and never `kamal secrets print`: both put the values in your context.

## Plaintext .env files

```bash
vp env import .env --vault Dev --dry-run    # which variables would move (names only)
vp env import .env --vault Dev              # one approval; secrets move into the vault, lines become references
vp env check .env.tpl                        # which references resolve; never values; exit 1 if any do not
```

`env import` moves secret-looking values (keys, tokens, passwords, DSNs, URLs with credentials) and leaves settings like `PORT`. Choose with `--only A,B`, `--except A,B` or `--all`. Then run with `vp env run .env -- <command>`. Do not read a `.env` that still holds plaintext.

## MCP

`vp mcp` serves the same discovery, request, vault-creation, env and grant tools over MCP (stdio). None returns a value and none runs commands; use `vp run` / `vp env run` in the shell for that.

## Unattended agents

```bash
vp agent create nightly-deploy --vault Automation --ops run --days 30   # the human approves; the token is shown once
VISIPASS_TOKEN=vpt_... vp env run .env.tpl -- ./deploy.sh              # within scope: no prompt
vp agent list ; vp agent revoke <id>
```

A token only covers its vaults and operations and is refused, never prompted, outside them. Only create one when the human asks for unattended access. Never print, log or commit the token.

## Save a new API key

```bash
vp create api-credential --title "OpenAI API Key" --vault Personal --clipboard
some-command-that-prints-a-key | vp create api-credential --title "OpenAI API Key" --vault Personal --stdin
vp generate --raw | vp create api-credential --title "Webhook Secret" --vault Dev --stdin
```

- To mint a new random secret without seeing it, pipe `vp generate --raw` straight into `vp create ... --stdin` (never run `vp generate` by itself when you don't want the secret in your context).

- `--vault` is required. Use the vault the human names, or their documented default; ask if neither exists.
- Never put the value in an argument, a command substitution or a temporary file, and never read the clipboard into the conversation first.
- Success means exit 0 and `"verified": true`. Reuse the returned `ref`; do not `read` it to double-check.
- Duplicate titles are refused, and nothing is ever overwritten.

If the vault the human names does not exist yet, create it (the human approves; a name already in use is refused before asking):

```bash
vp vault create VisiStaff --purpose "SES credentials for VisiStaff"
```

Only the human renames vaults (right-click a vault in the app). References using a vault's old name keep working until the human releases it, so do not rewrite them; new references should use the new name.

## Check or update a login password

```bash
vp password "Example Airline" --vault Personal --clipboard           # compare only
vp password "Example Airline" --vault Personal --clipboard --apply   # update, then verify
```

Refuses logins with passkeys or unnamed imported fields. Use `--repair-imported-fields` only after the human approves.

## Audit a vault

```bash
vp inventory --vault Work   # item and field metadata, never values or URL query strings
vp audit --vault Personal   # duplicate titles, untagged machine credentials, old logins, transient URLs
```

Treat findings as candidates. Propose changes; make them only after the human approves.

## Grants and the log

```bash
vp grant list        # what the human has approved, for which agent, project and references
vp log --limit 20    # what was requested, by whom, and the outcome; never values
vp status            # is visipassd running, and how does it ask for approval
vp doctor            # versions and setup; never prompts; safe to paste into an issue
```

You may list grants and read the log. Revoke a grant only when the human asks.

## VisiPass's own vault

The human may move from 1Password to VisiPass's own encrypted vault (`vp status` shows `"vault": {"exists": true}`). Nothing changes for you: the same commands work, new references come back as `vp://`, and `op://` references keep resolving because imported items keep their IDs. When it is locked, your request waits while the human unlocks it.

Never run `vp init`, `vp import`, `vp change-password`, `vp quick-unlock`, `vp phone pair`, `vp phone remove`, `vp phone unlock on` or `off`, `vp unlock`, `vp auto-lock` with options, `vp emergency-kit`, `vp sync setup`, `vp sync join` or `vp sync off`; they are the human's to run (visipassd refuses `vp change-password`, `vp quick-unlock on` and the sync ones from an agent). `vp sync setup` and `vp sync join` also take an `s3://bucket[/path]` with `--endpoint` or `--region`; the bucket's keys go in the VisiPass window, never on a command line, so do not ask for them. `vp sync` (status) and `vp sync now` are safe to run and show no values. Never stop, restart or run `vp daemon` yourself, or work around a missing approval window: if approvals cannot be shown, tell the human. You may run `vp lock` when the human asks. With quick unlock on, a locked vault may ask the human for their fingerprint or login password instead of the master password; your request waits the same way. If the human paired a phone (`vp phone list` shows it; safe to run), your approval requests reach the phone as well as this computer, and either may answer; you wait the same way. With phone unlock on (`vp phone unlock` shows it; safe to run), a locked vault is also offered to the phone, and one Face ID there unlocks it and answers your approval together. After a restart, or once its days are over, the human types the master password at the computer or runs `vp unlock` in their own terminal (over SSH from elsewhere); tell them so rather than waiting. If nobody unlocks it in time, the error starts "VisiPass is locked" and names the ways to unlock; pass them on to the human. If requests keep failing because nobody answered the unlock window (the human works on this computer from elsewhere, so it idle-locks after 10 minutes), tell them about `vp auto-lock --minutes 240 --screen-lock off`; `vp auto-lock` alone shows the setting and is safe to run.

## Item conventions

- API keys: API Credential category, the built-in `credential` field, titled `<Provider> API Key` or `<Provider> <Purpose> API Key`.
- Logins: the built-in `password` field, titled `<Provider>` or `<Provider> <Account>`.
- Do not repeat the vault name in the title. One current secret per item.

## Everything else

Use raw `op` for other item categories, editing, moving, sharing, deleting and vault management. Pass plaintext through JSON templates on stdin, never in arguments.

## Report problems

If a command fails unexpectedly, prompts more than expected, or this skill is wrong or unclear, tell the human. Include `vp doctor` output, the command and what you expected. Never include secret values, item titles, vault or account names, or references; use placeholders.
