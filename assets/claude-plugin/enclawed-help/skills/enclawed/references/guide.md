# Enclawed Code: helping the person

## Why was I asked?

Enclawed checks every tool call. Most run without a question: reading, searching, ordinary builds and tests (often contained: only the project is writable, no network), edits that keep their earlier version in history. A call is asked of the person when Enclawed cannot keep it reversible or cannot tell everything it changes, for example a push, a delete outside history, a network fetch to a new host, or code from a file changed outside the agent.

To explain a specific question, run `ecwctl why last` (or `ecwctl why N` for the last N decisions of this session). It prints each decision, its codes and the reason Enclawed gave. Explain that reason in plain words; do not guess beyond it.

## What the approval prompt asks

- "Claude wants to:" what the call does; "Asking because of:" the part of the line that needs a person; "Full command:" the whole line as it runs.
- To approve once: type the approval text shown (in preview builds, press Enter).
- To approve and remember it: the approval text followed by `always` (this project) or `always everywhere`; the person's authenticator or security key is asked to save the rule. `ecwctl policy rules` lists remembered approvals; `ecwctl policy remove-rule ID` stops one.
- A tool the policy does not list: the approval text allows it once; followed by `add` it is also added to the allowed tools (one authenticator code saves it; without an Enclaweder it applies in the running session at once, with one from the next session).
- `d` denies. No answer in time denies.

## Files and history

- `ecwctl files` lists project files changed outside the agent (by the person, an editor or another program). Code from such a file runs only contained until the person accepts it: `ecwctl files accept PATH` (a directory accepts every changed file under it), or puts it back: `ecwctl files restore PATH`. Both need the person's authenticator or security key.
- `ecwctl history list [--path P] [--limit N]` lists the earlier versions kept before writes; `ecwctl history restore <id>` puts one back (the person's second factor).
- An ordinary git commit accepts nothing and deletes no kept history.

## Policy

- `ecwctl policy show` prints the policy in effect. Changes (`ecwctl policy add-tool T`, `add-host H`, `edit`) need the person's second factor; with an Enclaweder, one authenticator code saves and approves it. A running session keeps the policy it started with when the policy is changed elsewhere (it applies from the next `ecwcode` session); a tool added at the prompt applies at once when no Enclaweder is used.
- `ecwctl doctor` checks the installation and names missing pieces (for example read-only tools an enforced allowlist lacks).

## Codes and the Enclaweder

- Authenticator codes are typed by the person at Enclawed Code's own prompt; the prompt does not show what is typed. Each code works once: if two are needed, wait for the next one.
- A refused launch says why and which command fixes it (for example `ecwctl policy approve`, `ecwctl measurement approve`, `ecwctl recover-root`). These are the person's to run.

## What you may run, and what only the person may

- You may run (they only read): `ecwctl why`, `ecwctl status`, `ecwctl --version`, `ecwctl files`, `ecwctl history list`, `ecwctl policy show`, `ecwctl policy rules`, `ecwctl help`.
- Only the person may run: `ecwctl files accept|restore`, `ecwctl history restore`, `ecwctl policy ...` changes, `ecwctl policy approve`, `ecwctl measurement approve`, `ecwctl auth ...`, `ecwctl recover-root`, `ecwctl recover-anchor`. Tell them the exact command and why; never run it for them.

## Something wrong

`ecwctl report` (the person sees every part before sending) or `ecwctl doctor`.
