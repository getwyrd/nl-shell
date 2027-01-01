---
created: 14.10.2026 19:22
type: architecture
status: living
tags:
  - architecture
  - runtime
---
# 6. Runtime view

> Living document.

## 6.1 A natural-language request

```mermaid
sequenceDiagram
    actor U as User
    participant R as REPL
    participant M as Command model
    participant G as Policy gate
    participant B as bash (PTY)
    U->>R: "which lines of notes.txt mention the backup"
    R->>R: route: natural language
    R->>M: prompt = state block + intent
    M-->>R: grep -n backup notes.txt  (risk: read-only)
    R->>G: parse and class
    G-->>R: read-only, context clean
    R->>B: run
    B-->>R: output, exit 0
    R->>R: update state block (output tainted), log turn, append history
```

If the gate returns mutating, destructive or privileged, or untrusted content was in context,
the REPL shows the command and waits for the user's confirm or edit before running it.

What "update state block" means today (#11): when a command ends, the REPL scrubs its
captured output with the secret filter, cuts it to the per-output cap and keeps only that
text, or nothing if the gate labelled the output `secret` or the filter failed. At the next
request it reads the session's cwd, builds the labelled items (section 8.1) and sends them
with the request. The items end with the history examples for that request (#79): earlier
turns from the session log whose records say they were untainted. Appending to
`~/.bash_history` is not built.

What "log turn" means today (#18): when a turn ends, the REPL hands its facts to the session
log writer: the line as typed, the state items of the turn's request, the parsed proposal,
the gate's result, what was decided, the text submitted to bash, and the sequence number and
exit status of the done record. The writer checks every text with the secret filter and
appends one line to the session's file under `$XDG_STATE_HOME/nl-shell/sessions/`: the full
record, or the metadata-only record if a text is not clean (spec `session-log/v2`). An `@@`
goal gets one record per model request. Captured output has no field, and neither has
anything typed while a command runs. If the file cannot be written, the REPL says so once
and the session goes on without a log.

Ctrl-C while the REPL waits for the command model cancels the request. Nothing reaches the
gate, and the REPL asks for the next line.

## 6.2 sudo

This flow describes the `ubuntu-26.04` target, whose sudo implementation is sudo-rs.
Other targets must specify and validate their own sudo behavior.

1. The user confirms a privileged command (the gate always asks).
2. bash runs it; sudo-rs writes the session's own prompt to the PTY: the `SUDO_PROMPT`
   value (random per session) inside sudo-rs's wrapper, `[sudo: <value>] Password: `.
   The bare value, or the wrapper around other text, is not the session's prompt.
3. Because the running command is privileged *and* the prompt matches, the session enters
   **passthrough**: capture stops. The REPL handed it the gate's result with the command;
   without that, the prompt is ordinary output. Keystrokes were already going to the PTY
   unlogged, as for every running command.
4. The prompt line is kept out of the captured output up to its line end, with its
   pwfeedback asterisks and the sequences that erase them (backspace, space, backspace
   per asterisk). Capture goes on with the next line if exactly one entered line was typed
   at the prompt while echo was off; a second prompt, or any other key, keeps it stopped
   (pty-protocol v1 §6.1). The command's done record on the control channel ends
   passthrough (ADR-0014, ADR-0015).

sudo-rs caches credentials per tty. nl-shell closes the cache with a logged `sudo -k` after
the done record, so the next sudo prompts again, unless the user sets
`sudo.keep_credentials = true`; then every later confirm says the cache is warm
(ADR-0015 point 6).

## 6.3 Fix on failure

On a non-zero exit, the REPL offers a corrected command built from the failed command and its
(tainted) stderr. Because the context is tainted, the correction always needs a confirm.

## 6.4 The agent loop (`@@goal`)

Run → observe → propose the next step, with a confirm per step and a step limit. Every step
goes through the gate. The loop stops at the limit, on a declined confirm, or when the model
says the goal is reached.

## 6.5 Reading untrusted text

When the user asks about long output ("why did that fail?") or a file, the REPL sends the raw
text to the quarantined reader, which returns structured output such as
`{"flags": [...], "summary": "<=200 chars"}`. Only that output enters the command model's
context.
