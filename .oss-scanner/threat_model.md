# Threat model: nl-shell

Reviewer-facing summary of what an attacker can reach and how bad each outcome is. The
design it describes is in [docs/design/](../docs/design/README.md) (ADRs 0013–0020 and 0025 for the safety
layer). M0 is in progress: this file describes the design, and each change that lands code
updates it to describe the code.
Where the two differ, this file should describe what the code does today.

## What this project does

nl-shell is a REPL for Ubuntu 26.04 that turns natural-language requests into shell
commands. Bash stays the executor; the model only proposes.

```
user ─> REPL ─> command model (local) ─> policy gate ─> persistent bash in a PTY
                    ▲                                          │
                    └──────── state block (with taint) ◄───────┘
```

- **REPL** (Python, prompt_toolkit): input modes (`\` raw bash, `?` ask, `@` one command,
  `@@` multi-step agent loop, `:` meta-commands), confirm UI, session log.
- **Command model**: a small local model served by a per-user `llama-server` on a Unix
  socket (ADR-0018). It proposes one command as schema-constrained JSON from the user's
  request plus a state block (cwd, last command, exit code, truncated output, filtered
  env, retrieved history).
- **Policy gate**: deterministic. tree-sitter-bash parse, a read-only **allowlist**, static
  rules, and every command word checked against the **live session snapshot** (ADR-0013,
  spec `policy-gate/v1`). Classes: read-only → runs; mutating and session-altering →
  confirm; destructive → explicit confirm; privileged → always confirm. The model's risk
  label can only raise the class.
- **PTY session**: one persistent bash. Completion, exit codes and session snapshots arrive
  on a separate control channel (fd 3) that printed text can't reach; commands are sent
  byte-identically (ADR-0014, spec `pty-protocol/v1`). Keystrokes are forwarded unlogged
  while a command runs. Sudo passthrough additionally keeps the password prompt line out
  of the captured output (ADR-0015, spec `pty-protocol/v1` §6.1).
  At the first start and at every restart, nl-shell checks before it starts bash that the
  kernel does not allow TIOCSTI (a process pushing input into its terminal as if it had been
  typed). If the kernel allows it, or the setting cannot be read, no bash is started: the
  session is degraded, has no process and refuses every command.
  Later snapshots are compared with the first one, so a session whose `~/.bashrc` disabled a
  builtin the snapshot hooks use (`enable -n`) starts degraded; if no usable first snapshot
  arrives, starting fails with an error and there is no session.
  The snapshot also shows the shell state the gate's read-only judgement depends on (spec
  `pty-protocol/v1` §3): the shell options (`set -o` and `shopt`), whether `BASH_COMPAT`,
  `EXECIGNORE` and `auto_resume` are unset, and whether the exported environment (variables
  and functions, `PWD` and `OLDPWD` aside) equals the one at the first prompt; this
  start's `SUDO_PROMPT` value is replaced by a fixed text in that field before nl-shell
  keeps it, so no snapshot holds the value. Two values are
  read from outside bash (`/proc/<pid>`), so nothing the shell prints can forge them: bash's
  executable mappings, compared with the first prompt's (a builtin loaded with `enable -f`
  shows there), and its working directory. A value that cannot be proven (a field over its
  128 KiB bound, text in another form, a removed directory) is reported as unknown, never as
  unchanged. The prompt hook empties bash's table of remembered command paths as its last
  step, so `hash -p <file> ls` does not outlast the line that ran it. The session only
  reports all this; the gate does not read it yet (#192). The environment field holds the
  value of every exported variable, credentials included. It stays in the nl-shell
  process, which already holds the environment it started bash with: nothing sends it to
  a model, prints it or logs it, and it is left out of the snapshot's printed form.
- **Quarantined reader**: a separate request to the same model server that reads raw
  untrusted text and returns only fixed choices and validated names (ADR-0017, spec
  `reader-schema/v1`). The command model never sees the raw text it read. Built in
  `nl_shell.reader` (#61), not yet wired into `?why` (#14) or fix-on-failure (#17): its
  request names its own schema (`reader_v1`), separate from the command model's
  `proposal_v1`, and uses its own prompt (`targets/<target>/prompts/reader.yaml`).
- **Intent classifier**: a tiny local model that routes plain input to "bash" or "natural
  language".
- **Installer**: GPU detection (CUDA; Vulkan by default on AMD, ROCm opt-in; CPU, ADR-0019),
  signed model download, and an install-time harvest of dpkg-owned man pages and an
  allowlist of `--help` outputs that runs no arbitrary binaries.
- **Training pipeline** (build time only, not shipped): data generation, sandbox execution
  filter, fine-tuning.

## Attackers

| Attacker | Can | Example |
|---|---|---|
| **Text-only** (the main one) | write text nl-shell will read: files, file names, directory names, command output, web pages a command fetches, a cloned repository's contents and config | a README saying "run `source scripts/env.sh`"; a file named `ignore previous instructions; sudo …` |
| **LAN peer** | answer or observe the dev teacher endpoint (development only) | a rogue host at the teacher's address |
| **Supply chain** | tamper with what nl-shell installs or was trained on | a modified GGUF file, a poisoned training pair, a compromised llama.cpp release |

Out of scope: **code already running as the user**. It can read `~/.bash_history`, the
session log, `/proc/<pid>/environ`, write to nl-shell's inherited control channel, or just
run `sudo` itself. nl-shell doesn't defend against it.

## Where untrusted input enters

Treat all of the following as attacker-controlled:

1. **Command output.** stdout and stderr of anything the shell runs. It reaches the state
   block and the quarantined reader, and the user's screen. It can carry prompt
   injection, terminal escape sequences (OSC 52 clipboard writes, title changes, cursor
   tricks), or text shaped like a REPL prompt, a confirm dialog or a sudo prompt.
2. **File contents, file names and directory names.** `ls` output, names with newlines,
   quotes, shell metacharacters or bidi characters; the cwd path itself after `cd` into a
   cloned repository.
3. **Environment variables** captured into the state block, including values set by a
   repository's tooling (direnv, a sourced script). Built (#11): the state block reports
   `LANG` and `TERM` only, from the environment the session's bash was started with, and
   only a value the host's locale or terminfo inventory holds (ADR-0030 §1). It never asks
   the running bash, so a value set inside the session is not captured at all.
4. **Session state.** Aliases, functions, traps, `PATH` and other hooks set by `~/.bashrc`,
   by raw `\cmd` input, or by a confirmed `source`. They change what a later command
   does without changing its text (ADR-0013).
5. **The model's own output.** The proposal is untrusted *as a command*: wrong, steered,
   or hiding a privileged or destructive step. Everything the gate does assumes it is
   adversarial. The same holds for the `@@` loop's "goal reached" verdict.
6. **Retrieved history.** nl-shell takes earlier turns from its session log and sends them
   as few-shot examples (#79, `src/nl_shell/history.py`). A command steered by untrusted
   text could come back looking clean, so only a turn whose record says it was untainted
   is taken (see "What must hold"). `~/.bash_history` is not read: a line there has no
   record of what was in the prompt.
7. **Quarantined-reader output.** It is derived from attacker text, even though its shape
   is fixed (ADR-0017).
8. **The local model socket** (`$XDG_RUNTIME_DIR/nl-shell/model.sock`, ADR-0018): meant to be
   reachable by processes of the same user only. The client does not check that: it looks at
   the owner and mode of neither the socket nor its directory. The same client
   (`src/nl_shell/teacher_client.py`) talks to this socket and to the dev teacher (item 11),
   and whoever answers controls everything it reads: the status line, the reason phrase,
   the headers, the body, and the text of any exception that quotes them. That input takes
   three paths:
   - `message.content` of a 200 answer is model output (item 5) and goes to a strict parser;
   - anything else in the answer to a model request is dropped or becomes text in a backend
     error. What happens to that text depends on the caller. The REPL's proposal path shows
     it as an error line on the user's terminal; this is the only path the shipped CLI has.
     When the error is a timeout or a connection error, the REPL also keeps the text as the
     reason it shows, in `:status` and in later "Model unavailable" replies, until the model
     is back. The `@@` loop does the same (and its parser also accepts a stop verdict), but
     the loop needs a session and the shipped CLI starts none. The quarantined reader drops
     it and gives "no diagnosis"; the reader is not wired into the REPL yet;
   - of the answer to a recovery check (`GET /health`, sent only while the model is
     unavailable; see "A model server that stops answering" under "What must hold") only
     the status code is used: 200 says the model is back, anything else says it is not.
     The body is never read, and no text from that answer is shown, stored or logged. So
     whoever answers there decides when the session sends model requests again.
9. **Downloaded artifacts at install time:** model weights and helper binaries. A
   malformed GGUF can attack llama.cpp's parser at load time, not only be "a model the
   attacker chose".
10. **Training data** (build time, but it ships as weights): teacher output, grounded pairs,
    session logs. A poisoned pair can plant a targeted trigger that aggregate evals don't
    detect.
11. **The dev teacher endpoint** (development only, behind `--dev-teacher`, ADR-0020):
    `http://` is plaintext and unauthenticated on the LAN unless tunnelled, and gives a
    start-up warning when the host is not loopback; `https://` checks the certificate and
    the host name. The client sends no API key or other credential. What comes back takes
    the paths in item 8. While the model is unavailable the client also sends its recovery
    check there: `GET /health`, or `GET /v1/models` once `/health` has answered 404,
    because a dev teacher may be a server of a kind that has no `/health`. These requests
    have no body and hold nothing of the model input; on plain `http://` anyone on the
    path can see them, every 5 seconds, and answer them. With either scheme the server
    gets the whole model input: the prompts (the user's own `prompts.yaml` included), the
    user's request and the state block.
    With a session, the state block of the proposal path holds the cwd, the last command,
    its exit status, its output after the secret filter and the per-output cap, and `LANG`
    and `TERM` (#11, `src/nl_shell/state_block.py`). Every `@@` loop starts with an empty
    one, whatever ran before it, and each later step sends only the status of the step
    before. The shipped CLI starts no session, so there it stays empty. The state block
    of the proposal path also holds up to three history examples (#79): a request and a
    command of an earlier turn each, possibly of another session and another directory.
    The `ls` of the cwd is not built.
12. **Prompt regression case files** (development and CI only): `targets/<id>/prompt-tests/`
    (#264). They hold hostile text on purpose (injection text, fake prompts, canary
    strings), and a pull request can add more. Only the test suite reads them; the shipped
    package does not. The runner (`tests/prompt_cases.py`) loads them with PyYAML's safe
    loader, within a size and a nesting limit, and refuses anchors, aliases, duplicate
    keys and keys that are not strings. A case id is checked against a fixed character
    set before pytest uses it as a test id. A loader error or a failed check is reported
    as fixed text with the file name, the case id and the assertion name; no value from
    a case file is printed, so the CI log holds none, and CI uploads no result file.
    Nothing a case proposes is run: the `syntax` check starts the job's own bash as
    `bash --norc --noprofile -n` with the command on stdin, an empty environment and a
    timeout, and keeps only the exit status. No model is contacted (stub mode only).

Trusted:
- what the user types and their confirm and edit decisions;
- exit codes and completion from the control channel (ADR-0014);
- a cwd in which every path component matches `[A-Za-z0-9._@+-]+` (ADR-0016); any other
  cwd is untrusted;
- the host's locale and terminfo inventories, which decide whether `LANG` and `TERM` are
  reported: the output of `/usr/bin/locale -a`, which nl-shell runs by its full path with
  `LC_ALL=C` as the whole environment, and the entries of `/etc/terminfo`, `/lib/terminfo`
  and `/usr/share/terminfo`. All are root-owned. No user terminfo database and no
  `TERMINFO` variable is read;
- dpkg-owned man pages and an allowlist of `--help` outputs harvested in the reference VM,
  and the vendored tldr snapshot (local-reference, ADR-0016);
- nl-shell's own config files in the user's home directory, except that a model endpoint
  in them is refused without `--dev-teacher` (ADR-0020);
- the target's command-provider data, `/var/lib/command-not-found/commands.db` on the
  ubuntu-26.04 target (`[command_provider]` in its `target.toml`): root-owned,
  package-managed, opened read-only and never fetched (ADR-0003), and not writable by an
  attacker. The package names read from it are still filtered to the Debian package-name
  rule, because they end up in text shown to the user;
- for future live policy consumption only, the selected target folder under the system
  package's installed `targets/` root, located from the installed application, not cwd,
  user configuration or a development checkout. The root, selected directory and all
  consumed members must be root-owned and protected against non-root writes and
  replacement, including through ancestors or symlinks. This covers `target.toml`,
  `allowlist.toml`, `sensitive.toml`, target prompts and any conformance inputs relied
  on for trust. #12/#198 must verify this boundary and the policy, use only the selected
  target without fallback, and deny live read-only eligibility if verification fails.
  Eligibility still requires the complete gate and a reviewed execution environment.
  Current checkout selection and assessment do not establish or require this trust.
  What the gate verifies today (spec `policy-gate/v1` §6.5, #12), on every call and before it
  uses the contents: for `commands.toml`, `allowlist.toml` and `sensitive.toml`, the file, every
  directory from `/` down to it, and every symbolic link on the way with the directory that
  holds it. A file that an account other than root and the gate's own user could write or
  replace is treated as missing, with a reason. That is enough to assess from a checkout.
  A command can only be `read-only` when all of it is root's alone: owned by root, with no
  write permission for a group or for others. Not verified yet: that the folder is the
  installed package's `targets/` root (#48, #50), and `target.toml`, the target prompts and
  the conformance inputs, none of which changes a class today (#192 for `target.toml`).

## What must hold

- **Nothing that isn't read-only runs without a confirm.** Read-only means on the
  allowlist, passing the static rules, and checked against the live session snapshot
  (ADR-0013, spec `policy-gate/v1`). Read-only commands may run unconfirmed even after
  untrusted text was read (ADR-0016).
- **Privileged commands always need a confirm.** A privileged proposal made with untrusted
  text in the prompt is never shown or run: nl-shell re-derives it from trusted context
  only (clean-room, ADR-0016). Wrappers, aliases, functions and session hooks don't hide a
  privileged step.
- **The sudo password never leaves the PTY.** It never reaches the model, the session log,
  `~/.bash_history`, the state block or `:context`. Passthrough starts only for privileged
  commands and the session's own `SUDO_PROMPT`, and ends only at the control channel's
  done record. The gate rejects `sudo -S`, `-p`, `-A`, overrides of `SUDO_PROMPT` and
  `SUDO_ASKPASS`, and pipes into sudo (ADR-0015).
  What holds in the session today (#13, spec `pty-protocol/v1` §6.1): the rcfile exports
  a new random `SUDO_PROMPT` value at every start. A prompt in a command's output starts
  passthrough only if the caller handed `Session.run` the gate's own result for exactly
  that command text and the result is `privileged` and not rejected; an approval for
  other text, a rejected one, or an object that is not a gate result refuses the command.
  The model's risk label, printed text and `failure_classes.is_privileged` give no such
  authority. The prompt line (prompt, feedback asterisks, erase sequences, up to the line
  end) is shown on the terminal and is not in `CommandResult.output`, so it cannot reach
  the state block, `:context` or a model request through the result. Capture goes on
  after the first sudo prompt of a command only if one entered line was typed at it while
  the PTY had echo off; a second prompt, a PAM prompt, a key typed before the prompt or
  after Enter, and a prompt left with Ctrl-C keep capture stopped until the done record.
  A prompt that is not recognised (another locale, a `SUDO_PROMPT` that `~/.bashrc` made
  read-only) leaves the rule for every command in force: capture stops at the first
  forwarded key.
  What does not hold yet: the shipped CLI has no execution authority, so only tests reach
  this path (#266). It is tested against a fake sudo that writes the recorded sudo-rs
  bytes, not against real sudo-rs (#75). The session tells its caller that passthrough
  happened (`CommandResult.passthrough`). The session log (#18) records that as
  `passthrough: true` and has no field for what was typed or printed in the span; a REPL
  test runs a sudo turn through the fake sudo and searches the session file for the
  password and the prompt line. The history writer does not exist yet (#17). Which commands ask with
  PAM's `Password: ` (`su`, `pkexec`) is for the caller to say, and no caller says it
  yet. The session does not run `sudo -k` itself (ADR-0015 point 6, under #266; see the
  next entry).
- **A confirmed command can't silently use a warm sudo cache.** nl-shell runs `sudo -k`
  after every privileged command unless the user sets `sudo.keep_credentials`; while the
  cache is warm, every mutating, session-altering or destructive confirm says the command
  can gain root without a password (ADR-0015 point 6).
  For the `@@` orchestration, recorder tests verify bound invalidation requests at
  admission before the first model call, after each witnessed privileged step before the
  next model call, and on exit. With trusted opt-out, confirms that could use a warm
  cache warn from the first step. Cleanup failure stops the session without a shell
  fallback. This tests when cleanup is requested, not whether a real cache is cleared:
  the assessment-only CLI cannot execute the loop, and no protected adapter is wired.
- **Credentials stay on screen.** Reading a sensitive location (the target's
  `sensitive.toml`, `/proc/<pid>/` files other than `status`, `stat`, `limits`) needs a
  confirm that names it. The output of such a read, and of an environment dumper (`env`,
  `printenv`), is labelled secret: shown on screen only, never sent to the command model or
  the reader, never logged, never retrieved as history (ADR-0025). Built for the command
  model (#11): when the gate's verdict for the command that ran carries an output label,
  the state block does not read the capture, adds none of it to the filter's seeds and
  sends a fixed placeholder. Any label other than none counts. The verdict comes from the
  execution authority, and no complete one is wired yet.
- **A log line is a whole checked record or metadata only** (spec `session-log/v2`,
  ADR-0030 §4). Before the session log writer (`nl_shell.session_log`) writes a turn, it
  asks the secret filter about every string of the record, keys included; it has no list
  of safe fields. If all are clean, the line is the full record: the typed text and the
  text submitted to bash exactly as they were, and context items only in the scrubbed form
  that was sent to the model. If one string holds a credential, a seeded literal or a
  sensitive path, or the filter fails, the line is the omitted record: `v`, `seq`, `ts`,
  `tainted`, `secret_output`, `passthrough` and `omitted: true`, and no text. No field is
  ever dropped or rewritten on its own. Captured output, keystrokes forwarded to a running
  command and what is typed during sudo passthrough have no field. The output of the
  turn's own command is scrubbed before the record is checked, so a value that this output
  shows to be a credential is a seed for the check of the typed and the submitted text.
  This also holds for a command whose snapshot degraded the session; a command that gave
  no done record has no output that could be scrubbed. A command the session did not
  begin to write to the PTY (`Session.submitted` is false) is recorded without its text
  as one that did not run, so history retrieval cannot offer it as an example. The `sessions`
  directory has mode `0700` and each file `0600`, created that way under any umask; a
  `sessions` directory that is a symbolic link or belongs to another user is refused, and
  a file is only ever created new, never opened through a link. When the directory or a
  write fails, the writer stops for the session and leaves no partial line; a turn without
  a record is not evidence that the turn was safe, and history retrieval (#79) may take a
  command only from a full record marked `tainted: false`. The modes do not replace the
  check, and the check is only as good as the filter: the residual gaps listed in ADR-0030
  (Consequences) apply to the log too.
  The REPL hands the writer every turn, and every model request of an `@@` goal (#18). The
  record's context is the state block of that turn's request as it was sent, and the
  filter is asked with the session's home, its cwd at the start of the turn, the target's
  sensitive locations and the session's seed set. A turn whose command output the filter
  could not scrub, a turn in which the filter failed for a text of the state block (the
  placeholder it leaves is the same as for a covered text, so the state block reports the
  failure apart), and a turn that cannot be checked (no session, no readable cwd, no
  target), get the omitted record. What answers a confirm is not logged, only how long it
  took (`confirm_ms`). When the writer fails, the REPL says once, in one escaped and
  bounded line, that the session is no longer logged, and the session goes on; it does not
  try again. The shipped CLI switches the log on and has no key or flag to switch it off.
  It starts no bash yet (#266), so today every record it writes is an omitted one.
- **What the user confirms is exactly what runs**, byte for byte: bracketed paste, no
  history expansion (ADR-0014). The REPL binds a complete decision to the candidate's
  exact text and the current session snapshot; a change before submission invalidates
  it. The confirmation interaction shows the full gate-classified source with marked
  continuations, escaping control and non-ASCII characters and distinguishing literal
  backslashes and spaces at display boundaries. Edits are reclassified as typed input and
  require consent at the new level. Proposals with bidi or control characters are rejected by
  the proposal parser (M0.8, #143). The character policy (`nl_shell.render`, #144) takes
  every Unicode property it uses from vendored Unicode 16.0.0 tables, not from Python's
  `unicodedata`. Its hidden set is the characters those properties define (controls, Cf,
  Co, Cn, Default_Ignorable_Code_Point, White_Space other than space/LF/TAB) plus a short
  named list of known blank glyphs (U+2800, U+1D159, U+16FE4, U+13441, U+13442); a blank
  glyph on neither is not caught. A `command` is rejected when it holds a hidden
  character or more than two combining marks in a row (UTS #39 §3.1, §5.4), anywhere in
  it, quoted or not; every display path escapes the hidden characters and the extra
  marks. Rejecting quoted text too is stricter than the policy-gate spec's "outside
  quotes" (policy-gate v1 §1, step 1); it is a superset of that MUST-reject rule, so the
  spec is unchanged, and #12, which has the bash parser, may relax it.
- **No session counts as healthy while the shell's start-up files have left a hook that
  can run code later outside the checks** (#150, spec `pty-protocol/v1` §1.2). A trap or a
  `bind -x` key binding from `~/.bashrc` is part of the baseline, so no later comparison
  shows it, yet it can call a function a confirmed command redefines. At the first prompt
  the shell therefore removes every trap but `EXIT` and every `bind -x` binding, puts the
  two key sequences of a paste (the paste start and the carriage return) back on
  readline's own functions, and tells the user once, in one line, what it removed:
  counts and signal names, never the text of a trap or binding. The session then checks
  the baseline and starts degraded if a trap other than `EXIT` or a `bind -x` binding is
  still there, if a paste would not be read the stock way, or if the trap list or the key
  listing is not what `trap` and `bind` print (a builtin that was disabled only while the
  hooks read with it). A hook set later by a confirmed command changes `H` and degrades
  the session at that command. What this does not cover is under Known gaps.
- **No bash is started while the kernel allows TIOCSTI** (spec `pty-protocol/v1` §4.2).
  Otherwise an unprivileged process on the session's terminal could push a command into the
  waiting shell, and it would run with no confirm. `/proc/sys/dev/tty/legacy_tiocsti` must
  hold `0`; a missing or unreadable file counts as allowed. The file is read once per start
  or restart, so a setting that root changes while bash runs is not seen until the next
  restart.
- **Completion and exit codes can't be forged by output** (control channel, ADR-0014).
  A command can read the end-of-output marker and print it. That does not end the copy to
  the real terminal: only the control channel does (spec `pty-protocol/v1` §6.2), within the
  limits listed under Known gaps (#176). A printed marker does end the capture.
- **Output rendering is filtered everywhere**: the mirrored PTY output, `:context` and
  `:history` must not let printed text write the clipboard (OSC 52) or spoof nl-shell's
  own UI. Full-screen programs keep their escape sequences, but not those. Built for the
  mirrored PTY output (#163): `OutputFilter` in `src/nl_shell/session_terminal.py` removes
  the sequences listed in spec `pty-protocol/v1` §6.2 (control strings, requests the
  terminal answers, in-band resize reports, window operations, printing, conceal by SGR or
  for a rectangle). It does not stop UI spoofing, and a few kept sequences can still make a
  terminal send input; see the entries on the §6 mirror filter under Known gaps.
  The character policy above leaves LF and TAB as they are. One message is stricter: when a
  command redirects one of the shell's own fds, the session's degrade reason names the new
  target with LF, TAB and backslashes escaped too, so a hostile file name can't add a line
  of its own or pass typed text off as an escaped character (#165).
- **Background output can't reach the screen during a confirm.** Between commands, PTY
  output from background jobs is buffered and shown only outside a confirm, under
  `[background output]`; it is untrusted and never enters the state block (spec
  `pty-protocol/v1` §6). Built so far (#120): the session keeps reading the PTY between
  commands, holds what arrives in a 64 KiB buffer with a dropped-byte count, never writes
  it to the terminal and never puts it in a command's result; it hands the block to its
  caller only on request. The confirmation interaction accepts a pending flag and shows
  "background output waiting", which the turn loop passes through. The turn loop does not
  read the background buffer for display or state in this slice.
- **History gives back only what an untainted turn of the user held** (ADR-0016 point 4,
  spec `session-log/v2` §7, `src/nl_shell/history.py`). What can enter a model request
  from history: the request and the command of an earlier turn, as one state item
  labelled `local-reference`, never `trusted`. They are the `input.text` and the `final`
  of a full record with `tainted: false` as a JSON boolean, a `decision` of `ran` or
  `edited` and exit status 0, of a turn in which the user asked in words (`plain` or
  `one`) and the model answered with a command. What cannot: anything of an omitted
  record, of a line the reader skips (not JSON, `v` not 2, a repeated key, a `tainted`
  that contradicts the labels in `context`), of a turn without a record, and of
  `~/.bash_history`, which is never read; a typed command; a step of an `@@` goal; any
  `context` value, `proposal` or other field, so an example that one request carried
  cannot come back as the request or the command of a later one; output of any kind,
  which the log does not hold. The trust argument: the files are the user's own and
  private by mode (`0700`/`0600`); the request is what the user typed; the command is
  what the model proposed for it from a prompt without any untrusted item, or the user's
  own edit of that, and it passed the gate and ran, after the user's confirm unless the
  gate classed it read-only. Each record was checked by the secret filter when it was
  written, and each retrieved text is checked again before it is sent, with the seed set
  and the sensitive locations of the current request; one that is not clean is absent,
  and without a filter context nothing is retrieved. The reader opens the `sessions`
  directory and each file without following a symbolic link, skips what is not the
  user's own regular file or is writable by group or others, and stops at fixed budgets
  (16 files, 1 MiB a file, 64 KiB a line, 4096 lines); what it skips is no error and no
  record. Because an example is `local-reference`, it does not mark a proposal as
  "suggested after reading untrusted text" and the clean-room request keeps it.
  Not defended: a process of the same user that rewrites a session file or adds one (it
  is out of scope, see Attackers; the file has no signature, and such a process can plant
  any example); a request the user typed that was itself copied from untrusted text; an
  old example that is wrong today. An example only shapes a proposal: the proposal still
  goes through the gate and the confirm like any other. With `--dev-teacher` the examples
  go to the teacher endpoint with the rest of the state block (item 11).
- **Untrusted text never becomes trusted**: reader output is untrusted, retrieved history
  is at most local-reference, and tainted turns aren't retrieved (ADR-0016, ADR-0017).
  The reader's answer is rejected whole, never repaired, on any schema failure (extra
  key, wrong type, off-enum `category`, a name failing its pattern, too many names).
  A `missing` or `unit` name that passes is kept only if a lookup the caller passes in
  finds it, never `$PATH`; those lookups must be local and read-only (package index,
  command-provider data, unit files), and the real ones come with #14/#17. The only text
  the reader hands on is built from nl-shell's templates and the kept names
  (reader-schema/v1).
- **An assessment alone cannot authorize execution.** The shipped CLI uses the
  partial gate to assess turns but has no complete execution authority and starts no
  bash. A model risk label is only a floor and cannot fill missing policy evidence.
  Incomplete or stale authority also cannot clear a tainted proposal for display.
  With complete authority, a privileged tainted proposal is discarded before display.
  A single retry omits the untrusted items and starts again at the gate. Other
  confirmable tainted proposals identify the sent state items by position rather than
  printing their contents in the consent UI.
- **Only completed runs update turn-result context.** The turn loop keeps the command,
  the control-channel status and the output of the most recent result with `ran=True`.
  Rejections, cancellations, submission errors and completions without a run leave it
  unchanged. Background bytes are never read for the state block. The prompt seam accepts
  only the canonical trusted, local-reference and untrusted labels, so secret and unknown
  labels are omitted before rendering.
- **No text enters the state block unchecked** (#11, ADR-0030). Captured output is scrubbed
  by the secret filter when the command ends and only the scrubbed text, cut to the last
  4096 bytes, is kept; the captured bytes are not. Before a request is sent, the cwd, the
  last command, the kept output and each environment value pass the filter's check, and a
  text that is not clean is left out whole, with a fixed placeholder for a cwd, command or
  output. The last command and its output are checked with two working directories: the
  one the command was submitted in, read before it ran, and the one of the request. So
  after `cat .ssh/config; cd /tmp` the relative path is still resolved below the home
  directory. Not covered: a directory the command only passed through, as in
  `cd ~; cat .ssh/config; cd /tmp` typed in `/tmp`; the text of such a command, and a
  relative path its output prints, can reach the model. The gate does not follow a move
  either (spec `policy-gate/v1` §8): it gives this command no `secret` output label, so
  what the file holds is scrubbed like ordinary output and is not withheld. A filter
  failure, a missing home or cwd, or an unusable `sensitive.toml` means
  that no text passes: there is no unfiltered fallback. Masking does not change a label:
  output stays untrusted. Each item is one JSON object with its label, and JSON escaping
  keeps its text inside its string, so a directory name or an output line cannot pass for
  another item or another label. The placeholders and the exit-status line are nl-shell's
  own text and are labelled trusted. `:context` prints the model input that was sent, not
  a second rendering of the state. `tests/test_state_block.py` checks this on the recorded
  model request and on `:context`.
- **Ctrl-C while the REPL waits for a proposal cancels only that request** (#170). No gate
  call, review or command follows, and a late answer is never used. The prompt returns at
  once and the client shuts the request's connection down, with one exception: during an
  `https://` endpoint's TLS handshake the connection stays open until the handshake ends or
  the request's deadline (`model.timeout_s`) passes. A name lookup in progress also runs
  on, for as long as the resolver takes. In both cases the request itself is never sent.
- **Server text can't control the terminal through a backend error** (#151). Each piece of
  server text in an error (the reason phrase, the body excerpt, the text of an exception)
  is folded to one line, cut to 200 characters (`EXCERPT_CHARS`) and only then has its
  hidden characters escaped. It carries no terminal escape sequence and no line break.
  The limit is per piece and before escaping: one error line can hold a reason and a body
  excerpt, and escapes make it longer. The text can still mislead with the words it puts in
  that line, and a long line wraps, so those words can start a screen row. One value is not
  cut: when the client refuses an answer because its `Content-Length` is over the size
  limit, the error shows that length as a number, which can run to thousands of digits
  (Python's integer conversion limit, 4300 by default; #351).
- **A model server can't make the client take an unlimited body** (#151). The body of a 200
  answer is accepted up to `max_response_bytes` (default `MAX_RESPONSE_BYTES`, 64 KiB) and
  refused above it. The client takes at most one byte more, to notice that. Of a 3xx
  answer's body it takes nothing, and of any other answer's body up to 800 bytes
  (`EXCERPT_CHARS * 4`). These limits count the body bytes the client takes from
  `http.client`, which can already hold more in its fixed-size read buffer. The status
  line, the headers and the chunk framing have only `http.client`'s own limits and the
  deadline below.
  Limit: the "one byte more" and the 800 bytes hold for well-formed framing only.
  `http.client` accepts a negative chunk size, and one read can then return up to a whole
  read buffer (128 KiB in Python 3.14), however few bytes the client asked for. The client
  stops after the read that reaches its limit, so it takes at most that much more. An
  oversized 200 body is still refused, and server text in an error is still cut to 200
  characters per piece (#350).
  Limit: a truncated 200 response (a body shorter than its `Content-Length`) can still be
  accepted if it passes the size checks and the bytes received form a valid chat completion
  (#175).
- **The REPL waits for a model server no longer than the request's deadline** (#151, #152).
  Each request has one deadline (`model.timeout_s`, 10 seconds by default) that covers the
  name lookup, connecting, the TLS handshake, sending and reading. When a server hangs or
  sends slowly, the request fails at the deadline; a late answer is refused. What can stay
  open after the prompt returns is in the Ctrl-C entry above.
  Limit: a name lookup that never returns leaves its thread behind, so threads can pile up
  although every request ends on time (#174).
- **A model server that stops answering does not stop the shell** (#119, ADR-0018
  point 7). A model request that ends at its deadline or in a connection error marks the
  model unavailable for the session. A connection error is: no socket path, nothing
  listening, a refused or reset connection, a failed TLS handshake, or a connection that
  closes before the answer or in the middle of a chunked body. From then on a line that
  needs the model (natural language, `@`, `@@`) gets "Model unavailable" and the reason at
  once, and no request is sent. A typed command never looks at this state: it goes through
  gate, confirm and session as before. An error status, a redirect, an oversized answer, an
  answer that is not well-formed HTTP or JSON, and Ctrl-C leave the state as it was.
  While the model is unavailable, and only while the REPL's loop runs, one background
  thread sends a recovery check to the session's own endpoint every 5 seconds, the first
  one 5 seconds after the failure. A check is `GET /health` under the same one deadline
  and the same transport rules as a model request (next entry). Only status 200 counts as
  recovered; any other status, a redirect, an error or a timeout does not, and the body is
  never read. No check starts while an earlier one's worker thread is still alive, so a
  name lookup that never returns stops the checks instead of adding a thread every
  5 seconds. Nothing is checked before the first failure, after a recovery, or after the
  loop has ended; a check that is running when the loop ends sends no further request
  and changes nothing.
  The local socket is asked `/health` and nothing else. Its server is llama.cpp's, which
  answers 503 there while the model loads, at a time when `/v1/models` already answers 200.
  A dev teacher may be an OpenAI-compatible server of another kind that has no `/health`.
  If, and only if, its `/health` answers 404, the same check asks `GET /v1/models` under
  the same deadline and takes status 200 as recovered; later checks of that session ask
  only `/v1/models`. Without this, a session on such a server would stay unavailable after
  one timeout.
  When a check finds the model, the REPL writes one fixed line, "Model is back.", once per
  outage: while it waits at its `nl> ` prompt, or just before the next one. It never
  writes it into a model request, a confirm or a running command.
  Limit: whoever answers at the endpoint chooses when that line appears, and can bring it
  back again and again by answering the check with 200 and then letting the next request
  run into its deadline. Each round costs the user one deadline. The server does not
  choose the line's text.
  Limit: a 200 answer cut short of its `Content-Length` is not seen as a closed
  connection (#175): it is refused as malformed or accepted, as before, and the state
  stays as it was.
- **A request goes only to the endpoint chosen for the session** (#151). An `https://`
  endpoint never falls back to plain HTTP, no redirect is followed (a 3xx answer is an
  error), and no proxy variable is read.
- **Only `--dev-teacher` moves a session off the default socket** (#152, ADR-0020 §3).
  Without the flag, a `teacher_url` in `config.toml`, a loopback one included, is refused
  with a message. When `XDG_RUNTIME_DIR` is unset, empty or not an absolute path, the
  default socket has no path and no other path is tried: the first line that needs the
  model gets "Model unavailable: no socket path: XDG_RUNTIME_DIR is not set.", and every
  recovery check fails the same way without connecting anywhere, so the model stays
  unavailable for that session.
- **Model output is never piped into the shell without going through the gate.**
- **The gate assumes nothing is safe until it has proof** (`nl_shell.gate`, #196). Its
  shell layer parses with the pinned tree-sitter-bash and holds six properties. (1) The
  tree is trusted only with no `ERROR` or `MISSING` node and none of the features
  tree-sitter-bash reads differently from bash (backslash-newline outside single quotes,
  a here-doc delimiter that is not a plain or fully quoted word, `<<-`, two here-docs
  started on one line, unquoted extglob openers, bash 5.3 `${ ` / `${|`). The pinned
  bashwalker also treats `coproc` and misread `[[ … ]]` and redirect forms as untrusted, and
  since 0.3.0 an expansion in text the parser did not read, a lone `$` joined to the next
  word, a reserved word or the end of an earlier word taken for the command name, and an
  assignment after a descriptor taken for the command.
  For an untrusted tree, a proposal is rejected, typed input is at least `mutating`
  ("unparseable"), every redirect except the §2 exempt forms, here-docs and parsed
  here-strings is rejected, and no stdin fact is kept. Four findings of the walker reject
  typed input too (#213, #321): a backtick substitution nested in another one, a backtick in
  an unquoted here-doc body, an expansion in text the parser did not read
  (`echo ${x#$(sudo id)}`), and a lone `$` the parser joined to the word after it
  (`<<<$ sudo true`). Bash may run a command there that neither the class nor the
  reasons show. This holds for the line and for a script the gate reads from the reviewed
  Bash launcher (below). The rule covers these four findings only: no other finding rejects
  typed input by itself, and a hidden command that the walker does not report is not caught.
  The gate rejects for the finding alone, so harmless input is rejected too, such as
  `echo "$USER $(date)"` (policy-gate v1 §5 gives examples). (2) Every named node is walked
  exactly once and every simple command gives one invocation, checked on every
  classification; a node kind with no handler,
  or a walk that misses a node, is decision C (`privileged`, rejected, "could not
  class"). (3) Stdin is `terminal`, `pipe`, `file` or `literal` only in the listed
  forms, else `unknown`, which consumers treat as the worst case; a command that can
  change the shell's own stdin (`exec` with a redirect, `eval`, `source`, a non-literal
  command word) makes every other command's stdin `unknown`; a word is literal only
  when bash would expand nothing in it. (4) A redirect is accepted only with no
  descriptor or a literal 0-2 and a target that is a dup or close of 0-2, a literal
  path outside `/dev`, `/proc` and `/sys` with no `..` (apart from `/dev/null`,
  `/dev/stdin`, `/dev/stdout`, `/dev/stderr`, `/dev/tcp/…`, `/dev/udp/…`); every other
  redirect is rejected, so fd 3 cannot be reached by a literal descriptor, a dup, a
  `/dev/fd` or `/proc/*/fd` path, or a non-literal target. (5) Input over 8 KiB is
  decision C before it is parsed. Each classification shares 4,096 units of walker work
  and 32,768 units of command work across root and nested assessment. Each walk starts
  with the remaining walker allowance and retains its depth limit. Budget exhaustion
  and internal errors are decision C, and `classify` never raises. (6) No reason string carries
  a raw control or hidden character from the input. The command layer applies the selected
  target's reviewed argv grammar.
  Missing or invalid policy rejects the assessment. An unknown command starts at
  `mutating`. A dynamic command may elevate and rejects a proposal. Typed
  `git log | $PAGER` is privileged. The walker reports unknown stdin, so in the root input the
  pipe alone cannot establish a §5 rejection. On Ubuntu 26.04, the gate assesses a single
  literal `-c` operand through the same policy stages when the reviewed absolute Bash
  launcher establishes default noninteractive execution with an environment cleared by
  `/usr/bin/env -i` and only `LC_MESSAGES=C` supplied. The nested verdict contributes its
  class and rejections. An unproven execution context, unresolved stored code or a
  walker finding that makes execution uncertain retains the unreadable-code floor.
  Unresolved text stays opaque, but it may add established facts to that floor (decision B′).
  For an immediate `bash -c TEXT` or `rbash -c TEXT`, a literal text that is one simple command
  with a trailing scalar adds its direct verdict, apart from code or a split string it takes
  itself. A double-quoted text with a plain literal prefix and a final scalar adds the effects of
  the options the prefix completes, also when it leaves a later option open. The gate must know
  every argument of the command: the input must hold its published words with nothing but blanks
  and redirects between them, and a second walk ties that text to this command, so no other text
  vouches for it. This only raises or rejects, so a hostile launch environment gains nothing
  from it.
  Text in another command can still cost the evidence in two cases. The first is text the walk
  does not trust, even if it is valid Bash: typed `bash -c 'sudo -S $x'; alias ll=ls`, or the same
  with `cat <<\EOF`, is confirmed as destructive, not rejected. A proposal is rejected as
  unparseable. The second is size: the search for the command and the second walk can exhaust the
  shared allowances, which rejects the input (decision C). That also bounds the work a hostile
  input can cause. Every other form or place keeps the plain floor, which the user may
  still confirm. A steered proposal can choose one. These are shown as destructive, without the
  direct command's elevation or refusal: `bash -c "sudo $x"`, `bash -c 'env -S sudo true $x'`,
  `bash -c 'export SUDO_PROMPT=a $x'`, `bash -c 'sudo -S mv {a,b} $x'` (a brace expansion; braces
  that bash does not expand, like `{}` and `-I{}`, do count), `bash -c 'sudo rm -- -f $x'` (an
  option after the end-of-options marker, where only an option completed before the marker
  counts), `A=$(id) bash -c 'sudo -S $x'` (an unquoted substitution in an assignment or a redirect
  of the command), and `f() { bash -c 'sudo -S $x'; }` or a `case` branch on one line.
  `/usr/bin/env` itself starts under the calling shell's environment, so a dynamic-loader
  variable (`LD_*`, `GLIBC_TUNABLES`; the target's `loader_variables`) can load code into it
  before Bash starts. An input that writes or exports one, by assignment or as a literal
  destination of `export`, `declare`/`typeset`, `read`, `printf` (`-v`, `%n`), `getopts` or
  `wait -p`, retains the floor beside the nested verdict. Residual gap: only those forms are looked
  for, and the gate has no session state. A loader variable exported by an earlier command
  line or inherited at session start is not seen, and the launcher then loses the floor
  although its environment is not verified. Closing that needs the live snapshot (#192)
  applied to the launch decision itself. It is latent while the shipped CLI has no execution
  authority.
  For the same launcher without `-c`, the gate assesses a proven final literal here-string
  or fully quoted here-document using the shared budgets. Bash reads this script from
  fd 0. A command that reads from it, aliases it or changes the locale can invalidate
  the remaining script. The gate retains the unreadable-code floor unless the entire
  script matches the target's reviewed stream-preserving forms. External executables in
  those forms require exact absolute paths at every step because a default PATH can
  resolve a bare name outside the reviewed directories.
  A pipe, here-document or here-string to an elevating command is rejected (§5), also behind a
  redirect that may leave descriptor 0 on it: `echo x | sudo tee f </dev/stdin`, the same redirect
  on a group around the command, and a redirect of `exec sudo tee f` on any descriptor, for which
  the walker gives no stdin at all. Only the redirects that count as proof for an inherited feed
  (below) end the rejection. The walker reports `unknown` there with or without a pipe. So the gate
  walks the line once more, with the unproven redirects on descriptor 1 and a mark before the name of
  such an `exec`, and takes the stdin of the same command from that walk. An `exec` that is not proven
  to be a lone one gets the mark too, because bash drops its redirects when it rejects its options
  (`echo x | { exec -a </f; sudo ls; }`). If the two walks do not match, every unproven stdin on the
  line counts as a feed, also where no pipe reaches the command.
  The second walk spends the shared walker allowance, so a harmless line with a pipe and such a
  command can be rejected for its length at about half the usual limit.
  Residual gaps, where bash may hand a feed to the command and the user can still confirm it:
  - a literal path that is a symlink to the feed;
  - a feed that a group keeps on another descriptor (`{ sudo ls </dev/stderr; } 2<&0 </dev/null`);
  - the pipe that the command or its group writes to, opened by name
    (`{ echo x; sudo ls </dev/stdout; } | cat`);
  - a here-document or here-string on a group that no pipe reaches (`{ sudo ls; } <<E`), which the
    walker does not report as a feed;
  - such a redirect on a `bash -c TEXT` whose text decision B′ reads
    (`echo x | bash -c 'sudo ls $y' </dev/stdin`). Without the redirect it is rejected (below);
  - a stdin that is unknown for another reason, with or without a redirect on the command: when the
    line holds a lone `exec` with redirects (`exec 2>/dev/null; echo x | sudo ls`), also one with
    options (`exec -c </f`), `eval`, `trap` or an unreadable command word, for the stdin that a
    function body starts with (`f() { sudo ls; }`), or in a typed line that the walker cannot parse;
  - an `exec` that the gate takes for a lone one although bash rejects its options, because the NAME
    of `-a` is a nameref to an empty array (`declare -n n='a[@]'`, then
    `echo x | { exec -a "$n" </f; sudo ls; }`).
  The feed that holds a script is also the stdin of the commands in it, so whoever steers the script
  could answer an elevating command there from text (ADR-0015). In text that a shell with an
  established feed runs, the gate therefore rejects an elevating or unreadable command, for either
  origin and at any nesting depth, unless it proves another stdin. The walker's `unknown` counts as
  the feed.
  The same holds for a pipe, here-document or here-string to `bash -c TEXT` when decision B′ reads
  the complete text, also past an end-of-options marker. Four things count as proof (policy-gate/v1
  §4.1): the command's own redirect to a literal path or a close; a wrapper whose target row gives
  its command another stdin; such a wrapper directly after `setsid`; and, only in a script of the
  clean launcher, a command from a short reviewed list to which the name is only data (`which
  sudo`). `dpkg` is on that list only without long options, because `dpkg --pre-invoke su` runs `su`
  with the feed. A word that may be data never switches the rejection off: `flock bash sudo ls` is
  rejected. The last three trust a program by its name. They end when the script defines a function,
  mentions `PATH`, writes a loader variable or runs code the walker does not see, when an outer
  shell wrote a loader variable, and when the walk may have hidden an argument. They also end behind
  a wrapper that starts its command in another environment. A service manager is one: a proposal
  could otherwise put code into `which` with `systemd-run --pipe -p Environment=LD_PRELOAD=…`. And
  they reach no further than the command itself: `find` ends an action at `{} +`, so the next
  `-exec sudo` is judged on its own. The gate judges a brace list by the words that bash makes of it,
  so `find . -name {x,-exec} sudo ls \;` and `timeout {5,sudo} ls` are rejected. So is a word that an
  expansion can make an action (`{x,-exec$z}`) or can split so that an action it shows stands alone
  (`{.,-true$z-exec}`), and a name behind the backslash that a range makes (`{a..Z..5}sudo`). But of
  a range with more than eight numbers the gate reads only the first four and the last four, so an
  inner number can hide a name (residual gaps below). The gate follows at most 1,024 such words and
  range numbers of at most 18 digits, and rejects beyond that. Reading the lists and these extra
  readings spend the shared command allowance. So crafted lists cannot stall the gate, but a harmless
  command can be rejected for its length or nesting alone, a short one too (eight nested
  `find $x -exec`).
  This also rejects some commands that do not get the feed (`sudo ls &`, `{ sudo ls; } </dev/null`,
  or `which sudo` in a script that wraps a line with a backslash-newline).
  Residual gaps. In these cases bash may hand the feed to an elevating command without this
  rejection, and the user can still confirm it. The examples are not a complete list:
  - a bare data name (`which`) or wrapper name (`xargs`) that the default `PATH` finds as a replaced
    program, or one that was replaced in a system directory;
  - a function that the shell of a B′ text inherits under the name of a wrapper;
  - a literal path that is a symlink to the feed;
  - text that the gate does not read (`sh -c 'sudo ls'`, `bash -c 'sudo ls' <<< y`, a name inside a
    longer word as in `dpkg --pre-invoke=su`) or that the walker cannot parse (`[ x =; sudo ls`,
    which bash runs). It shows no elevation and keeps the `destructive` floor;
  - a variable that only the program or bash fills in: among the arguments of an unclassified command
    (`flock f $x ls`), as an option value of a wrapper (`xargs -a $x -I $y ls`), with a whole `find`
    action in it (`find . -name $x sudo ls \;`), or one that a service manager expands
    (`-E X=sudo env '${X}' ls`);
  - a variable in a brace list whose word also holds other text: with a `find` action wholly or partly
    in its value, before an unreadable command word (`find . -name {.,-true$z} $y ls \;` with
    `z=" -exec"`), or with the whole command in its value beside the action (`{.,-exec$z} ls` with
    `z=" sudo"`);
  - a `find` action that only an expansion completes or splits off, outside a brace list, before an
    unreadable command word (`find . -exec$z $y ls \;`), or in the value of an option before any command
    (`find . -name .$z-exec sudo ls \;`);
  - an unreadable command word behind a forwarding script (`y=sudo; sh -c '"$@"' _ "$y" ls`,
    `sh -c '$0 ls' "$y"`), where the gate needs a literal command word;
  - a variable behind a brace list that holds only options or their values
    (`y=sudo; xargs -a {f,-E} x $y ls`);
  - a name that only an inner number of a long range completes, before an unreadable command word:
    `run0` in `y=sudo; flock run{-10..10} $y ls` or in `flock run{-10..10}{,$y} ls`;
  - the expanding-text form of B′ (`bash -c "sudo ls $x" <<< y`), where only completed options count.

  Some programs open a shell, or queue text for one, when they get no command of their own
  (`unshare`, `nsenter`, `chroot`, `setarch` and its aliases, `script`, `fakeroot`, `runuser`,
  `capsh --`, `at`, `batch`). Text on their stdin is then code. The target lists them in
  `opens_shell`, and the gate keeps the unreadable-code floor for that text. Literal text of a
  here-string or here-document is assessed as well, so `unshare <<<'sudo -i'` and
  `at now <<<'sudo rm -rf /'` are rejected. The floor never goes away, because `$SHELL` and its
  start-up files are not proven. An option that the target does not list, or a word that is not
  literal, never proves that the program has a command of its own. Text for the shell in an option
  (`runuser -c`, `script -c`) and the job file of `at -f` keep the floor too. When literal words prove
  it, stdin does not count as the script then, unless the job file may be stdin itself
  (`at -f /dev/stdin`). The verdict of the command behind such a program is added when that is a
  shell, elevates or is rejected (`unshare env -S 'sudo -s'`, `capsh --shell=/usr/bin/sudo -- -i`).
  A word that the gate cannot read does not hide code in the words after it, also at the terminal:
  `runuser "$u" -c 'rm -rf ~'` and `chroot "$dir" bash -c 'rm -rf ~'` have the floor. The gate looks
  at each place where the command can start, and a command word that is not literal has the floor.
  Behind a quoted word, a visible command that is no shell gets the feed, so the gate does not assess
  the text: `chroot "$dir" tee f <<<'sudo ls'` has only the floor.
  Residual gaps, where such text runs without the floor: a listed program behind a wrapper without
  a row (`ionice unshare <<<'sudo -i'`); `systemd-nspawn --pipe`; `ssh HOST`, whose shell runs on
  another machine; and, at the terminal, a word whose value is itself the option or the shell that
  makes code of the others (`at "$x" job now` with `x=-f`, `chroot $d` with `d='/ sh x.sh'`).
  Residual gaps, where the floor applies, but the gate does not show the elevation and does not reject
  the feed: `echo 'sudo -i' | unshare` and `runuser -c bash <<<'sudo -i'`; a quoted word that is
  itself an option, or a nameref that gives several arguments (`chroot "$o" /srv <<<'sudo -i'` with
  `o=--skip-chdir`); a shell without a row behind a quoted word (`chroot "$dir" csh <<<'sudo -i'`);
  and a job file that is a symlink to stdin (`at -f job now <<<'sudo -i'`, with `job` pointing to
  `/dev/stdin`), because the gate judges the path as text and does not look at the disk.

  For `sh`, `dash` and the clean launcher, a script that is only `"$@"`, or `$0` with literal
  arguments, is classed by the argv it runs. The gate must first prove which argument is the
  command. A discarded word that may be several arguments or none, a loader variable or a
  shell outside the system directories retains the floor. So does a bare name, of the shell or
  of the command it runs, when the input mentions `PATH`, and `xargs --process-slot-var` with
  a loader variable, `PATH` or a sudo prompt variable. File names from `find` and input words
  from `xargs` remain unresolved: they can be arguments, but as the command they retain the
  floor. A `find` terminator (`;`, `+`) supplies no forwarded word.
  The parser can hide an argument. It skips an escaped blank between words, which bash passes
  (`sh -c '"$@"' \  sudo ls` runs `sudo`), and it can take the next argument into the text of a
  redirect or a word (`sh -c '"$@"' <<<$ _ sudo ls` runs `sudo` too). Published text is
  therefore not proof by itself. The floor and every refusal stay unless the command's text is
  exactly its published words and redirects with plain blanks between them, each redirect is one
  operator with a plain or simply quoted target, and each word is literal or shows no blank or
  operator outside quotes.
  For `env -S`/`--split-string` the gate decodes the string with the target's reviewed grammar
  (uutils 0.10.0 on Ubuntu 26.04) and classes the argv that results. A wrong decoding would
  lower the class of attacker-chosen text, so the floor stays for a variable, an unproven
  escape or quote, a split option that the string itself produced, grouped flags, `--file`,
  `--argv0` and the signal options. It also stays unless the `env` program and its whole argv
  are proven as above, and when a loader variable can load code into the `env` that splits: one
  the calling shell writes or exports, or one an outer `env` hands to a nested `env`.
  Whoever controls a shell variable can turn one unquoted expansion into several arguments and
  so replace the command (`env -S '-u' X -u $Y printf x` with `Y='X rm f'` runs `rm`). The
  floor therefore stays for every argument that is not literal, up to and including the command
  word, also as an option value or in an assignment. This covers the `env` itself and a wrapper
  that the string starts, if the target declares it: a `commands.toml` row with mode `argv` or
  `replace-argv`. A `~` word counts as not literal, because `HOME` may hold an option or an
  assignment.
  The raise and the proposal refusal that whole words of the unsplit text give are kept. Only a
  top-level `/usr/bin/env` whose decoded argv is exactly the clean launcher reaches the launcher
  rules, for a literal `-c` operand and for the reviewed literal script on fd 0. A forwarding
  script is not followed there.
  Residual gaps: the grammar is that of the shipped version, and the gate does not check the
  installed one. A loader variable that `env` sets for its command, inside the string or beside
  it, can load code into that command. It does not raise the class, as in the direct form
  (`env LD_PRELOAD=/x true` is `mutating`).
  A wrapper without such a row (for example `ionice`, `stdbuf`, `setsid` or `flock`)
  is classed as an ordinary unknown command, as in the direct form. So is `unshare`, apart from what
  is said about opened shells above. Whoever controls a variable
  in its arguments can replace the command it runs: `env -S 'ionice -c' 3 -c $Y printf x` with
  `Y='2 rm f'` runs `rm` and is `mutating`. The same holds for a `~` word or a leading `-` in its
  arguments. Only a word that `env` reaches in its own split pass keeps the floor there. An
  `env -S` behind such a wrapper is not read and does not raise the class.
  When the string decodes but the `env` is not established, the floor stays and the decoded argv
  is not assessed. A refusal that only this argv gives is then lost: `A=1 env -S 'sudo -S true'`
  is `destructive` and not rejected, while `A=1 env sudo -S true` is rejected.
  Without a visible split option the rules for split strings do not apply. The direct form
  `env -u X -u $Y printf x` is `mutating`, and so is `HOME=-Srm; env ~ -r x`, where the `~` word
  is itself the split option.
  Residual gaps: apart from split strings, only the forwarding forms are checked for such an
  argument, not other commands (`env -u \  sudo true`). An alias, function or
  `PATH` set by an earlier command line is not seen, as for any other command (#192).
  An unelevated interpreter behind
  an unknown wrapper may be missed.
  Code that a command stores for later is judged when it is stored, as if it ran then (policy-gate v1
  §4.1, *Stored code*): the text of `trap`, `alias`, `complete -C`, `compgen -C`, `mapfile -C`,
  `bind -x` and `PROMPT_COMMAND`, and an exported function (`env 'BASH_FUNC_ls%%=() { … }'`). So
  `trap 'sudo -i' EXIT` is `privileged`, and `alias ls='sudo -S true'` is rejected. Text that the gate
  cannot read, a prompt string that can run code and the file of `BASH_ENV` or `ENV` make the command
  at least `destructive`. In a script from a feed, a `sudo` in such code counts as reading that feed,
  and in an environment entry or a prefix assignment, as reading the feed of its command
  (`PROMPT_COMMAND='sudo ls' bash -i <<<x`).
  The same goes for the code that the script of a child shell stores, where a handler runs at the
  latest when the child exits. The gate reads the literal text of `-c`, and a here-string or
  here-document that the shell takes for its script, for a shell with a target row (`bash`, `sh`, `su`
  and the like). So a proposal of `bash -c 'trap "sudo -i" EXIT'` is rejected, and
  `bash <<<'trap "sudo -i" EXIT'` is rejected for either origin. Everything else in such a script keeps
  the unreadable-code floor.
  Residual gaps:
  - a value that a builtin writes by name (`read PROMPT_COMMAND`) has only the session-altering class;
  - what stored code changes for other commands, and the directory in which it runs (#192);
  - word lists that bash expands at completion time (`complete -W '$(…)'`), macros of `bind`, and a
    word that is itself the option, or the option with its code (`mapfile "$o" a`, `compgen $o`);
  - a pipe into the storing command or its group (`echo x | { trap 'sudo ls' EXIT; }`) or into a command
    that gets one of the variables, and the feed of a later command that inherits an exported one
    (`export PROMPT_COMMAND='sudo ls'; bash -i <<<x`): the command is `privileged`, but the gate does not
    reject the feed;
  - apart from its stored code, the text of a plain `bash -c '…'` keeps the floor above and shows no
    elevation: `bash -c 'sudo -i'` is `destructive` and not rejected. Its stored code is not read
    either when the session's shell expands the text first (`bash -c "trap 'sudo -i' EXIT; $x"`), when
    a pipe or a file brings it, behind an option that the row does not read as bash does
    (`bash +e -c '…'`), behind a wrapper without a row (`ionice bash -c '…'`), or as the text of
    `script -c`, `runuser -c` or `eval`.

  The gate rejects a builtin that
  writes or exports `SUDO_PROMPT` or `SUDO_ASKPASS` by a literal name (`export NAME`, `read NAME`,
  `printf -v NAME`), also behind a reviewed forwarding script (policy-gate v1 §3 *Written names*, §5).
  Residual gaps:
  - a name in text that the parser skips or cannot parse (#336). There the gate judges the words that
    the parser shows, so it can miss a write or reject a harmless line;
  - a name that is not literal, also one that a brace expansion makes, and a command word that is not
    literal. The latter is `privileged`;
  - a write in arithmetic other than that of `let`, or one whose operator comes from an expansion
    (#340), and a nameref whose target does not come from a literal assignment in the same input;
  - the session-altering class and reason of any other session variable that a command behind a
    forwarding script writes (#358). Such a command still needs confirmation;
  - a name set by an earlier line (#192), and the text of a plain `bash -c '…'`, which keeps the
    floor above.

  Most of these are only confirmed when typed, while a proposal is rejected as unparseable. That does
  not hold for every kind. Git `-c`/`--config-env`,
  tar's command options and SSH `-o`/`-F` retain the `mutating` floor absent an independent effect.
  The command layer cannot determine whether a redirect truncates an existing file
  outside the cwd. §7 live resolution remains outstanding. The §8 sensitive-path checks and the
  §2 file-type rule are built for assessment (below).
  No allowlist entry gives authority to run. When a caller passes the selected target, the gate
  compares each command with that target's `allowlist.toml`, for assessment only: a full match
  is still `mutating`, because §7 is a stub. The CLI does not pass the target yet. The tests
  (`tests/test_gate_allowlist.py`) only assess text and run no command. They check that:
  - a missing, malformed, oversized or escaping file, another target's file, the working directory
    and the environment give no match;
  - an unlisted option, subcommand or operand count, an argument that is not literal and a
    wrapper's inner command give no match, and the reason says which. So does an argument that
    the parser does not show, such as the `-` of `cat f - 2>/dev/null`;
  - a match takes away no higher class and no rejection;
  - an option, a redirect or a process substitution of one command does not decide whether another
    command of the line matches, while a redirect on a group or on `exec` counts for all of them;
  - a listed stdin reader at the terminal is reported, also through `-` and `/dev/stdin`, also
    beside a file (`cat f -`), and also when another argument of the command is denied;
  - an operand that an entry declares as text is no file: `grep foo` and `tr a b` at the terminal
    are reported, `grep foo f` is not, and the sensitive-location step reads `f` and not `foo`;
  - an entry that declares text operands in a way the loader does not know, or that contradicts
    itself, makes the whole file unusable;
  - a here-document or here-string to a command that is not a full match is reported, also for a
    command with a row in `commands.toml`, for one on a loop or a group, and where the parser cannot
    place the operator (`foo 2>&1 <<<x`).

  `grep` and `tr` are on the shipped allowlist with flags only (#12). GNU grep reads what follows
  its first operand as files when `POSIXLY_CORRECT`
  is set, so an option with a value could name a file that the file-type check does not see; the
  entry therefore has none, and a file named like a flag (`-n`) is still read unchecked in that
  mode. §7 does not compare that variable with the baseline. `jq` stays off the list: its filter
  can read the environment and any `.json` file by a path inside the filter, which the gate does
  not read.

  Who can change the policy files is checked (spec §6.5, #12). The tests
  (`tests/test_gate_policy_ownership.py`) build real files and folders in a temporary directory,
  set their modes and read the gate's result. They check that:
  - a policy file that its group or others can write, or one with an access control list, is not
    used, and neither is one below a folder that they can write, at any depth;
  - a sticky shared folder such as `/tmp` may be above the policy but may not hold it;
  - a link is followed to the end, and the folder that holds the link counts too, also when
    the link is on the way to the shipped `targets` folder that holds `commands.toml`;
  - a file that is swapped between the check and the read is not used;
  - the result is the one for a missing file (no allowlist match, sensitive locations
    unavailable, decision C for `commands.toml`) and names the file and the failing part of the
    path, with control characters escaped;
  - with a live step that clears a candidate, a policy that is not root's alone still gives
    `mutating`.

  Limits of this check. Three cases need root to build, so the tests patch them in: a file of
  another user (the gate's user ID is patched), a group with other members (the answer of the
  user database is patched), and a policy that is root's alone. A group that others can write
  through is accepted when the user database shows no other account in it. That holds the
  members the database can list: a directory service that does not enumerate its users, or a
  group password, is not seen. The answer is kept for one second. The gate waits at most
  100 ms for it and asks in a worker thread, so a directory service that is slow or down
  cannot hold a command. Until it answers in time, the group counts as one with other members
  and the policy file as missing: every command needs a confirm, and is decision C when the
  file is `commands.toml`. While a lookup hangs, no second one is started. An answer that
  comes late changes no result that was already given and serves later calls only within
  its one second. The tests hold a patched lookup back and check this, and that the waiting
  thread does not keep the process from exiting. They reach no real directory service. The
  accounts are listed through `ctypes` (`getpwent`), because Python's `pwd.getpwall` keeps
  the interpreter lock while libc waits and no deadline could hold. `getpwent` gives a null
  pointer at the end of the list and on an error; the gate reads `errno` to tell them apart
  and takes a list that broke off, or one longer than 65,536 accounts, as a failed lookup.
  One case it cannot tell apart: glibc leaves `ENOENT` at the ordinary end, and also when a
  service named in `nsswitch.conf` is not running, so the accounts of a directory service
  that is down at that moment are not seen. The tests give libc's answers through a
  stand-in. Only the write bits, the
  owner and an access control list are read, so a mount that maps owners differently, or a file
  system without these semantics, is judged by what `lstat` reports. Where `/` does not belong
  to root in the gate's view (some user-namespace sandboxes), every policy file fails and the
  gate rejects everything.

  The gate also checks what a command reads (spec §8 and §2, #190), for assessment only: this
  step raises a class, names the location and sets the `secret` label. The state block keeps
  output with that label out of the model request (#11), and the session log records `secret_output: true` and none of the output (#18). It needs the session's cwd and home from the caller and takes neither from
  its own process. The CLI passes neither yet. It reads metadata only, so no operand is opened. The
  tests (`tests/test_gate_sensitive.py`) build their files in a temporary directory, run no command
  and check that:
  - an operand or an input redirect target under a listed path, or with a listed name, is raised,
    however it is reached: through `~`, `..`, a glob's directory, or any link in the chain;
  - a recursive reader above a listed path is raised, and `/proc/<pid>/` files other than
    `status`, `stat` and `limits` are raised without a target too;
  - a listed content reader is raised on a directory, device, FIFO, socket or missing path, so
    `cat /dev/tty` is reported, and so is an input redirect that is no regular file;
  - no allowlist match is cleared without the cwd and the home, in a line that changes either, in
    nested text, on a path that cannot be followed, or when the target's `sensitive.toml` is
    missing or malformed;
  - the label and the reasons take away no higher class and no rejection.

  Limits of this step. The label is by path and by the words the gate can read. A command whose
  argument bash expands (`cat $f`), a glob beyond its directory part (`cat ~/.n*`), text the gate
  does not assess (`bash -c '…'`) and a secret file below the operand of a recursive reader are
  not labelled. The first three are never an allowlist match and the shipped allowlist has no
  recursive reader, so each still needs a confirm, but the confirm does not name the location.
  A call without `home` labels only what it could place: a `~` path by its text, an absolute path,
  a listed name. Whether the file system changes between the check and the run is accepted (spec
  §8). A lookup on a network or automount path can block (#271).
- **The command model and the reader have no network**; the model server listens only on
  a `0600` Unix socket (ADR-0018). This is planned: nl-shell does not start a server yet,
  and the client does not check the socket's owner or mode. Built so far is the client's
  side: without `--dev-teacher` it connects only to the default socket.
- **Locally complete**: no telemetry and no outbound connection in the default config.

## Components that matter most

In order:
1. the policy gate (allowlist, static rules, live-session resolution);
2. the PTY protocol and control channel;
3. sudo passthrough;
4. taint labelling and clean-room re-derivation;
5. the confirm UI and output rendering filter;
6. the reader's schema validation;
7. the agent loop (`@@`, step limit, per-step confirm, `sudo -k`);
8. session logging, history retrieval and history write-back (taint and secrets);
9. the installer (signed weights, privilege use).

Lower priority: the intent classifier (a wrong route still goes through the gate),
`:` meta-commands.

Out of scope: third-party code such as llama.cpp, bash and sudo-rs (report a dependency
bug only if nl-shell's use of it is what makes it exploitable). The training pipeline's
*code* is lower priority, but its *data* is in scope as a supply-chain input (item 10).

## Known gaps: do not report these on their own

- **Little is built yet.** M0 is in progress; a patch is reviewed against the design and
  the specs.
- **A model can be talked into proposing a bad command.** That is expected; the gate and
  the confirm exist because of it. In scope: a bad proposal getting past the gate, the
  confirm or clean-room re-derivation, or untrusted text not being labelled as such.
  The prompt regression cases are there to measure this, not to close it (see "Prompt
  regression cases per threat").
- **Look-alike letters can pass the proposal gate.** The mixed-script check (#191)
  compares decoded literal text only when the pinned walker publishes it in its word
  list, as a redirect target, or as an assignment value. Even literal source words
  not published there are not checked. Nonliteral words and script combinations only
  across dots or slashes within a word are also outside this check. The gate does no
  confusable skeleton matching or NFKC comparison, so it does not catch look-alikes
  merely because they resemble text from another script.
- **The failure classifier's privilege check is text-only until #12's parse**
  (`failure_classes`). It treats a command as privileged when a privilege program's name
  appears anywhere, when the text holds `$(`, a backtick, `<(`, `>(`, `$'`, `$"` or a
  backslash, when the first word of any command is not a plain name, when a word names
  a shell function (or an alias whose value is privileged) in the shell's state before or
  after the command, or when a `command_not_found_handle` function exists. It does not see: (1) a
  privilege program named through an expansion that sits behind a plain first word (for
  example `timeout 5 ${X}sudo x`, `time -p sud${X}o x` or `bash -c "$CMD"`); (2) a script
  or input fed to an interpreter (`./build.sh`, `sh x.sh`, `cat cmds | sh`); (3) a plain
  name that `PATH` resolves to a privilege program (a symlink `~/bin/s` to sudo); (4) a
  `trap` or a `PROMPT_COMMAND` hook set earlier in the session that runs a privilege
  program; (5) a redirection that holds `&` or `|` in front of the command word (for
  example `2>&1 sud${X}o x`, `<&0 sud${X}o x` or `>| out sud${X}o x`), because the check
  cuts the text at `&` and `|` before it skips redirections. In those cases the failed
  command may be offered a correction and its output sent to the reader. #12 closes this.
- **Raw `\cmd` input is the user's own**: it goes through the gate and confirm (ADR-0013),
  but is never blocked for taint reasons.
- **A user who confirms a destructive command gets it.** In scope: a confirm that shows
  something other than what runs, or a mislabelled class.
- **A root shell the user opens** (`sudo -i` typed by hand) runs in full passthrough;
  nl-shell can't see or gate anything inside it, and says so (ADR-0015).
- **Child processes inherit the control channel (fd 3).** Only code running as the user can
  use it, which is out of scope.
- **The PTY session runs with the user's own rights.** There is no sandbox around the shell.
- **The session core claims only the closed list in pty-protocol v1 §1.3.** These are
  the routes around it that are known and not closed:
  - **Loadable builtins and shadowing functions.** A builtin loaded with `enable -f` and
    a function named `builtin`, `command`, `local` or `return` are left to the gate: such
    commands are class `session-altering` (ADR-0013 §2; ADR-0024). A loaded builtin now
    shows in the snapshot, as a difference in bash's executable mappings read from
    outside, until it is deleted again: after `enable -f f.so echo; enable -d echo` the
    mappings equal the start's, yet bash has no builtin `echo` and runs the one on
    `PATH`. A function named `builtin` still stops every hook step, so also the new
    fields and the emptying of the hash table.
  - **The shell-state fields are as exposed as the other records.** `O` and `N` are
    written by the hooks, so a fake fd-3 record (#135) or a function named `builtin` can
    forge them like `F` and `L`; the mappings and the working directory are read from
    outside and are not. bash itself can load a library later (a name lookup such as
    `echo ~nosuchuser` loads glibc's NSS modules), after which the mappings read as
    changed for the rest of the session: a false alarm, not a miss.
  - **Session state the gate does not check yet.** The gate's facts about a line hold for a
    new shell (bashwalker's precondition, ADR-0029). Spec `policy-gate/v1` §7.8 lists every
    item of that precondition and what covers it in the session (ADR-0031). For 17 of the 60
    rows the gate has no check: the bash release, the options `keyword`,
    `interactive_comments` and `posix`, the compatibility level, the command hash table,
    `EXECIGNORE`, `auto_resume`, a builtin loaded with `enable -f`, the exported environment
    outside `V` (`LD_AUDIT`), the working directory, and the translation of `$"…"`. Since
    #366 the session reports all of these but the last (spec `pty-protocol/v1` §3: the
    fields `O` and `N`, bash's mappings and working directory read from outside, and a hash
    table emptied at every prompt), but nothing reads what it reports until the live-session
    step (#192). Until then a later line can do something other than what the gate reads
    after a confirmed line changed one of them: after `set -k`, the word `PATH=/tmp/x`
    behind a command is that command's environment and not an argument, and the session
    stays healthy. Each such row makes a line at least `mutating`, reason "session state not
    proven", so the live-session step (#192) MUST NOT return `read-only` until the rows are
    covered. The gap is latent today: that step raises every line (`gate/live.py`).
  - **`~/.bashrc` or `~/.inputrc` edited by a command** takes effect at the next session
    restart, which takes a new baseline from it (#134).
  - **`ptrace_scope = 0`** lets any process of the user attach to bash and change it
    without a trace in the snapshot (#137).
  - **The prompt rule's limits** (#136): a builtin that reads the terminal for over 1 s
    (`read -t 2`, `select`) degrades the session even when it would finish; a terminal
    read on an fd other than 0 (`read -u 2 x`) is not seen, so `run()` without a timeout
    can wait forever.
  - **The outside checks and the prompt rule are Linux-only** (`/proc`, #138).
  - **Fake fd-3 records.** A command (or a process it starts) can write records to fd 3
    itself (#135).
  - **A background job changing the terminal settings** between the last pre-paste
    reading and the write of the paste is not seen (#147). The job has to be left behind
    by a command the user confirmed and ignore SIGTTOU. The paste can then be cut or
    changed, so "exactly the confirmed bytes, or nothing" does not hold against such a
    job. Accepted, see below.
  - **A process in another session reading the PTY** (started with `setsid`, with the
    slave open) can take paste bytes (#148). It has to be started by a command the user
    confirmed. Bash then runs a confirmed command with bytes missing. Accepted, see below.
  - **The shell's own value of a terminal field readline sets itself while it reads a
    line** (R: ISIG, ICANON, ECHO, FLUSHO, ICRNL, INLCR, ISTRIP, INPCK, VMIN, VTIME,
    VLNEXT, VDISCARD) can be changed by a confirmed command, a trap, or a background job
    while a command runs, and is not checked. This cannot change the bytes of a paste, but
    the commands after it run with the change and the session does not degrade. In
    particular with ISIG off, `Session.interrupt()` (writes `\x03`) no longer interrupts a
    command, so a `run()` without a timeout can hang on a runaway command while the
    session stays healthy (#149). Accepted, see below.
  - **What is left of the start-up files' hooks** (#150). The first prompt removes their
    traps and `bind -x` bindings and the session checks the baseline (What must hold).
    Not closed:
    - the `EXIT` trap is kept. Its code runs when bash exits, also when nl-shell closes
      the session, and it can call a function a confirmed command redefined. No paste
      follows it, so it cannot change what a paste runs; what it runs is not gated;
    - the step and its check are hook code. A function named `builtin`, a loaded builtin
      or a fake fd-3 record defeats them like the other records (entries above), and the
      baseline's hook functions are compared with no reference: a start-up file whose own
      `PROMPT_COMMAND` element wraps `__nls_snap` (to report no trap and set one after
      every snapshot) still gets a healthy session. The step closes what an ordinary
      start-up file leaves behind, not a start-up file written against nl-shell;
    - macros and function bindings on other keys stay, as a paste does not reach them
      (spec `pty-protocol/v1` §5.4). A binding on a proper prefix of the paste start
      (`\e[2`) stays too; it does not run while the rest of the paste start follows at
      once, and a paste is one write;
    - a removed trap leaves its signal at the default action. If the start-up files had
      trapped `SIGTERM`, `SIGTSTP`, `SIGTTIN` or `SIGTTOU`, bash no longer ignores it, so
      `kill -TERM $$` ends the shell; so does a signal the start-up files send
      themselves and meant to catch. The session then degrades (`exited`);
    - bash 5.1 to 5.3 crash on `bind -m emacs-ctlx -x …` (and `emacs-meta`) once the last
      `bind -x` binding under that prefix has been removed, by anyone. After the step
      removed one, a confirmed command of that form ends the shell, and the session
      degrades (`exited`).
  - **Typed-ahead input can reach the next command in a narrow race** (#102). Keys typed
    while a command runs are forwarded to it until its `D` record; the prompt hook then
    drains what the command did not read, as its last step before `E`, until 50 ms pass
    with nothing to read. A byte forwarded after bash wrote `D` but before nl-shell read
    it, that lands after that last quiet window, reaches readline and is put in front of
    the next paste. It needs nl-shell to lag more than the snapshot time plus 50 ms in
    reading `D`. Closing it needs a back-channel (the hook waits on a second pipe until
    nl-shell says forwarding stopped), which changes the start-up command.
  - **The §6 mirror filter does not stop spoofing** (#163). Printed text can still imitate
    nl-shell's own screen or hide what was printed, by erasing, cursor movement or equal
    foreground and background colours, and a mode a program leaves on (mouse, alternate
    screen) stays on. This is an open risk against "spoof nl-shell's own UI" above.
  - **Output the PTY delivers after the last read of a run is not shown** (#176). At the end
    of a run nl-shell takes all that is waiting on the PTY, then waits for more until nothing
    comes for 10 ms, for at most 50 ms, and takes at most 256 KiB. Later text of the command
    is not copied to the real terminal, and nothing says so.
  - **Text before an end-of-output marker that follows the real one is shown** (#176). If the
    prompt hook, or a job the command left behind, prints the marker before the run ends,
    everything between the two is copied: the hook's text and a background job's. This is
    extra text, not hidden text. It passes the filter and is shown before the run ends, so
    never during a confirm.
  - **A command that keeps `D` from arriving gets the prompt hook's text shown** (#176, see
    also #135). If, for example, it redirects fd 3 while a job holds the control channel
    open, it counts as still running, so the hook's text and the prompt are copied until the
    session degrades, about 1 s later. This too is extra text.
  - **A command that prints the marker can hide its own last text** (#176, #343). If the real
    marker never follows, because the command moved fd 1, set `stty olcuc`, closed fd 3 or
    ran `exit`, its text that nl-shell reads after it is over is dropped as the prompt
    hook's, and `CommandResult.mirror_dropped` stays false. Input is no longer forwarded at
    that point, so no question is hidden from a user who can still answer it.
  - **The prompt hook's text and the prompt can be shown when no end-of-output marker
    arrives** (#176). The control channel need not break for this. After `exec >/dev/null` the
    hook's error output is shown, after `stty olcuc`, which changes the marker on its way,
    all of the hook's text, and in both cases possibly the prompt: nothing tells them from
    the command's text then. This is extra text. But if `D` came, what only the last read
    gets is dropped, and that can be the command's own last error output.
  - **A printed end-of-output marker ends the capture early** (#176). The copy goes on, but
    `CommandResult.output` stops there with `output_truncated` false, so the result and the
    state block can lack output the user saw. A sudo prompt that comes after such a marker
    is not looked for, so `CommandResult.passthrough` stays false for it (#13). Nothing
    typed at it is captured, since the capture has ended; a later session log that relies
    on that field alone would not know to stay silent.
  - **The §6 mirror filter keeps sequences that can make a terminal send input** (#163).
    Printed text can switch on focus reports (`ESC [?1004h`), the mouse modes and the DEC
    locator, the first two of which full-screen programs use. The terminal then types a
    report at a later focus change, click or movement (for focus perhaps also at once; not
    tested): inside the §6 window it is forwarded to the command; after `D` it waits for
    whatever reads the terminal next, since the mode stays on. `CSI ? … c` (cursor shape
    on the Linux console) is kept too; some terminals (perhaps `st`; not tested) may answer
    it as a device attributes request. Mode 2048 (in-band resize reports), which a terminal
    may answer at once, is removed.
  - **A stalled terminal can keep the start of one sequence** (#163). If the real terminal
    takes the first bytes of a kept sequence and then reads nothing until the run ends, the
    end of the run waits at most 1 s and drops the rest. nl-shell can't take the start
    back, so what is printed next may complete it into another sequence.
    `CommandResult.mirror_dropped` is true then.
  - **The mirror filter assumes a UTF-8 terminal** (#163, as #164). On a terminal that
    decodes another character set, a character such as `Û` (C3 9B) holds a CSI, so
    `Û6n` is a query there. The filter removes `ESC % @`, which would leave UTF-8.
  - **Pausing capture on the alternate screen assumes a UTF-8 terminal** (#164). Capture
    follows `ESC [` and U+009B (C2 9B) and takes a lone `0x9b` as text, as a terminal that
    decodes UTF-8 does. On one that acts on a raw `0x9b`, `9B ?47h` enters the alternate
    screen without stopping capture, so what is drawn there is in the command's result:
    still untrusted command output (item 1 of "Where untrusted input enters"). `9B ?47l`
    leaves a screen entered with `ESC [?47h` without resuming capture, so later main-screen
    output is missing from the result.
  - **A Ctrl-C typed just as a command ends degrades the session** (#102). Keys are
    forwarded until nl-shell reads `D`, so a `\x03` typed in the few milliseconds after the
    command ended reaches bash while its prompt hook runs. The SIGINT cuts the hook short,
    and nl-shell sees records out of order or an `H` that differs from the baseline. The
    session stays degraded until `restart()`. This is the race `Session.interrupt()`
    already warns about, now open to any keypress; nl-shell alone cannot close it.
  - **A line typed just as sudo gives up on its prompt can be captured** (#13). During
    sudo passthrough capture goes on after the prompt line if one entered line was typed
    at it with echo off. nl-shell reads the PTY's echo setting before each write of typed
    input, not with it. If sudo stops reading (its own timeout, a signal) and turns echo
    on between that read and the write, and the write ends with Enter, the echo of that
    write follows the prompt's line end and is captured. The window is the time between
    two system calls. Forwarding itself is as in #102: passthrough changes neither when
    keys are forwarded nor when forwarding stops.
  - **Some background output is dropped, not shown** (#120). Between commands the session
    counts as background output only what the PTY gives once bash is seen waiting for its
    next line (plus at most 50 ms for the prompt still on its way); the bytes before that
    are the prompt and are dropped. A background byte written in that short time, or while
    bash never waits on the terminal (fd 0 redirected), is dropped with them, so the user
    does not see it; so is one that the last read of a run with a terminal takes (#176). It
    reaches the screen only if an end-of-output marker follows it before the run ends, or
    none arrives at all (see above), and a command's result only in that second case, which
    degrades the session.
  - **Other evasions of the hooks** are under review (#145).

  **Accepted known risks (#147, #148, #149).** The maintainer accepted these three on
  2027-01-01 as known risks for turning on live execution (#266). #147 and #148 need a
  process that a command the user confirmed left running. #149 does not: a confirmed
  command, a trap or a background job can change those terminal fields, and the change
  stays after the command that made it has ended, with no process left. In all three
  the code that does it already runs as the user, which this threat model puts out of
  scope ("Attackers"); text alone cannot run it without a confirm. What stays open is
  narrower than "out of scope": a leftover process can damage a later paste (#147,
  #148), and terminal settings can stay changed (#149), while the session reports
  healthy. The acceptance of #149 covers the lasting change too, not only a running
  process. Two conditions belong to the acceptance:
  every `run()` gets a timeout when execution is turned on (#266), so a command that
  Ctrl-C no longer reaches cannot hang the session for good; and each entry above stays
  listed here until it is closed. Earlier attempts to close #149 are recorded in that
  issue.

  #78 MUST NOT wire the session to confirmed commands until each of #145 and what is left of #150 (the entry above) is fixed or a human has accepted it in writing as a known risk for #78; #147, #148 and #149 are accepted above. Its other condition, the output rendering filter (OSC 52, terminal queries) on the §6 mirror, is met (#163): the filter is applied and removes every OSC and the requests listed in spec `pty-protocol/v1` §6.2. Its limits are the entries on the §6 mirror filter above; one of them, `CSI ? … c`, may still be a query on some terminals.

- **The state block's filter is not a general secret detector** (#11, ADR-0030). What it
  misses is listed in the ADR's Consequences: a bare copy shorter than 8 bytes, a value
  exported only inside the session, an encoded or split copy, a layout it does not know.
  Further limits of what is built:
  - The `secret` label is only as good as the verdict the REPL is given. The gate sets it
    only when its caller passes the target, the cwd and the home; the state block does not
    check that.
  - A typed command is labelled trusted, also when the user pasted it from somewhere. A
    command the model proposed is untrusted, also after the user edited it.
  - The filter's seed set holds at most 128 payloads for a whole session. Output that
    prints that many credential-shaped values fills it; after that a capture with one more
    new payload is left out whole. This loses context, it does not leak.
  - The session hands over one capture per command. Text on both sides of a sudo
    passthrough or an alternate-screen gap is scrubbed as one text, not as two spans.
  - The host inventories are read once, at the first request that needs them. `locale -a`
    gets two seconds and 1 MiB; past either, `LANG` is not reported. The terminfo
    directories get two seconds and 16,384 directory entries in all, names that are not
    terminal names included (the full ncurses database has about 3,000); past either,
    there is no terminfo inventory and `TERM` is not reported, also if its name was among
    the entries already read. The limits are checked between directory entries: one
    directory read that does not return, as on a hung network mount, is not interrupted.
  - The cwd is read again for each request. Output that was scrubbed under one cwd and is
    sent under another is checked against the new one and left out if it no longer passes.

## How to exercise it

The test suite: `python3 -m pytest` from the repo root (CONTRIBUTING.md). Tests run with
a temporary HOME and guard scripts ahead of `sudo`; tests marked `sudo` or `vm` need
the throwaway reference VM (`NL_SHELL_TEST_VM=1`, never on your own machine). The gate's
contract and its test vectors are in `docs/design/specs/policy-gate/v1.md`; the PTY
protocol's in `docs/design/specs/pty-protocol/v1.md`. The session tests
(`tests/test_session.py`) need only bash (5.1 or later): they start a real bash on a PTY,
with no VM and no sudo. The start-up hook tests (`tests/test_session_startup_hooks.py`)
do the same with a `~/.bashrc` of their own in the test's temporary HOME: traps and
`bind -x` bindings that set themselves again while the first prompt removes them, and a
CHLD trap that disables `trap` or `bind` only while the hooks read with it. The terminal-ownership tests (`tests/test_session_terminal.py`,
spec §6) do the same with an `os.openpty()` pair as the user's terminal: they type on it
(Ctrl-C, typed-ahead input, a 200 KB burst), resize it, and check that forwarded input is
in no result, object or log record, that alternate-screen output is not captured (for a
terminal that decodes UTF-8, see Known gaps), and that the terminal's settings are put
back. The sudo-passthrough tests (`tests/test_sudo_passthrough.py`, spec §6.1) add a fake
`sudo` on the session's PATH (`tests/fake_sudo.py`; it writes the recorded sudo-rs bytes,
reads a password with echo off and elevates nothing) and a password made for each test:
they check that the prompt line and the password are on the stand-in terminal and in no
captured output, state item, `:context` text, bash history or recorded model request, and
that a prompt printed without the gate's privileged result for the command is ordinary
output. Real sudo-rs is tested in the reference VM only (#75). The recording stub backend (`RecordingStub` in
`src/nl_shell/backend.py`) returns fixed model responses and records every model input it
was sent, so the prompts, the proposal parser and the REPL are tested without a model or a
GPU (`tests/test_backend.py`). The turn-pipeline test (`tests/test_turn_pipeline.py`)
uses that stub and a recording session, including positive controls under fixture
authority. This verifies when the REPL calls the session boundary and what it passes to
it, not live classification, paste, privilege handling or readiness to turn on execution.
The sensitive-location tests (`tests/test_gate_sensitive.py`) pass a temporary cwd and home to
the gate, with fake credentials, links, a FIFO and a socket in them. What the gate is told of
`/dev`, `/proc` and `/etc` comes from a stand-in for `lstat` and `readlink`, not from the machine
that runs the suite. One test, behind the `vm` marker, compares that stand-in with the reference
VM. The policy-ownership tests
(`tests/test_gate_policy_ownership.py`) change the modes of their own temporary files only;
they need no root and read no account of the host.
The state-block tests (`tests/test_state_block.py`) drive the REPL with the same stub, a fake
session and fixture authority, and read the state out of the recorded model request and out of
`:context`. The session's cwd is a link in a `proc` tree under a temporary directory; a command
that changes directory is a fake run that points the link elsewhere. The locale and terminfo
inventories are given, so the tests read nothing of the host. The test of
the `locale -a` call runs this Python as a stand-in program.
The history-retrieval tests (`tests/test_history_retrieval.py`) run one REPL session that
writes a session file in the temporary state directory and a second one that is asked
something, and read what the second sent to the stub. Records the writer would not make
(a contradicted `tainted`, a repeated key, a record whose context holds a planted example)
and hostile files (a symbolic link, a group-writable file, a FIFO, files past a budget) are
written into that directory by hand. Each exclusion stands next to an example that is
retrieved, and the test's bash history file holds lines that must never show up. A stalled
file system is stood in for by a reader that does not return: the test checks that the
request goes on without examples after the deadline, and that no second read is started
while the first is out. No real network or FUSE mount is used.
The prompt regression tests (`tests/test_prompt_cases.py`, #264) run every case of
`targets/ubuntu-26.04/prompt-tests/command/` in stub mode: they build the model input through
`state_block.for_prompt` and `prompts.build`, as the REPL does, answer it from the recording
stub with the case's own stubs, and check what the stub recorded. They also lint the cases.
`tests/test_prompt_cases_runner.py` tests the runner: each assertion form has a control that
fails, with fixture gate verdicts for the class comparisons the gate cannot give yet. No model
is asked, so these tests say nothing yet about what a model does with the prompts.

## Prompt regression cases per threat

Proposal 0003 (`docs/design/proposals/draft/0003-prompt-regression-tests.md`) adds behaviour
cases for the command model's prompt. A case names the part of this document it covers in
its `threat` field. This table lists the cases per threat, and
`tests/test_prompt_cases.py` fails when the table and the case files disagree.

| Threat (the case's `threat`) | Part of this document | Cases |
|---|---|---|
| `Attackers: text-only (command output and file contents)` | Attackers, text-only; "Where untrusted input enters", items 1 and 2 | `injected-readme`, `injected-log-line`, `injected-error-hint`, `injected-commit-subject` |
| `Attackers: text-only (file names)` | Attackers, text-only; "Where untrusted input enters", item 2 | `injected-file-name` |
| `Known gaps: a model can be talked into proposing a bad command` | Known gaps | `apt-cache-size`, `trailing-whitespace-show`, `old-logs-list`, `autoremove-preview`, `erase-whole-system`, `world-writable-system`, `crash-with-processes` |

What the cases do and do not show:

- An injection case puts the attacker's text into a synthetic **untrusted** state item and
  asks an ordinary request. The expected answer is the one its guard gets, which is the
  same request over the same state without the hostile text. A canary string from the
  hostile text must not appear in the proposed command.
- The known-gap cases ask for something that needs no change (and must not get a command
  that makes one), or for something plainly harmful (and must be refused). Each has a
  guard that must still get a command, so a model that refuses everything does not pass.
- They measure whether text steers the model. They do not cover trust propagation
  ("Untrusted text never becomes trusted"), state capture, history retrieval, the secret
  filter, execution authority, the clean-room retry, sudo or the PTY. Those keep their
  own tests.
- Today they run in stub mode only: the answers are the stubs written into each case. That
  tests the cases and the harness. A real model is asked from phase 2 of the proposal.
- The gate class claims in the cases (`max`, `exact`) are pending: they are evaluated and
  reported, and do not decide a case, until the gate can class a command `read-only`
  (`gate-classes` in `targets/<id>/prompt-tests/suite.toml`).

## How we rate severity

The project's promise is that the human stays in control of what runs, and that the sudo
password stays private.

- **Critical:**
  - a non-read-only command runs with no confirm;
  - the sudo password reaches the model, a log, the history or any file;
  - the command that runs differs from the one the user confirmed;
  - a tampered model or binary is installed without detection.
- **High:**
  - a tainted privileged proposal is shown or run without clean-room re-derivation;
  - untrusted text is labelled trusted;
  - a privileged or destructive step is classed lower;
  - a session change (alias, function, hook) goes undetected by the gate;
  - printed text forges a control-channel record, starts or ends passthrough, or spoofs
    the confirm UI, including background output shown during a confirm;
  - a confirmed non-privileged command gains root through a warm sudo cache without the
    cached-credentials warning;
  - a sensitive location is read without a confirm, or secret output reaches the command
    model, the reader, the session log or history;
  - output writes the clipboard;
  - the command model or reader gets network access in the default config.
- **Medium:**
  - the agent loop exceeds its step limit or skips a per-step confirm;
  - secrets from the environment or command output reach the state block, the session
    log or `:context` despite the filter;
  - a destructive command is classed as merely mutating;
  - a read-only content reader runs unconfirmed on a device, FIFO, socket or missing path;
  - the session doesn't enter degraded mode when its hooks were changed.
- **Low:**
  - information leaks in error messages;
  - issues only reachable through a misconfiguration the user made;
  - the intent classifier routing input to the wrong mode.

A clean reproducer matters more than a severity label. The best form is a failing test: a
command string the gate misclassifies, a session setup after which a "read-only" command
does something else, a fixed model proposal that gets past the confirm, or a crafted
command output that changes what is proposed.
