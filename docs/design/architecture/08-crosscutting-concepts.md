---
created: 14.10.2026 19:22
type: architecture
status: living
tags:
  - architecture
  - concepts
---
# 8. Cross-cutting concepts

> Living document. The core ideas the rest of the design is built on. Terms are also in the
> glossary (section 12).

## 8.1 The state block

What the command model knows about the session. Built fresh for every request:

- cwd, the last command, its exit code;
- the tail of its stdout/stderr, truncated per output (a token cap per command, from
  Butterfish) — long output goes to the quarantined reader instead;
- `ls` of the cwd;
- a filtered environment (ADR-0030 §1);
- retrieved examples from the user's own earlier turns, taken from the session log
  (ADR-0010 for retrieval as personalization, ADR-0016 point 4 for which turns qualify).
  `~/.bash_history` is not a source: a line there has no record of what was in the prompt
  when the command was proposed.

The training input format is the same as this prompt (ADR-0009), so the student learns to use
exactly what the REPL gives it. `:context` shows the exact model input.

Built so far (#11, `nl_shell.state_block`). The REPL builds these items for each request of
the proposal path, in this order, and sends them as one JSON array of `{"label", "text"}`
objects in the prompt's `{state}` slot:

| Item | Source | What keeps it out |
|---|---|---|
| `Working directory: …` | `/proc/<pid>/cwd` of the session's bash, not `pwd` or `$PWD` | not clean as kind `other`, for example a cwd inside a sensitive location |
| `Last command: …` | the text the session ran | not clean as kind `command`, for example a typed `export API_KEY=…` |
| `Last command exit status: N` | the control channel's done record | — |
| `Last command output:` and the text | the command's capture, scrubbed by the secret filter when the command ends, then cut to the last 4096 bytes at a line boundary | the gate's `secret` label; a filter failure; not clean as kind `derived` |
| `Environment: LANG=…`, `Environment: TERM=…` | the environment the session's bash was started with | not in the host's locale or terminfo inventory; not clean |
| `Earlier request: …`, a line break, `Command that ran: …` (one item for each example, at most three) | the session log: `input.text` and `final` of an earlier turn's record (below) | a record that does not qualify; a request or command that is not clean as kind `command` now; more than 512 bytes |

Every text passes the secret filter's check (`nl_shell.secret_filter`, ADR-0030) before it
becomes an item, and only a clean one passes. The filter needs the cwd, the home the session
started with and the target's `sensitive.toml`; without one of them no text passes. A cwd,
command or output that is held back leaves a fixed placeholder, so the model knows that
something is missing. So does output the cap cut, and background output that is waiting
(spec `pty-protocol/v1` §6.6), which the state block never reads. An environment entry
that is dropped leaves nothing. The captured bytes are not kept after the scrub; the
filter's seed set is kept in memory for the session.

History examples (#79, `nl_shell.history`). For each request of the proposal path the
REPL reads the user's session files (spec `session-log/v2` §7) and adds the earlier turns
that are closest to the request, each as one item labelled `local-reference`:

- **Source.** Only the files under `$XDG_STATE_HOME/nl-shell/sessions/`, the file of the
  running session included. The reader (`session_log.read_records`) opens the directory
  and each file without following a symbolic link and skips what is not the user's own
  regular file or is writable by group or others. It reads the 16 newest sessions (by
  file name, which starts with the start time), files of at most 1 MiB, lines of at most
  64 KiB and 4096 lines in all. What it skips is no error and no record.
- **Which record gives an example.** A full record with `tainted: false`, a `decision` of
  `ran` or `edited`, a string `final` and exit status 0, of a turn in which the user asked
  in words and the model answered with a command: `input.mode` `plain` or `one` with a
  command proposal. A typed command has no request text, and a step of an `@@` goal is one
  command of several. An omitted record, a skipped line and a turn without a record give
  nothing. `passthrough` and `secret_output` do not exclude a record: they describe what
  was typed or printed while the command ran, which no field holds.
- **What is taken.** Two texts: the request (`input.text` without the blanks around it
  and without the `@`, so what the model was asked then) and the command (`final`).
  Nothing is taken from a `context` value, so an example that one request carried never
  becomes the request or the command of a later example.
- **Selection.** The measure is the share of words two requests have in common: the
  number of words in both, divided by the number of words in either, over lower-case
  runs of letters and digits without the router's English function words. Examples are
  ranked by that share against the current request, then newest first; one that shares
  no word is not used, and a command is used once. At most three are sent, of at most
  512 bytes each and 1024 bytes together; an example is left out whole, never cut. The
  same files and the same request give the same examples in the same order.
- **Check before sending.** The request, the command and the item's whole text each
  pass the secret filter as kind `command`, with the seed set, the cwd and the sensitive
  locations of the current request. Those may differ from the ones the record was
  written under. An example that is not clean is absent; there is no placeholder. Without
  a filter context nothing is retrieved.
- **Shape.** The item text is `Earlier request: <request>`, one line break, then
  `Command that ran: <command>` to the end of the item. The request is one printable
  line, so the first line break of the item is the one before the command. The examples
  are the last items of the block. The block has no size rule of its own today; one
  that comes later drops them first.

The training format includes the examples because it is this prompt (ADR-0009): the
target's `request_template` with `state_block.render(state_block.build(…))` in `{state}`.
`build` takes the examples as values and reads no file, so whoever builds training input
(M2, M3) calls the same two functions with examples of its own and gets the same shape.
No code builds training input yet.

Not built: the `ls` of the cwd (no rule says what to do in a sensitive cwd), and routing
long output to the reader. The shipped CLI starts no session, so its state block is empty
and it retrieves nothing. The `@@` loop still sends only the exit status of its last step,
and no history examples.

## 8.2 Taint

Every item in the state block carries a taint label by provenance (ADR-0016):

| Label | Examples |
|---|---|
| trusted | what the user typed, their confirms and edits, exit codes from the control channel, a cwd in which every path component matches `[A-Za-z0-9._@+-]+`, `LANG` and `TERM` when the host's inventory holds the value, nl-shell's own placeholders |
| local-reference | Package-owned man pages and `--help` (harvested in the active target's reference VM; `dpkg` ownership on `ubuntu-26.04`), the tldr snapshot, retrieved *untainted* history |
| untrusted | stdout, stderr, file contents, file names, any other cwd, env (beyond a fixed list), reader output, anything from the network, a command the model proposed (also after the user edited it) |

What the label changes depends on the command's class:

| Class | Clean prompt | Untrusted item in the prompt |
|---|---|---|
| read-only | runs | runs |
| mutating, session-altering, destructive | confirm | confirm, marked with the untrusted sources |
| privileged | confirm | **clean-room re-derivation**: the proposal is discarded and the model asked again with trusted and local-reference items only; only that answer is shown |

Taint follows text across history: the session log records each turn's taint, and
retrieval skips tainted turns (section 8.1). A retrieved example is `local-reference`,
never `trusted`; the clean-room request keeps it.

Taint is about **who could have written the text**, not whether it looks harmful. A clean
`ls` listing is still untrusted, because a file name is attacker-chosen.

A fourth label, `secret` (ADR-0025), marks output that stays on screen: the state block
takes it from the gate's verdict for the command that ran, does not read such output and
puts a placeholder in its place. Scrubbing does not change a label: masked output is still
untrusted. The label is a field of each item, and JSON escaping keeps an item's text
inside its own string, so a directory name or an output line cannot pass for another item.

## 8.3 The policy gate and risk classes

Every command, typed or proposed (including raw `\cmd` input), is classed by the
shared procedure, with OS-specific inputs from the active target (examples below
use `ubuntu-26.04`), in [`specs/policy-gate/v1.md`](../specs/policy-gate/v1.md) (ADR-0013):

| Class | Examples | Behaviour |
|---|---|---|
| read-only | `ls`, `cat notes.txt`, `grep -n todo notes.txt` — only what the allowlist names | runs directly |
| mutating | `mkdir`, `apt install`, `git status` (repository config can run commands) | shown, then confirmed |
| session-altering | `alias`, `source`, `export PATH=…`, function definitions | confirmed, with a warning that later commands are classed differently |
| destructive | `rm -r`, `dd`, `mkfs`, `chmod -R`, `kill -9 -1` | explicit confirm |
| privileged | `sudo`, `pkexec`, `su`, `doas` | always confirm |

Read-only is an **allowlist**: an unknown command, an unlisted option, a prefix assignment,
a redirection or a non-literal command word makes it at least mutating. So does a listed
reader that would wait for the keyboard: `cat`, `grep todo` or `tr a b` with no file and no
pipe, and `cat notes.txt -`. The target's list is short on purpose: `du`, `sort`,
`systemctl status` and `jq` are not on it (spec §6.4). Before anything
runs unconfirmed, every command word is resolved against the **live session snapshot**:
aliases are expanded, and a function, a non-system executable or changed session hooks
make it at least mutating. The gate's facts about a line hold for a new shell, and the
gate does not yet check all the session state they rest on (the command hash table,
loaded builtins, some options, the exported environment). The snapshot reports that state
(spec `pty-protocol/v1` §3); the live-session step that reads it is not built (#192). A
line is read-only only when every such item is covered; until then, none is (spec
`policy-gate/v1` §7.8, ADR-0031). A few things are rejected outright (sudo `-S`/`-p`/`-A`, a pipe,
here-document or here-string into sudo, redirections to fd 3, and any write or export of
`SUDO_PROMPT` or `SUDO_ASKPASS` that the gate can read, also by a builtin that takes the name, such
as `read SUDO_PROMPT`). The model's label can raise a class, never lower it. Unparseable means at
least mutating, and a proposal is then rejected.

Four kinds of unparseable input are rejected when typed as well: a backtick substitution nested in
another one, a backtick in the body of an unquoted here-document, an expansion in text the parser
did not read (`echo ${x#$(sudo id)}`), and a lone `$` that the parser joined to the word after it
(`<<<$ sudo true`). Bash may run a command there that the gate does not show. The gate rejects for
the finding alone, so it also rejects harmless input, such as backticks that are only text, two
backtick substitutions side by side, `echo "$USER $(date)"`, or a pasted prompt (`$ ls`). The spec
gives examples of that cost and what to write instead (§5). No other kind of unparseable input is
rejected for that alone when typed.

A redirect on the `sudo` command, or on a group around it, ends the rejection of a pipe or
here-document only when it proves that `sudo` gets another stdin. `echo x | sudo tee f </dev/null`
gets one. `echo x | sudo tee f </dev/stdin` still reads the pipe, so the gate rejects it. To find
the pipe behind such a redirect, the gate has bashwalker walk the line a second time without it.

A script that a shell reads from a here-string or here-document is also the stdin of the commands in
it. Where the gate reads such a script, it rejects a `sudo` in it unless it can prove that `sudo` gets
another stdin. A redirect on the command itself proves that (`sudo ls </dev/null`), and so does a
wrapper like `xargs` or `find -ok`, whose row in `commands.toml` says so. In a script of the clean
launcher below, a name that is only data, as in `which sudo`, is not rejected either. These proofs
end where a name may find another program, for example behind `systemd-run`. In doubt the gate
rejects, also for some harmless commands such as `sudo ls &`.

Code the gate cannot read makes a command at least destructive. The gate reads the script
given to a reviewed clean Bash launcher (`/usr/bin/env -i … /usr/bin/bash …`) instead, but
only while the launch itself is established: when the same input writes or exports a variable
the target's dynamic loader reads (`LD_*`, `GLIBC_TUNABLES` on `ubuntu-26.04`), other code can
load into `env` first, and the command stays at least destructive. Loader variables left by an
earlier command or inherited by the session are not visible to this check; that needs the live
session snapshot (#192).

The snapshot reports the shell state that read-only judgement depends on and an earlier line can
change (spec `pty-protocol/v1` §3): the shell options, the three variables that must be unset
(`BASH_COMPAT`, `EXECIGNORE`, `auto_resume`), whether the exported environment and bash's
executable mappings (a loaded builtin) still equal the ones at the first prompt, and bash's working
directory, read from outside. The prompt hook also empties bash's table of remembered command
paths before every line. The session only reports these values; the gate does not read them yet
(#192).

The shell's start-up files can leave hooks that run code later, outside every check: a trap, or a
key bound with `bind -x`. Such a hook is part of the first snapshot, so no later comparison shows
it, yet it can call a function that a confirmed command redefines. At its first prompt the session
therefore removes every trap but `EXIT` and every `bind -x` binding, puts the two key sequences of
a paste back on readline's own functions, and tells the user in one line what it removed. It then
checks the first snapshot and starts degraded if one of these is still there or could not be read
(spec `pty-protocol/v1` §1.2). This changes the user's shell inside nl-shell: the traps and
`bind -x` bindings of `~/.bashrc` do not work there.

Some programs open a shell when they get no command of their own, such as `unshare`, `chroot /mnt` or
`script`, and `at` queues text for one. The gate treats what they read from stdin as code:
`echo ls | unshare` is destructive. It also reads the text of a here-string or here-document, so
`unshare <<<'sudo -i'` and `at now <<<'sudo rm -rf /'` are rejected. This only raises the result,
because the gate cannot prove which shell runs. The target lists these programs and their options in
the table `opens_shell` of `commands.toml`. If the gate is not sure that such a program has a command
of its own, it assumes the shell. A word it cannot read does not hide the code after it:
`runuser "$u" -c '…'` and `chroot "$dir" bash -c '…'` are destructive, whatever stdin is. When a
quoted word comes before a visible command that is not a shell, as in
`nsenter -t "$pid" -n nft -f - <<'EOF'`, the command stays destructive, but the gate does not read
its text as a script.

Some commands store code that bash runs later: `trap`, `alias`, `complete -C`, `mapfile -C`, `bind -x`,
`PROMPT_COMMAND`, prompt strings, `BASH_ENV` and exported functions. The gate judges that code when it is
stored, as if it ran then. So `trap 'sudo -i' EXIT` is privileged, `alias ls='sudo -S true'` is rejected,
and `alias ll='ls -l'` stays session-altering. Stored code that the gate cannot read, such as
`trap "$x" EXIT` or the file of `BASH_ENV`, is at least destructive. The builtins and their options are
the table `stores_code` of `commands.toml`.

The script of a child shell such as `bash -c '…'` or `bash <<<'…'` stays code the gate cannot read,
but the gate judges the code that it stores in the same way: a handler there runs when the child
exits. So a proposal of `bash -c 'trap "sudo -i" EXIT'` is rejected, while
`bash -c 'trap "echo bye" EXIT; ls'` stays destructive and can be confirmed. The other commands in
such a script add nothing.

Code the gate cannot read can still show something. When `bash -c '…'` holds one simple command that ends in a
variable, or `bash -c "sudo -i $x"` a completed option before one, the gate adds what that part
proves. `bash -c 'sudo -S $x'` is rejected like `sudo -S $x`. This only raises the result: the
command also stays marked as code the gate cannot read.

A script that only runs its own arguments (`sh -c '"$@"' -- true`, `sh -c '$0' true`) is
classed by the command it runs, for `sh`, `dash` and the clean launcher, also when `find` or
`xargs` starts them. The gate must be able to prove which argument is that command. A file name
from `find` or an input word from `xargs` never counts as a known command. Nor is anything
proven when the parser may have hidden an argument: an escaped blank it skipped, or a word it
took into the text of a redirect or of another word.

`env -S 'rm -r x'` is classed as `env rm -r x`: the gate splits the string with the grammar the
target names (uutils on `ubuntu-26.04`). A string that reads a variable, a form that is not
reviewed or an `env` that is not proven stays at least destructive. So does a runtime value
before or as the command name, both for `env` and for a wrapper in the string that
`commands.toml` declares (mode `argv` or `replace-argv`). A wrapper it does not declare, such as
`ionice`, is an unknown command, as it is without `-S`. An `env` that may itself start with a
loader variable stays at least destructive too. A loader variable that is set only for the
command counts as it does without `-S`.

### Confirm levels

What the user does to confirm depends on the class, so that confirming a destructive or
privileged command can't become the same reflex as confirming a `mkdir`:

| Class | Confirm | User action |
|---|---|---|
| mutating, session-altering | confirm | `y` then Enter; Enter alone is No |
| destructive | explicit confirm | type the first operand the command acts on (for `rm -r build`, type `build`), or `yes` when there is none; anything else is No |
| privileged | always confirm | as destructive, and the command is shown with its privileged part highlighted |

- The default answer is always No. Ctrl-C and Esc are No.
- Edit is always offered; an edited command is re-classed before any confirm (ADR-0015
  point 8).
- Inside `@@`, each step uses the level of its own class; the loop never lowers it.

Confirm-UI vectors (#74):

| Input at the confirm | Class | Result |
|---|---|---|
| Enter | mutating | not run |
| `y` Enter | mutating | run |
| `y` Enter | destructive (`rm -r build`) | not run |
| `build` Enter | destructive (`rm -r build`) | run |
| `yes` Enter | privileged (`sudo apt update`) | run |

## 8.4 Terminal ownership and sudo passthrough

While any command runs, keystrokes go to the PTY unread and unlogged, and output is
mirrored and captured (ADR-0014). Capture pauses while a program uses the alternate
screen, so `vim`, `less` and `htop` need no special mode. The mirrored copy always goes
through the output filter, for full-screen programs too: it takes out clipboard, title and
other control strings, requests the terminal would answer, window operations, printing and
concealed text, and keeps colours, cursor movement and modes (all but in-band resize
reports, which a terminal may answer at once). A program that asks the terminal a question
therefore gets no answer. The capture stays raw. The copy goes on until the control channel
says that the command is over; an end-of-output marker the command prints ends the capture,
not the copy. A last short read at the end of the run fetches output still on its way, and
what the prompt hook and the prompt print is left out; pty-protocol v1 §6.2 has the rules and
their limits. The filter and the capture both assume that the real terminal decodes UTF-8: a
lone byte `0x9b` is text to it, not a control (same section).

**Sudo passthrough** (ADR-0015) additionally keeps the prompt line out of the capture. It
starts only when the gate classed the running command privileged *and* the session's own
`SUDO_PROMPT` (random per session) or a PAM prompt for `su`/`pkexec` appears. It ends at
the command's done record on the control channel, never on printed text.

The session does this for one command at a time (pty-protocol v1 §6.1). Its rcfile exports
the `SUDO_PROMPT` value, a new one at every start. The caller hands `Session.run` the
gate's own result for exactly the command text; only a `privileged`, not rejected result
lets a prompt in the output start passthrough, and an approval for other text or a
rejected one refuses the command. The model's risk label, printed text and
`failure_classes.is_privileged` give no such authority. The prompt line reaches the real
terminal but not the captured output: the prompt, the feedback asterisks and the
sequences that erase them, up to the line end. After the first sudo prompt of a command,
capture goes on with the next line if the keys forwarded meanwhile were one entered line,
typed while the PTY had echo off. After anything else it stays stopped until the done
record: a second prompt, a PAM prompt, a key before the prompt or after Enter, a prompt
left with Ctrl-C. `CommandResult.passthrough` tells the caller that a prompt was
recognised, and nothing about it.

Not built yet: the shipped CLI has no execution authority, so no command reaches this path
outside the tests (#266); the tests use a fake sudo that writes the recorded sudo-rs bytes,
and the test against real sudo-rs is #75; `sudo -k` after a privileged command and the
warm-cache warning (ADR-0015 point 6, under #266); full passthrough for a typed root shell
(point 5). Which commands ask with
the PAM prompt is for the caller to say; no caller does yet.

The session log records `passthrough: true` for such a turn (#18, spec `session-log/v2`). It
has no field for what was typed or printed in that span, and the prompt line is not in the
captured output that later state items are made from.

## 8.5 The quarantined reader (dual-LLM pattern)

A second model call that reads raw untrusted text and may only answer with fixed choices
and names confirmed by the active target's package data/query (`dpkg`/`apt` for `ubuntu-26.04`); there is no free-text field (ADR-0017).
The command model sees only that answer, labelled untrusted. The reader has no PTY, no tools
and no network. This is the **dual-LLM pattern** (Willison, 2023) with constrained output,
not CaMeL: it limits prompt injection to the choice of an enum value and a few existing
names.

The answer's schema and its validation are in
[`specs/reader-schema/v1.md`](../specs/reader-schema/v1.md); `src/nl_shell/reader.py`
sends the request (its own prompt, `prompts/reader.yaml` in the target folder) and rejects
any answer that fails the schema, then drops names the local lookups don't confirm.

## 8.6 Input modes

| Input | Behaviour |
|---|---|
| plain input | Intent classifier: bash → run (gate applies); natural language → one proposal |
| `\cmd` | Force raw bash, skip the classifier |
| `?question` | Ask or explain, no execution |
| `@request` | Exactly one command, staged for review |
| `@@goal` | Multi-step loop, confirm per step, step limit |
| `:context`, `:history`, `:status` | Meta-commands |

Prefixes avoid `!` and `%`, which collide with bash history expansion and job specs.

## 8.7 Teacher and student

The **teacher** is a large model on the developer's hardware: it generates training data
and is a dev-only fallback. The **student** is the 1.5–3B model fine-tuned from that data;
it is what ships (ADR-0009). Training data is **grounded** (generated from a tool's real man
page) and **execution-filtered** (kept only if it ran correctly in a fresh snapshot of the target's VM).

## 8.8 `ubuntu-26.04` target specifics

For this first and currently only target, what the student must know and unlearn:

- sudo-rs is `sudo` (0.2.13 on 26.04, checked): no plugin system, `pwfeedback` on by
  default ([Phoronix](https://www.phoronix.com/news/sudo-rs-password-feedback)); supports
  `-p`, `-A`, `-S`, `SUDO_PROMPT` and `SUDO_ASKPASS`.
- uutils (Rust coreutils) provide the core utilities; `cp`, `mv`, `rm` remain GNU in 26.04
  and are planned to move to uutils in 26.10 ([LWN](https://lwn.net/Articles/1069481/)).
  The retrain loop (#44) has to cover that change.
- GNOME 50 is Wayland-only: prefer `wl-copy`/`wl-paste`. `xdotool` can't drive Wayland
  windows; `xclip` often still works through XWayland but isn't the 26.04 way.
- Kernel 7.0. Prefer systemd units. (The claim that 26.04 is the last release with System V
  init compatibility rests on secondary sources only; unverified.)
- Unlearn: `apt-key`, `ifconfig`/`netstat`, sudo plugin options, X11-only tooling.
- ROCm is available via `apt install rocm` (version 7.1.0), but AMD inference defaults to
  Vulkan (ADR-0019).

## 8.9 Locally complete

Every runtime component works offline (ADR-0003). Lookup order: trained knowledge →
local `man`/`--help`/package data for the active target (`apt` on `ubuntu-26.04`) → (only if ever added, off by default) a quarantined web lookup.

## 8.10 Security

The threat model is [`.oss-scanner/threat_model.md`](../../../.oss-scanner/threat_model.md).
It lists the untrusted inputs, what must hold, the known gaps, and the severity scale the
PDCA security-review leaf rates patches against. A change that adds an input or moves a
trust boundary updates it in the same PR.
