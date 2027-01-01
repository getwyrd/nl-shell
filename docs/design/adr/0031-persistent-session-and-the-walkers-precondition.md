---
created: 01.01.2027 13:05
type: adr
status: Proposed
tags:
  - adr
  - policy-gate
---
# 0031. Keep the persistent session; cover the walker's precondition item by item

## Context

The gate takes its facts about a line from bashwalker (ADR-0029). bashwalker states when
those facts hold: for one line run on its own in a new, non-interactive bash with no startup
files and a clean environment, `env -i VAR=… bash --norc --noprofile -c "$line"`. Its list
names the build, the start, the locale for messages, seventeen variables and exported
functions that the environment must not hold, five options at fixed values, every other
option at bash's default, and no function, alias or trap. It excludes a shell that has
already run another line, and an interactive shell with startup files. The list is the same
in the pinned 0.3.0 and in 0.4.2; the newer release only states it in one place.

nl-shell runs one persistent, interactive bash that reads `/etc/bash.bashrc` and
`~/.bashrc` (ADR-0002, ADR-0014). ADR-0013 rule 5 makes up for that with the session
snapshot. Its fields were chosen before the walker's list existed, and nothing mapped one
onto the other (#246).

We measured the difference on Ubuntu 26.04 with bash 5.3.9, in real sessions with a
temporary home. The method and every result are recorded with #246.

- **At start** the session differs from the fresh shell in seven options: `emacs`,
  `history`, `monitor` and `expand_aliases` because it is interactive, `extglob` and
  `hostcomplete` because bash-completion sets them, `histappend` because Ubuntu's
  `~/.bashrc` does. It has functions, with Ubuntu's `~/.bashrc` eight aliases, and the
  control channel on descriptor 3.
- **The baseline proves no value.** `H` and `V` are compared with the first snapshot. With
  `SHELLOPTS=keyword` in nl-shell's own environment the session starts healthy with
  `keyword` on.
- **A confirmed line can leave state that no v1 field shows.** In each row the gate's steps
  before §7 call the next line `read-only`, and bash does something else:

  | Earlier line, confirmed | Next line | What bash does |
  |---|---|---|
  | `hash -p /tmp/x/evil ls` | `ls` | runs `/tmp/x/evil` |
  | `enable -f /tmp/x/echo.so echo` | `echo hi` | runs the loaded builtin |
  | `shopt -u interactive_comments` | `ls # ; touch marker` | runs `touch marker` too |
  | `set -k` | `ls LD_PRELOAD=/tmp/x/pre.so` | preloads the library into `ls` |
  | `EXECIGNORE=/usr/bin/ls:/bin/ls` | `ls` | runs an `ls` further down `PATH` |
  | `export LD_AUDIT=/tmp/x/audit.so` | `ls` | the loader runs the library's code |
  | `auto_resume=1`, with a stopped job `uname -a \| …` | `uname` | resumes the stopped job |
  | `TEXTDOMAIN=dom`, `TEXTDOMAINDIR=/tmp/x` | `for i in $"hello"; do echo hi; done` | runs the substitution in the translation |
  | `cd /tmp/x/secret` | `cat key` | reads another file than the gate can check |

- **§7.1 is worded too narrowly.** bash expands an alias on a reserved word
  (`alias then='then touch marker;'`) and on the word after an alias that ends in a blank.
  `L` shows both; §7.1 only looks at command words.
- **Some differences are already harmless.** The walker reports every extglob pattern as
  untrusted, so `extglob` on or off gives no `read-only` line. It reports every expansion
  that evaluates a stored value (`${x@P}`, `${!x}`, arithmetic). A word with a glob, a
  brace or an expansion is not a literal and matches no allowlist entry.

Today the §7 step is a stub that makes every `read-only` line `mutating`, so none of this
runs unconfirmed yet. #192 builds §7 and must not inherit the gaps.

The two ways out were stated in #246:

- **A: a fresh shell per line.** Each confirmed line runs in
  `env -i <allowlist> bash --norc --noprofile -c "$line"`, and nl-shell carries the working
  directory and a list of variables from one line to the next.
- **B: keep the session** and show, for each item of the precondition, what proves it.

## Decision

We will keep the one persistent, interactive session (option B). ADR-0002, ADR-0013 and
ADR-0014 stay in force.

**The rule.** A line may be `read-only` only when every item of the walker's precondition
is covered for it by one of:

- **(a) the start:** a value that nl-shell's start command or rcfile fixes and that the
  snapshot proves unchanged (history expansion, the prompt variables, `PS4`, `MAILCHECK`);
- **(b) a field:** a snapshot field or outside check that the gate reads (`F`, `L`, `T`,
  `B`, `X`, `P`, `V`, descriptors 0–2);
- **(c) a rule:** a gate rule that raises every line the difference could change (alias
  expansion, the keyboard rule, "not a literal").

An item with none of these makes the line at least `mutating`, reason "session state not
proven". An item that cannot change what a `read-only` line does needs no cover, and the
table says why.

**Where it is written.** `policy-gate/v1` §7.8 holds the table: 60 rows, one per item, each
with its cover or "not covered" and the issue that builds it. §7.8 is normative. This
record does not repeat it.

**Values, not only the baseline.** An item that decides how bash reads a line or which
program a word runs MUST be checked against the value the fresh shell has. Equal to the
baseline is enough only for what the user's own startup files install to run at a fixed
moment: traps, `PROMPT_COMMAND`, key bindings and the environment. Those files are the
user's own code (threat model, "Attackers").

**Covers for the items that have none today.** Each is the cheapest one we found that is
sound. None is built by this record.

| §7.8 rows | Item | Cover | What it changes |
|---|---|---|---|
| 1 | bash release | report `BASH_VERSINFO`, which bash keeps readonly (`BASH_VERSION` can be assigned); §7 accepts only a release the pinned walker supports | a snapshot field, a §7 check |
| 17–20, 25, 26, 28, 30, 40 | `keyword`, `interactive_comments`, POSIX mode, compatibility level, an option the table does not name | one field with `SHELLOPTS`, `BASHOPTS` and `declare -p BASH_COMPAT`. bash keeps the first two readonly, so a line cannot forge them. §7 requires `keyword` off, `interactive_comments` on, `posix` off and no compatibility level | the same field, a §7 check |
| 49, 56 | `EXECIGNORE`, `auto_resume` | `declare -p` of both in that field; §7 requires both unset | the same field, a §7 check |
| 58 | exported environment | a field with `declare -px`; §7 requires it equal to the baseline, `PWD` and `OLDPWD` aside | a snapshot field, a §7 check |
| 48 | command hash table | `hash -r` as the last step of the prompt hook, so the table is empty when a line starts | an rcfile line; `hash` joins the hook builtins in `H` |
| 51 | loadable builtins | read the executable mappings of bash from `/proc/<pid>/maps`; a mapping that the first prompt did not have ⇒ never `read-only` | an outside reading, a §7 check |
| 46 | working directory | read `/proc/<pid>/cwd` with each snapshot and pass it to the gate | an outside reading, a gate input (#190 already takes one) |
| 5 | `$"…"` | no field: a line with `$"` outside quotes is never `read-only` | a gate rule (#192); no session change |
| 45 | `/dev/fd/N` as an operand | §2's regular-file rule and §8.6 | #190 |
| 27 | alias positions | §7.1 expands wherever bash does, or raises | #192; stated in §7.8 |

`pty-protocol/v1` is not changed here. The fields, the rcfile line and the two outside
readings were follow-up work (#366) and are in `pty-protocol/v1` §3 now. The §7 checks
that read them are not (#192).

**What we reject.**

- **Option A, a fresh shell per line.** It makes the precondition true by construction, and
  it removes most of the snapshot. But it reverses ADR-0002: `~/.bashrc` aliases and
  functions, `export`, `source ./env.sh`, `cd` inside a compound line and job control no
  longer carry from one line to the next, and the terminal and paste design of ADR-0014
  has to be redone. The user would get a shell that looks like bash and forgets what they
  just typed. The items A would fix are finite and each has a cover above.
- **Resetting state in the rcfile** as the general cover (for example `shopt -u extglob`
  after `~/.bashrc`). The rcfile runs once; a later line can set the option again, so a
  field is needed anyway, and the reset breaks the user's own functions.
- **A session-long flag** ("a confirmed line ran code the gate could not read, so nothing
  is `read-only` until restart"). It needs no new field, but `source venv/bin/activate`
  would end the read-only path for the whole session.

**What this adds to other records.**

- ADR-0002: nothing changes. Its cost line ("static classification alone is incomplete")
  now has a closed list behind it.
- ADR-0013 rule 5: the checks it names stay. §7.8 adds the rule above and the reason
  "session state not proven". The list in rule 5 is no longer the full list of what the
  gate needs from the session.
- ADR-0014: the snapshot stays. It needs more fields and two more outside readings.
- ADR-0029: a bashwalker upgrade MUST also compare the new release's precondition with
  §7.8 and add a row for every new item, in the same pull request.

**Spec versioning.** §7.8 removes no check and every new one only raises a class.
`policy-gate/v1` allows a raise within v1 with human review. Nothing implements §7 yet, so
no verdict changes.

## Consequences

- The read-only path stays shut until the covers exist. Rows 1, 46, 48, 51 and 58 apply to
  every line, so #192 cannot return `read-only` for any line before the snapshot
  additions are in. That is slower for the user and safe.
- Follow-up work, in this order:
  1. #366 for `pty-protocol/v1` and the session: the options field, the
     environment field, `hash -r` in the hook, and the outside readings of the mappings
     and the working directory (built since);
  2. #192: the §7 checks on the old and new fields, the `$"…"` rule, alias expansion
     wherever bash expands, and the function check on the whole command word (bash runs a
     function named `/usr/bin/ls` for that word);
  3. #190: operands under `/dev/fd` and `/proc/self/fd`, and the session's working
     directory and `HOME` as the base for relative paths.
- The table has to be kept in step with bashwalker's precondition and with bash. An option
  of a later bash release is "not covered" until a row names it.
- Rows 34, 35 and 52–55 rest on "the word is not a literal" (§6). Gate vectors 2 and 41
  (`du -sh ~/*`, `grep -r token ~/src`) expect such a word to be `read-only`; the shipped
  allowlist already lists both as conformance debt. To make them pass, the session's
  `HOME` and its glob options need a field first. The same holds for `CDPATH` if `cd`
  joins the shipped allowlist.
- The snapshot is the session's own report. A confirmed line that replaces the shell
  (`exec`) or attaches to it (#137) is outside what a field can prove. That limit is not
  new.
- State the user's startup files leave is accepted as theirs. A trap from `~/.bashrc` runs
  before every command, also before a `read-only` one (#150).
- Reversing this means option A, with the costs above.

### For the maintainer to confirm

Each has two sound answers that trade convenience against soundness. The first is what this
record recommends. Points 4, 5 and 7 were built as their first answer with #366, before
this record was accepted; to choose the second answer there means to change that code.

1. **[OPEN] `extglob`.** Leave it as the user has it and rely on the walker's finding
   (measured: 14 pattern forms with `extglob` on, none `read-only`). Or turn it off in the
   rcfile, which breaks bash-completion and the user's functions at run time. Or refuse
   `read-only` while it is on, which shuts the read-only path on every stock Ubuntu
   session.
2. **[OPEN] The other options.** Require the fresh-shell value only for the options that
   change how a line is read (`keyword`, `interactive_comments`, `posix`, the compatibility
   level, and those in `H`), and accept any value for the options §7.8 lists as harmless.
   Or require the fresh-shell value for every option but the seven a stock session
   changes: simpler to argue, but a `~/.bashrc` with `shopt -s globstar` or
   `set -o noclobber` then gets no `read-only` line at all.
3. **[OPEN] The exported environment.** Require the whole exported environment to equal
   the baseline (`PWD` and `OLDPWD` aside). After `export FOO=1` or a virtualenv
   activation nothing is `read-only` until a restart. Or check only reviewed names: the
   target's loader variables and, per allowlist entry, the variables that program reads.
   That keeps the read-only path open and is only as sound as the lists.
4. **[OPEN] The hash table.** Empty it at every prompt (`hash -r`): no field, no check,
   and a user's `hash -p` shortcut does not survive a prompt. Or report `hash -l` and have
   §7.4 compare the entry for each command word.
5. **[OPEN] Loadable builtins.** The outside reading of the mappings. It raises a false
   alarm when bash loads a system library late: a name lookup such as `echo ~nosuchuser`
   loads glibc's NSS modules (found with #366), and the mappings then read as changed for
   the rest of the session. Or keep `enable -f` as a known
   gap left to the confirm of the line that runs it, as the threat model says today. Then
   §7.8 row 51 keeps every line from `read-only`, because a loaded builtin can replace
   `echo`.
6. **[OPEN] Versioning.** Add §7.8 in place in v1, as above. The spec's Versioning section
   also says "changing §7 requires v2"; we read that as meant for changes that can lower a
   class, and the spec is still a draft. Or start `policy-gate/v2` for it.
7. **[OPEN] Order of work.** Do the snapshot additions before #192, so that #192 can be
   tested with real `read-only` results. Or build #192 first; rows 1, 46, 48, 51 and 58
   then keep every line at `mutating` until the additions follow.
