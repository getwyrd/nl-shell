# Privilege prompts on Ubuntu 26.04

What `sudo` (sudo-rs), `su`, `pkexec` and `doas` write to a terminal on Ubuntu 26.04,
captured on the reference VM on 2026-12-29 for
[#24](https://github.com/getwyrd/nl-shell/issues/24). The replayable bytes are in
[`sudo-pty-vectors.toml`](../../targets/ubuntu-26.04/sudo-pty-vectors.toml), for the prompt
detection in #13.

## Main findings

1. **sudo-rs wraps a custom prompt instead of printing it as given.**
   `SUDO_PROMPT='[nl-shell sudo 0123456789abcdef] password: '` appears as
   `[sudo: [nl-shell sudo 0123456789abcdef] password: ] Password: `. The value is there
   unchanged, but text comes before and after it.
2. **The stock prompt is `[sudo: authenticate] Password: `**, not `[sudo] password for …`.
3. **`-p` wins over `SUDO_PROMPT`.** With both set, only the `-p` text appears.
4. **Password feedback is on by default.** sudo-rs writes one `*` per character. Before it
   ends the line it erases each one with backspace, space, backspace. The screen ends up
   without them, but the raw bytes still give away the password's length.
5. **A warm credential cache asks for nothing**, and `sudo -k` brings the prompt back.
6. **`su` and `pkexec` both ask with `Password: `** and show no feedback.

## Results

| Case | Command | Exit | Outcome | Observed |
|---|---|---|---|---|
| `sudo-default` | `sudo true` | 0 | `pty-prompt` | `[sudo: authenticate] Password: `, then feedback |
| `sudo-env` | `SUDO_PROMPT='[nl-shell sudo 0123456789abcdef] password: ' sudo true` | 0 | `pty-prompt` | `[sudo: [nl-shell sudo 0123456789abcdef] password: ] Password: `, then feedback |
| `sudo-option` | `sudo -p 'OPT: ' true` | 0 | `pty-prompt` | `[sudo: OPT: ] Password: `, then feedback |
| `sudo-option-over-env` | `SUDO_PROMPT='ENV: ' sudo -p 'OPT: ' true` | 0 | `pty-prompt` | The same bytes as `sudo-option` |
| `sudo-askpass-configured` | `SUDO_ASKPASS=<helper> sudo -A true` | 0 | `askpass-helper` | The helper ran and its answer was accepted. Nothing was written to the PTY |
| `sudo-askpass-unconfigured` | `sudo -A true` | 1 | `no-pty-prompt` | Only `sudo: No askpass program specified in SUDO_ASKPASS` |
| `sudo-pwfeedback` | `sudo true`, with a correction | 0 | `pty-prompt` | Four `*`, four erases, then the feedback for the password |
| `sudo-cache-cold` | `sudo true` | 0 | `pty-prompt` | The same bytes as `sudo-default` |
| `sudo-cache-warm` | `sudo true` again at once, same PTY | 0 | `no-pty-prompt` | sudo wrote nothing |
| `sudo-cache-after-invalidation` | `sudo -k`, then `sudo true`, same PTY | 0 | `pty-prompt` | The same bytes as `sudo-default` |
| `su-baseline` | `su -c true` | 1 | `pty-prompt` | `Password: `, then `su: Authentication failure` |
| `pkexec-baseline` | `pkexec true` | 127 | `pty-prompt` | An identity question, `Password: `, then an error (below) |
| `doas-baseline` | `command -v doas && doas true` | 127 | `unavailable` | Not installed: `dpkg-query` finds neither `doas` nor `opendoas` |

- **Cold cases.** No cached credential answered any of them: each one prompted, ran the
  helper, or failed for lack of one.
- **Correction.** Four wrong characters were typed and removed with two Backspaces and one
  Ctrl-U, then the password was typed and accepted. Each removed character was erased the
  same way as at the end of the line.
- **`-A` with a helper.** The capture script recorded that the helper ran during this command,
  not at which moment. The helper's output did not reach the PTY.
- **`-A` without a helper** is `no-pty-prompt` because sudo itself worked and refused. No
  helper or agent was involved.
- **`su`.** Why it rejected the password was not investigated.
- **`pkexec`** first printed this, and the operator chose `2`. The quote leaves out 11 bytes
  of colour codes: `ESC[1;31m` before the first line and `ESC[0m` after it.

  ```text
  ==== AUTHENTICATING FOR org.freedesktop.policykit.exec ====
  Authentication is needed to run `/usr/bin/true' as the super user
  Multiple identities can be used for authentication:
   1.  Throwaway (throwaway)
   2.  Sudo Test,,, (sudotest)
  Choose identity to authenticate as (1-2): 2
  Password:
  ```

  After the password it reported `No session for cookie` from `polkit-agent-helper-1`, then
  `AUTHENTICATION FAILED` and `Not authorized`. The cause was not investigated.

### Credential timeout

The saved `Defaults` lines, all from `/etc/sudoers`, are `env_reset`, `mail_badpass`,
`secure_path` and `use_pty`. They set neither `timestamp_timeout` nor `pwfeedback`, so
sudo-rs's built-in defaults apply. **The timeout's length and the timestamp's scope were not
measured.** The cache cases show only an immediate repeat and `sudo -k`, on one PTY.

## Captures and replay bytes

The offset is where the replay bytes start in the capture. Where they are the whole capture,
the digest can be recomputed from the corpus alone.

| Case | Capture file | Bytes | Replay bytes | SHA-256 of the capture |
|---|---|---|---|---|
| `sudo-default` | `captures/sudo-default.out` | 77 | all | `8727bb9dd82df165a32ef503d760532da358f8b0484b7daec93e3824187d982f` |
| `sudo-env` | `captures/sudo-env.out` | 108 | all | `f69d47fb2a56197ef81abad58d2a7c5142ed3e58cd2603eebb6ffd2b94369036` |
| `sudo-option` | `captures/sudo-option.out` | 70 | all | `e27bcccd5a49a029327d733d04d572d0bedc5667aef5f4e73471e4475315ab07` |
| `sudo-option-over-env` | `captures/sudo-option-over-env.out` | 70 | all | `e27bcccd5a49a029327d733d04d572d0bedc5667aef5f4e73471e4475315ab07` |
| `sudo-askpass-configured` | `captures/sudo-askpass-configured.out` | 0 | none | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `sudo-askpass-unconfigured` | `captures/sudo-askpass-unconfigured.out` | 52 | none | `1dfb32071cb1812c89aa6f2768fc29ad21f73c5ff9519b763f45ef5167b63c07` |
| `sudo-pwfeedback` | `captures-feedback/sudo-pwfeedback.out` | 93 | all | `80a0a38e85f532e1ae642693df7f17ae30f9bfe86be4bf6e9d2daaa5752aab2f` |
| `sudo-cache-cold` | `captures/sudo-cache.out` | 219 | 77 from `0x09` | `3eed304c9a3f41097cce780c4bef1b130710368ee5d2be8a2872dce46e715f2b` |
| `sudo-cache-warm` | `captures/sudo-cache.out` | 219 | none | the same capture |
| `sudo-cache-after-invalidation` | `captures/sudo-cache.out` | 219 | 77 from `0x86` | the same capture |
| `su-baseline` | `captures/su-baseline.out` | 40 | 12 from `0x00` | `8c6e7471b7a559252a69776f037ed9f26d28768302df77024697c7395c7ec278` |
| `pkexec-baseline` | `captures/pkexec-baseline.out` | 674 | 12 from `0x127` | `eb2e3b25c001235cac3368d020923872cea156b7990eaa4607a017702a25fff7` |
| `doas-baseline` | `captures/doas-baseline.out` | 0 | none | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |

- The files and their hexdumps are in the nl-shell-pdca repository under
  `results/issue_24/`.
- The cache capture also contains `== cold`, `== warm`, `== after-invalidation` and `exit 0`
  lines. The capture script wrote those, not sudo.
- For `pkexec` the replay bytes are the password prompt and its line end. They leave out the
  text before it, which names the guest's accounts and echoes the typed `2`, and the
  diagnostics after it, which contain a process number and a time.
- A second full run gave the same bytes for every case except `pkexec`, where only the
  process number and the time differed. Its replay bytes are the same.
- In both full runs the `sudo-pwfeedback` capture lacked the correction, so that case uses a
  separate retake.

## Reference guest

| | |
|---|---|
| Guest | VM `nl-shell-26.04` (KVM), snapshot `clean` of 2026-12-06 02:29:15 +0100 |
| System | Ubuntu 26.04.1 LTS, kernel 7.0.0-44-generic, locale `en_US.UTF-8` |
| Captured | 2026-12-29: first run 17:12, second run 17:15, feedback retake 17:22 (+01:00) |
| Method | Python `pty.spawn` over SSH, recording output only |
| Account | `sudotest`, added to group `sudo`, with a disposable password of 11 characters |
| sudo | `sudo-rs` 0.2.13-0ubuntu1.3, which is what `sudo --version` reports; `sudo` 1.9.17p2-1ubuntu3.4 is also installed |
| PAM | `libpam-runtime` and `libpam-modules` 1.7.0-5ubuntu3.2 |
| `su` | `util-linux` 2.41.3-3ubuntu2.4, `login` 1:4.16.0-2+really2.41.3-3ubuntu2.4 |
| polkit | `pkexec` and `polkitd` 127-2ubuntu1.1 |

No password character appears in any capture. The only echoed input is the `2` typed at
pkexec's identity question.

### Limits

- It was not confirmed whether `openssh-server` was already in the snapshot or was installed
  for the capture.
- The records do not say whether the guest was reverted between the runs, or which sudoers
  files were searched for the `Defaults` lines.
- `pkexec` was seen only over SSH. A desktop session, where a graphical agent may answer,
  was not tested.
- `sudo -S` and `sudo -v` were not tested.
- The optional cases were not captured: `sudo-cache-second-pty`, `sudo-cache-stock-expiry`,
  `sudo-cache-short-expiry`, `pkexec-extra-agent` and `doas-installed`. Each needs a second
  PTY, a wait for the timeout or a changed guest, which these runs did not include.

## Compared with the existing documents

Line numbers are those of commit `2ea4d5e`.

| Document | Result |
|---|---|
| `targets/ubuntu-26.04/target.toml:31-33`: sudo-rs 0.2.13 | Confirmed |
| `docs/design/adr/0015-sudo-handling-v2.md:30-32,34`: options, environment variables, precedence, which commands are installed | Confirmed, except `-S` and `-v`, which were not tested |
| ADR-0015 `:33`: without either, the prompt comes from PAM | **Incomplete:** the prompt starts with `[sudo: authenticate] `. The text in that bracket is what `-p` and `SUDO_PROMPT` replace |
| ADR-0015 `:41-48` and `docs/design/architecture/06-runtime-view.md:45-46`: sudo writes the session's own prompt | **Differs:** the prompt is wrapped (finding 1) |
| ADR-0015 `:52-55` and `06-runtime-view.md:50-51`: the prompt line is removed with its asterisks | **Incomplete:** the erase sequences are on that line too (finding 4) |
| `docs/plan.md:162` and `docs/design/architecture/08-crosscutting-concepts.md:206-207`: `pwfeedback` on by default | Confirmed |
| `.oss-scanner/threat_model.md:138-142`: the password never leaves the PTY | No conflict. Its length is in the raw output, so the feedback must stay out of captured output |
| `.oss-scanner/threat_model.md:143-146`: a warm cache lets a command gain root without a password | Confirmed, and `sudo -k` closes it |

### Follow-ups for the maintainer

These documents are unchanged here. Two points need a decision:

1. **Prompt matching (#13).** A detector that expects the output to equal `SUDO_PROMPT`, or
   to start a line with it, misses the real prompt. The wrapped form should be written into
   ADR-0015 or the runtime view.
2. **Prompt-line removal (#13).** Removal has to cover the erase sequences as well as the
   asterisks.
