---
created: 14.10.2026 19:22
type: architecture
status: living
tags:
  - architecture
  - building-blocks
---
# 5. Building block view

> Living document. The component view describes the intended system; target-consumer
> implementation status is distinguished below. Components not yet built are marked
> *(planned)* in 5.3.

## 5.1 Components

```mermaid
graph TB
    user(["User"])
    subgraph repl["REPL process"]
        input["Input router<br/>prefixes + intent classifier"]
        state["State capture<br/>state block + taint"]
        backend["Model backend<br/>command model"]
        gate["Policy gate<br/>AST + denylist"]
        confirm["Confirm UI"]
        pty["PTY session<br/>persistent bash + sudo passthrough"]
        log["Session log + history write-back"]
    end
    reader["Quarantined reader<br/>(separate model request, no PTY)"]
    llama["llama.cpp<br/>GGUF student"]
    refdocs["Local reference index"]
    targets["Target folder<br/>targets/&lt;id&gt;/"]
    targets -.->|"command prompts at start-up"| backend
    targets -.->|"planned integration"| gate

    user --> input
    input -->|"natural language"| backend
    input -->|"bash, or raw-bash prefix"| gate
    state --> backend
    refdocs --> backend
    backend --> llama
    backend -->|"proposal"| gate
    gate -->|"read-only"| pty
    gate -->|"needs confirm"| confirm --> pty
    pty -->|"output"| state
    state -->|"raw untrusted text"| reader -->|"schema-valid only"| state
    pty --> log
```

| Component | Responsibility | Safety-critical |
|---|---|---|
| Input router | Prefix modes (`\`, `?`, `@`, `@@`, `:`); otherwise the intent classifier picks bash or natural language | No (a wrong route still hits the gate) |
| State capture | Builds the state block; truncates output; filters env; retrieves history examples from the session log; labels taint | Yes (taint, secrets) |
| Model backend | Builds the prompt from the editable YAML prompts; calls the command model; parses the proposal | No (its output is untrusted) |
| Policy gate | Classes every command by the allowlist, static rules and the live session snapshot (spec `policy-gate/v1`) | **Yes, the most critical** |
| Confirm UI | Shows the command exactly as bash will parse it; strips escape sequences | Yes |
| PTY session | One persistent bash with a control channel on fd 3 for start/done records and session snapshots (spec `pty-protocol/v1`); input forwarding; sudo passthrough; escapes an untrusted file name before it goes into a degrade reason | Yes (password, completion, untrusted file names) |
| Quarantined reader | Reads raw untrusted text as a separate model request; returns only fixed choices and validated names (ADR-0017) | Yes |
| Session log, history | JSONL per turn; appends executed commands to `~/.bash_history`; silent during passthrough | Yes (secrets) |
| Target folder `targets/<id>/` | Active-target data shared by REPL start-up, gate, installer and pipeline; status below | Yes (policy and model integrity) |
| Installer | GPU detection, weight download and verification, install-time doc harvest | Yes (integrity) |

### Target folder and consumers

[ADR-0023](../adr/0023-os-targets.md) defines `targets/<id>/`; the shared gate
procedure consumes target-owned OS inputs ([policy-gate/v1](../specs/policy-gate/v1.md)).
`ubuntu-26.04` is the first and currently only target; bash remains the only shell.
The folder currently contains `target.toml`, `allowlist.toml`, `commands.toml`,
`inventory.toml`, `sensitive.toml`, `gate-vectors.toml` and `prompts/`, plus
`sudo-pty-vectors.toml`, the privilege prompts captured on the reference VM (#24), which
only tests read, `reference-vm.toml`, the installer hash and package set that
`scripts/reference_vm.py` builds that VM from (#22, [runbook](../../reference-vm.md)),
which nl-shell never reads, and `prompt-tests/`, the prompt regression cases for the
target's prompts (#264, section 13.2 tier 2b), which only tests read. The gate reads the reviewed system directories and the directory symlinks
that lead to them from `commands.toml`. `inventory.toml` is output of
`scripts/harvest_inventory.py` to compare that data with; the gate does not read it.
Targets are not packaged yet (#48, #50).

- **REPL start-up (built):** Loads `target.toml` and command `prompts/`; selects by
  exact os-release `ID` and `VERSION_ID`, never `ID_LIKE` or a nearby version. With
  no match the user must name a target via `--target` or `config.toml`. A mismatched
  named target currently produces a warning.
- **REPL target inputs (planned):** Read `model.toml`, check SHA-256 and refuse
  mismatched weights; read `sensitive.toml` for sensitive-data handling. These inputs
  are not built.
- **Gate integration (planned, #12, #190):** Use the target's package-owner query,
  `sensitive.toml` and, with authority, `allowlist.toml`. On a mismatched named target,
  every command must need confirmation. These integrations are not built.
  Built for assessment only: a caller that passes the selected target gets its
  `allowlist.toml` compared, and a match still needs confirmation (#198). With the
  session's cwd and home it also gets the target's `sensitive.toml` and the operand
  file types checked: a sensitive read is raised and labelled `secret` (#190). The state
  block keeps output with that label out of the model request (#11); nothing else acts on
  it yet. The REPL passes none of these to the gate yet. Loading
  `gate-vectors.toml` is built for conformance tests.
  Built: before the gate uses `commands.toml`, `allowlist.toml` or `sensitive.toml`, it
  checks that only root and its own user can change the file or any folder or link on the
  way to it (`gate/ownership.py`, spec §6.5, #12). A file that fails counts as missing. The
  one question that can reach the network, whether a group has other members, is asked in a
  worker thread, never two at a time, and waited for at most 100 ms; without an answer the
  file fails. A developer's checkout passes, but only a policy that is root's alone can make
  a command `read-only`.
- **Reader module (built, not yet wired into the REPL):** Loads
  `prompts/reader.yaml` and resolves the target's `command_provider` for local lookups.
- **Installer (planned, #48, #50):** Reads `model.toml` to download and verify weights;
  ships every target's runtime files. Model integrity and adapter compatibility
  remain requirements awaiting implementation (section 7).
- **Pipeline (planned):** Reads `harvest.toml` for harvest inputs and the reference
  VM, `prompts/` for training and `eval/` for training/release evaluation.
  `harvest.toml` and `eval/` are build-time material, not runtime files; neither
  exists yet, nor does `model.toml`.

## 5.2 Build-time components (not shipped)

| Component | Responsibility |
|---|---|
| Reference VM and harvest | Per-target VM with snapshots (initially `ubuntu-26.04`); harvests man pages, `--help`, packages, units, `/etc` defaults |
| Data pipeline | Back-translation, grounded generation, correction pairs, synthetic sessions, execution filter |
| Training | QLoRA fine-tuning of the student; intent-classifier training |
| Eval suite | The metrics in section 10, against any backend |

## 5.3 Code layout

Python package `nl_shell` under `src/`, tests under `tests/`, run with `python3 -m pytest`.

| Module | Component | Status |
|---|---|---|
| `nl_shell.cli` | Entry point (`nl-shell`, `python -m nl_shell`) | built (M0.1) |
| `nl_shell.repl` | The read loop; exit commands; collects each turn's facts for the session log; asks for the history examples of each request | built (M0.1); session log records (#18); history examples (#79) |
| `nl_shell.router` | Input router: heuristic command vs. natural language (first token is on `$PATH` or a bash builtin, and the line does not read as an English sentence: an unbalanced `'` outside a `#` comment, or 4+ plain words with a function word like "the" or "in" and no single-quoted word); the M3 classifier keeps it as its fallback | built (M0.7) |
| `nl_shell.targets`, `nl_shell.os_release` | Target loading and exact os-release selection | built; target packaging planned (#48, #50) |
| `nl_shell.gate.vectors` | Target gate-vector loading | built; gate integration above remains planned |
| `nl_shell.prompts` | Command prompt loading from the selected target | built, loaded at start-up |
| `nl_shell.reader`, `nl_shell.command_provider` | Reader prompt and target package-query lookup | built modules; reader not yet wired into REPL |
| `nl_shell.secret_filter` | Secret filter (ADR-0030 §2 and §3): masks credentials and private paths in captured output, and checks a text before it is sent or logged | built; called by the state block (#11) and by the session log writer (`nl_shell.session_log`, #18) |
| `nl_shell.state_block` | State capture: the items of one model request with their taint labels (ADR-0016), the environment admission of ADR-0030 §1 and the per-output cap; reads the session's cwd and the host's locale and terminfo names. `for_prompt` selects the items a request may hold and renders them; the REPL and the prompt regression tests (#264) both call it | built for the proposal path (#11), with the history examples it is given as `local-reference` items (#79); the rest of state capture stays planned: the `ls` of the cwd, routing to the reader |
| `nl_shell.history` | History retrieval (ADR-0016 point 4, spec `session-log/v2` §7): which record of the session log gives an example, the lexical measure, and the selection of at most three examples for one request | built (#79); called by the REPL for each request of the proposal path |
| `nl_shell.session_log` | Session log writer (spec `session-log/v2`, ADR-0030 §4): builds one record per turn, checks every text in it with the secret filter, and appends the full record or the metadata-only record to a private file under `$XDG_STATE_HOME/nl-shell/sessions/`. Also the reader (spec §7): the records of the user's own session files, newest first, within fixed budgets | built; the REPL hands it every turn and every `@@` step, and the CLI switches it on (#18). Without a bash session no text can be checked, so the shipped CLI, which starts none yet (#266), writes metadata-only records |
| `nl_shell.sudo_prompt` | The session's sudo prompt value, the detector that takes a privilege prompt line out of PTY output, and the passthrough rules for one command: what of its output may be captured (ADR-0015 points 1, 2 and 4) | built; used by the session for a command the gate classed privileged (#13). `sudo -k` and the warm cache (point 6) and the root-shell case (point 5) are planned |
| PTY session, state capture, policy gate integration, confirm UI, session log | — | *(planned)* |
