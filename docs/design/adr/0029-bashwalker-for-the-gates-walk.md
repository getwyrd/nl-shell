---
created: 02.12.2026 22:00
type: adr
status: Proposed
tags:
  - adr
  - policy-gate
  - dependencies
---
# 0029. The policy gate's bash walk comes from the bashwalker package, pinned exactly

## Context

ADR-0005 and ADR-0013 make the policy gate deterministic and build it on tree-sitter-bash.
Before this record, `src/nl_shell/gate/parse.py` held both the walk over the tree-sitter
tree (which words a simple command has, which redirects and stdin it has, which input
the walker cannot vouch for) and the gate's policy on top of those facts.

A second security gate needs the same facts: the STOP guard of the PDCA harness has to
tell which commands a bash line runs before it lets an agent run it. Two walkers that
diverge over time would each have their own misreads, and a fix in one would not reach
the other. The walk was therefore extracted, with its history, into a separate
Apache-2.0 package, bashwalker (getwyrd/bashwalker#3). The review of that extraction
hardened it: more forms are reported as untrusted, more commands count as rewiring
stdin, and a `<path` no longer counts as a known stdin.

The gate's verdicts depend on exactly how the walker and the grammar read bash. A minor
release of either can turn a rejected line into a confirmed one, which an open version
range would let in without review.

## Decision

We will take the parse and walk from bashwalker and keep only the gate's policy in
nl-shell:

- **bashwalker owns** the parse and the walk: untrusted-input detection, word lexing,
  stdin facts, input limits, and refusal of input it cannot walk (`ParseRefused`).
- **nl-shell keeps** the redirect verdicts (`judge_redirect`, `_unplaced_targets`), the
  classes and their order, the mapping of `ParseRefused` to a gate failure, and the rule
  tables. These are policy, not facts about bash.

bashwalker MUST be pinned to one exact version in `pyproject.toml`, as tree-sitter and
tree-sitter-bash already are, and the tree-sitter pins MUST equal the ones that
bashwalker version requires. A bashwalker upgrade is its own change: its PR MUST classify
the gate corpus with the old and new versions and list every verdict that changed, with a
reason for each one that loosens.

We reject keeping a private copy of the walker in nl-shell. It would drift from the copy
the STOP guard uses and lose the fixes from bashwalker's review.

## Consequences

- nl-shell and the PDCA harness share one walker, so a misread fixed once is fixed for
  both gates.
- The gate's safety now depends on a second repository. Its changes reach nl-shell only
  through a deliberate pin bump, which carries the verdict diff above.
- Moving to bashwalker 0.1.5 changed verdicts on the gate corpus. The PR that does it
  lists them; the loosenings are lines main misread (`3&>f`, where bash takes no
  descriptor before `&>`, and redirects whose target tree-sitter-bash runs on into the
  following words). Moving to bashwalker 0.2.0 also changed verdicts, as listed in the
  PR for #280. Moving to bashwalker 0.2.1 also changed verdicts, as listed in the PR
  for #289. Moving to bashwalker 0.3.0 also changed verdicts, as listed in the PR for
  #321, which also rejects typed input for two of its new findings (policy-gate v1 §5).
- `policy-gate/v1` §1 step 2 names bashwalker as the parser layer.
- Reversing this means taking the walker back into nl-shell at a pinned bashwalker
  version, which the shared history makes straightforward.
