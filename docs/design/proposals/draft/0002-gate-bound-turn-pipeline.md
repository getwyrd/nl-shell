---
created: 06.12.2026 00:00
type: proposal
status: draft
tracking-issue: "#78"
tags:
  - proposal
---
# Proposal: Bind each turn to the gate and session

## Motivation

The REPL can route shell text or ask the command model for a proposal. Neither a route
nor a preview supplies authority to run that text. Issue #78 joins these paths to the
gate, the confirmation UI and a persistent session, and establishes the contract with
a stub session before wiring live execution.

## Design

Typed input, including forced shell input, and parsed model proposals meet at the same
boundary. Complete authority assesses exact source and origin against the current
session and snapshot. The model's label may raise the verdict but never supplies
missing evidence. The REPL requires a current decision at submission and accepts
only the exact approved source. An edit is a new typed candidate. A staged `@`
proposal requires explicit consent even when assessed as read-only.

Select labelled state before building the model input. A tainted privileged proposal
is never shown or sent to the session. Ask once more with only trusted and
local-reference items and assess any replacement separately. Other tainted proposals
that need consent name the source items by prompt position, without echoing their
payload. The next request receives only the most recent actual run's control-channel
exit status as result state. Omit secret, unknown and unlabelled items, and do not
collect foreground or background output as state in this slice.

## Alternatives considered

Separate execution branches per origin would duplicate the exact-source and consent
checks. Treating a non-rejected result as complete would mistake the current fallback
class for evidence that privileged and destructive behavior was ruled out. Neither
approach preserves the gate and session invariant.

## Graduation criteria

A scripted test drives the real turn loop and CLI with the real proposal parser and
confirmation flow. Under complete fixture authority it records assessments, replies,
and submissions in order for all executing origins. It checks prompt contents in
recorded model messages and verifies that the shipped CLI assesses but does not
submit. No live PTY, sudo or model service is required for this acceptance.

## Security impact

The shipped CLI does not start bash or authorize submission. A later change must
explicitly wire complete command and live-session checks (#197, #198, #192), labelled
state capture (#11), and protected privilege handling (#13, #75). A passing fixture
test does not establish that the interactive shell is ready for live commands. See
[the threat model](../../../../.oss-scanner/threat_model.md).

## Backward compatibility

No input prefixes, proposal schema, gate result, session protocol, or configuration
change. In assessment-only mode the REPL identifies model risk as such and reports
unavailable execution authority instead of a milestone placeholder.

## Open questions

The maintainer decides whether fixture acceptance closes #78. Live enablement is
outside this draft.
