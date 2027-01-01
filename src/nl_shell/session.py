"""The persistent bash session: one interactive bash on a PTY, driven by pty-protocol v1.

``Session.start()`` runs ``bash --noprofile --rcfile <rcfile> -i`` on a PTY (ptyprocess,
ADR-0021 §2) with a pipe as fd 3, the control channel (spec
``docs/design/specs/pty-protocol/v1.md`` §1, ADR-0014). ``Session.run()`` pastes one
confirmed command (§5) and returns its status, ``PIPESTATUS``, output and snapshot. Status
and completion come only from control-channel records, never from text on the PTY.

If the kernel allows TIOCSTI, no bash is started: the session is degraded, without a
process. A protocol violation puts the session in degraded mode (§4.2) until
``restart()``; while degraded nothing more is written to the PTY (§4.3).
``run(…, terminal=…)`` hands the real terminal to the command (§6,
``nl_shell.session_terminal``); the REPL is later work (#78). The prompt rule reads Linux
``/proc``.

At its first prompt the shell removes what its start-up files left that could run code
later outside nl-shell's checks (§1.2, #150): every trap but EXIT and every ``bind -x``
key binding; it also puts Enter and the paste start back on readline's own functions.
``Session.start_notice`` says in one line what was removed. The session then checks the
baseline, and starts degraded if a hook is still there, if the trap list or the key
listing is not what ``trap`` and ``bind`` print, or if a paste would not be read the stock
way (``_start_hooks``).

The rcfile exports a ``SUDO_PROMPT`` value chosen for this start (ADR-0015 point 2,
``Session.sudo_prompt``). ``run(…, approval=…)`` takes the gate's result for exactly the
command text; only for a ``privileged`` one can a privilege prompt in the output start
sudo passthrough (``nl_shell.sudo_prompt.Passthrough``, ``CommandResult.passthrough``).

Between commands a thread of the session keeps reading the PTY (§6.6). What a background
job writes once bash waits for its next line is held in a bounded buffer
(``background_waiting``, ``take_background_output``), never written to the real terminal
and never part of a ``CommandResult``.
"""

from __future__ import annotations

import dataclasses
import fcntl
import os
import platform
import re
import secrets
import select
import shutil
import stat
import struct
import tempfile
import termios
import threading
import time
import weakref
from typing import Callable

import ptyprocess

from nl_shell import render, sudo_prompt
from nl_shell.pty_protocol import (
    FIELD_LIMIT,
    FIELD_TOO_LONG,
    MAX_RECORD,
    PASTE_END,
    PASTE_START,
    STATE_VARIABLES,
    CommandRefused,
    Done,
    Outside,
    Phase,
    ProtocolTracker,
    ShellState,
    Snapshot,
    check_command,
)

__all__ = [
    "Approval",
    "BACKGROUND_HEADER",
    "BACKGROUND_LIMIT",
    "CommandRefused",
    "CommandResult",
    "HOOK_BUILTINS",
    "HOOK_STATE_VARS",
    "RCFILE",
    "Session",
    "SessionDegraded",
    "SessionError",
    "SessionTimeout",
    "ShellState",
    "Snapshot",
]

# Every shell name the rcfile's hooks use, variables and functions (no `local`: a readonly
# global of the same name would make it fail). H carries `declare -p` of each (value and
# attributes), so a confirmed change to one degrades at that command's own snapshot. The
# hooks overwrite their scratch variables, so `__nls_done` first saves their `declare -p`
# text in `__nls_pre` (which is in H), and `__nls_snap` resets them before E. The counter
# `__nls_seq` must equal the D record's number (pty_protocol.expected_hooks).
HOOK_STATE_VARS = (
    "__nls_c",
    "__nls_clear",
    "__nls_done",
    "__nls_ea",
    "__nls_enc",
    "__nls_first",
    "__nls_k",
    "__nls_keys",
    "__nls_n",
    "__nls_new",
    "__nls_pre",
    "__nls_ps",
    "__nls_r",
    "__nls_ret",
    "__nls_seq",
    "__nls_snap",
    "__nls_st",
    "__nls_t",
    "__nls_user_pc",
    "__nls_v",
)

# Every builtin the hooks call: exactly the names written `\builtin <name>` in the hook
# functions, PS0 and nl-shell's PROMPT_COMMAND element, plus `builtin` itself (the rcfile
# lists them quoted, so the list never reads as a call). H lists which of them are disabled, so
# `enable -n` of one degrades at that command's snapshot; other disabled builtins are only
# reported in B. A command that disables `printf`, `builtin` or `set` stops the hooks writing
# records at all; the prompt rule then degrades the session ("no done record"). One that
# ~/.bashrc disabled is the same in every H, so the baseline is checked for it
# (`_blind_builtins`); if no usable baseline arrives, `Session.start` raises instead.
HOOK_BUILTINS = (
    ":",
    "alias",
    "bind",
    "compgen",
    "declare",
    "enable",
    "eval",
    "hash",
    "jobs",
    "printf",
    "read",
    "return",
    "set",
    "shift",
    "shopt",
    "trap",
    "builtin",
)

# The readline keymaps whose bindings H lists (`emacs` and `vi` are other names for
# `emacs-standard` and `vi-command`).
_KEYMAPS = "emacs-standard emacs-meta emacs-ctlx vi-command vi-insert"

# The keymaps whose `bind -x` bindings H lists (`bind -X`). bash keeps the commands of
# emacs-meta and emacs-ctlx inside emacs-standard's table and lists them there with their
# full key sequence. Asked for one of the two by name it lists that keymap's macros
# instead, once the last `bind -x` binding under the prefix has been removed (bash 5.1 to
# 5.3), so those two are not asked.
_COMMAND_KEYMAPS = "emacs-standard vi-command vi-insert"

# The keymap readline reads a paste in, by editing mode (`set -o` line in H): in emacs
# mode the current keymap, which must be emacs-standard (`bind -v` line in H); in vi mode
# vi-insert, which readline goes to at the start of every line. And the two key sequences
# of a paste that readline looks up there: the carriage return after the paste end and the
# paste start. Every byte between them is taken as text (spec §5).
_PASTE_KEYMAP = {"set -o emacs": "emacs-standard", "set -o vi": "vi-insert"}
_PASTE_KEYMAPS = " ".join(_PASTE_KEYMAP.values())
_EMACS_KEYMAP_LINE = "set keymap emacs"
_PASTE_KEYS = ('"\\C-m": accept-line', '"\\e[200~": bracketed-paste-begin')
_PASTE_KEY_STARTS = tuple(line.split(":")[0][:-1] for line in _PASTE_KEYS)

# What the first prompt resets with `trap -`: every trap but EXIT, by name or number, so
# no trap text has to be read to find them.
_CLEARED_TRAPS = "DEBUG RETURN ERR " + " ".join(str(number) for number in range(1, 65))

# The pager and loader variables of policy-gate v1 §7.5, reported in V.
_V_VARS = (
    "PAGER MANPAGER SYSTEMD_PAGER GIT_PAGER LESSOPEN LESSCLOSE LD_PRELOAD LD_LIBRARY_PATH"
    " BASH_ENV ENV"
)

# The exported variables N leaves out (ADR-0031): bash itself changes them at every `cd`.
# The working directory is read from outside instead (`Session._read_outside`).
_N_EXEMPT = "PWD OLDPWD"

# The rcfile: the spec's reference (§1.3, which explains it; H and V are §3). In short:
# - PS0 writes S for every line bash reads, with no guard variable. nl-shell's hook is the
#   last PROMPT_COMMAND element (element 0 is empty, so `PROMPT_COMMAND=:` leaves the hook
#   in place and changes H). `__nls_done` saves the status and the scratch variables
#   (`__nls_pre`), prints pending job notices (`jobs -n`: bash 5.2 would print them after
#   the marker), prints the end-of-output marker, writes D and runs the user's
#   PROMPT_COMMAND elements; then `__nls_snap` sets PS1/PS2 (plain or exported ones only;
#   others show in H), writes the snapshot and E, and sets PS1/PS2 again. Output is what lies
#   between readline's end of the paste and that marker. A command can print the marker too:
#   that ends the capture, not the copy to the real terminal (`_Output`).
# - only builtins and parameter expansion (no `PATH` lookup). Each `$( … )` is parsed
#   again when it runs, so `__nls_snap` turns `expand_aliases` off first (back on after E
#   if it was on) and PS0/PROMPT_COMMAND quote their command words (`\builtin`).
# - `__nls_enc` escapes in a subshell with `LC_ALL=C`: H's key bindings list raw bytes
#   0xa0-0xff, and in a UTF-8 locale bash 5.1 then takes ~0.15 s to replace H's newlines,
#   at every prompt. The patterns are ASCII, which never occurs inside a UTF-8 multibyte
#   character, so the bytes are the same. The subshell keeps LC_ALL out of the shell's own
#   state; `declare` (not an assignment, which would end the subshell) only fails if
#   ~/.bashrc made LC_ALL readonly, and the escaping is then just slower.
# - H also holds the bash state that can make bash run code, or change how readline reads
#   the pasted bytes, after the snapshot: every trap but EXIT (read at the top level of
#   nl-shell's PROMPT_COMMAND element, because bash hides DEBUG/RETURN/ERR inside an
#   untraced function, and passed in; signal traps can run while readline waits, and a
#   CHLD trap each time a `$( … )` of the hooks ends; the EXIT trap runs only when bash
#   exits, so it is cut off the front of that list), extdebug, functrace, errtrace (a session whose
#   ~/.bashrc turns functrace on starts degraded: the substitution that reads the traps
#   would inherit a DEBUG trap, which could hide itself there), xtrace, BASH_XTRACEFD, PS4
#   (made readonly after ~/.bashrc, as bash traces PROMPT_COMMAND itself), MAILCHECK
#   (unset and made readonly after ~/.bashrc, so bash never checks mail: the mail check runs
#   after PROMPT_COMMAND, before readline, and expands MAILPATH messages; if ~/.bashrc
#   already made either readonly, the rcfile defines `nl_shell_unpinned_<name>` and the session
#   starts degraded; the pins call `\builtin`, so a ~/.bashrc function or alias named
#   readonly or unset cannot stop them, and the session also starts degraded unless the
#   baseline H shows both pinned, as `enable -n readonly` or a function named `builtin`
#   still could, and unless PS4's value holds no `$`, backtick or backslash, as
#   `enable -n eval` stops the sentinel), the disabled hook builtins, readline on/off and its mode, its
#   variables except history-size, the key bindings of the five keymaps, and history
#   expansion. The key bindings come first in H (`__nls_keys`), each part under a heading
#   line of the hook's own, so `_key_listing` can tell by place what a line is.
#   Every `$( … )` in the hooks keeps stderr, so a failing builtin never yields a
#   baseline-matching empty value. If a hook function's first `\builtin set` fails (`set`
#   or `builtin` disabled) it returns, so no record is written: after a command the prompt
#   rule fires, at start no baseline arrives and `Session.start` raises (a plain `return`:
#   with `builtin` disabled `\builtin return` would fail too, and every later `\builtin`
#   would run bash's command-not-found handler).
# - the first prompt removes what the start-up files left that can run code later (spec
#   §1.2, #150). It runs once (`__nls_new`, and only if `__nls_done` got as far as D 0:
#   with `set` disabled nothing is written, as before), after the user's PROMPT_COMMAND
#   elements (a prompt framework sets its DEBUG trap there) and before the first snapshot,
#   so the baseline shows the result and `_start_hooks` checks it. The traps are read and reset at
#   the top level of the PROMPT_COMMAND element: inside a function bash hides DEBUG, RETURN
#   and ERR, and undoes a `trap - DEBUG` at the function's return. They are reset by name
#   and number (`_CLEARED_TRAPS`), never from the listed text. A trap of the start-up
#   files can run between these steps (DEBUG before each of them, CHLD after each
#   `$( … )`), but after `trap -` none is left to run. `__nls_clear` then writes the start
#   report (C: the key listing and the traps as they were), removes every `bind -x`
#   binding that `bind -X` lists (the key sequence is the first quoted word of a line,
#   and `\"` inside it is not its end), and binds `\C-m` and `\e[200~` to readline's own
#   functions in the two keymaps a paste can be read in. Its steps are the hooks' usual
#   words: `\builtin`, stderr kept, a failure ignored (`|| \builtin :`), because the
#   baseline is what counts, not the step's own status.
# - `SUDO_PROMPT` is exported after ~/.bashrc with this start's value (ADR-0015 point 2;
#   `_spawn` puts it in). It is not in H: sudo-rs prints it inside its own wrapper, and the
#   session looks for exactly that. If the export fails (~/.bashrc made the name readonly)
#   or the value is changed later, sudo asks with another prompt, which is not recognised,
#   so the rule for every command holds: capture stops at the first forwarded key.
# - the terminal settings are not bash state: nl-shell reads them from outside (spec §3).
# - last before E, `__nls_snap` drains bash's stdin (`read -N`, non-canonical, so a partial
#   line goes too) until 50 ms pass with nothing to read: input forwarded while the command
#   ran (§6.1) that it did not read never reaches readline. Before E, never after: nl-shell
#   may paste the next command as soon as it reads E.
# - O and N report the shell state the gate's read-only step depends on (spec §3, #366).
#   O starts with lines no command can fill: `declare -p` of three readonly variables,
#   whether `expand_aliases` comes back on after the hook, and one status line per name in
#   STATE_VARIABLES. The status comes from a nested `$( … )` with stderr kept, never from a
#   redirect: "unset" needs bash's own message, so a `declare` that could not run reads
#   as "unknown". The variables' own text follows and is never parsed. N is `declare -px`
#   and `declare -fx` in a subshell that first takes the export attribute off the names in
#   `_N_EXEMPT`, so bash does the leaving out and nothing parses the text. Both go through
#   `__nls_enc`'s bound (third argument): over it, the text is the words in FIELD_TOO_LONG.
# - `hash -r` is the very last step, after E and the `expand_aliases` restore: nothing of
#   the hooks runs after it, so the next line starts with an empty table. With `set +h`
#   bash refuses `hash -r` (and does not use the table), so the step is skipped then.
# - what this protects is the closed list in spec §1 and §3; nothing else is claimed (#145).
RCFILE = (
    r"""# nl-shell session rcfile (pty-protocol v1 §1.3). Written by nl-shell; do not edit.
[ -f ~/.bashrc ] && . ~/.bashrc
set +H
unset HISTFILE
\builtin declare -x SUDO_PROMPT='@NLS_SUDO_PROMPT@' 2>/dev/null || \builtin :
for __nls_c in PS4 MAILCHECK; do
  __nls_v=$(\builtin declare -p "$__nls_c" 2>/dev/null); __nls_v=${__nls_v#declare -}
  if [[ ${__nls_v%% *} == *r* ]]; then \builtin eval "nl_shell_unpinned_$__nls_c() { :; }"; fi
done
\builtin readonly PS4
\builtin unset MAILCHECK 2>/dev/null; \builtin readonly MAILCHECK
bind 'set enable-bracketed-paste on' 2>/dev/null
shopt -s promptvars
__nls_ea=$(shopt -p expand_aliases); shopt -u expand_aliases
__nls_user_pc=()
if declare -p PROMPT_COMMAND >/dev/null 2>&1; then __nls_user_pc=("${PROMPT_COMMAND[@]}"); fi
__nls_seq=-1 __nls_st=0 __nls_ps=() __nls_v= __nls_c= __nls_n=0 __nls_pre=
__nls_t= __nls_k= __nls_r= __nls_new=1
PS0='$(\\builtin printf "S %s\\n" "$((__nls_seq + 1))" >&3)'
__nls_ret() { \builtin return "$1"; }
__nls_enc() {
  (
    \builtin declare LC_ALL=C 2>/dev/null || \builtin :
    __nls_v=$2
    if [[ -n ${3-} && ${#__nls_v} -gt ${3-} ]]; then __nls_v='@NLS_TOO_LONG@'; fi
    __nls_v=${__nls_v//'\'/'\\'}
    __nls_v=${__nls_v//$'\n'/'\n'}
    __nls_v=${__nls_v//$'\r'/'\r'}
    \builtin printf '%s %s\n' "$1" "$__nls_v" >&3
  )
}
__nls_first() { [[ ${__nls_new-} == 1 && ${__nls_seq-} == 0 ]]; }
__nls_keys() {
  for __nls_c in """
    + _COMMAND_KEYMAPS
    + r"""; do
    \builtin printf 'bind -x in %s:\n' "$__nls_c"
    \builtin bind -m "$__nls_c" -X
  done
  for __nls_c in """
    + _KEYMAPS
    + r"""; do
    \builtin printf 'keys in %s:\n' "$__nls_c"
    \builtin bind -m "$__nls_c" -p
    \builtin bind -m "$__nls_c" -s
  done
}
__nls_clear() {
  __nls_v=$(\__nls_keys 2>&1) || \builtin :
  __nls_enc C "$__nls_v"$'\n'"traps:"$'\n'"$__nls_t" @NLS_FIELD_LIMIT@
  for __nls_c in """
    + _COMMAND_KEYMAPS
    + r"""; do
    __nls_v=$(\builtin bind -m "$__nls_c" -X 2>&1) || \builtin :
    while [[ $__nls_v == \"* ]]; do
      __nls_r=${__nls_v%%$'\n'*} __nls_k=
      __nls_r=${__nls_r#\"}
      while [[ $__nls_r == *\"* ]]; do
        __nls_n=${__nls_r%%\"*}
        __nls_r=${__nls_r#*\"}
        __nls_k+=$__nls_n
        __nls_n=${__nls_n##*[!\\]}
        if ((${#__nls_n} % 2 == 0)); then break; fi
        __nls_k+=\"
      done
      \builtin bind -m "$__nls_c" -r "$__nls_k" || \builtin :
      if [[ $__nls_v == *$'\n'* ]]; then __nls_v=${__nls_v#*$'\n'}; else __nls_v=; fi
    done
  done
  for __nls_c in """
    + _PASTE_KEYMAPS
    + r"""; do
    \builtin bind -m "$__nls_c" '"\C-m": accept-line' || \builtin :
    \builtin bind -m "$__nls_c" '"\e[200~": bracketed-paste-begin' || \builtin :
  done
  __nls_v= __nls_c= __nls_n=0 __nls_t= __nls_k= __nls_r= __nls_new=
}
__nls_done() {
  \builtin set -- "$?" "${PIPESTATUS[@]}" || return
  __nls_pre=$(\builtin declare -p __nls_pre __nls_c __nls_n __nls_ps __nls_st __nls_v 2>&1) ||
    \builtin :
  __nls_st=$1
  \builtin shift
  __nls_ps=("$@")
  \builtin jobs -n
  \builtin printf '\033]7700;@NLS_END@\007'
  __nls_seq=$((__nls_seq + 1))
  \builtin printf -v __nls_v ' %s' "${__nls_ps[@]}"
  \builtin printf 'D %s %s%s\n' "$__nls_seq" "$__nls_st" "$__nls_v" >&3
  for __nls_c in "${__nls_user_pc[@]}"; do
    if __nls_ret "$__nls_st"; then
      \builtin eval "$__nls_c" || \builtin :
    else
      \builtin eval "$__nls_c" || \builtin :
    fi
  done
  __nls_st=0 __nls_ps=() __nls_v= __nls_c= __nls_n=0
}
__nls_snap() {
  \builtin set -- "$1" "${BASHOPTS-}" || return
  \builtin shopt -u expand_aliases
  for __nls_c in PS1 PS2; do
    __nls_v=$(\builtin declare -p "$__nls_c" 2>&1) || __nls_v=
    if [[ -z $__nls_v || ${__nls_v%%=*} == "declare -"[-x]" $__nls_c" ]]; then
      if [[ $__nls_c == PS1 ]]; then PS1='\$ '; else PS2='> '; fi
    fi
  done
  __nls_v=$(\builtin trap -p EXIT 2>&1) __nls_c=
  __nls_enc H "$( {
    \__nls_keys
    [[ $__nls_v == "trap -- "* ]] || __nls_v=
    __nls_c=${1#"$__nls_v"}
    \builtin printf 'traps but EXIT:\n%s\n' "${__nls_c#$'\n'}"
    __nls_v= __nls_c=
    \builtin declare -p PS0 PROMPT_COMMAND __nls_user_pc TERM PS1 PS2 PS4 MAILCHECK
    \builtin shopt -p promptvars
    \builtin shopt -p extdebug || \builtin :
    \builtin shopt -po emacs vi functrace errtrace xtrace histexpand || \builtin :
    for __nls_c in BASH_XTRACEFD """
    + " ".join(HOOK_STATE_VARS)
    + r"""; do
      \builtin declare -p "$__nls_c" 2>&1 || \builtin printf '%s unset\n' "$__nls_c"
    done
    \builtin declare -f __nls_done __nls_snap __nls_enc __nls_ret __nls_first __nls_keys __nls_clear
    \builtin declare -pF __nls_done __nls_snap __nls_enc __nls_ret __nls_first __nls_keys __nls_clear
    for __nls_c in """
    + " ".join(f"'{name}'" for name in HOOK_BUILTINS)
    + r"""; do
      \builtin compgen -A disabled -X "!$__nls_c" -- "$__nls_c" || \builtin :
    done
    __nls_v=$(\builtin bind -v 2>&1)
    __nls_c=${__nls_v#*$'\n'set history-size }
    __nls_v=${__nls_v/$'\n'"set history-size ${__nls_c%%$'\n'*}"$'\n'/$'\n'}
    \builtin printf '%s\n' "$__nls_v"
  } 2>&1 )"
  __nls_enc V "$(
    for __nls_c in """
    + _V_VARS
    + r"""; do
      \builtin declare -p "$__nls_c" 2>&1 || \builtin printf '%s unset\n' "$__nls_c"
    done 2>&1
  )"
  __nls_enc O "$( {
    \builtin declare -p BASH_VERSINFO SHELLOPTS BASHOPTS
    __nls_v=off; if [[ :$2: == *:expand_aliases:* ]]; then __nls_v=on; fi
    \builtin printf 'expand_aliases %s\n' "$__nls_v"
    \builtin set --
    for __nls_c in """
    + " ".join(STATE_VARIABLES)
    + r"""; do
      if __nls_v=$(\builtin declare -p "$__nls_c" 2>&1); then
        \builtin printf '%s set\n' "$__nls_c"
      elif [[ -n $__nls_v ]]; then
        \builtin printf '%s unset\n' "$__nls_c"
      else
        \builtin printf '%s unknown\n' "$__nls_c"
      fi
      \builtin set -- "$@" "$__nls_v"
    done
    \builtin printf '%s\n' "$@"
  } 2>&1 )" @NLS_FIELD_LIMIT@
  __nls_enc N "$( {
    \builtin declare -g +x """
    + _N_EXEMPT
    + r""" || \builtin :
    \builtin declare -px || \builtin :
    \builtin printf 'exported functions:\n'
    \builtin declare -fx || \builtin :
  } 2>&1 )" @NLS_FIELD_LIMIT@
  __nls_enc F "$(\builtin compgen -A function 2>&1)"
  __nls_enc L "$(\builtin alias -p 2>&1)"
  __nls_enc T "$1"
  __nls_enc B "$(\builtin enable -n 2>&1)"
  __nls_enc X "$(\builtin shopt -p extdebug 2>&1)"
  __nls_enc P "${PATH-}"
  __nls_v=$(\builtin jobs -ps 2>&1) __nls_n=0
  if [[ -n $__nls_v ]]; then __nls_c=${__nls_v//[!$'\n']/}; __nls_n=$((${#__nls_c} + 1)); fi
  \builtin printf 'J %s\n' "$__nls_n" >&3
  __nls_v=x
  while [[ -t 0 && -n $__nls_v ]]; do
    __nls_v=
    \builtin read -r -s -N 4096 -t 0.05 __nls_v || \builtin :
  done
  __nls_st=0 __nls_ps=() __nls_v= __nls_c= __nls_n=0 __nls_pre=
  \builtin printf 'E\n' >&3
  PS1='\$ ' PS2='> '
  if [[ :$2: == *:expand_aliases:* ]]; then \builtin shopt -s expand_aliases; fi
  if [[ $- == *h* ]]; then \builtin hash -r || \builtin :; fi
}
\builtin unset PROMPT_COMMAND
PROMPT_COMMAND=('' '\__nls_done; \__nls_first && __nls_t=$(\builtin trap -p 2>&1) && \builtin trap - """
    + _CLEARED_TRAPS
    + r""" && \__nls_clear; \__nls_snap "$(\builtin trap -p 2>&1)"')
builtin eval "$__nls_ea"; builtin unset __nls_ea
"""
).replace("@NLS_TOO_LONG@", FIELD_TOO_LONG).replace("@NLS_FIELD_LIMIT@", str(FIELD_LIMIT))

# Readline writes this when it hands a finished line to bash (bracketed paste mode off),
# just before PS0 runs. Before it is readline's echo of the paste.
_LINE_ACCEPTED = b"\x1b[?2004l"

# Where the rcfile prints the end-of-output marker's token; `_spawn` puts a random one in.
_END_TOKEN = "@NLS_END@"

# Where the rcfile exports SUDO_PROMPT; `_spawn` puts this start's value in
# (`sudo_prompt.make_session_prompt`: fixed text and 16 hex digits, so it needs no quoting
# inside the single quotes).
_SUDO_PROMPT_TOKEN = "@NLS_SUDO_PROMPT@"


def _end_marker(token: str) -> bytes:
    """The OSC sequence `__nls_done` prints before `D` and the user's hook; random per start."""
    return b"\x1b]7700;" + token.encode("ascii") + b"\x07"


# Captured output kept per command; past this only the tail is kept and
# ``output_truncated`` is set.
MAX_OUTPUT = 1 << 20

# Background output kept between commands (pty-protocol v1 §6.6); past this only the newest
# bytes are kept and the older ones are counted as dropped.
BACKGROUND_LIMIT = 64 * 1024

# Control records the background reader holds for the next run after an exception
# mid-command (§6.6): a whole snapshot fits many times over. Past this the reader stops
# reading the channel and the next run degrades the session.
CONTROL_HOLD_LIMIT = 8 * MAX_RECORD

# The line a block of background output starts with (§6.6).
BACKGROUND_HEADER = b"[background output]\r\n"

# Once bash is first seen waiting for a line after a command, what the PTY still hands over
# within this quiet time is the prompt on its way through the kernel, not background
# output; the wait ends after _PROMPT_SETTLE_MAX however busy the PTY is.
_PROMPT_QUIET = 0.01
_PROMPT_SETTLE_MAX = 0.05

# How often the background reader checks for the prompt (§6.6), until it has seen it.
_PROMPT_POLL = 0.005

# §4.2 third trigger: how long bash must be blocked reading the terminal, with no D (or
# E), before the session degrades.
PROMPT_GRACE = 1.0

# Bound on waiting for the prompt before a paste, or for the end marker after E.
_SETTLE = 3.0

# With a terminal, the PTY is read once more at the end of the run (§6.2), because the
# command's last output may still be unread: first all that is waiting, however late nl-shell
# comes to it, then what still arrives until nothing comes for _TAIL_QUIET s. That second
# part ends after _TAIL_MAX s, and no read starts later.
_TAIL_QUIET = 0.01
_TAIL_MAX = 0.05
# At most this much is read then, and at most this much text is held until a later marker
# shows that it is the command's. The command's own bytes come first and fit: a PTY nobody
# reads takes far less (15 to 22 KB, measured on Linux 7.3).
_TAIL_LIMIT = 256 * 1024

# At most this much of `/proc/<pid>/maps` is read for the mappings reading. A stock bash
# has under 4 KB there; one with more than this limit is reported as not the baseline's.
_MAPS_LIMIT = 1 << 20

# System call numbers for reading `/proc/<pid>/syscall`. readline waits for a line in
# `pselect6` with nfds 1 (fd 0 only); the `read` builtin reads fd 0 with `read`.
_SYSCALLS = {
    "x86_64": {"read": 0, "select": 23, "pselect6": 270},
    "aarch64": {"read": 63, "pselect6": 72},
}

# Linux `TIOCGPTN` (the PTY number of a master), for Pythons without `os.ptsname`.
_TIOCGPTN = 0x80045430

_POLL = 0.02

_DEV_TTY = os.makedev(5, 0)

# Where the kernel says whether TIOCSTI (pushing bytes into a terminal's input) is allowed.
TIOCSTI_PATH = "/proc/sys/dev/tty/legacy_tiocsti"

# The H line that shows functrace on.
_FUNCTRACE_ON = "set -o functrace"

# The rcfile defines `nl_shell_unpinned_<name>` when ~/.bashrc already made PS4 or MAILCHECK
# readonly, so nl-shell could not pin it.
_UNPINNED = "nl_shell_unpinned_"

# The H lines that show PS4 and MAILCHECK pinned: PS4 readonly, MAILCHECK readonly and
# unset. A ~/.bashrc that disables `readonly` or `unset`, or defines a function named
# `builtin`, leaves them unpinned without making them readonly first, so the session checks
# the result, not the attempt.
_PINNED = {
    "PS4": r'declare -\S*r\S* PS4(=.*)?',
    "MAILCHECK": r"declare -\S*r\S* MAILCHECK",
}

# The sentinel names the rcfile can define; any other `nl_shell_unpinned_*` is the user's.
_UNPINNED_NAMES = {_UNPINNED + name for name in _PINNED}

# The H line of a pinned PS4 whose value cannot run code when bash traces the hooks: no
# `$` or backtick, and no backslash (with promptvars, `\044` becomes a `$` before the
# expansion). It is checked on the value itself, because the sentinel above needs `eval`,
# which ~/.bashrc can disable. A value `declare -p` shows in `$'…'` form fails it too.
_PS4_SAFE = r'declare -\S*r\S* PS4(="[^"$`\\]*")?'

# One line of B (`enable -n`). With `enable` disabled B holds bash's error text instead,
# which never matches.
_DISABLED_LINE = r"enable -n (\S+)"

# The start checks on traps and key bindings (spec §1.2, #150). A trap as `trap -p` prints
# it: the text in single quotes, a quote inside written `'\\''`, then bash's name for the
# signal. The text is never kept or shown.
_TRAP_ENTRY = re.compile(r"trap -- '(?:[^']|'\\'')*' ([A-Z][A-Z0-9+-]{0,19})(?:\n|\Z)")
_EXIT_TRAP = "EXIT"

# The heading lines of the key listing `__nls_keys` prints, and the line after it in `H`
# and in the start report.
_COMMANDS_LINE = "bind -x in {}:"
_KEYS_LINE = "keys in {}:"
_H_TRAPS_LINE = "traps but EXIT:"
_REPORT_TRAPS_LINE = "traps:"

# At most this many signal names are written out in a reason or in the start notice.
_NAMES_SHOWN = 8

_TERMIOS_FIELDS = ("iflag", "oflag", "cflag", "lflag", "ispeed", "ospeed", "cc")

# R, the terminal fields readline sets itself while it reads a line (rltty.c,
# prepare_terminal_settings; measured on bash 5.3.9), with the value it sets: name ->
# (tcgetattr index, flag bit or None for a `cc` slot, `cc` index, value). FLUSHO is
# cleared by readline but Linux never keeps it set, so it only ever reads 0. Readline
# disables VDISCARD only when its key is bound to a readline function (`\C-o` is, by
# default), so the first prompt is not required to show it disabled.
_R_FIELDS = {
    "isig": (3, termios.ISIG, None, 1),
    "icanon": (3, termios.ICANON, None, 0),
    "echo": (3, termios.ECHO, None, 0),
    "flusho": (3, termios.FLUSHO, None, 0),
    "icrnl": (0, termios.ICRNL, None, 0),
    "inlcr": (0, termios.INLCR, None, 0),
    "istrip": (0, termios.ISTRIP, None, 0),
    "inpck": (0, termios.INPCK, None, 0),
    "min": (6, None, termios.VMIN, 1),
    "time": (6, None, termios.VTIME, 0),
    "lnext": (6, None, termios.VLNEXT, 0),  # 0: disabled (_POSIX_VDISABLE on Linux)
    "discard": (6, None, termios.VDISCARD, 0),
}
_R_FORCED = {name: field[3] for name, field in _R_FIELDS.items()}
_R_CONDITIONAL = frozenset({"discard"})


class SessionError(Exception):
    """The session cannot do what was asked."""


class SessionDegraded(SessionError):
    """The session is in degraded mode (§4.2); ``reason`` says why and ``code`` which check
    fired (§4.2). ``result`` is the command's result when its own snapshot degraded the
    session (``H`` changed)."""

    def __init__(
        self, reason: str, result: "CommandResult | None" = None, code: str = "other"
    ):
        super().__init__(f"session degraded: {reason}")
        self.reason = reason
        self.code = code
        self.result = result


class SessionTimeout(SessionError, TimeoutError):
    """No done record within the caller's timeout (the session degrades)."""


class _ProcUnreadable(Exception):
    """A file under ``/proc/<pid>`` could not be read, so the check that needs it (the
    prompt rule, an outside reading) cannot be applied."""


@dataclasses.dataclass(frozen=True)
class Approval:
    """What the caller of ``Session.run`` states about the command it hands over: the
    policy gate classed exactly ``command`` as ``verdict`` (a ``nl_shell.gate.Result``),
    and the user confirmed that text. Edited text needs a new result.

    It is the only way into sudo passthrough (ADR-0015 point 1): nothing the command
    prints, no model answer and no other classifier takes its place. ``pam_prompt`` says
    the command runs ``su`` or ``pkexec``, which ask with PAM's prompt instead of the
    session's sudo prompt; the gate's result does not name the program, so the caller that
    holds the gate's walk says it.
    """

    command: str | bytes
    verdict: object
    pam_prompt: bool = False


@dataclasses.dataclass(frozen=True)
class CommandResult:
    """One command, as the control channel reported it."""

    seq: int
    ran: bool  # False: `D` came without `S`, bash read the input but ran nothing (§4.1)
    status: int  # `$?` from the D record
    pipestatus: tuple[int, ...]
    output: bytes  # PTY output between S and D, the tail when truncated
    output_truncated: bool
    snapshot: Snapshot
    variables_changed: bool  # the snapshot's V differs from the baseline's
    before: Snapshot  # the snapshot bash reported last before this command was pasted
    # Real-terminal input reached the command (§6.1). Output after it is not captured,
    # except after the password line of a sudo passthrough (below).
    input_forwarded: bool = False
    # Some of the output was captured but never reached the real terminal: the copy was
    # dropped because the terminal did not take it (§6.2).
    mirror_dropped: bool = False
    # Sudo passthrough happened (ADR-0015, §6.1): a privilege prompt was recognised while a
    # command the gate classed privileged ran. That prompt's line is not in ``output``.
    passthrough: bool = False

    @property
    def text(self) -> str:
        """``output`` decoded, with the PTY's CR LF turned back into LF."""
        return self.output.decode("utf-8", "replace").replace("\r\n", "\n")


class _Output:
    """The command's share of the PTY stream, for the capture and for the copy.

    The capture (``data``, bounded) is what lies after readline's end of the paste and
    before the first end marker. Markers may be split across reads.

    With a ``sink`` (the terminal side of §6), the command's share is also passed to
    ``sink.mirror`` as it arrives, and the capture keeps only what ``sink.capture``
    returns. The copy does not end at a marker, which the command can print itself (§6.2):
    text after one is copied at once if the command was not over when it was read. Later
    text is held; what lies before another marker is copied, and the rest is dropped as the
    prompt hook's. :meth:`finish` takes the last read, which is for the copy only."""

    def __init__(self, limit: int, end: bytes, sink=None) -> None:
        self.limit = limit
        self.end = end
        self.sink = sink
        self.data = bytearray()
        self.truncated = False
        self._accepted = False
        self._ended = False
        self._delimited = False
        self._capturing = True
        self._skip_cr = False
        self._pending = b""  # bytes that may be the start of a marker split across reads
        self._held = bytearray()  # copy only: read after a marker once the command was over

    @property
    def ended(self) -> bool:
        """An end marker was seen: nothing more is captured."""
        return self._ended

    @property
    def delimited(self) -> bool:
        """Both markers were seen, in order, so ``data`` is what lies between them."""
        return self._delimited

    def feed(self, chunk: bytes, over: bool) -> None:
        """Take one read of the PTY. ``over``: the control channel, checked after that read,
        showed that the command is over (``ProtocolTracker.command_over``), so the text may
        already be the prompt hook's."""
        if self._ended and self.sink is None:
            return
        buf = self._pending + chunk
        self._pending = b""
        if not self._accepted:
            pos = buf.find(_LINE_ACCEPTED)
            end = buf.find(self.end)
            if end >= 0 and (pos < 0 or end < pos):
                # The command ended before readline ended the paste, or a background job
                # printed the marker: no capture, but the copy still starts at the paste.
                self._ended = True
            if pos < 0:
                self._pending = buf[-(max(len(_LINE_ACCEPTED), len(self.end)) - 1) :]
                return
            self._accepted = True
            self._skip_cr = True
            buf = buf[pos + len(_LINE_ACCEPTED) :]
        if self._skip_cr and buf:
            # readline moves to column 0 after the accepted line; that CR isn't output.
            self._skip_cr = False
            if buf[:1] == b"\r":
                buf = buf[1:]
        if not self._ended:
            pos = buf.find(self.end)
            if pos < 0:
                self._append(self._hold_back(buf))
                return
            self._ended = self._delimited = True
            self._append(buf[:pos])
            if self.sink is not None and self._capturing:
                self._keep(self.sink.flush())
            buf = buf[pos:]  # the filter takes the marker out, as a terminal would read it
        if self.sink is None:
            return
        if over:
            self._hold(buf)
        else:
            self.sink.mirror(self._hold_back(buf))  # that marker did not end the command

    def _hold_back(self, buf: bytes) -> bytes:
        """``buf`` without what may be the start of a marker at its end, which waits for the
        next read. Only that is held back, so a program's prompt that ends a read
        ("Name: ") reaches the real terminal at once."""
        keep = _marker_start(buf, self.end)
        self._pending = buf[len(buf) - keep :]
        return buf[: len(buf) - keep]

    def _hold(self, buf: bytes) -> None:
        """Text after a marker, read when the command was over: the command's if another
        marker follows it. The oldest ``_TAIL_LIMIT`` bytes are held."""
        pos = buf.rfind(self.end)
        if pos >= 0:
            self._held += buf[:pos][: _TAIL_LIMIT - len(self._held)]
            self.sink.mirror(bytes(self._held) + self.end)
            self._held.clear()
            buf = buf[pos + len(self.end) :]
        self._held += self._hold_back(buf)[: _TAIL_LIMIT - len(self._held)]

    def finish(self, tail: bytes, over: bool, done: bool) -> None:
        """End the copy with ``tail``, the last read of the run. Nothing of it is captured:
        after a healthy run the capture is complete, and a degraded one keeps what was read
        before the session degraded. ``over`` is as in :meth:`feed`; ``done``: ``D`` was
        read. What is still held then follows the last marker and is dropped."""
        self._capturing = False
        if done and not self._ended and self.end not in self._pending + tail:
            return  # the real marker was lost (fd 1 moved, say), and this ends in the prompt
        self.feed(tail, over)
        self._held.clear()

    def _append(self, data: bytes) -> None:
        if self.sink is not None and data:
            self.sink.mirror(data)
            if self._capturing:
                data = self.sink.capture(data)
        if self._capturing:
            self._keep(data)

    def _keep(self, data: bytes) -> None:
        self.data += data
        excess = len(self.data) - self.limit
        if excess > 0:
            del self.data[:excess]
            self.truncated = True


class _Background:
    """Background output (§6.6): the newest ``limit`` bytes read from the PTY between
    commands, and how many older ones were dropped. The session's reader thread adds to
    it while the caller may take it, so every access holds the lock. ``armed``: bash has
    been seen waiting for a line since the last paste, so PTY bytes count from now on."""

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.armed = False
        self._lock = threading.Lock()
        self._data = bytearray()
        self._dropped = 0
        # Control records the reader read up to the command's E (_background_loop), for
        # the next run to feed to the tracker; None in place of bytes marks EOF.
        self._control: list[bytes | None] = []
        self._control_size = 0
        self._control_tail = b"\n"  # the last two bytes held (a record ends in "\n")
        self._control_overflow = False

    def hold_control(self, data: bytes) -> bool:
        """Keep ``data`` read from the control channel (``b""`` is EOF). True once the
        ``E`` record is among the bytes held, the channel closed, or more than
        ``CONTROL_HOLD_LIMIT`` bytes came without an ``E``: then nothing is kept and the
        next ``take_control`` reports the overflow."""
        with self._lock:
            if not data:
                self._control.append(None)
                return True
            if self._control_size + len(data) > CONTROL_HOLD_LIMIT:
                self._control, self._control_size = [], 0
                self._control_overflow = True
                return True
            self._control.append(data)
            self._control_size += len(data)
            window = self._control_tail + data
            self._control_tail = window[-2:]
        return b"\nE\n" in window

    def take_control(self) -> tuple[list[bytes | None], bool]:
        """The control reads held since the last call, in order (``None`` is EOF), and
        whether the reader gave up on an overflow."""
        with self._lock:
            control, self._control = self._control, []
            overflow, self._control_overflow = self._control_overflow, False
            self._control_size, self._control_tail = 0, b"\n"
        return control, overflow

    def add(self, chunk: bytes) -> None:
        with self._lock:
            self._data += chunk
            excess = len(self._data) - self.limit
            if excess > 0:
                del self._data[:excess]
                self._dropped += excess

    @property
    def waiting(self) -> bool:
        with self._lock:
            return bool(self._data) or self._dropped > 0

    def take(self) -> bytes:
        """The block (header line, the bytes, a dropped-bytes line when any were dropped),
        or ``b""`` when nothing is waiting. Empties the buffer."""
        with self._lock:
            data, dropped = bytes(self._data), self._dropped
            self._data = bytearray()
            self._dropped = 0
        if not data and not dropped:
            return b""
        block = BACKGROUND_HEADER + data
        if dropped:
            if data and not data.endswith(b"\n"):
                block += b"\r\n"
            block += b"[%d bytes dropped]\r\n" % dropped
        return block


class Session:
    """One long-lived interactive bash on a PTY with nl-shell's control channel on fd 3."""

    def __init__(
        self,
        *,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
        dimensions: tuple[int, int] = (24, 80),
        on_record: Callable[[bytes], None] | None = None,
        max_output: int = MAX_OUTPUT,
        proc_root: str = "/proc",
        tiocsti_path: str = TIOCSTI_PATH,
        sudo_implementation: str | None = None,
    ):
        """Prefer :meth:`start`. ``on_record`` sees every control record.

        ``sudo_implementation`` is the name the selected target declares
        (``[sudo] implementation`` in ``target.toml``). It says how sudo prints the
        session's prompt value; without it, or with a name whose form is not known, no
        sudo prompt is recognised.

        ``proc_root`` is where bash's ``<pid>/syscall``, ``stat``, ``fd``, ``fdinfo``,
        ``cwd`` and ``maps`` are read (the prompt rule, the stopped check, the outside
        checks and the outside readings, §3-§4.2); if one cannot be read the session
        degrades with a reason naming the file.
        ``tiocsti_path`` is read before bash is started, at the start and at every
        restart: unless it holds ``0`` no bash is started and the session is degraded.
        """
        if max_output < 1:
            raise ValueError("max_output must be at least 1")
        self.max_output = max_output
        self.proc_root = proc_root
        self.tiocsti_path = tiocsti_path
        self._sudo_implementation = sudo_implementation or ""
        self._sudo_prompt: str | None = None  # this start's SUDO_PROMPT value
        self._start_notice: str | None = None  # what this start removed (start_notice)
        self._env = dict(os.environ if env is None else env)
        if self._env.get("TERM", "dumb") == "dumb":
            # Readline turns bracketed paste off on a dumb terminal (§5.1 needs it).
            self._env["TERM"] = "xterm-256color"
        self._cwd = cwd
        self._dimensions = dimensions
        self._on_record = on_record
        self._proc: ptyprocess.PtyProcess | None = None
        # Open, but bash was not started because of a system setting (§4.2). Tells this
        # session without a process from a closed one.
        self._refused = False
        # Whether the last `run` wrote its command to the PTY (`submitted`).
        self._submitted = False
        self._ctl: int | None = None
        self._ctl_open = False
        self._rcdir: str | None = None
        self._tracker = ProtocolTracker(on_record, self._read_outside)
        self._end = b""  # this start's end-of-output marker (_end_marker)
        self._tty_rdev: int | None = None  # device number of the PTY slave (bash's fd 0)
        # The outside readings at start (spec §3, outside checks): the terminal settings
        # while readline holds the terminal at the first prompt, and bash's fds 0-2.
        self._prompt_termios: list | None = None
        self._fds: tuple | None = None
        # Background output (§6.6): the buffer (with whether bash has been seen waiting for
        # a line since the last command; from then on PTY bytes are background output), and
        # what stops the thread that reads the PTY between commands.
        self._background = _Background(BACKGROUND_LIMIT)
        self._bg_stop: weakref.finalize | None = None

    # ----- lifecycle --

    @classmethod
    def start(cls, *, timeout: float = 10.0, **kwargs) -> "Session":
        """Check that the kernel does not allow TIOCSTI (§4.2), then start bash and wait
        for the baseline snapshot (§1, §3). Raises, and returns no session, if starting
        bash fails or no usable baseline arrives: :class:`SessionTimeout` if it is not
        complete within ``timeout`` (a ~/.bashrc that disables ``printf``, say),
        :class:`SessionDegraded` if it breaks the protocol or bash exits. If the TIOCSTI
        check fails, the session is returned degraded with no bash: ``pid``, ``baseline``
        and ``snapshot`` are None. A session whose baseline fails a start check, or that
        cannot apply the prompt rule, is returned degraded too, with its bash."""
        session = cls(**kwargs)
        try:
            session._spawn(timeout)
        except BaseException:
            session.close()
            raise
        return session

    def restart(self, timeout: float = 10.0) -> None:
        """End the old bash, then start again as :meth:`start` does: fresh bash, fresh
        baseline, not degraded, or degraded with no bash if the kernel allows TIOCSTI now.
        Restoring the cwd and logging the restart (spec §4.4-§4.5) land with #121."""
        self.close()
        self._tracker = ProtocolTracker(self._on_record, self._read_outside)
        try:
            self._spawn(timeout)
        except BaseException:
            self.close()
            raise

    def close(self) -> None:
        """End bash (and its jobs, via SIGHUP) and release every descriptor. Background
        output still waiting stays takeable."""
        self._stop_background()  # before the PTY fd is closed and its number reused
        self._background.take_control()  # this bash's records; a restart starts afresh
        self._refused = False
        proc, self._proc = self._proc, None
        if proc is not None:
            try:
                proc.close(force=True)
            except Exception:
                pass
        if self._ctl is not None:
            os.close(self._ctl)
            self._ctl = None
        self._ctl_open = False
        self._prompt_termios = self._fds = None
        self._sudo_prompt = None
        self._start_notice = None
        self._remove_rcfile()

    def __enter__(self) -> "Session":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def _spawn(self, timeout: float) -> None:
        # Before bash exists: a waiting bash could already read input pushed into its
        # terminal (§4.2).
        self._check_tiocsti()
        if self._tracker.degraded:
            self._refused = True
            return
        self._rcdir = tempfile.mkdtemp(prefix="nl-shell-session-")
        rcfile = os.path.join(self._rcdir, "rc.bash")
        token = secrets.token_hex(16)
        self._end = _end_marker(token)
        self._sudo_prompt = sudo_prompt.make_session_prompt()
        if "'" in self._sudo_prompt or "\n" in self._sudo_prompt:
            raise SessionError("the session's sudo prompt value cannot be quoted")
        # N lists the exported SUDO_PROMPT; no record or snapshot is to hold this value.
        self._tracker.masked = self._sudo_prompt.encode()
        with open(rcfile, "w", encoding="utf-8") as fh:
            fh.write(
                RCFILE.replace(_END_TOKEN, token).replace(
                    _SUDO_PROMPT_TOKEN, self._sudo_prompt
                )
            )
        ctl_read, ctl_write = os.pipe()

        def wire_fd3() -> None:  # runs in the child, after fork
            high = fcntl.fcntl(ctl_write, fcntl.F_DUPFD, 10)
            os.dup2(high, 3)  # a dup2 copy is inheritable
            for fd in {high, ctl_write} - {3}:
                os.close(fd)

        try:
            self._proc = ptyprocess.PtyProcess.spawn(
                ["bash", "--noprofile", "--rcfile", rcfile, "-i"],
                cwd=self._cwd,
                env=self._env,
                dimensions=self._dimensions,
                pass_fds=(ctl_write,),
                preexec_fn=wire_fd3,
            )
        except BaseException:
            os.close(ctl_read)
            raise
        finally:
            os.close(ctl_write)  # only bash (and what it starts) holds the write end
        self._ctl, self._ctl_open = ctl_read, True
        self._tty_rdev = _pty_slave_rdev(self._proc.fd)

        deadline = time.monotonic() + timeout
        while self._tracker.phase in (Phase.BASELINE, Phase.SNAPSHOT):
            if time.monotonic() > deadline:
                raise SessionTimeout("bash did not report its first snapshot in time")
            ready = _select([self._proc.fd, self._ctl], _POLL)
            if self._proc.fd in ready:
                self._read_pty()  # start-up output and the first prompt: not kept
            if self._ctl in ready:
                self._read_control()
            if self._tracker.degraded:
                self._raise_if_degraded()
        self._remove_rcfile()  # bash has read it
        self._start_checks()
        # Fail closed at start if the prompt rule cannot be applied (§4.2 third trigger).
        if self._wait_for_prompt() and not self._check_stopped():
            self._prompt_baseline()
        self._start_background()

    def _start_checks(self) -> None:
        """Checks on the baseline that only make sense once: what ~/.bashrc left that the
        rcfile could not take back (spec §3)."""
        baseline = self._tracker.baseline
        assert baseline is not None
        self._start_notice = _start_notice(self._tracker.start_report)
        lines = baseline.hooks.split("\n")
        unpinned = sorted(
            name[len(_UNPINNED) :] for name in baseline.functions if name in _UNPINNED_NAMES
        )
        ps_lines = [line for line in lines if re.match(r"declare -\S+ PS[12](=|$)", line)]
        not_pinned = [
            name
            for name, pattern in _PINNED.items()
            if not any(re.fullmatch(pattern, line) for line in lines)
        ]
        if _FUNCTRACE_ON in lines:
            self._tracker.degrade(
                "functrace is on after ~/.bashrc (set -T, or extdebug): a DEBUG trap set"
                " later could hide itself from the snapshot and run inside nl-shell's hooks"
            )
        elif unpinned:
            self._tracker.degrade(
                f"{' and '.join(unpinned)} already readonly after ~/.bashrc, so nl-shell"
                " could not pin it (PS4 runs code when bash traces its hooks; with"
                " MAILCHECK set bash's mail check runs MAILPATH messages after the hooks)"
            )
        elif not_pinned:
            self._tracker.degrade(
                f"{' and '.join(not_pinned)} not pinned after ~/.bashrc (readonly or unset"
                " disabled, or a function named builtin): PS4 runs code"
                " when bash traces its hooks; with MAILCHECK set bash's mail check runs"
                " MAILPATH messages after the hooks"
            )
        elif not any(re.fullmatch(_PS4_SAFE, line) for line in lines):
            self._tracker.degrade(
                "PS4 holds $, ` or \\ after ~/.bashrc and is readonly: bash expands it"
                " when it traces nl-shell's hooks, so it could run code"
            )
        elif any(not re.match(r"declare -[-x] PS[12]=", line) for line in ps_lines):
            self._tracker.degrade(
                "PS1 or PS2 could not be reset after ~/.bashrc (readonly, or another"
                " attribute): bash expands it after the snapshot, before readline"
            )
        elif blind := _blind_builtins(baseline):
            self._tracker.degrade(
                "after ~/.bashrc nl-shell's hooks cannot use the builtin "
                + " or ".join(f"'{name}'" for name in blind)
                + " (disabled with enable -n?): a later change to the session could go"
                " unseen"
            )
        elif reason := _start_hooks(baseline, self._tracker.start_report):
            self._tracker.degrade(reason)

    def _remove_rcfile(self) -> None:
        if self._rcdir is not None:
            shutil.rmtree(self._rcdir, ignore_errors=True)
            self._rcdir = None

    # ----- state --

    @property
    def pid(self) -> int | None:
        return self._proc.pid if self._proc is not None else None

    @property
    def degraded(self) -> bool:
        return self._tracker.degraded

    @property
    def degraded_reason(self) -> str | None:
        return self._tracker.degraded_reason

    @property
    def degraded_code(self) -> str | None:
        """Which check degraded the session (§4.2), None while healthy."""
        return self._tracker.degraded_code

    @property
    def baseline(self) -> Snapshot | None:
        return self._tracker.baseline

    @property
    def snapshot(self) -> Snapshot | None:
        return self._tracker.snapshot

    @property
    def start_notice(self) -> str | None:
        """One line for the user, or None: what this start took out of the shell that the
        start-up files (``~/.bashrc``, what it sources, the system bashrc) had left there.
        These are the traps other than ``EXIT`` and the ``bind -x`` key bindings, which
        could run code outside the session's checks, and a changed binding of the two keys
        of a paste (spec §1.2). It gives counts and bash's signal names, never the text of
        a trap or a binding, which is untrusted. New at every start and restart."""
        return self._start_notice

    @property
    def submitted(self) -> bool:
        """Whether the last ``run`` began to write its command to the PTY. False after a
        ``run`` that was refused or failed before the paste: bash got nothing of that
        command. True from the paste on, also when the write or the wait then failed, so
        bash may have any part of the text."""
        return self._submitted

    @property
    def spawn_env(self) -> dict[str, str]:
        """A copy of the environment bash is started with, launch-time ``TERM`` included
        (ADR-0030 §1). Bash's own later changes are not in it."""
        return dict(self._env)

    @property
    def sudo_prompt(self) -> str | None:
        """The ``SUDO_PROMPT`` value this start's rcfile exported (ADR-0015 point 2), new
        at every start and restart; None when there is no bash. It is not a secret: every
        process in the session has it in its environment."""
        return self._sudo_prompt

    # ----- background output (§6.6) --

    @property
    def background_waiting(self) -> bool:
        """Background output is waiting to be taken (for the confirm's notice, #74, and
        the prompt, #78)."""
        return self._background.waiting

    def take_background_output(self) -> bytes:
        """Take the background output read since it was last taken, as one block: the
        line ``[background output]``, the bytes (the newest ``BACKGROUND_LIMIT`` of them,
        as read from the PTY master), and ``[N bytes dropped]`` when N older bytes did not
        fit. ``b""`` when nothing is waiting. The buffer is empty afterwards.

        The bytes are **untrusted** (ADR-0016): any process on the PTY wrote them. They
        never enter a ``CommandResult`` or the state block. Show them only through the
        same output path and filter as mirrored command output (#78), never during a
        confirm (#74).

        Background output is what the PTY gives from the moment bash is first seen
        waiting for a line after a command (blocked reading fd 0, as the prompt rule
        reads it, in a wait with no timeout, plus a quiet time of at most
        ``_PROMPT_SETTLE_MAX`` for the prompt still on its way through the PTY) up to the
        next paste, and only once the command's ``E`` is in. After an exception in
        ``run`` this holds too: what the interrupted command still prints, and the stdin
        drain before ``E``, come before that moment. Bytes before that moment
        are the prompt and the user's prompt hook and are dropped. Known limit: a
        background byte written in that short time is dropped as well; so is one that the
        last read of a run with a terminal takes (§6.2), and one written while bash never
        waits on the terminal (fd 0 redirected).
        """
        return self._background.take()

    def _start_background(self) -> None:
        """Start the thread that reads the PTY until the next paste (§6.6)."""
        self._stop_background()
        if self._proc is None:
            return
        self._background.armed = False
        # After an exception mid-command bash has not written E yet; the reader then waits
        # for it before it asks whether bash waits for a line (_background_loop).
        ctl = None
        if self._ctl_open and self._tracker.phase in (Phase.SENT, Phase.RUNNING,
                                                      Phase.SNAPSHOT):
            ctl = self._ctl
        wake_r, wake_w = os.pipe()
        # The thread holds the session only weakly (_background_loop), so a session
        # dropped without close() is still collected and its PtyProcess ends bash. The
        # finalizer stops the thread first, before the PTY fd is closed and its number
        # reused; _stop_background calls the same finalizer.
        stop = threading.Event()
        thread = threading.Thread(
            target=_background_loop,
            args=(weakref.ref(self), self._proc.fd, wake_r, stop, self._background, ctl),
            name="nl-shell-background-output",
            daemon=True,
        )
        self._bg_stop = weakref.finalize(self, _stop_reader, thread, stop, wake_r, wake_w)
        thread.start()

    def _stop_background(self) -> None:
        """Stop the reader thread and wait for it; the fd is the caller's again."""
        stop, self._bg_stop = self._bg_stop, None
        if stop is not None:
            stop()

    # ----- running a command --

    def interrupt(self) -> bool:
        """Write Ctrl-C (``\\x03``) to the PTY, only while a command runs (after its
        ``S``, before its ``D``); else return ``False``. At a prompt it would make bash
        send an unrequested ``D``. One that races the command's end degrades the session.
        """
        self._raise_if_closed()
        if self._tracker.phase is not Phase.RUNNING:
            return False
        _write_all(self._proc.fd, b"\x03")
        return True

    def run(
        self,
        command: str | bytes,
        *,
        timeout: float | None = None,
        terminal=None,
        approval: Approval | None = None,
    ) -> CommandResult:
        """Paste one confirmed command (§5) and wait for its done record and snapshot.

        With ``terminal`` (a :class:`nl_shell.session_terminal.Terminal`), the real
        terminal belongs to the command from the paste to its ``D`` record (§6): raw mode,
        input forwarded, output mirrored, window size followed, and its settings put back
        on every way out. Call it on the main thread for ``SIGWINCH`` to be followed.

        ``approval`` is the gate's result for this command (:class:`Approval`). With a
        ``privileged`` one and a ``terminal``, a privilege prompt in the output starts
        sudo passthrough (ADR-0015, §6.1): its line is left out of the capture, and
        ``CommandResult.passthrough`` says that it happened. Without one, whatever the
        command prints, the run is as any other: capture stops at the first forwarded key.
        An approval for other text, or one whose result is rejected or is not a gate
        result, refuses the command.

        Raises :class:`CommandRefused` or :class:`SessionDegraded` (nothing written unless
        the command's own run degraded the session), or :class:`SessionTimeout`.
        ``submitted`` says afterwards whether the command was written.
        """
        self._submitted = False
        data = check_command(command)
        privileged = _privileged(data, approval)
        self._raise_if_closed()
        self._raise_if_degraded()

        # The PTY is this thread's again until the command ends (§6.6).
        self._stop_background()
        try:
            # The last prompt is dropped; what a background job wrote since is kept.
            self._drain_pty()
            # Records the reader read after an exception mid-command come first, in order.
            self._feed_held_control()
            # A record that arrived after the last E is out of order; the session must
            # degrade before bash gets the next command (§4.2).
            self._drain_control()
            self._raise_if_degraded()
            # Paste only into readline: bash must be waiting for a line.
            self._wait_for_prompt()
            self._raise_if_degraded()
            # The outside checks while readline holds the terminal (spec §3, part 2), just
            # before the write. A change made after this reading is a known gap (#147).
            if not self._check_stopped():
                self._prompt_check()
            self._drain_pty()  # background output up to the paste is not the command's
            self._raise_if_degraded()
            # From the paste on, PTY bytes are this command's (§4.1) until bash is seen
            # waiting for a line again, also if this run ends in an exception.
            self._background.armed = False
            before = self._tracker.snapshot
            assert before is not None
            owner = None if terminal is None else terminal.own(self._proc.fd)
            if owner is not None and privileged and self._sudo_prompt is not None:
                assert approval is not None
                owner.protect(
                    sudo_prompt.Passthrough(
                        self._sudo_prompt,
                        sudo_implementation=self._sudo_implementation,
                        allow_pam=approval.pam_prompt is True,
                    )
                )
            try:
                if owner is not None:
                    owner.begin()
                self._tracker.command_sent()
                self._submitted = True  # before the write: a write that fails may be partial
                _write_all(self._proc.fd, PASTE_START + data + PASTE_END + b"\r")
                result = self._wait_for_result(timeout, before, owner)
            finally:
                if owner is not None:
                    owner.end()
            return result
        finally:
            # Keep reading until the next paste on every way out (also when degraded, as
            # nothing is written to the PTY then, §4.3), so a background writer never
            # stalls. After an exception mid-command the reader starts unarmed: what the
            # command still prints, and the prompt, come before bash is seen waiting for a
            # line and are dropped, as the next run's drain always dropped them.
            self._start_background()

    def _raise_if_closed(self) -> None:
        if self._proc is None and not self._refused:
            raise SessionError("the session is closed")

    def _raise_if_degraded(self) -> None:
        if self._tracker.degraded:
            raise SessionDegraded(
                self._tracker.degraded_reason or "unknown",
                code=self._tracker.degraded_code or "other",
            )

    def _wait_for_result(
        self, timeout: float | None, before: Snapshot, owner=None
    ) -> CommandResult:
        """Wait for the command's records. ``owner`` (the terminal side of §6, from
        ``nl_shell.session_terminal``) forwards real-terminal input until ``D``."""
        assert self._proc is not None and self._ctl is not None
        fd = self._proc.fd
        deadline = None if timeout is None else time.monotonic() + timeout
        output = _Output(self.max_output, self._end, owner)
        done: Done | None = None
        finished: Snapshot | None = None
        waiting_since: float | None = None  # bash has been reading the terminal since

        def control() -> None:
            nonlocal done, finished
            for kind, value in self._read_control():
                if kind == "D" and done is None:
                    done = value  # type: ignore[assignment]
                    if owner is not None:
                        owner.stop()  # §6.1: forwarding ends at D
                elif kind == "E":
                    finished = value  # type: ignore[assignment]

        def forwarding_over() -> bool:
            """Read the control channel now, before a write to the PTY: True from D on."""
            if self._ctl_open and _select([self._ctl], 0):
                control()
            return (
                done is not None
                or finished is not None
                or self._tracker.degraded
                or not self._ctl_open
            )

        while True:
            watch = [fd, self._ctl] if self._ctl_open else [fd]
            if owner is None:
                ready = _select(watch, _POLL)
                writable: list[int] = []
            else:
                ready, writable, _ = select.select(
                    watch + owner.read_fds(), owner.write_fds(), [], _POLL
                )
            chunk = self._read_pty() if fd in ready else b""
            if self._ctl_open and self._ctl in ready:
                control()
            if owner is not None and chunk:
                # Bash writes D before its prompt hook prints anything, so if `chunk` holds
                # text of the hook, D is readable now, or the command broke the channel
                # before (§6.2). One read takes every record the channel holds; if it was
                # closed after them, only a second read shows that.
                for _ in range(2):
                    if self._ctl_open and _select([self._ctl], 0):
                        control()
            if chunk:
                output.feed(chunk, self._tracker.command_over)
            if owner is not None and finished is None and not self._tracker.degraded:
                owner.pump(ready, writable, forwarding_over)

            if finished is not None:
                # Before the output: with fd 1 redirected the end marker never reaches the
                # terminal.
                if not self._tracker.degraded:
                    self._check_fds_after_e()
                if self._tracker.started and not self._tracker.degraded:
                    self._await_output_end(output)
                self._drain_control()  # a record after E degrades, checked below
            if owner is not None and (finished is not None or self._tracker.degraded):
                self._finish_copy(output)

            if self._tracker.degraded:
                result = None
                snapshot = self._tracker.snapshot
                if done is not None and snapshot is not None and snapshot.seq == done.seq:
                    result = self._result(done, snapshot, before, output, owner)
                raise SessionDegraded(
                    self._tracker.degraded_reason or "unknown",
                    result,
                    code=self._tracker.degraded_code or "other",
                )
            if finished is not None:
                assert done is not None
                return self._result(done, finished, before, output, owner)

            now = time.monotonic()
            # §4.2 third trigger; until E, as a snapshot cut short also ends at a prompt.
            try:
                reading = self._reading_terminal()
            except _ProcUnreadable as exc:
                self._tracker.degrade(str(exc), "missing-record")
                continue
            if reading:
                if waiting_since is None:
                    waiting_since = now
                elif now - waiting_since >= PROMPT_GRACE:
                    self._tracker.degrade(
                        "no done record after the shell returned to a prompt"
                        if done is None
                        else "the snapshot did not finish after the shell returned to a prompt",
                        "missing-record",
                    )
                    continue
            else:
                waiting_since = None
            if self._check_stopped():
                continue
            if deadline is not None and now > deadline:
                self._tracker.degrade("no done record within the caller's timeout")
                raise SessionTimeout(f"command did not finish within {timeout} s")

    def _finish_copy(self, output: _Output) -> None:
        """At the end of a run with a terminal, healthy or not, also when bash is stopped or
        gone: the last read of the PTY, for the copy only (§6.2)."""
        tail = self._read_tail()
        for _ in range(2):  # as in _wait_for_result: records, then the channel's end
            if not self._tracker.command_over and self._ctl_open and _select([self._ctl], 0):
                self._read_control()
        output.finish(tail, self._tracker.command_over, self._tracker.done is not None)

    def _await_output_end(self, output: _Output) -> None:
        """After ``E``: read the PTY up to an end marker; degrade if the output can't be
        delimited (reporting partial output for a command that ran would lie)."""
        assert self._proc is not None
        deadline = time.monotonic() + _SETTLE
        while not output.ended and not self._tracker.degraded:
            if time.monotonic() > deadline:
                break
            if _select([self._proc.fd], _POLL):
                output.feed(self._read_pty(), True)
        if self._tracker.degraded:
            return
        if not output.delimited:
            self._tracker.degrade(
                "the command's output could not be delimited (readline did not end a"
                " bracketed paste, or the end marker before D never reached the terminal)"
            )

    def _read_tail(self) -> bytes:
        """What the PTY still holds at the end of a run, at most ``_TAIL_LIMIT`` bytes: first
        all that is waiting, with no time limit, so a pause of nl-shell loses nothing; then
        what still comes, until nothing does for ``_TAIL_QUIET`` s or ``_TAIL_MAX`` s are
        over. It leaves the session's state alone: if bash is gone, the next run finds out."""
        assert self._proc is not None
        fd = self._proc.fd
        tail = bytearray()
        deadline: float | None = None  # set once nothing more is waiting
        while len(tail) < _TAIL_LIMIT:
            if deadline is None:
                if not _select([fd], 0):
                    deadline = time.monotonic() + _TAIL_MAX
                    continue
            else:
                left = deadline - time.monotonic()
                if left <= 0 or not _select([fd], min(_TAIL_QUIET, left)):
                    break
                if time.monotonic() >= deadline:
                    break  # this thread was held up: what waits now may have come too late
            try:
                chunk = os.read(fd, _TAIL_LIMIT - len(tail))
            except OSError:
                chunk = b""  # EIO: bash has exited and the slave side is gone
            if not chunk:
                break
            tail += chunk
        return bytes(tail)

    def _result(
        self, done: Done, snapshot: Snapshot, before: Snapshot, output: _Output, owner=None
    ) -> CommandResult:
        baseline = self._tracker.baseline
        assert baseline is not None
        if owner is not None:
            owner.settle()  # the rest of the copy, so mirror_dropped is final
        return CommandResult(
            seq=done.seq,
            ran=self._tracker.started,
            status=done.status,
            pipestatus=done.pipestatus,
            output=bytes(output.data) if self._tracker.started else b"",
            output_truncated=output.truncated and self._tracker.started,
            snapshot=snapshot,
            variables_changed=snapshot.variables != baseline.variables,
            before=before,
            input_forwarded=owner is not None and owner.forwarded,
            mirror_dropped=owner is not None and owner.mirror_dropped,
            passthrough=owner is not None and owner.passthrough,
        )

    # ----- the prompt rule (§4.2, brief decision 7) --

    def _wait_for_prompt(self) -> bool:
        """Wait until readline waits for a line; degrade (and return False) if it doesn't."""
        deadline = time.monotonic() + _SETTLE
        while True:
            try:
                if self._reading_terminal():
                    return True
            except _ProcUnreadable as exc:
                self._tracker.degrade(str(exc), "missing-record")
                return False
            if self._check_stopped():
                return False
            if time.monotonic() > deadline:
                self._tracker.degrade("the shell did not return to its prompt", "missing-record")
                return False
            self._drain_control()
            if self._tracker.degraded:
                return False
            time.sleep(0.002)

    def _syscall_path(self) -> str:
        assert self._proc is not None
        return os.path.join(self.proc_root, str(self._proc.pid), "syscall")

    def _syscall(self) -> tuple[int, int] | None:
        """bash's blocking system call and first argument, None while it runs; raises
        :class:`_ProcUnreadable`."""
        path = self._syscall_path()
        try:
            with open(path, encoding="ascii") as fh:
                fields = fh.read().split()
        except (OSError, UnicodeDecodeError) as exc:
            raise _ProcUnreadable(
                f"cannot read {path} ({exc.__class__.__name__}), so the prompt rule"
                " (no done record after the shell returned to a prompt) cannot be applied"
            ) from exc
        if fields[:1] == ["running"]:
            return None
        try:
            return int(fields[0]), int(fields[1], 16)
        except (ValueError, IndexError) as exc:
            raise _ProcUnreadable(f"cannot parse {path}: {' '.join(fields[:2])!r}") from exc

    @staticmethod
    def _nr(name: str) -> int:
        table = _SYSCALLS.get(platform.machine(), {})
        return table.get(name, -2)

    def _reading_terminal(self) -> bool:
        """bash is blocked in ``read(0, …)`` or ``pselect6``/``select`` with nfds 1 (as
        readline waits), and fd 0 is this PTY, not a redirect (``read x < <(…)``)."""
        call = self._syscall()
        if call is None:
            return False
        nr, arg0 = call
        if nr == self._nr("read"):
            blocked = arg0 == 0
        else:
            blocked = nr in (self._nr("pselect6"), self._nr("select")) and arg0 == 1
        return blocked and self._stdin_is_terminal()

    def _waiting_for_key(self) -> bool:
        """As :meth:`_reading_terminal`, and the wait has no timeout: readline's wait for
        a key, after the prompt is written. Before the prompt, ``__nls_snap``'s stdin
        drain (``read -t 0.05``) waits on fd 0 with a timeout on bash 5.2 and later; on
        bash 5.1 it blocks in a plain ``read(0, …)`` under an alarm, which this cannot
        tell from readline, so the reader only asks after the command's ``E`` (§6.6)."""
        if not self._reading_terminal():
            return False
        path = self._syscall_path()
        try:
            with open(path, encoding="ascii") as fh:
                fields = fh.read().split()
            nr, arg0, wait = int(fields[0]), int(fields[1], 16), int(fields[5], 16)
        except (OSError, UnicodeDecodeError, ValueError, IndexError):
            return False  # bash moved on since the first reading (or is running)
        if nr == self._nr("read"):
            return arg0 == 0
        return nr in (self._nr("pselect6"), self._nr("select")) and arg0 == 1 and wait == 0

    def _stdin_is_terminal(self) -> bool:
        """bash's fd 0 is this PTY (its slave or /dev/tty); raises
        :class:`_ProcUnreadable` if unknown."""
        assert self._proc is not None
        path = os.path.join(self.proc_root, str(self._proc.pid), "fd", "0")
        if self._tty_rdev is None:
            raise _ProcUnreadable(
                "cannot identify the session's terminal, so the prompt rule"
                " (no done record after the shell returned to a prompt) cannot be applied"
            )
        try:
            info = os.stat(path)
        except OSError as exc:
            raise _ProcUnreadable(
                f"cannot read {path} ({exc.__class__.__name__}), so the prompt rule"
                " (no done record after the shell returned to a prompt) cannot be applied"
            ) from exc
        # `/dev/tty` (5, 0) is bash's controlling terminal, which is this PTY too.
        return stat.S_ISCHR(info.st_mode) and info.st_rdev in (self._tty_rdev, _DEV_TTY)

    # ----- the outside checks (§3) and the stopped / TIOCSTI checks (§4.2) --

    def _prompt_baseline(self) -> None:
        """At the first prompt, readline holding the terminal: take the baseline of the
        terminal settings and of bash's fds 0-2. R must read as readline sets it, or the
        pre-paste reading could not tell readline's settings from the shell's."""
        settings = self._read_termios()
        fds = self._read_fds()
        # The baseline of the readings the gate gets (bash's mappings and directory).
        self._tracker.first_prompt(self._read_outside())
        if settings is None or fds is None:
            return
        self._prompt_termios, self._fds = settings, fds
        values = _r_values(settings)
        expected = {
            name: values[name] if name in _R_CONDITIONAL else value
            for name, value in _R_FORCED.items()
        }
        if values != expected:
            self._tracker.degrade(
                "the terminal settings at the first prompt do not have the values readline"
                " sets while it reads a line: " + _r_diff(expected, values),
                "outside-check",
            )

    def _read_outside(self) -> Outside:
        """The outside readings a snapshot carries for the gate (spec §3): bash's working
        directory and its executable mappings, from ``/proc``. Taken at the first prompt
        for the baseline and at every later ``E``; bash runs no command between an ``E``
        and the next paste. A difference from the baseline is only reported
        (``Snapshot.state``). If a file cannot be read the session degrades, as for the
        other outside checks."""
        assert self._proc is not None
        base = os.path.join(self.proc_root, str(self._proc.pid))
        try:
            return Outside(
                cwd=_read_cwd(os.path.join(base, "cwd")),
                mappings=_read_mappings(os.path.join(base, "maps")),
            )
        except _ProcUnreadable as exc:
            return Outside(error=str(exc))

    def _prompt_check(self) -> None:
        """Just before a paste, while readline holds the terminal (part 2 of spec §3):
        compare every terminal setting with the first prompt's, taken in the same state, and
        bash's fds 0-2 with the baseline. The fields of R read as readline sets them here,
        never as the shell's own settings; a difference in them means something changed
        the terminal while readline held it. The shell's own values of R are not checked
        at all (#149): readline forces them while it reads a paste, so they cannot change
        its bytes."""
        settings = self._read_termios()
        if settings is None:
            return
        if self._prompt_termios is None:
            self._tracker.degrade(
                "no baseline of the terminal settings at the prompt", "outside-check"
            )
        elif settings != self._prompt_termios:
            self._tracker.degrade(
                "the terminal settings before the paste (readline holding the terminal)"
                " differ from the first prompt's: "
                + _termios_diff(self._prompt_termios, settings),
                "outside-check",
            )
        else:
            self._check_fds()

    def _check_fds(self) -> None:
        """bash's fds 0-2 must be what they were at the first prompt."""
        fds = self._read_fds()
        if fds is not None:
            self._fds_match(fds)

    def _check_fds_after_e(self) -> None:
        """At E: bash's fds 0-2 must be what they were at the first prompt. bash writes E
        with ``printf 'E\\n' >&3``, so for a moment after E arrives its fd 1 can still be
        the control pipe, until bash undoes that redirect. A reading that differs is
        therefore taken again once bash is back at its prompt (readline waiting for a
        line, so the redirect is undone), or after the prompt wait runs out."""
        fds = self._read_fds()
        if fds is None or fds == self._fds:
            return
        deadline = time.monotonic() + _SETTLE
        while True:
            try:
                if self._reading_terminal():
                    break
            except _ProcUnreadable as exc:
                self._tracker.degrade(str(exc), "missing-record")
                return
            if self._check_stopped():
                return
            if time.monotonic() > deadline:
                break  # e.g. fd 0 redirected: bash never waits on the terminal again
            time.sleep(0.002)
        self._check_fds()

    def _read_termios(self) -> list | None:
        """The PTY's terminal settings, read through the master (Linux returns the
        slave's); None (degraded) if they cannot be read."""
        assert self._proc is not None
        try:
            return termios.tcgetattr(self._proc.fd)
        except (termios.error, OSError) as exc:
            self._tracker.degrade(
                f"cannot read the terminal settings of the session's PTY ({exc})",
                "outside-check",
            )
            return None

    def _read_fds(self) -> tuple | None:
        """What bash's fds 0, 1 and 2 are (file identity and access mode), from
        ``/proc``; None (degraded) if that cannot be read."""
        assert self._proc is not None
        base = os.path.join(self.proc_root, str(self._proc.pid))
        found = []
        for fd in (0, 1, 2):
            path = os.path.join(base, "fd", str(fd))
            try:
                info = os.stat(path)
                info_path = os.path.join(base, "fdinfo", str(fd))
                with open(info_path, encoding="ascii") as fh:
                    flags = next(
                        line.split()[1] for line in fh if line.startswith("flags:")
                    )
                mode = int(flags, 8) & os.O_ACCMODE
            except (OSError, UnicodeDecodeError, StopIteration, IndexError, ValueError) as exc:
                self._tracker.degrade(
                    f"cannot read {path} or its fdinfo ({exc.__class__.__name__}), so the"
                    " outside check cannot be applied",
                    "outside-check",
                )
                return None
            found.append(
                (info.st_dev, info.st_ino, info.st_rdev, stat.S_IFMT(info.st_mode), mode)
            )
        return tuple(found)

    def _fds_match(self, fds: tuple) -> bool:
        """``fds`` equal the baseline's; else degrade, naming the first fd that differs."""
        assert self._fds is not None and self._proc is not None
        for fd, (now, then) in enumerate(zip(fds, self._fds)):
            if now != then:
                path = os.path.join(self.proc_root, str(self._proc.pid), "fd", str(fd))
                try:
                    target = os.readlink(path)
                except OSError:
                    target = "unknown"
                # A file name is untrusted: it must not reach a terminal raw (#165).
                target = render.escape(target, backslash=True, one_line=True)
                self._tracker.degrade(
                    f"the shell's fd {fd} is not what it was at the first prompt"
                    f" (now {target})",
                    "outside-check",
                )
                return False
        return True

    def _check_stopped(self) -> bool:
        """Degrade (and return True) if bash is stopped (state ``T`` or ``t`` in
        ``/proc/<pid>/stat``) or that cannot be read."""
        assert self._proc is not None
        path = os.path.join(self.proc_root, str(self._proc.pid), "stat")
        try:
            with open(path, encoding="ascii", errors="replace") as fh:
                text = fh.read()
        except OSError as exc:
            self._tracker.degrade(
                f"cannot read {path} ({exc.__class__.__name__}), so whether the shell is"
                " stopped cannot be checked",
                "stopped",
            )
            return True
        end = text.rfind(")")
        state = text[end + 2 : end + 3] if end >= 0 else ""
        if state in ("T", "t"):
            self._tracker.degrade(f"the shell is stopped (state {state} in {path})", "stopped")
            return True
        return False

    def _check_tiocsti(self) -> None:
        """Degrade unless ``tiocsti_path`` holds ``0``: otherwise another process could
        push bytes into the session's terminal input (TIOCSTI). Needs no bash."""
        path = self.tiocsti_path
        try:
            with open(path, encoding="ascii") as fh:
                value = fh.read().strip()
        except (OSError, UnicodeDecodeError) as exc:
            self._tracker.degrade(
                f"cannot read {path} ({exc.__class__.__name__}), so whether another process"
                " may push input into the session's terminal (TIOCSTI) is unknown",
                "tiocsti",
            )
            return
        if value != "0":
            self._tracker.degrade(
                f"{path} is {value!r}, not '0': TIOCSTI is allowed, so another process"
                " could push input into the session's terminal",
                "tiocsti",
            )

    # ----- helpers --

    def _read_pty(self) -> bytes:
        assert self._proc is not None
        try:
            chunk = os.read(self._proc.fd, 65536)
        except OSError:
            chunk = b""  # EIO: bash has exited and the slave side is gone
        if not chunk:
            self._tracker.degrade("the shell exited", "exited")
        return chunk

    def _drain_pty(self) -> None:
        """Read what the PTY holds right now, without waiting for more. Once the reader
        thread has seen bash wait for a line since the last command, it is background
        output (§6.6) and is kept; before that it is the prompt and is dropped."""
        assert self._proc is not None
        while not self._tracker.degraded and _select([self._proc.fd], 0):
            chunk = self._read_pty()
            if not chunk:
                break
            if self._background.armed:
                self._background.add(chunk)

    def _feed_held_control(self) -> None:
        """Feed the tracker the control records the reader thread held (§6.6)."""
        control, overflow = self._background.take_control()
        if overflow:
            # Records were dropped, so the protocol state cannot be followed (§4.2).
            self._tracker.degrade(
                f"the control channel sent over {CONTROL_HOLD_LIMIT} bytes after an"
                " interrupted command without its end record"
            )
            return
        for data in control:
            if data is None:
                self._ctl_open = False
                self._tracker.eof()
            else:
                self._tracker.feed(data)

    def _drain_control(self) -> None:
        """Feed the tracker whatever the control channel holds right now."""
        while self._ctl_open and not self._tracker.degraded and _select([self._ctl], 0):
            self._read_control()

    def _read_control(self) -> list[tuple[str, object]]:
        assert self._ctl is not None
        data = os.read(self._ctl, 65536)
        if not data:
            self._ctl_open = False
            self._tracker.eof()
            return []
        return self._tracker.feed(data)


def _privileged(data: bytes, approval: Approval | None) -> bool:
    """Whether ``approval`` is the gate's ``privileged`` result for exactly the command
    bytes ``data``, which alone lets the run enter sudo passthrough (ADR-0015 point 1).
    False without an approval or for any other class. An approval that does not fit the
    command is a caller's error, and the command is refused before anything is written:
    a result that is not the gate's, one the gate rejected, or one for other text."""
    if approval is None:
        return False
    from nl_shell import gate  # here, so that a session without approvals loads no gate

    verdict = getattr(approval, "verdict", None)
    if not isinstance(approval, Approval) or type(verdict) is not gate.Result:
        raise CommandRefused("the approval handed in with the command is not a gate result")
    if verdict.rejected or verdict.cls not in gate.CLASSES:
        raise CommandRefused("the gate rejected the command this approval is for")
    try:
        approved = check_command(approval.command)
    except (CommandRefused, AttributeError, TypeError, ValueError):
        approved = None
    if approved != data:
        raise CommandRefused("the approval handed in is for other text than the command")
    return verdict.cls == "privileged"


def _blind_builtins(baseline: Snapshot) -> list[str]:
    """The hook builtins that did not work, or are not shown to have worked, when the
    baseline was taken. Whatever they read then failed the same way as it will in every
    later snapshot, so comparing ``H`` with the baseline would never show a change.

    ``enable`` and ``compgen`` can be disabled themselves, so each is judged by its own
    output: every line of ``B`` must be an ``enable -n`` line, and ``F`` (`compgen -A
    function`) must list nl-shell's own hook. ``B`` then names the others."""
    blind = set()
    for line in baseline.disabled_builtins.splitlines():
        match = re.fullmatch(_DISABLED_LINE, line)
        blind.add(match[1] if match else "enable")
    if "__nls_snap" not in baseline.functions:
        blind.add("compgen")
    return sorted(blind.intersection(HOOK_BUILTINS))


def _key_listing(lines: list[str]) -> tuple[dict[str, list[str]], dict[str, list[str]], int] | None:
    """Read the key listing that ``__nls_keys`` prints, at the start of ``lines``: the
    ``bind -X`` lines (the ``bind -x`` bindings) of each keymap that has a table of them,
    the ``bind -p`` and ``bind -s`` lines (functions and macros) of each keymap, and the
    index of the first line after the listing. None if the lines do not have exactly that
    form.

    Only the place in the text says what a line is, so the form is strict: the headings
    come from the hook, every line of a binding starts with ``"`` (readline writes control
    characters inside a binding as escapes, so one binding is one line), a function
    without a key is a ``#`` line, and ``bind -p`` starts with an empty line. A message of
    a failed ``bind`` fits none of these."""
    commands: dict[str, list[str]] = {}
    keys: dict[str, list[str]] = {}
    at = 0
    for name in _COMMAND_KEYMAPS.split():
        if lines[at : at + 1] != [_COMMANDS_LINE.format(name)]:
            return None
        at += 1
        commands[name] = []
        while lines[at : at + 1] and lines[at].startswith('"'):
            commands[name].append(lines[at])
            at += 1
    for name in _KEYMAPS.split():
        if lines[at : at + 1] != [_KEYS_LINE.format(name)]:
            return None
        at += 1
        keys[name] = []
        while lines[at : at + 1] and (not lines[at] or lines[at].startswith(('"', "#"))):
            keys[name].append(lines[at])
            at += 1
    return commands, keys, at


def _trap_names(listing: str) -> list[str] | None:
    """bash's names of the signals that have a trap in ``listing`` (``trap -p`` output),
    in its order; None if the text is not a list of traps as ``trap -p`` prints it, as
    when the builtin was disabled while it was read."""
    names = []
    at = 0
    while at < len(listing):
        entry = _TRAP_ENTRY.match(listing, at)
        if entry is None:
            return None
        names.append(entry[1])
        at = entry.end()
    return names


def _paste_keys_changed(keys: dict[str, list[str]]) -> bool:
    """Whether the carriage return or the paste start is not on readline's own function
    in one of the two keymaps a paste can be read in; ``keys`` is the second part of
    :func:`_key_listing`. This is what the first prompt puts back."""
    return any(key not in keys[name] for name in _PASTE_KEYMAPS.split() for key in _PASTE_KEYS)


def _paste_keys_stock(lines: list[str]) -> bool:
    """Whether a keymap's bindings (``lines``) leave a paste alone: the carriage return and
    the paste start are bound to readline's own functions, and no other binding is on a key
    sequence that starts with one of the two. A longer sequence would make the key a
    prefix: ``"\\e[200~e"`` bound to a macro runs it for every paste that starts with
    ``e``. (bash 5.2 then lists the key itself as ``"\\e[200~\\000"``.)"""
    found = sorted(line for line in lines if line.startswith(_PASTE_KEY_STARTS))
    return found == sorted(_PASTE_KEYS)


def _shown(names: list[str]) -> str:
    """``names`` for a message: the first ``_NAMES_SHOWN``, and how many more."""
    shown = ", ".join(names[:_NAMES_SHOWN])
    if len(names) > _NAMES_SHOWN:
        shown += f" and {len(names) - _NAMES_SHOWN} more"
    return shown


def _start_hooks(baseline: Snapshot, report: str | None) -> str | None:
    """Why the session must not start healthy, or None: what the baseline shows of the
    traps and the key bindings after the first prompt's clearing step (spec §1.2).

    The reading is checked, not only its result: ``T`` must have the form of ``trap -p``
    output and ``H`` must start with a key listing in the hook's own form, so a builtin
    that failed while it was read (and was enabled again before ``B`` was taken) never
    passes as "nothing there"."""
    traps = _trap_names(baseline.traps)
    if traps is None or traps.count(_EXIT_TRAP) > 1:
        return (
            "the trap list read at start is not a list of traps (was 'trap' disabled or"
            " replaced while it was read?), so a trap could run code unseen"
        )
    left = [name for name in traps if name != _EXIT_TRAP]
    if left:
        return (
            f"a trap other than EXIT is still set after start-up ({_shown(left)}): it"
            " could run code after the snapshot, outside nl-shell's checks"
        )
    lines = baseline.hooks.split("\n")
    editing = [line for line in lines if line in _PASTE_KEYMAP]
    if len(editing) != 1:
        return (
            "line editing (readline) is off after start-up, or its mode cannot be read,"
            " so a paste would not be read as one piece of text"
        )
    listing = _key_listing(lines)
    if listing is None or lines[listing[2] : listing[2] + 1] != [_H_TRAPS_LINE]:
        return (
            "the key bindings read at start are not a list of bindings (was 'bind'"
            " disabled or replaced while it was read?), so a binding could run code"
            " unseen"
        )
    commands, keys, _ = listing
    bound = [name for name, lines_ in commands.items() if lines_]
    if bound:
        return (
            "a bind -x key binding is still set after start-up (keymap "
            + ", ".join(bound)
            + "): it could run code outside nl-shell's checks"
        )
    keymap = _PASTE_KEYMAP[editing[0]]
    current = [line for line in lines[listing[2] :] if line.startswith("set keymap ")]
    if keymap == "emacs-standard" and current != [_EMACS_KEYMAP_LINE]:
        return (
            "readline's current keymap after start-up is not emacs-standard (set keymap),"
            " so a paste would be read with other key bindings"
        )
    if not _paste_keys_stock(keys[keymap]):
        return (
            "the paste start (\\e[200~) or the carriage return (\\C-m) is not bound to"
            " readline's bracketed-paste-begin and accept-line alone in keymap "
            + keymap
            + " (a longer key sequence that starts with one of them counts too), so a"
            " paste would not run exactly the confirmed bytes"
        )
    if report is None:
        return (
            "the first prompt did not report what it removed (no C record), so the step"
            " that removes the traps and bind -x key bindings of the shell's start-up"
            " files did not run as written"
        )
    return None


def _start_notice(report: str | None) -> str | None:
    """The line for ``Session.start_notice`` from the start report (``C``): what the
    shell's start-up files had left and the first prompt removed. It counts, and names
    signals by bash's own names; no text of a trap or a binding is in it."""
    if report is None:
        return None
    lines = report.split("\n")
    listing = _key_listing(lines)
    traps = None
    if listing is not None and lines[listing[2] : listing[2] + 1] == [_REPORT_TRAPS_LINE]:
        traps = _trap_names("\n".join(lines[listing[2] + 1 :]))
    if listing is None or traps is None:
        return (
            "reset the traps and the bind -x key bindings that the shell's start-up files"
            " had left; what was there could not be listed"
        )
    commands, keys, _ = listing
    removed = []
    names = [name for name in traps if name != _EXIT_TRAP]
    if names:
        removed.append(
            f"{len(names)} trap{'s' if len(names) != 1 else ''} ({_shown(names)})"
        )
    bound = sum(len(lines_) for lines_ in commands.values())
    if bound:
        removed.append(f"{bound} bind -x key binding{'s' if bound != 1 else ''}")
    parts = []
    if removed:
        parts.append(
            "removed "
            + " and ".join(removed)
            + " set by the shell's start-up files: such hooks can run code outside"
            " nl-shell's checks"
        )
    if _paste_keys_changed(keys):
        parts.append(
            "put Enter and the paste start back on readline's own functions, so that a"
            " paste runs exactly what was confirmed"
        )
    return "; ".join(parts) or None


def _read_cwd(link: str) -> str | None:
    """The directory ``link`` (``/proc/<pid>/cwd``) points to, as a path, or None when no
    path names it: the kernel's text for a removed directory ends in `` (deleted)``, which
    a live directory can be called too, and one outside nl-shell's mount namespace has no
    path here. So the text counts only if it is absolute and names the very directory the
    link leads to. Raises :class:`_ProcUnreadable` if the link cannot be read."""
    try:
        path = os.readlink(link)
        there = os.stat(link)
    except OSError as exc:
        raise _ProcUnreadable(
            f"cannot read {link} ({exc.__class__.__name__}), so the shell's working"
            " directory is unknown"
        ) from exc
    if not path.startswith("/"):
        return None
    try:
        named = os.stat(path)
    except (OSError, ValueError):
        return None
    return path if os.path.samestat(there, named) else None


def _read_mappings(path: str) -> frozenset[str] | None:
    """The executable mappings in ``path`` (``/proc/<pid>/maps``): every line with ``x``
    in its permissions, whole (address range, offset, device, inode, file), so a library
    mapped later is a new entry whatever its file is. None when the file holds more than
    ``_MAPS_LIMIT`` bytes: that is not the first prompt's bash. Raises
    :class:`_ProcUnreadable` if the file cannot be read or shows no executable mapping,
    as it does while bash exits."""
    try:
        with open(path, "rb") as fh:
            data = fh.read(_MAPS_LIMIT + 1)
    except OSError as exc:
        raise _ProcUnreadable(
            f"cannot read {path} ({exc.__class__.__name__}), so whether the shell loaded"
            " code cannot be checked"
        ) from exc
    if len(data) > _MAPS_LIMIT:
        return None
    found = set()
    for line in data.decode("utf-8", "surrogateescape").split("\n"):
        fields = line.split(None, 5)
        if len(fields) >= 5 and "x" in fields[1]:
            found.add(" ".join(fields))
    if not found:
        raise _ProcUnreadable(
            f"{path} shows no executable mapping (the shell is exiting?), so whether the"
            " shell loaded code cannot be checked"
        )
    return frozenset(found)


def _pty_slave_rdev(master_fd: int) -> int | None:
    """The device number of the PTY slave paired with ``master_fd``, or None if unknown."""
    try:
        if hasattr(os, "ptsname"):  # Python 3.13+
            name = os.ptsname(master_fd)
        else:
            raw = fcntl.ioctl(master_fd, _TIOCGPTN, b"\0\0\0\0")
            name = f"/dev/pts/{struct.unpack('I', raw)[0]}"
        return os.stat(name).st_rdev
    except OSError:
        return None


def _marker_start(buf: bytes, marker: bytes) -> int:
    """The length of the longest end of ``buf`` that is a proper start of ``marker``."""
    for size in range(min(len(buf), len(marker) - 1), 0, -1):
        if marker.startswith(buf[-size:]):
            return size
    return 0


def _cc_value(char: bytes | int) -> int:
    return char[0] if isinstance(char, bytes) else char


def _r_values(settings: list) -> dict[str, int]:
    """The fields of R (``_R_FIELDS``) in a ``tcgetattr`` result."""
    values = {}
    for name, (index, bit, cc, _) in _R_FIELDS.items():
        if bit is not None:
            values[name] = int(bool(settings[index] & bit))
        else:
            values[name] = _cc_value(settings[index][cc])
    return values


def _r_diff(before: dict[str, int], after: dict[str, int]) -> str:
    """Which fields of R differ, e.g. ``isig 1 -> 0``."""
    return ", ".join(
        f"{name} {before[name]} -> {after[name]}" for name in before if before[name] != after[name]
    )


def _termios_diff(before: list | None, after: list) -> str:
    """Which ``tcgetattr`` fields differ, e.g. ``lflag 0x8a3b -> 0x8a3a``."""
    if before is None:
        return "no baseline"
    parts = []
    for name, old, new in zip(_TERMIOS_FIELDS, before, after):
        if old == new:
            continue
        if name == "cc":
            changed = [i for i, (a, b) in enumerate(zip(old, new)) if a != b]
            parts.append(f"cc at {', '.join(map(str, changed))}")
        else:
            parts.append(f"{name} {old:#x} -> {new:#x}")
    return ", ".join(parts)


def _select(fds: list[int], timeout: float) -> list[int]:
    ready, _, _ = select.select(fds, [], [], timeout)
    return ready


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        try:
            written = os.write(fd, view)
        except BlockingIOError:
            select.select([], [fd], [], _POLL)
            continue
        view = view[written:]


def _background_loop(
    ref: "weakref.ref[Session]",
    fd: int,
    wake: int,
    stop: threading.Event,
    background: _Background,
    ctl: int | None = None,
) -> None:
    """The reader thread (§6.6): until woken, read the PTY. Before bash is seen waiting for
    a line the bytes are the prompt and the prompt hook's output and are dropped (as the
    end of ``Session.run`` always dropped them); from then on they are background output.
    It never writes to the PTY (§5.3) and never touches the protocol state: on EOF it just
    ends, and the next ``run`` reads the EOF and degrades.

    ``ctl`` is the control channel when the command's ``E`` has not been read yet (a
    ``run`` that ended in an exception). Bash is not asked whether it waits for a line
    before that ``E``: the stdin drain before it (``__nls_snap``'s ``read -t``) blocks
    in a plain ``read(0, …)`` on bash 5.1, the same reading as readline's wait for a key.
    The records read are kept, unparsed, in ``background`` for the next ``run`` to feed
    to the tracker in order; reading stops at ``E``.

    It holds the session only through ``ref``, and only while it asks whether bash waits
    for a line, so a session dropped without ``close()`` is still collected (and bash
    ended). ``stop`` is set by :func:`_stop_reader` before it closes ``wake``; it may run
    on this thread when this thread dropped the last reference."""
    seen: float | None = None  # when bash was first seen waiting for a line
    quiet_until = 0.0
    while True:
        if not background.armed and ctl is None:
            now = time.monotonic()
            if seen is None:
                if _bash_waiting_for_key(ref):
                    seen = now
                    quiet_until = now + _PROMPT_QUIET
            elif now >= min(quiet_until, seen + _PROMPT_SETTLE_MAX):
                background.armed = True
        if stop.is_set():
            return
        if ctl is None:
            ready = _select([fd, wake], None if background.armed else _PROMPT_POLL)
        else:
            ready = _select([fd, wake, ctl], None)
        if wake in ready:
            return
        if ctl is not None and ctl in ready:
            if background.hold_control(os.read(ctl, 65536)):
                ctl = None  # E is in (or the channel closed): the drain is over
        if fd not in ready:
            continue
        try:
            chunk = os.read(fd, 65536)
        except BlockingIOError:
            continue
        except OSError:
            return  # EIO: bash has exited
        if not chunk:
            return
        if background.armed:
            background.add(chunk)
        elif seen is not None:
            quiet_until = time.monotonic() + _PROMPT_QUIET


def _bash_waiting_for_key(ref: "weakref.ref[Session]") -> bool:
    """``Session._waiting_for_key`` on the session ``ref`` points at; False when it is gone
    (the loop's ``stop`` is set then) or the reading fails (the next ``run`` degrades on
    it; the PTY stays drained)."""
    session = ref()
    if session is None:
        return False
    try:
        return session._waiting_for_key()
    except _ProcUnreadable:
        return False


def _stop_reader(thread: threading.Thread, stop: threading.Event, wake_r: int,
                 wake_w: int) -> None:
    """Stop a session's reader thread and release its wake pipe: from ``close()``, the
    next ``run``, or the session being collected (``weakref.finalize``, which runs before
    the session's PtyProcess closes the PTY fd). Not joined when called on the reader
    thread itself; ``stop`` keeps it from touching either fd again."""
    stop.set()
    os.write(wake_w, b"x")
    if thread.ident is not None and thread is not threading.current_thread():
        thread.join()
    os.close(wake_r)
    os.close(wake_w)
