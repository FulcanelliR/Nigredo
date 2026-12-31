#!/usr/bin/env python3
"""Global run-mode state: unattended (default) vs manual."""
from __future__ import annotations

_UNATTENDED = True
_ANSWERS: dict = {}
_NOTES: list = []

def add_note(note: str) -> None:
    """Record a caveat to surface at the end of the run."""
    if note not in _NOTES:
        _NOTES.append(note)

def get_notes() -> list:
    return list(_NOTES)

def set_manual(manual: bool) -> None:
    global _UNATTENDED
    _UNATTENDED = not manual

_VERBOSE = False

def set_verbose(v: bool) -> None:
    """Set the verbose output flag."""
    global _VERBOSE
    _VERBOSE = bool(v)

def is_verbose() -> bool:
    return _VERBOSE

def is_unattended() -> bool:
    return _UNATTENDED

def stash(key: str, value) -> None:
    _ANSWERS[key] = value

def answer(key: str, default=None):
    """Return a pre-collected answer, or the given default if none was set."""
    return _ANSWERS.get(key, default)

def has_answer(key: str) -> bool:
    return key in _ANSWERS

def conjure_choice(prompt: str, valid, default=None, *,
                  quit_tokens=("q", "quit")):
    """Prompt the operator until they enter a recognized option."""
    if isinstance(valid, dict):
        table = {str(k).strip().lower(): v for k, v in valid.items()}
    else:
        table = {str(t).strip().lower(): str(t).strip().lower() for t in valid}
    quitset = {str(q).strip().lower() for q in quit_tokens
               if str(q).strip().lower() not in table}
    shown = "/".join(table.keys()) or "(no options)"
    while True:
        try:
            ans = input(prompt).strip().lower()
        except EOFError:
            return default
        if ans == "" and default is not None:
            return default
        if ans in table:
            return table[ans]
        if ans in quitset:
            raise KeyboardInterrupt("operator quit")
        hint = f"    please enter one of: {shown}"
        if quitset:
            hint += "  (or " + "/".join(sorted(quitset)) + " to quit)"
        print(hint)
