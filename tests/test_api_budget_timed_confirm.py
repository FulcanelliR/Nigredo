"""Tests for api_budget._timed_confirm."""
import os
import sys
import time
import select
import threading

import prima_materia.tally as ab


def _pipe_stdin():
    r, w = os.pipe()
    f = os.fdopen(r, "r")
    old = sys.stdin
    sys.stdin = f
    return r, w, f, old


def test_confirm_yes():
    r, w, f, old = _pipe_stdin()
    try:
        os.write(w, b"y\n")
        assert ab._timed_confirm(timeout=5) is True
    finally:
        sys.stdin = old; f.close(); os.close(w)


def test_confirm_no():
    r, w, f, old = _pipe_stdin()
    try:
        os.write(w, b"n\n")
        assert ab._timed_confirm(timeout=5) is False
    finally:
        sys.stdin = old; f.close(); os.close(w)


def test_timeout_declines_promptly():
    r, w, f, old = _pipe_stdin()
    try:
        t0 = time.time()
        assert ab._timed_confirm(timeout=1) is False
        assert time.time() - t0 < 3.0   # returned right after the 1s window
    finally:
        sys.stdin = old; f.close(); os.close(w)


def test_timed_out_confirm_leaves_no_orphan_reader():
    """After a timed-out prompt, no reader thread remains on stdin."""
    r, w, f, old = _pipe_stdin()
    try:
        n_before = threading.active_count()
        assert ab._timed_confirm(timeout=1) is False          # no input -> decline
        os.write(w, b"operator-next-line\n")                  # operator types next
        time.sleep(0.2)
        assert threading.active_count() == n_before, "a reader thread was left on stdin"
        ready, _, _ = select.select([r], [], [], 2)
        assert ready, "the operator's next input line was swallowed by an orphan reader"
        assert os.read(r, 64).decode().strip() == "operator-next-line"
    finally:
        sys.stdin = old; f.close(); os.close(w)


def test_no_fileno_stdin_declines_safely():
    """A stdin stub with no real fd (e.g. StringIO) must decline, not blow up."""
    import io
    old = sys.stdin
    sys.stdin = io.StringIO("y\n")
    try:
        assert ab._timed_confirm(timeout=1) is False
    finally:
        sys.stdin = old
