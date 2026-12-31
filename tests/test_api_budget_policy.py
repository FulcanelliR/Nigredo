"""Tests for the over-cap approval policy and the budget_gate."""
import tempfile
from pathlib import Path

from prima_materia.tally import (
    CreditLedger, over_cap_decision, budget_gate, DEFAULT_OVER_CAP_POLICY,
)


def test_default_is_decline():
    assert DEFAULT_OVER_CAP_POLICY == "decline"
    assert over_cap_decision("decline") == "decline"
    assert over_cap_decision("") == "decline"
    assert over_cap_decision("nonsense") == "decline"          # unknown -> safe


def test_approve_is_explicit_only():
    assert over_cap_decision("approve") == "approve"


def test_prompt_requires_attended_and_times_out_to_decline():
    yes = lambda t: True
    no = lambda t: False
    boom = lambda t: (_ for _ in ()).throw(RuntimeError("x"))
    # attended + yes -> approve
    assert over_cap_decision("prompt", attended=True, confirm_fn=yes) == "approve"
    # attended + no -> decline
    assert over_cap_decision("prompt", attended=True, confirm_fn=no) == "decline"
    # unattended -> decline
    assert over_cap_decision("prompt", attended=False, confirm_fn=yes) == "decline"
    # errors/times out -> decline
    assert over_cap_decision("prompt", attended=True, confirm_fn=boom) == "decline"
    # no confirm_fn -> decline
    assert over_cap_decision("prompt", attended=True, confirm_fn=None) == "decline"


def test_budget_gate_under_over_and_approve():
    with tempfile.TemporaryDirectory() as d:
        led = CreditLedger(Path(d), caps={"x": 5})
        # under cap -> proceed
        assert budget_gate(led, "x", 3, "decline") is True
        # over cap, decline -> hold
        assert budget_gate(led, "x", 10, "decline") is False
        # over cap, approve -> proceed, cap raised
        assert budget_gate(led, "x", 10, "approve") is True
        assert led.caps["x"] == 15
        # decisions annotated in the ledger
        assert any("over-cap" in e.note for e in led.entries)


def test_budget_gate_no_cap_always_proceeds():
    with tempfile.TemporaryDirectory() as d:
        led = CreditLedger(Path(d), caps={})      # no cap set
        assert budget_gate(led, "x", 10 ** 9, "decline") is True


def test_ledger_gate_uses_policy_and_holds():
    # ledger.gate() applies the stored policy
    with tempfile.TemporaryDirectory() as d:
        led = CreditLedger(Path(d), caps={"x": 5}, policy="decline")
        assert led.gate("x", 3) is True       # under cap -> proceed
        assert led.gate("x", 10) is False     # over cap, decline -> hold
        assert any("over-cap decline" in e.note for e in led.entries)


def test_over_cap_spend_is_recorded_not_lost():
    # an over-cap spend still lands in the ledger
    from prima_materia.tally import BudgetExceeded
    with tempfile.TemporaryDirectory() as d:
        led = CreditLedger(Path(d), caps={"x": 5})
        try:
            led.record("x", 9)
        except BudgetExceeded:
            pass
        assert led.spent("x") == 9, "the spend happened, so it must be logged"


def test_over_cap_decision_passes_prompt_timeout_to_confirm():
    # prompt_timeout must reach confirm_fn
    seen = {}
    def fn(t):
        seen["t"] = t
        return True
    assert over_cap_decision("prompt", attended=True, confirm_fn=fn,
                             prompt_timeout=30) == "approve"
    assert seen["t"] == 30, "the configured prompt_timeout must reach confirm_fn"


def test_default_confirm_fn_timeout_is_first_positional():
    # _timed_confirm must honor confirm_fn(timeout)
    import inspect
    from prima_materia.tally import _timed_confirm
    first = list(inspect.signature(_timed_confirm).parameters)[0]
    assert first == "timeout", "confirm_fn contract is confirm_fn(timeout)"


def test_attended_requires_both_stdin_and_stdout_tty():
    # attended requires both stdin and stdout to be a TTY
    import io, sys as _sys
    class _TTY(io.StringIO):
        def isatty(self): return True
    class _NotTTY(io.StringIO):
        def isatty(self): return False
    old_in, old_out = _sys.stdin, _sys.stdout
    try:
        _sys.stdin, _sys.stdout = _TTY(), _NotTTY()      # TTY stdin, log stdout
        led = CreditLedger(Path(tempfile.mkdtemp()), caps={"x": 5})
        assert led.attended is False, "stdout redirected to a log is not attended"
        _sys.stdin, _sys.stdout = _TTY(), _TTY()          # a real terminal
        led2 = CreditLedger(Path(tempfile.mkdtemp()), caps={"x": 5})
        assert led2.attended is True
        _sys.stdin, _sys.stdout = _NotTTY(), _TTY()       # piped stdin
        led3 = CreditLedger(Path(tempfile.mkdtemp()), caps={"x": 5})
        assert led3.attended is False
    finally:
        _sys.stdin, _sys.stdout = old_in, old_out


if __name__ == "__main__":
    for _n in list(globals()):
        if _n.startswith("test_"):
            globals()[_n]()
    print("test_api_budget_policy: all passed")
