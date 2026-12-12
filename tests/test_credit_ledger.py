"""Regression: the credit ledger is the only spend-safety control, and nothing
tested the cap. These pin the cap behavior so an optional per-tool ceiling keeps
stopping a tool at the limit and a refused spend is never recorded.

Run directly (`python tests/test_credit_ledger.py`) or via run_all.py.
"""
import tempfile
from pathlib import Path

from prima_materia.api_budget import CreditLedger, BudgetExceeded


def _ledger(**caps):
    d = Path(tempfile.mkdtemp())
    return CreditLedger(d, caps=caps or None)


def test_no_cap_never_exceeds():
    led = _ledger()
    assert led.would_exceed("serpapi", 1000) is False
    led.record("serpapi", 1000)
    assert led.spent("serpapi") == 1000


def test_cap_blocks_over_spend():
    led = _ledger(serpapi=100)
    led.record("serpapi", 60)                       # under cap, allowed
    assert led.would_exceed("serpapi", 50) is True  # 60 + 50 > 100
    raised = False
    try:
        led.record("serpapi", 50)
    except BudgetExceeded:
        raised = True
    assert raised, "spending past the cap must raise BudgetExceeded"
    assert led.spent("serpapi") == 60, "a refused spend must NOT be recorded"


def test_cap_is_per_tool():
    led = _ledger(serpapi=100)
    led.record("grayhat", 999)                      # different tool, no cap
    assert led.spent("grayhat") == 999


def test_shared_cap_is_global_across_clients():
    # Two ledgers (two campaign clients) pointed at ONE shared counter must
    # share the ceiling, not each get the full cap.
    import os
    d = Path(tempfile.mkdtemp())
    os.environ["NIGREDO_SHARED_LEDGER"] = str(d / ".api_credits_shared.json")
    try:
        a = CreditLedger(d / "clientA", caps={"serpapi": 100})
        b = CreditLedger(d / "clientB", caps={"serpapi": 100})
        a.record("serpapi", 70)                     # shared total 70
        raised = False
        try:
            b.record("serpapi", 40)                 # 70 + 40 > 100 campaign-wide
        except BudgetExceeded:
            raised = True
        assert raised, "shared cap must count spend across parallel clients"
    finally:
        os.environ.pop("NIGREDO_SHARED_LEDGER", None)


if __name__ == "__main__":
    for _n in list(globals()):
        if _n.startswith("test_"):
            globals()[_n]()
    print("test_credit_ledger: all passed")
