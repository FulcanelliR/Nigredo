"""Tests for the credit ledger spend cap."""
import tempfile
from pathlib import Path

from prima_materia.tally import CreditLedger, BudgetExceeded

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
    led.record("serpapi", 60)
    assert led.would_exceed("serpapi", 50) is True
    raised = False
    try:
        led.record("serpapi", 50)
    except BudgetExceeded:
        raised = True
    assert raised, "crossing the cap must raise BudgetExceeded so the caller stops"
    assert led.spent("serpapi") == 110, "a spend that happened must still be recorded"

def test_cap_is_per_tool():
    led = _ledger(serpapi=100)
    led.record("grayhat", 999)
    assert led.spent("grayhat") == 999

def test_shared_cap_is_global_across_clients():
    import os
    d = Path(tempfile.mkdtemp())
    os.environ["NIGREDO_SHARED_LEDGER"] = str(d / ".api_credits_shared.json")
    try:
        a = CreditLedger(d / "clientA", caps={"serpapi": 100})
        b = CreditLedger(d / "clientB", caps={"serpapi": 100})
        a.record("serpapi", 70)
        raised = False
        try:
            b.record("serpapi", 40)
        except BudgetExceeded:
            raised = True
        assert raised, "shared cap must count spend across parallel clients"
    finally:
        os.environ.pop("NIGREDO_SHARED_LEDGER", None)

def test_per_client_caps_independent_without_shared_ledger():
    import os
    os.environ.pop("NIGREDO_SHARED_LEDGER", None)
    d = Path(tempfile.mkdtemp())
    a = CreditLedger(d / "clientA", caps={"serpapi": 100})
    b = CreditLedger(d / "clientB", caps={"serpapi": 100})
    a.record("serpapi", 100)
    assert a.would_exceed("serpapi", 1) is True
    assert b.would_exceed("serpapi", 100) is False, \
        "client B must keep its own full budget (per-client cap, no shared ledger)"
    b.record("serpapi", 100)
    assert b.spent("serpapi") == 100

if __name__ == "__main__":
    for _n in list(globals()):
        if _n.startswith("test_"):
            globals()[_n]()
    print("test_credit_ledger: all passed")
