"""Tests for the dnstwist NS/registrar backfill."""
import sys
import tempfile
from dataclasses import fields
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from prima_materia import dnstwist_tool as D
from prima_materia.dnstwist_tool import TwistHit


def _no_delays():
    return dict(whois_delay=0, ns_delay=0, verbose=False)


# NS re-verify on every hit

def test_ns_reverify_overrides_wrong_set(monkeypatch=None):
    h = TwistHit(domain="evil.example", dns_ns=["old-wrong.ns.test"])
    D._backfill_ns = lambda domain, timeout=5: ["ns1.correct.test", "ns2.correct.test"]
    D._backfill_registrar = lambda domain, timeout=10: "Acme Registrar"
    D.backfill_hits([h], **_no_delays())
    assert h.dns_ns == ["ns1.correct.test", "ns2.correct.test"], h.dns_ns
    assert h.ns_backfilled is True


def test_ns_reverify_fills_missing():
    h = TwistHit(domain="evil.example", dns_ns=[])
    D._backfill_ns = lambda domain, timeout=5: ["ns1.correct.test"]
    D._backfill_registrar = lambda domain, timeout=10: "Acme Registrar"
    D.backfill_hits([h], **_no_delays())
    assert h.dns_ns == ["ns1.correct.test"], h.dns_ns
    assert h.ns_backfilled is True
    assert h.ns_dead is False


def test_ns_live_empty_keeps_existing_set():
    h = TwistHit(domain="evil.example", dns_ns=["ns.keep.test"])
    D._backfill_ns = lambda domain, timeout=5: []
    D._backfill_registrar = lambda domain, timeout=10: "Acme Registrar"
    D.backfill_hits([h], **_no_delays())
    assert h.dns_ns == ["ns.keep.test"], h.dns_ns
    assert h.ns_dead is False


def test_ns_dead_when_nothing_anywhere():
    h = TwistHit(domain="evil.example", dns_ns=[])
    D._backfill_ns = lambda domain, timeout=5: []
    D._backfill_registrar = lambda domain, timeout=10: ""
    D.backfill_hits([h], **_no_delays())
    assert h.dns_ns == [], h.dns_ns
    assert h.ns_dead is True


# no registrar count cap

def test_registrar_backfill_is_uncapped():
    hits = [TwistHit(domain=f"look{i}.example", dns_ns=["ns.x.test"]) for i in range(150)]
    calls = {"n": 0}

    def _reg(domain, timeout=10):
        calls["n"] += 1
        return "Acme Registrar"

    D._backfill_ns = lambda domain, timeout=5: ["ns.x.test"]
    D._backfill_registrar = _reg
    D.backfill_hits(hits, **_no_delays())
    assert calls["n"] == 150, calls["n"]
    assert all(h.registrar == "Acme Registrar" for h in hits)
    assert all(h.registrar_backfilled for h in hits)


def test_cap_knobs_removed():
    import inspect
    params = inspect.signature(D.backfill_hits).parameters
    assert "whois_cap" not in params, list(params)
    assert "registrar_uncapped" not in {f.name for f in fields(TwistHit)}


# backfill bounded to registered look-alikes

def test_run_dnstwist_command_is_registered_only():
    d = Path(tempfile.mkdtemp())
    log = d / "cmd.log"
    D.run_dnstwist("client.com", d, log, whois=False, dry_run=True)
    text = log.read_text()
    assert "--registered" in text, text
    assert "--whois" not in text, text
    log.write_text("")
    D.run_dnstwist("client.com", d, log, whois=True, dry_run=True)
    text = log.read_text()
    assert "--registered" in text and "--whois" in text, text
