"""Tests that a phase-0 tool that raises is marked error, not scanned."""
from prima_materia.ponderance import RunMetrics


def _m():
    return RunMetrics()


def test_downgrades_only_scanned_placeholders():
    m = _m()
    for h in ("a.example.com", "b.example.com"):
        m.ensure_host(h)
        m.set_status(h, "ferox", "scanned")
    m.set_status("a.example.com", "nmap", "ok")
    n = m.mark_step_error("ferox", remark="RuntimeError: boom")
    assert n == 2
    assert m.matrix["a.example.com"]["ferox"] == "error"
    assert m.matrix["b.example.com"]["ferox"] == "error"
    assert m.matrix["a.example.com"]["nmap"] == "ok"
    assert m.failed_counts.get("ferox") == 2


def test_real_result_not_clobbered():
    m = _m()
    m.ensure_host("a.example.com")
    m.set_status("a.example.com", "testssl", "found")
    n = m.mark_step_error("testssl", remark="x")
    assert n == 0
    assert m.matrix["a.example.com"]["testssl"] == "found"
    assert "testssl" not in m.failed_counts


def test_file_based_step_with_no_host_rows():
    m = _m()
    n = m.mark_step_error("httpx", remark="boom")
    assert n == 0
    assert "httpx" not in m.failed_counts


def test_remark_recorded_on_downgraded_host():
    m = _m()
    m.ensure_host("a.example.com")
    m.set_status("a.example.com", "sns", "scanned")
    m.mark_step_error("sns", remark="ValueError: bad")
    joined = "; ".join(m.remarks.get("a.example.com", []))
    assert "sns: ValueError: bad" in joined


if __name__ == "__main__":
    import sys
    mod = sys.modules[__name__]
    fns = [getattr(mod, n) for n in dir(mod) if n.startswith("test_")]
    for fn in fns:
        fn()
        print(f"ok  {fn.__name__}")
    print(f"all {len(fns)} passed")
