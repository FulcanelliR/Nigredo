"""Network-free check: correlate() must classify a FAILED forward lookup as
'lookup_failed', not 'unresolved' (ported from the standalone webget fix).

Stubs the DNS shell-outs so no dig/host runs, and restores them after so the
rest of the suite is unaffected. The key assertion is the bug this fixes: a
lookup that failed (timeout/error, ok=False) is UNKNOWN, not a confirmed absence.
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from prima_materia import assay as hv  # noqa: E402

_FORWARD = {
    "host3.ex.com": ([], True),    # resolver answered: genuine absence
    "host4.ex.com": ([], False),   # resolver did NOT answer: unknown (the fix)
}


def test_correlate_failed_lookup_is_lookup_failed():
    orig_a, orig_ptr = hv.a_lookup_status, hv.ptr_lookup
    hv.a_lookup_status = lambda name: _FORWARD.get(name, ([], True))
    hv.ptr_lookup = lambda ip: (ip, [], True)
    subs = (
        "host1.ex.com [A] [10.0.0.1]\n"   # in-file IP, in scope -> matched
        "host2.ex.com [A] [1.2.3.4]\n"    # in-file IP, out of scope
        "host3.ex.com\n"                  # bare name, resolver says absent
        "host4.ex.com\n"                  # bare name, resolver timed out
    )
    fh = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
    fh.write(subs)
    fh.close()
    subs_path = fh.name
    try:
        ptrs, ip_to_subs, unmatched, shaky = hv.correlate(
            ips=["10.0.0.1"], subs_path=subs_path, do_dig=True, jobs=2)
        kinds = {name: kind for kind, name, _ in unmatched}
        assert ip_to_subs["10.0.0.1"] == ["host1.ex.com"], ip_to_subs
        assert "host1.ex.com" not in kinds, "a matched name must not be unmatched"
        assert kinds.get("host2.ex.com") == "out-of-scope", kinds
        assert kinds.get("host3.ex.com") == "unresolved", kinds
        assert kinds.get("host4.ex.com") == "lookup_failed", kinds   # the fix
    finally:
        hv.a_lookup_status, hv.ptr_lookup = orig_a, orig_ptr
        os.unlink(subs_path)


if __name__ == "__main__":
    test_correlate_failed_lookup_is_lookup_failed()
    print("ok: correlate classifies a failed lookup as lookup_failed")
