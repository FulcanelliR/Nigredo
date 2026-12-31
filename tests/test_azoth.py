"""Tests for the mashed-slug surname recoverer."""
from prima_materia import azoth as nr


def test_anchored_recovers_surname():
    out = nr.revive_candidates("Mark", "markblanco1", surnames={"blanco": 5})
    assert out and out[0].surname == "blanco"
    assert out[0].via == "anchored" and out[0].tail == ""


def test_location_tail_accepted():
    out = nr.revive_candidates("Michaela", "michaeladavisoh", surnames={"davis": 2})
    assert out and out[0].surname == "davis" and out[0].tail == "oh"


def test_rare_surazothed_when_present():
    out = nr.revive_candidates("Joel", "joelswiens", surnames={"swiens": 9000})
    assert out and out[0].surname == "swiens"


def test_unrecognized_long_tail_rejected():
    # unrecognized long tail -> drop
    out = nr.revive_candidates("Mark", "markblancozxqwlong", surnames={"blanco": 5})
    assert out == []


def test_compound_surname_emitted():
    out = nr.revive_candidates("Maria", "mariagarcialopez",
                                surnames={"garcia": 3, "lopez": 8})
    sur = {c.surname for c in out}
    assert "garcia" in sur and "garcia lopez" in sur


def test_firstname_dict_fallback_on_mismatch():
    out = nr.revive_candidates("Jake", "jacobblanco", surnames={"blanco": 5},
                                firstnames={"jacob": 1, "jake": 2})
    assert out and out[0].surname == "blanco"
    assert out[0].first == "jacob" and out[0].via == "firstname-dict"


def test_anchored_outranks_firstname_dict():
    # anchored reading must rank first
    out = nr.revive_candidates("Mark", "markblanco", surnames={"blanco": 5},
                                firstnames={"mark": 1})
    assert out[0].via == "anchored"


def test_no_dictionary_is_noop():
    assert nr.revive_candidates("Mark", "markblanco1", surnames={}) == []


def test_loader_missing_file_is_empty():
    assert nr.imbibe_name_dict("surname", path="/no/such/file.nope") == {}


def test_loader_parses_counts_and_ranks():
    import os
    import tempfile
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False,
                                     encoding="utf-8") as f:
        f.write("# header\nSMITH,2376206\nJohnson,1857160\n")
        p = f.name
    try:
        d = nr.imbibe_name_dict("surname", path=p)
    finally:
        os.unlink(p)
    assert d.get("smith") == 0 and d.get("johnson") == 1


def test_trailing_credential_mash_recovers_surname():
    # a trailing credential mash must not block the surname
    cands = nr.revive_candidates(
        "john", "johnsmithphdmba", surnames={"smith": 0},
        credentials={"phd", "mba"})
    assert any(c.first == "john" and c.surname == "smith" for c in cands)


def test_random_trailing_junk_is_still_rejected():
    cands = nr.revive_candidates(
        "john", "johnsmithxyzqq", surnames={"smith": 0},
        credentials={"phd", "mba"})
    assert cands == []


if __name__ == "__main__":
    for _n, _f in sorted(globals().items()):
        if _n.startswith("test_") and callable(_f):
            _f()
            print(f"ok {_n}")
