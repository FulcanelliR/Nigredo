"""Tests for the per-client feroxbuster wall-clock budget."""
from prima_materia.apparatus import _parse_duration_seconds as P


def test_empty_is_disabled():
    assert P("") == 0
    assert P("   ") == 0
    assert P("0m") == 0


def test_single_units():
    assert P("90s") == 90
    assert P("30m") == 1800
    assert P("2h") == 7200


def test_combos_and_whitespace_and_case():
    assert P("1h30m") == 5400
    assert P("1h 30m") == 5400
    assert P("  2h ") == 7200
    assert P("2H") == 7200


def test_bad_input_surfaces_as_negative_one():
    for bad in ("1h30", "h", "abc", "30x", "1d", "m", "-5m"):
        assert P(bad) == -1, bad


def test_field_propagates_config_to_toolconfig():
    from prima_materia.canon import Config
    from prima_materia.apparatus import coagula_tool_config
    cfg = Config()
    cfg.feroxbuster_client_time_budget = "2h"
    tc = coagula_tool_config(cfg)
    assert tc.feroxbuster_client_time_budget == "2h"
    assert Config().feroxbuster_client_time_budget == ""


if __name__ == "__main__":
    import sys
    mod = sys.modules[__name__]
    fns = [getattr(mod, n) for n in dir(mod) if n.startswith("test_")]
    for fn in fns:
        fn()
        print(f"ok  {fn.__name__}")
    print(f"all {len(fns)} passed")
