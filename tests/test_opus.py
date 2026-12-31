"""Tests for the opus alchemical lexicon."""
from prima_materia import opus


def test_seven_operations_arc():
    ops = [o[0] for o in opus.SEVEN_OPERATIONS]
    assert len(ops) == 7
    assert ops[0] == "Calcination" and ops[-1] == "Coagulation"
    assert "Distillation" in ops and "Conjunction" in ops


def test_phase_labels_map_four_engines():
    assert opus.phase_label("phase0") == "Calcination"
    assert opus.phase_label("recon1") == "Dissolution"
    assert opus.phase_label("recon2") == "Conjunction"
    assert opus.phase_label("final") == "Coagulation"
    assert opus.phase_label("not-a-phase") == "not-a-phase"
    assert "Calcination" in opus.phase_caption("phase0")


def test_lore_names_present_and_shaped():
    for key in ("vitriol", "quintessence", "coagula", "azoth", "athanor",
                "caput_mortuum", "regimen_ignis", "signatura"):
        entry = opus.LORE_NAMES[key]
        assert entry["name"] and entry["meaning"] and "module" in entry
        assert isinstance(entry["verified"], bool) and isinstance(entry["applied"], bool)
    assert opus.LORE_NAMES["regimen_ignis"]["verified"] is False
    assert opus.LORE_NAMES["signatura"]["verified"] is False
    assert opus.LORE_NAMES["vitriol"]["verified"] is True
