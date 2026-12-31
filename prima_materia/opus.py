# nigredo, a two-engine recon and active-scan orchestrator for authorized
# penetration testing.
# Copyright (C) 2026 Fulcanelli Rosetta
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option) any
# later version. It is distributed WITHOUT ANY WARRANTY; see the GNU AGPL for
# details <https://www.gnu.org/licenses/>.
"""opus: the project's display-name lexicon for phases and modules."""
from __future__ import annotations

# The seven classical operations, in arc order.
SEVEN_OPERATIONS = [
    ("Calcination", "reduce the matter to ash by fire; the first breaking-down"),
    ("Dissolution", "dissolve the ash into its parts in a solvent"),
    ("Separation", "separate the pure from the impure in what dissolved"),
    ("Conjunction", "recombine the saved elements into a new body"),
    ("Fermentation", "quicken the body with a living ferment"),
    ("Distillation", "raise the essence by repeated distillation"),
    ("Coagulation", "fix the distilled essence into the final solid"),
]

# Four execution phases mapped to operation labels.
PHASE_OPERATIONS = {
    "phase0": ("Calcination",
               "active scanning: the aggressive first pass that breaks the "
               "target down by fire"),
    "recon1": ("Dissolution",
               "passive discovery: dissolve the target into its dispersed "
               "parts (subdomains, records, ASN, origin)"),
    "recon2": ("Conjunction",
               "email / people: join names and identities back to the org"),
    "final":  ("Coagulation",
               "enrichment: fix the findings (CVEs, PoCs) into the final result"),
}

# Display names for concepts/modules.
LORE_NAMES = {
    "vitriol": {
        "name": "VITRIOL", "module": "origin",
        "meaning": "Visita Interiora Terrae Rectificando Invenies Occultum "
                   "Lapidem: find the hidden stone within the earth, i.e. the "
                   "true origin IP hidden behind the CDN/WAF.",
        "verified": True, "applied": False},
    "quintessence": {
        "name": "Quintessence", "module": "run_summary",
        "meaning": "the fifth essence distilled from the whole run; the digest.",
        "verified": True, "applied": False},
    "coagula": {
        "name": "Coagula", "module": "wordlist_index",
        "meaning": "solve et coagula: coagulate the two scattered wordlist "
                   "sources (SecLists + Assetnote) into one organized body.",
        "verified": True, "applied": False},
    "azoth": {
        "name": "Azoth", "module": "ext_select.universal_critical",
        "meaning": "the universal spirit/solvent applied to every host; the "
                   "always-on universal_critical pass.",
        "verified": True, "applied": False},
    "athanor": {
        "name": "Athanor", "module": "pipeline/recon_orchestrator",
        "meaning": "the self-feeding furnace holding steady heat for the long "
                   "work; the campaign engine. Completes the furnace motif.",
        "verified": True, "applied": False},
    "caput_mortuum": {
        "name": "Caput Mortuum", "module": "aggregated error log",
        "meaning": "the dead head: the worthless nonvolatile residue after "
                   "distillation; the failed/held/unusable remains of a run.",
        "verified": True, "applied": False},
    "regimen_ignis": {
        "name": "Regimen Ignis", "module": "api_budget over-cap policy",
        "meaning": "the rule of the fire: govern the heat precisely so the work "
                   "is not ruined; the cost/budget governor that caps spend.",
        "verified": False, "applied": False},
    "signatura": {
        "name": "Signatura",
        "module": "the email/people shape discipline (external tools)",
        "meaning": "doctrine of signatures: read the outward pattern to know the "
                   "inner nature; infer a person's address from the org's email "
                   "shape, and read the mail/identity provider's signature. The "
                   "shape-building lives in the EXTERNAL tools LinkThief + SnovFall "
                   "(and FunnelWeb later), which the install script pulls fresh "
                   "from GitHub; Nigredo only orchestrates them. So Signatura is a "
                   "lore label for that discipline, not a rename of those repos. "
                   "The Nigredo-side touchpoints are mercurius/snov/email_identity.",
        "verified": False, "applied": False},
}


def phase_label(engine: str) -> str:
    """The operation name for a phase engine key, or the key itself if unknown."""
    op = PHASE_OPERATIONS.get(engine)
    return op[0] if op else engine


def phase_caption(engine: str) -> str:
    """Caption string for a phase, or the bare engine key when unknown."""
    op = PHASE_OPERATIONS.get(engine)
    if not op:
        return engine
    return "%s  -  %s" % (op[0], op[1])
