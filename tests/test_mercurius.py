"""Tests for Mercurius name parsing, email generation, and URL recovery."""
from prima_materia import mercurius as m

URL = "https://www.linkedin.com/in/"


def _cat(raw):
    n = m.assay_name(raw)
    return (n.category, n.first, n.last)


def test_stacked_titles_removed():
    assert _cat("Dr. John Smith Jr., OSCP, PNPT") == ("credential", "john", "smith")


def test_real_name_that_looks_like_a_title():
    assert _cat("Kim Do") == ("clean", "kim", "do")


def test_reversed_name_goes_to_review():
    assert m.assay_name("Smith, John").category == "review"


def test_accented_name_normalizes():
    assert _cat("S\u00f8ren \u0141ukasz") == ("clean", "soren", "lukasz")


def test_multicultural_particles():
    assert _cat("Jan van der Berg") == ("clean", "jan", "van der berg")
    assert _cat("Leonardo da Vinci") == ("clean", "leonardo", "da vinci")
    assert _cat("Oscar de la Renta") == ("clean", "oscar", "de la renta")
    assert _cat("Maria Van Der Berg") == ("clean", "maria", "van der berg")


def test_title_cased_ambiguous_particle_rides_alternate():
    n = m.assay_name("Carlos Da Silva")
    assert (n.category, n.first, n.last, n.alt_last) == (
        "clean", "carlos", "silva", "da silva")


def test_apostrophe_prefix_folds_and_whole_name_is_safe():
    assert _cat("Jan \u0027t Hart") == ("clean", "jan", "t hart")
    assert _cat("Se\u00e1n O\u2019Brien") == ("clean", "sean", "obrien")
    assert _cat("John Le") == ("clean", "john", "le")


def test_no_surname_left_goes_to_review():
    assert m.assay_name("Maria de la").category == "review"


def test_expanded_credentials_are_stripped():
    assert _cat("Jane Smith OSCP GPEN") == ("credential", "jane", "smith")
    assert _cat("Bob Jones CISSP PMP") == ("credential", "bob", "jones")
    assert _cat("Amy Fox CRNA") == ("credential", "amy", "fox")


def test_plus_family_credential_rule():
    n = m.assay_name("John Doe Security+")
    assert (n.category, n.first, n.last) == ("credential", "john", "doe")
    assert "Security+" in n.titles


def test_conjunction_joined_surnames():
    assert _cat("Jose Garcia y Lopez") == ("clean", "jose", "garcia y lopez")
    assert _cat("Maria Garcia e Silva") == ("clean", "maria", "garcia e silva")
    assert _cat("John I. Smith") == ("clean", "john", "smith")


def test_gov_agency_rejected_but_real_name_safe():
    assert m.assay_name("IRS Careers").category == "rejected"
    assert m.assay_name("FBI Recruiting").category == "rejected"
    assert _cat("Jane Doe") == ("clean", "jane", "doe")
    assert _cat("Dot Williams") == ("clean", "dot", "williams")


def test_military_police_ranks_are_front_titles():
    assert _cat("Col Jane Reyes") == ("credential", "jane", "reyes")
    assert _cat("Sgt Maria Lopez") == ("credential", "maria", "lopez")
    assert _cat("Det Robert Brown") == ("credential", "robert", "brown")
    assert _cat("Lt Cmdr Amy Fox") == ("credential", "amy", "fox")


def test_slug_id_label_surfaces():
    rows = m.coagula_rows([m.Ore(URL + "john-smith-2", "John Smith - Acme"),
                         m.Ore(URL + "jane-doe-4a2b9c", "Jane Doe - Acme")],
                        ["{f}{last}"], "acme.com", "Acme")
    assert "disambiguator" in rows[0].reason
    assert "auto-generated" in rows[1].reason


def test_slug_classification():
    assert m.assay_slug("john-smith-4a2b9c").category == "clean"
    assert m.assay_slug("user-12345").category == "rejected"


def test_title_separators():
    assert m.solve_title("Jane Doe \u2013 Nurse \u2014 Acme | LinkedIn") == (
        "Jane Doe", "Nurse - Acme")


def test_emails_generated_for_clean_row():
    row = m.coagula_rows([m.Ore(URL + "jane-smith", "Jane Smith - Acme Corp")],
                       ["{f}{last}"], "acme.com", "Acme Corp")[0]
    assert row.category == "clean"
    assert row.attempted_emails == "jsmith@acme.com"


# URL recovery

def test_recover_clean_link_offline():
    assert m.revive_profile_url({"link": URL + "jane-smith"}) == URL + "jane-smith"


def test_recover_wrapper_param_offline():
    wrapped = {"link": "https://www.google.com/url?sa=t&url="
               "https%3A%2F%2Fwww.linkedin.com%2Fin%2Fjohn-doe&ved=0a"}
    assert m.revive_profile_url(wrapped) == URL + "john-doe"


def test_recover_breadcrumb_without_in_offline():
    r = {"link": "https://lnkd.in/goto?q=opaque",
         "displayed_link": "uk.linkedin.com \u203a jane-roe"}
    assert m.revive_profile_url(r) == "https://uk.linkedin.com/in/jane-roe"


def test_recover_opaque_returns_empty_offline():
    assert m.revive_profile_url({"link": "https://x.test/goto?q=token"}) == ""


# cross-check + de-duplication

def test_title_slug_mismatch_flags_review():
    row = m.coagula_rows([m.Ore(URL + "bob-jones", "Alice Smith - Acme Corp")],
                       ["{first}.{last}"], "acme.com", "Acme Corp")[0]
    assert row.category == "review"
    assert "mismatch" in row.reason


def test_dedup_collapses_same_url():
    hits = [m.Ore(URL + "jane-smith", "Jane Smith - Acme Corp"),
            m.Ore(URL + "jane-smith", "Jane Smith - Acme Corp")]
    rows = m.coagula_rows(hits, ["{f}{last}"], "acme.com", "Acme Corp")
    assert len(rows) == 1


# refinements

def test_single_initial_surname_is_obfuscated():
    assert _cat("Mark B.") == ("obfuscated", "mark", "b")


def test_three_token_name_takes_outer_two():
    assert _cat("Mary Kellie Johnson") == ("clean", "mary", "johnson")


def test_three_token_emits_middle_inclusive_secondary():
    row = m.coagula_rows([m.Ore(URL + "mary-johnson", "Mary Kellie Johnson - Acme")],
                       ["{first}.{last}"], "acme.com", "Acme")[0]
    assert row.attempted_emails == "mary.johnson@acme.com"
    assert "mary.kelliejohnson@acme.com" in row.alt_emails


def test_raw_title_is_preserved():
    row = m.coagula_rows([m.Ore(URL + "jane-smith", "Jane Smith - Acme Corp")],
                       ["{f}{last}"], "acme.com", "Acme Corp")[0]
    assert row.raw_title == "Jane Smith - Acme Corp"


def test_title_slug_divergence_emits_alternate_email():
    row = m.coagula_rows([m.Ore(URL + "jacob-smith", "Jake Smith - Acme Corp")],
                       ["{first}.{last}"], "acme.com", "Acme Corp")[0]
    assert "jacob.smith@acme.com" in row.alt_emails


def test_obfuscated_surname_candidates_wired():
    orig = m.azoth.imbibe_name_dict
    m.azoth.imbibe_name_dict = (
        lambda kind, path="": {"blanco": 5} if kind == "surname" else {})
    try:
        row = m.coagula_rows([m.Ore(URL + "markblanco1", "Mark B. - Eng - Acme")],
                           ["{first}.{last}"], "acme.com", "Acme")[0]
    finally:
        m.azoth.imbibe_name_dict = orig
    assert row.category == "obfuscated"
    assert "blanco" in row.name_candidates
    assert "mark.blanco@acme.com" in row.name_candidates


def test_encoded_and_decoded_slug_dedup_together():
    enc = URL + "patrick-o%e2%80%99keefe"
    dec = URL + "patrick-o\u2019keefe"
    rows = m.coagula_rows([m.Ore(enc, "Patrick O'Keefe - Acme"),
                         m.Ore(dec, "Patrick O'Keefe - Acme")],
                        ["{f}{last}"], "acme.com", "Acme")
    assert len(rows) == 1


if __name__ == "__main__":
    for _n in list(globals()):
        if _n.startswith("test_"):
            globals()[_n]()
    print("test_mercurius: all passed")
