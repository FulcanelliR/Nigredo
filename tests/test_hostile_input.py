"""Tests that hostile target responses can't exhaust operator memory."""
from prima_materia.apiroute_tool import sample_for_schema
from prima_materia.apiproto_tool import solve_wsdl, solve_odata_metadata

_ENTITY_DOC = (
    '<?xml version="1.0"?>'
    '<!DOCTYPE definitions [<!ENTITY a "aaaaaaaaaa">]>'
    '<definitions>&a;</definitions>'
)


def test_apiroute_schema_cycle_guard_terminates_bounded():
    spec = {"components": {"schemas": {"Node": {
        "type": "object",
        "properties": {
            "left": {"$ref": "#/components/schemas/Node"},
            "right": {"$ref": "#/components/schemas/Node"},
            "val": {"type": "integer"},
        }}}}}
    out = sample_for_schema(spec, {"$ref": "#/components/schemas/Node"})
    assert isinstance(out, dict)
    assert out.get("val") == 1
    assert out.get("left") is None and out.get("right") is None


def test_apiproto_xml_parses_hostile_input_safely():
    assert solve_wsdl(_ENTITY_DOC) == {}
    assert solve_odata_metadata(_ENTITY_DOC) == []
    assert solve_wsdl("not xml at all") == {}
    assert solve_wsdl("") == {}


if __name__ == "__main__":
    for _n in list(globals()):
        if _n.startswith("test_"):
            globals()[_n]()
    print("test_hostile_input: all passed")
