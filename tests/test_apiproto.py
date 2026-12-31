"""Hermetic tests for apiproto pure parsers + gRPC flag. No network."""
import json

from prima_materia.apiproto_tool import (
    solve_wsdl, solve_odata_metadata, solve_jsonrpc, flag_grpc_suspects,
)

_WSDL = """<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/">
  <wsdl:portType name="CalcPortType">
    <wsdl:operation name="Add"/>
    <wsdl:operation name="Subtract"/>
  </wsdl:portType>
  <wsdl:service name="CalcService"/>
</wsdl:definitions>"""

_EDMX = """<edmx:Edmx xmlns:edmx="http://docs.oasis-open.org/odata/ns/edmx">
  <edmx:DataServices>
    <Schema xmlns="http://docs.oasis-open.org/odata/ns/edm">
      <EntityContainer Name="Container">
        <EntitySet Name="Products"/>
        <EntitySet Name="Customers"/>
      </EntityContainer>
    </Schema>
  </edmx:DataServices>
</edmx:Edmx>"""


def test_parse_wsdl():
    w = solve_wsdl(_WSDL)
    assert w["services"] == ["CalcService"]
    assert set(w["operations"]) == {"Add", "Subtract"}
    assert solve_wsdl("<html>not wsdl</html>") == {}
    assert solve_wsdl("not xml <") == {}


def test_parse_odata_metadata():
    assert solve_odata_metadata(_EDMX) == ["Products", "Customers"]
    assert solve_odata_metadata("not xml <") == []


def test_parse_jsonrpc():
    openrpc = json.dumps({"jsonrpc": "2.0", "id": 1,
                          "result": {"methods": [{"name": "getUser"}, {"name": "listUsers"}]}})
    assert solve_jsonrpc(openrpc)["methods"] == ["getUser", "listUsers"]
    listm = json.dumps({"jsonrpc": "2.0", "id": 1, "result": ["a", "b"]})
    assert solve_jsonrpc(listm)["methods"] == ["a", "b"]
    assert solve_jsonrpc(json.dumps({"data": []})) == {}        # not jsonrpc
    assert solve_jsonrpc("<html/>") == {}


def test_flag_grpc_suspects():
    results = {
        "10.0.0.5": {"services": [{"port": 50051, "service": "unknown"}]},
        "10.0.0.6": {"services": [{"port": 443, "service": "http", "product": "nginx"}]},
        "10.0.0.7": {"services": [{"port": 8080, "service": "http", "product": "grpc server"}]},
    }
    rows = flag_grpc_suspects(results)
    flagged = {(r["host"], r["port"]) for r in rows}
    assert ("10.0.0.5", 50051) in flagged      # unknown on gRPC port
    assert ("10.0.0.7", 8080) in flagged       # banner mentions grpc
    assert ("10.0.0.6", 443) not in flagged    # ordinary web service
