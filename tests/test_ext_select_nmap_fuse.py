"""Tests for fusing nmap service/version/CPE into the ext_select tech index."""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from prima_materia import ext_select as E

_NMAP_XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap">
 <host>
  <status state="up"/>
  <address addr="192.0.2.10" addrtype="ipv4"/>
  <hostnames><hostname name="t.example" type="user"/></hostnames>
  <ports>
   <port protocol="tcp" portid="8080">
    <state state="open"/>
    <service name="http" product="Apache Tomcat" version="9.0.30">
     <cpe>cpe:/a:apache:tomcat:9.0.30</cpe>
    </service>
   </port>
  </ports>
 </host>
</nmaprun>
"""


def test_nmap_product_fuses():
    with tempfile.TemporaryDirectory() as d:
        Path(d, "phase2_deep_192.0.2.10.xml").write_text(_NMAP_XML, encoding="utf-8")
        index = E.coagula_index(d)          # no httpx, no shodan: nmap is the only source
        assert "t.example" in index, index
        assert "tomcat" in index["t.example"], index["t.example"]
        assert "192.0.2.10" in index, index
        assert E.has_signal("http://t.example", index) is True
        # the fused blob now drives product detection (tomcat before apache)
        name, paths = E.highvalue_paths("http://t.example", index)
        assert name == "tomcat", (name, paths)
        assert paths, paths


def test_nmap_absent_leaves_index_unchanged():
    with tempfile.TemporaryDirectory() as d:
        index = E.coagula_index(d)          # nothing on disk
        assert index == {}, index


def test_nmap_sweep_fallback_glob():
    with tempfile.TemporaryDirectory() as d:
        # only the phase1 sweep exists -> still fused via the fallback glob
        Path(d, "phase1_sweep.xml").write_text(_NMAP_XML, encoding="utf-8")
        index = E.coagula_index(d)
        assert "t.example" in index and "tomcat" in index["t.example"], index


if __name__ == "__main__":
    mod = sys.modules[__name__]
    fns = [getattr(mod, n) for n in dir(mod) if n.startswith("test_")]
    for fn in fns:
        fn()
        print("ok  %s" % fn.__name__)
    print("all %d passed" % len(fns))
