"""Tests that text=True subprocess calls guard decode errors."""
import re
import subprocess
import tempfile
from pathlib import Path

PKG = Path(__file__).resolve().parent.parent / "prima_materia"

def test_no_unguarded_text_subprocess_calls():
    """Every text=True subprocess call must carry errors=."""
    offenders = []
    call_re = re.compile(r"subprocess|_sp\.(run|Popen|check_output)|\.run\(|\.Popen\(")
    for py in sorted(PKG.glob("*.py")):
        text = py.read_text()
        lines = text.splitlines()
        for i, ln in enumerate(lines):
            if "text=True" not in ln and "universal_newlines=True" not in ln:
                continue
            if "wrap_text=True" in ln and "text=True" not in ln.replace("wrap_text=True", ""):
                continue
            window = "\n".join(lines[max(0, i - 4):i + 5])
            if not call_re.search(window):
                continue
            if "errors=" not in window:
                offenders.append(f"{py.name}:{i + 1}: {ln.strip()}")
    assert not offenders, "unguarded text=True subprocess decode(s):\n" + "\n".join(offenders)

def test_httpx_liveness_survives_bad_byte_in_child_output():
    """run_httpx_liveness must survive a bad byte in child output."""
    import prima_materia.prospect as WD

    d = Path(tempfile.mkdtemp())
    disc = d / "discovered_urls_raw.txt"
    disc.write_text("https://example.com/a\nhttps://example.com/b\n")
    cmdlog = d / "commands.log"
    cmdlog.write_text("")

    WD._find_pd_httpx = lambda: "/usr/bin/httpx"
    real_run = subprocess.run

    def fake_run(cmd, *a, **k):
        return real_run([r"printf", r"https://example.com/li\x92ve\n"], *a, **k)

    WD.subprocess.run = fake_run
    try:
        result = WD.run_httpx_liveness(
            disc, d, cmdlog, proxy="", retries=3, dry_run=False)
    finally:
        WD.subprocess.run = real_run
    assert result is None or isinstance(result, set)

if __name__ == "__main__":
    test_no_unguarded_text_subprocess_calls()
    test_httpx_liveness_survives_bad_byte_in_child_output()
    print("test_subprocess_decode: all passed")
