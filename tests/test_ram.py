"""RAM wrapper: provider->module mapping and flag-driven command construction."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from prima_materia import ram  # noqa: E402


def test_provider_module_mapping():
    assert ram._module_for("microsoft") == "microsoft"
    assert ram._module_for("entra") == "microsoft"   # Entra sprays the MS module
    assert ram._module_for("okta") == "okta"
    assert ram._module_for("google") == ""           # RAM has no google
    assert ram._module_for("unknown") == ""


def test_build_cmd_is_flag_driven():
    cmd = ram.build_cmd("acme.com", "/tmp/eng", "microsoft",
                        "/tmp/eng/spray_emails.txt", "/tmp/eng/ram_passwords.txt",
                        proxy="http://p1,http://p2", lockout=2, wait_min=20)
    # every input is a flag (no stdin), and the key safety/pacing flags are set
    assert cmd[0] == "ram"
    assert "-m" in cmd and cmd[cmd.index("-m") + 1] == "microsoft"
    assert "-t" in cmd and cmd[cmd.index("-t") + 1] == "spray"
    assert "-uf" in cmd and "-pf" in cmd
    assert cmd[cmd.index("-outdir") + 1] == os.path.join("/tmp", "eng") or \
        cmd[cmd.index("-outdir") + 1].replace("\\", "/") == "/tmp/eng"
    assert cmd[cmd.index("-c") + 1] == "2"
    assert cmd[cmd.index("-l") + 1] == "20"
    assert cmd[cmd.index("-proxy") + 1] == "http://p1,http://p2"


if __name__ == "__main__":
    test_provider_module_mapping()
    test_build_cmd_is_flag_driven()
    print("ok: ram wrapper mapping + command construction")
