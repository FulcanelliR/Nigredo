#!/usr/bin/env bash
#
# nigredo setup, creates a uv virtualenv, installs the Python deps, and
# interactively offers to install any missing external tools (Kali commands).
#
# Usage:
#   ./setup.sh              # venv + python deps, then OFFER to install missing tools [Y/n]
#   ./setup.sh --yes        # auto-accept every install/symlink prompt (no questions)
#   ./setup.sh --check-only # only report what's present/missing, install nothing
#
# Safe to re-run. The Python venv side is deterministic; external tools are
# offered one at a time with their known Kali install command.
#
set -u
VENV_NAME="nigredo-venv"          # NOT 'nigredo', avoids the folder/venv name collision
AUTO_YES=0
CHECK_ONLY=0
for arg in "$@"; do
    case "$arg" in
        --yes|-y) AUTO_YES=1 ;;
        --check-only) CHECK_ONLY=1 ;;
        -h|--help) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    esac
done

say()  { printf "\033[1;36m[setup]\033[0m %s\n" "$*"; }
ok()   { printf "  \033[1;32m\033[0m %s\n" "$*"; }
miss() { printf "  \033[1;31m\033[0m %s\n" "$*"; }
warn() { printf "  \033[1;33m!\033[0m %s\n" "$*"; }

# Terminal + sudo capability. Without a TTY we cannot answer an interactive
# prompt, and an interactive `sudo` password prompt would hang or fail silently.
# So with no TTY we DECLINE prompts and COLLECT the sudo commands into a
# copy-paste block printed at the end, instead of firing sudo blindly.
if [ -t 0 ]; then HAVE_TTY=1; else HAVE_TTY=0; fi
if command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
    SUDO_NONINTERACTIVE=1          # passwordless sudo is available
else
    SUDO_NONINTERACTIVE=0
fi
SUDO_NOTES=()
# can_sudo: true if a sudo command can run now without a hanging password prompt.
can_sudo() { [ "$SUDO_NONINTERACTIVE" -eq 1 ] || [ "$HAVE_TTY" -eq 1 ]; }
note_sudo() { SUDO_NOTES+=("$1"); }

# ask "question" -> returns 0 for yes, 1 for no. Honors --yes / --check-only.
# With no TTY (and not --yes) it DECLINES rather than blindly defaulting to yes,
# so we never auto-fire a sudo/install that can't be answered.
ask() {
    [ "$CHECK_ONLY" -eq 1 ] && return 1
    [ "$AUTO_YES" -eq 1 ] && return 0
    [ "$HAVE_TTY" -eq 0 ] && return 1
    local q="$1" a
    read -r -p "      $q [Y/n]: " a
    case "${a:-y}" in y|Y|yes|YES) return 0 ;; *) return 1 ;; esac
}

# ---------------------------------------------------------------- 1. uv + venv
say "Setting up the Python virtual environment (uv)…"
if ! command -v uv >/dev/null 2>&1; then
    warn "uv not found. Install it with:"
    echo "      curl -LsSf https://astral.sh/uv/install.sh | sh"
    warn "Falling back to python -m venv for now."
    python3 -m venv "$VENV_NAME" || { miss "venv creation failed"; exit 1; }
    # shellcheck disable=SC1090
    source "$VENV_NAME/bin/activate"
    pip install --upgrade pip >/dev/null
    pip install -r requirements.txt || { miss "pip install failed"; exit 1; }
else
    # --clear so a re-run doesn't abort: `uv venv` exits with an error on a
    # non-empty target path, and this script is meant to be safe to re-run.
    uv venv --clear "$VENV_NAME" || { miss "uv venv failed"; exit 1; }
    # shellcheck disable=SC1090
    source "$VENV_NAME/bin/activate"
    uv pip install -r requirements.txt || { miss "uv pip install failed"; exit 1; }
fi
ok "venv '$VENV_NAME' ready and Python deps installed"

# ---------------------------------------------------------------------------
# Verify the CRITICAL Python deps actually IMPORT in the venv, not just that the
# bulk `pip install` returned 0. aiohttp/aiofiles have C-extension builds that can
# install a broken/incompatible wheel (or fail to compile) while the overall
# install still exits 0, which then crashes FunnelWeb at runtime with an obscure
# ImportError hours into a run. Catch it HERE, loudly, at install time.
# We're still inside the activated venv. There is no pyproject.toml (so
# `--project .` would error); use `uv run --active` so uv checks the exact
# interpreter of the venv we just activated, the one the tool will use.
say "Verifying critical Python deps import…"
if command -v uv >/dev/null 2>&1; then
    _PYCHECK=(uv run --active python -c)
else
    _PYCHECK=(python -c)
fi
_DEP_FAIL=0
for mod in aiohttp aiofiles patchright dns; do
    if "${_PYCHECK[@]}" "import $mod" >/dev/null 2>&1; then
        ok "  import $mod"
    else
        miss "  import $mod FAILED, needed by nigredo (aiohttp/aiofiles/patchright = \
FunnelWeb; dns = DKIM). Reinstall: uv pip install --force-reinstall \
$( [ "$mod" = dns ] && echo dnspython || echo "$mod" )  (build errors: \
sudo apt install -y python3-dev gcc libffi-dev)"
        _DEP_FAIL=1
    fi
done
if [ "$_DEP_FAIL" -eq 1 ]; then
    warn "One or more critical deps failed to import, FunnelWeb will not run until fixed."
fi

# ---------------------------------------------------------------------------
# IMPORTANT, HOW TO LAUNCH
# Use the ./nigredo.sh wrapper. nigredo runs as your NORMAL USER (no sudo) , 
# nmap's cap_net_raw capability (granted below) covers raw scans, and the
# wrapper routes THROUGH uv so the venv interpreter + deps are always used:
#
#     ./nigredo.sh init        # set up the engagement + enter targets
#     ./nigredo.sh start       # start the run
#     ./nigredo.sh tools       # install missing external tools
#
# Under the hood the wrapper activates the venv and runs, e.g.:
#     uv run --active python run.py engagement-init
# so deps + runtime share one environment, no more "installed but not
# detected". `tools` installs via `uv pip install` into this same venv.
#
# Running as the user (not root) means nothing can be escalated to root, your
# ~/.config tool settings (subfinder keys) are read normally, and output is
# owned by you. You CAN still run under sudo if you want (capability moot then).
# ---------------------------------------------------------------------------

say "Installing Patchright browser (undetected Chromium, used by FunnelWeb AND ffuf's browser liveness gate)…"
if python -c "import patchright" 2>/dev/null; then
    patchright install chromium >/dev/null 2>&1 && ok "patchright chromium installed (default browser)" \
        || warn "patchright install chromium failed, FunnelWeb crawler + ffuf browser gate may not work"
    patchright install chrome >/dev/null 2>&1 && ok "patchright chrome installed (for FunnelWeb --stealth)" \
        || warn "patchright chrome failed, for --stealth run: patchright install chrome"
    # Browser SYSTEM libraries (Debian/Kali need these to LAUNCH the fallback build).
    # The 'BEWARE: OS not officially supported ... ubuntu24.04 fallback' warning during
    # the downloads above is EXPECTED on Debian-family and safe to ignore.
    _pr="$(command -v patchright)"
    if [ -n "$_pr" ]; then
        if can_sudo; then
            sudo "$_pr" install-deps chromium >/dev/null 2>&1 && ok "browser system deps installed" \
                || warn "install-deps failed, if the browser won't launch: sudo $_pr install-deps chromium"
        else
            note_sudo "sudo $_pr install-deps chromium"
        fi
        # xvfb: lets FunnelWeb --stealth run the headed browser in an INVISIBLE display
        # (no window / no input grab). pyvirtualdisplay (the wrapper) is a pip dep.
        if command -v apt-get >/dev/null 2>&1; then
            if can_sudo; then
                sudo apt-get install -y xvfb >/dev/null 2>&1 && ok "xvfb installed (invisible --stealth display)" \
                    || warn "xvfb install failed, --stealth shows a window (or: sudo apt install xvfb)"
            else
                note_sudo "sudo apt-get install -y xvfb"
            fi
        fi
    fi
else
    warn "patchright python package missing, pip install patchright (FunnelWeb + ffuf need it)"
fi

# ------------------------------------------------------ 2. external tool check
# name|check-binary|install-command  (interactively offered if missing)
say "Checking external tools (will offer to install any that are missing)…"

TOOLS=(
    # Go tools
    "subfinder|subfinder|go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
    "shuffledns|shuffledns|go install -v github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest"
    "dnsx|dnsx|go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest"
    "nuclei|nuclei|go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
    "ffuf|ffuf|go install github.com/ffuf/ffuf/v2@latest"
    # feroxbuster + trufflehog install via a piped curl|bash, whose '|' collides
    # with this array's field separator, so they are handled in dedicated blocks
    # below (after this loop), not here.
    "gitleaks|gitleaks|go install github.com/zricethezav/gitleaks/v8@latest"
    "sns|sns|go install github.com/sw33tLie/sns@latest"
    # System tools
    "nmap|nmap|sudo apt install -y nmap"
    # dnsrecon/dnstwist via uv pip (no sudo): the apt packages were silently
    # skipped on a no-sudo fresh box, leaving these stages dead. Both ship a
    # console script into the venv (verified in the uv-venv check below).
    "dnsrecon|dnsrecon|uv pip install dnsrecon"
    "dnstwist|dnstwist|uv pip install dnstwist"
    "dig|dig|sudo apt install -y dnsutils"
    "git|git|sudo apt install -y git"
    "ssh-audit|ssh-audit|sudo apt install -y ssh-audit"
    # retire.js CLI scanner (FunnelWeb JS audit), installed user-local with no
    # sudo via npm --prefix ~/.local (binary lands in ~/.local/bin, on PATH).
    # Canonical repo: https://github.com/retirejs/retire.js/
    "retire|retire|npm install -g --prefix \"$HOME/.local\" retire"
    "semgrep|semgrep|uv pip install semgrep"
    # jsbeautifier: pure pip lib (also pinned in requirements.txt). It imports as
    # the module 'jsbeautifier' but has NO reliable CLI on the venv PATH, so we
    # verify it by IMPORT (4th field) rather than `which`. Same pattern for any
    # pip lib whose presence isn't a PATH binary.
    "jsbeautifier|js-beautify|uv pip install jsbeautifier|jsbeautifier"
    "jsluice|jsluice|go install github.com/BishopFox/jsluice/cmd/jsluice@latest"
    "exiftool|exiftool|sudo apt install -y libimage-exiftool-perl"
)

# SecLists is a WORDLIST directory, not a binary, ffuf/feroxbuster need it or they
# SILENTLY SKIP (no output, empty workbook). Check the common install locations.
say "Wordlists:"
_SECLISTS_FOUND=""
for _b in /usr/share/seclists /usr/share/wordlists/seclists /usr/share/wordlists/SecLists \
          /opt/seclists /opt/SecLists "$HOME/.local/share/seclists" "$HOME/SecLists"; do
    if [ -d "$_b/Discovery/Web-Content" ]; then _SECLISTS_FOUND="$_b"; break; fi
done
if [ -n "$_SECLISTS_FOUND" ]; then
    ok "SecLists ($_SECLISTS_FOUND)"
else
    miss "SecLists NOT found, ffuf & feroxbuster will skip without it."
    _SECLISTS_DST="$HOME/.local/share/seclists"
    if ask "clone SecLists into $_SECLISTS_DST now (no sudo; nigredo finds it there)?"; then
        if command -v git >/dev/null 2>&1; then
            mkdir -p "$(dirname "$_SECLISTS_DST")"
            if git clone --depth 1 https://github.com/danielmiessler/SecLists "$_SECLISTS_DST"; then
                ok "SecLists cloned ($_SECLISTS_DST)"
            else
                warn "SecLists clone failed; manual: git clone --depth 1 \
https://github.com/danielmiessler/SecLists $_SECLISTS_DST"
            fi
        else
            warn "git not installed; install git, then: git clone --depth 1 \
https://github.com/danielmiessler/SecLists $_SECLISTS_DST"
        fi
    else
        warn "SecLists skipped; later: git clone --depth 1 \
https://github.com/danielmiessler/SecLists $_SECLISTS_DST  (on Kali: sudo apt install -y seclists)"
    fi
fi

# ---- Assetnote wordlists (OPTIONAL, opt-in heavier second pass) -------------
# Assetnote lists are date-stamped (regenerated monthly, no "latest" alias) and
# LARGE (per-stack lists are multi-MB; httparchive_directories_1m is ~20MB), so
# they are NOT nigredo's default targeted list, the lean, curated SecLists stack
# lists stay the default. These are an opt-in second pass you point ffuf/
# feroxbuster at via the "custom wordlist" path. License: Apache-2.0.
# Source: https://wordlists.assetnote.io/ (CDN: https://wordlists-cdn.assetnote.io/data/)
# We pull only the per-stack technologies/* lists (+ the aspx automated set),
# newest date each, resolved from the CDN manifest so monthly rotation can't
# 404 a pinned date.
say "Assetnote wordlists (optional, opt-in second pass):"
AN_DIR="/usr/share/wordlists/assetnote"
if ! mkdir -p "$AN_DIR" 2>/dev/null; then
    AN_DIR="$HOME/.local/share/assetnote"
    mkdir -p "$AN_DIR" 2>/dev/null || warn "could not create an Assetnote dir"
fi
if ask "download Assetnote per-stack wordlists (tens of MB) into $AN_DIR now?"; then
    if command -v python3 >/dev/null 2>&1; then
        AN_URLS="$(python3 - <<'PY'
import re, urllib.request
BASE = "https://wordlists-cdn.assetnote.io/data/"
def grab(cat):
    try:
        return urllib.request.urlopen(BASE + cat + ".json", timeout=30).read().decode("utf-8", "replace")
    except Exception:
        return ""
out = []
tech_blob = grab("technologies")
for tech in ["apache", "tomcat", "spring", "django", "flask", "laravel",
             "symfony", "rails", "express", "coldfusion", "nginx"]:
    names = re.findall(r"httparchive_%s_\d{4}_\d{2}_\d{2}\.txt" % re.escape(tech), tech_blob)
    if names:
        out.append(BASE + "technologies/" + sorted(set(names))[-1])
auto_blob = grab("automated")
names = re.findall(r"httparchive_aspx[\w]*_\d{4}_\d{2}_\d{2}\.txt", auto_blob)
if names:
    out.append(BASE + "automated/" + sorted(set(names))[-1])
print("\n".join(dict.fromkeys(out)))
PY
)"
        if [ -z "$AN_URLS" ]; then
            warn "could not read Assetnote manifest. Manual: wget -r --no-parent \
-R 'index.html*' -e robots=off https://wordlists-cdn.assetnote.io/data/technologies/ -nH -P $AN_DIR"
        else
            _an=0
            for u in $AN_URLS; do
                f="$AN_DIR/$(basename "$u")"
                if [ -f "$f" ]; then ok "have $(basename "$u")"; _an=$((_an+1)); continue; fi
                if curl -fsSL "$u" -o "$f"; then ok "fetched $(basename "$u")"; _an=$((_an+1)); \
                    else warn "failed to fetch $u"; fi
            done
            ok "Assetnote: $_an list(s) in $AN_DIR (use as ffuf/feroxbuster 'custom wordlist')"
        fi
    else
        warn "python3 not found, skipping Assetnote auto-fetch"
    fi
fi

STILL_MISSING=()
GO_WARNED=0
for entry in "${TOOLS[@]}"; do
    IFS='|' read -r name bin method import_mod <<< "$entry"
    if command -v "$bin" >/dev/null 2>&1; then
        ok "$name"
        continue
    fi
    # Tools installed into the uv venv (method starts with "uv pip install") won't
    # be on the system PATH. Verify them INSIDE the project venv:
    #   - if a 4th 'import_mod' field is given, check by importing it (correct for
    #     pip LIBRARIES like jsbeautifier/patchright that have no CLI on PATH), else
    #   - fall back to locating the CLI binary in the project venv.
    # NOTE: there is no pyproject.toml, so `uv run --project .` would error. We
    # are still inside the activated venv, so `uv run --active` resolves the
    # exact environment `uv pip install` wrote to. (Plain `uv run` would miss it:
    # uv only auto-discovers a venv named `.venv`, and ours is $VENV_NAME.)
    if [[ "$method" == uv\ pip\ install* ]]; then
        if [ -n "$import_mod" ]; then
            if uv run --active python -c "import $import_mod" >/dev/null 2>&1; then
                ok "$name (in uv venv)"
                continue
            fi
        elif uv run --active which "$bin" >/dev/null 2>&1; then
            ok "$name (in uv venv)"
            continue
        fi
    fi
    miss "$name  →  $method"
    # warn once if a go install is needed but Go is absent
    if [[ "$method" == go\ install* ]] && ! command -v go >/dev/null 2>&1 && [ "$GO_WARNED" -eq 0 ]; then
        warn "Go isn't installed, 'go install' tools will fail. Install Go: sudo apt install -y golang-go"
        GO_WARNED=1
    fi
    if ask "install $name now?"; then
        say "installing $name…"
        if eval "$method"; then ok "$name installed"; else
            warn "$name install failed, install it manually: $method"
            STILL_MISSING+=("$name"); fi
    else
        STILL_MISSING+=("$name")
    fi
done

# testssl.sh, special (git clone + symlink, not a package)
if command -v testssl.sh >/dev/null 2>&1; then
    ok "testssl.sh"
else
    miss "testssl.sh  →  git clone + symlink"
    if ask "clone testssl.sh and symlink it into /usr/local/bin now?"; then
        if git clone --depth 1 https://github.com/drwetter/testssl.sh /opt/testssl.sh 2>/dev/null; then
            sudo ln -sf /opt/testssl.sh/testssl.sh /usr/local/bin/testssl.sh && ok "testssl.sh installed" \
                || warn "symlink failed"
        else
            warn "clone failed, do it manually"; STILL_MISSING+=("testssl.sh")
        fi
    else
        STILL_MISSING+=("testssl.sh")
    fi
fi

# feroxbuster, special: there is NO official Debian/Ubuntu apt repo (the apt
# package is Kali-only), so use the project's install-nix.sh into ~/.local/bin
# (already on nigredo's PATH), no sudo needed.
_FEROX_URL="https://raw.githubusercontent.com/epi052/feroxbuster/main/install-nix.sh"
if command -v feroxbuster >/dev/null 2>&1; then
    ok "feroxbuster"
else
    miss "feroxbuster  →  install-nix.sh into ~/.local/bin"
    if ask "install feroxbuster (install-nix.sh -> ~/.local/bin) now?"; then
        mkdir -p "$HOME/.local/bin"
        if curl -sL "$_FEROX_URL" | bash -s "$HOME/.local/bin"; then
            ok "feroxbuster installed (~/.local/bin)"
        else
            warn "feroxbuster install failed; manual: curl -sL $_FEROX_URL | bash -s \$HOME/.local/bin"
            STILL_MISSING+=("feroxbuster")
        fi
    else
        STILL_MISSING+=("feroxbuster")
    fi
fi

# trufflehog, special: `go install ...@latest` is NOT supported (the project's
# README documents only the install script; the module has replace directives).
# Use the official scripts/install.sh into ~/.local/bin, no sudo.
_TRUFFLE_URL="https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh"
if command -v trufflehog >/dev/null 2>&1; then
    ok "trufflehog"
else
    miss "trufflehog  →  scripts/install.sh into ~/.local/bin"
    if ask "install trufflehog (official install.sh -> ~/.local/bin) now?"; then
        mkdir -p "$HOME/.local/bin"
        if curl -sSfL "$_TRUFFLE_URL" | sh -s -- -b "$HOME/.local/bin"; then
            ok "trufflehog installed (~/.local/bin)"
        else
            warn "trufflehog install failed; manual: curl -sSfL $_TRUFFLE_URL | sh -s -- -b \$HOME/.local/bin"
            STILL_MISSING+=("trufflehog")
        fi
    else
        STILL_MISSING+=("trufflehog")
    fi
fi

# FunnelWeb.py is BUNDLED with nigredo (ships in the package). cloud_enum is
# a standard installable tool (pip/apt). PartyOn.py is fetched from GitHub below
# and dropped at the tool root, where nigredo resolves it (like FunnelWeb.py).
say "Script tools:"
if [ -f "FunnelWeb.py" ]; then ok "FunnelWeb.py (bundled)"; else
    warn "FunnelWeb.py missing from package, fetch it from \
https://github.com/FulcanelliR/FunnelWeb (git clone, or download FunnelWeb.py \
plus its companion modules into this directory)"; fi
_CLOUDENUM_REPO="git+https://github.com/initstring/cloud_enum"
if command -v cloud_enum >/dev/null 2>&1 || command -v cloud-enum >/dev/null 2>&1 \
        || [ -f "cloud_enum.py" ]; then
    ok "cloud_enum"
elif command -v uv >/dev/null 2>&1; then
    # NOT on PyPI (the `cloud_enum`/`cloud-enum` names are a quarantined
    # placeholder), and not in apt. The maintained repo is uv-based, so install
    # it as a uv tool (lands a `cloud_enum` entry point on ~/.local/bin).
    miss "cloud_enum  →  uv tool install $_CLOUDENUM_REPO"
    if ask "install cloud_enum from GitHub (uv tool install) now?"; then
        if uv tool install "$_CLOUDENUM_REPO" >/dev/null 2>&1; then
            ok "cloud_enum installed (uv tool, on ~/.local/bin)"
        else
            warn "cloud_enum install failed; manual: uv tool install $_CLOUDENUM_REPO"
        fi
    else
        warn "cloud_enum skipped; install later: uv tool install $_CLOUDENUM_REPO"
    fi
else
    warn "cloud_enum not found. It is NOT on PyPI/apt (the pip name is a \
quarantined placeholder). Install uv, then: uv tool install $_CLOUDENUM_REPO"
fi
if [ -f "PartyOn.py" ]; then
    ok "PartyOn.py (at tool root)"
else
    # Fetch the repo once if we don't already have a local copy.
    if [ ! -f "PartyOn/PartyOn.py" ] && command -v git >/dev/null 2>&1; then
        say "Fetching PartyOn (breach/credential, DeHashed) from GitHub…"
        git clone --depth 1 https://github.com/FulcanelliR/PartyOn PartyOn >/dev/null 2>&1 \
            || warn "git clone of PartyOn failed"
    fi
    if [ -f "PartyOn/PartyOn.py" ]; then
        # nigredo resolves PartyOn.py at the tool root (like FunnelWeb.py), so drop a
        # copy here. PartyOn.py is a single self-contained script (no companion
        # imports), so the one file is all it needs.
        cp -f PartyOn/PartyOn.py ./PartyOn.py
        # nigredo hands the DeHashed key to PartyOn via the DEHASHED_API_KEY env var
        # (kept out of the command log). Stock PartyOn.py ignores the environment and
        # uses a hardcoded `apikey = "API Key"` placeholder, so its pre-flight probe
        # 401s and nothing runs. Rewrite that one line to read the env, falling back to
        # any key pasted into the file. Idempotent: only the untouched placeholder line
        # matches, so re-runs and hand-edited copies are left alone.
        sed -i 's/^apikey = "API Key"$/apikey = os.getenv("DEHASHED_API_KEY", "").strip() or "API Key"/' ./PartyOn.py
        ok "PartyOn ready -> ./PartyOn.py (reads DEHASHED_API_KEY from nigredo)"
    else
        warn "PartyOn.py not found, install git, or clone \
https://github.com/FulcanelliR/PartyOn into this directory manually"
    fi
fi

# RAM (ReSpray Automation Module): a Go binary built from GitHub. nigredo runs
# it as the optional last step and resolves 'ram' on PATH.
if command -v ram >/dev/null 2>&1; then
    ok "ram (RAM spray binary)"
elif ! command -v go >/dev/null 2>&1; then
    warn "go not found; install Go 1.21+, then: git clone \
https://github.com/FulcanelliR/RAM-ReSpray-Automation-Module- ~/tools/RAM && \
( cd ~/tools/RAM && go build -o ram . ) && cp ~/tools/RAM/ram ~/.local/bin/"
else
    say "Building RAM (ReSpray Automation Module) from GitHub…"
    _RAM_DIR="$HOME/tools/RAM"
    if [ ! -d "$_RAM_DIR/.git" ] && command -v git >/dev/null 2>&1; then
        git clone --depth 1 https://github.com/FulcanelliR/RAM-ReSpray-Automation-Module- "$_RAM_DIR" >/dev/null 2>&1 \
            || warn "git clone of RAM failed"
    fi
    if [ -d "$_RAM_DIR" ]; then
        mkdir -p "$HOME/.local/bin"
        # main is assumed at the repo root; if it lives in a subdir (e.g. cmd/ram),
        # change the '.' below to that path (e.g. ./cmd/ram).
        if ( cd "$_RAM_DIR" && go build -o ram . ) 2>/dev/null && [ -f "$_RAM_DIR/ram" ]; then
            cp -f "$_RAM_DIR/ram" "$HOME/.local/bin/ram" && ok "ram built -> ~/.local/bin/ram"
        else
            warn "RAM build failed; build it manually: cd $_RAM_DIR && go build -o ram ."
        fi
    else
        warn "RAM repo not present; clone \
https://github.com/FulcanelliR/RAM-ReSpray-Automation-Module- into $_RAM_DIR"
    fi
fi

# ---------------------------------------------------------- nigredo skill set
# nigredo ships its skill set (recon runbooks + offensive technique guides) in
# docs/skills/. These are PORTABLE: plain Markdown with YAML frontmatter, meant
# for ANY agent harness, not Claude-only (the "Claude-Red" name is just the
# upstream origin of the offensive guides). The tools the skills call are the
# ones nigredo itself installs, so the set is self-contained.
# Install them into your harness's skills directory. Default is ~/.claude/skills;
# set NIGREDO_SKILLS_DIR to point anywhere (another harness, a shared path).
# These are the CURATED copies: our own originals plus the Claude-Red complement
# (MIT, see THIRD_PARTY_LICENSES), with offensive-ai-security DEFANGED (live
# jailbreak payloads removed) and the internal handoff/harness/validate skills
# excluded, NOT a raw upstream clone. Non-destructive: a skill already present is
# left as-is (delete it and re-run to refresh).
say "Skills (portable runbooks + offensive guides, for any harness):"
_SKILLS_SRC="docs/skills"
_SKILLS_DST="${NIGREDO_SKILLS_DIR:-$HOME/.claude/skills}"
if [ ! -d "$_SKILLS_SRC" ]; then
    warn "$_SKILLS_SRC not found, run ./setup.sh from the nigredo repo root to install skills"
elif ask "install the bundled skill set into $_SKILLS_DST now (set NIGREDO_SKILLS_DIR for a different harness)?"; then
    mkdir -p "$_SKILLS_DST"
    _sk_inst=0; _sk_have=0
    for _d in "$_SKILLS_SRC"/*/; do
        [ -f "${_d}SKILL.md" ] || continue
        _name="$(basename "$_d")"
        if [ -e "$_SKILLS_DST/$_name" ]; then _sk_have=$((_sk_have+1)); continue; fi
        if cp -r "$_d" "$_SKILLS_DST/$_name"; then _sk_inst=$((_sk_inst+1)); fi
    done
    ok "skills: $_sk_inst installed, $_sk_have already present ($_SKILLS_DST)"
    [ "$_sk_have" -gt 0 ] && warn "existing skills left as-is; delete one in $_SKILLS_DST and re-run to refresh it"
else
    warn "skills skipped; later: mkdir -p $_SKILLS_DST && cp -r $_SKILLS_SRC/*/ $_SKILLS_DST/"
fi

# ----------------------------------------------- nmap raw-socket capability
# nigredo runs as a NORMAL USER (no sudo). Raw scans (-sS, stealth -sA/-sF/-sN/
# -sX, -sU, -O) need raw sockets, which normally means root. Instead of running
# the whole pipeline as root, grant JUST nmap the cap_net_raw capability, then
# the user runs nigredo with no sudo and nothing can be escalated to root.
# NOTE: apt replaces the nmap binary on upgrade and the capability is WIPED with
# it, so re-run this step (or ./setup.sh) after every nmap upgrade.
say "nmap raw-socket capability (lets nigredo run without sudo):"
_NMAP_BIN="$(command -v nmap 2>/dev/null)"
if [ -z "$_NMAP_BIN" ]; then
    warn "nmap not installed yet, skipping capability grant (install nmap, then re-run ./setup.sh)"
elif ! command -v setcap >/dev/null 2>&1 || ! command -v getcap >/dev/null 2>&1; then
    miss "getcap/setcap missing (package libcap2-bin)."
    if ask "install libcap2-bin now?"; then
        sudo apt install -y libcap2-bin >/dev/null 2>&1 && ok "libcap2-bin installed" \
            || warn "libcap2-bin install failed, install it, then re-run ./setup.sh"
    fi
fi
_NMAP_BIN="$(command -v nmap 2>/dev/null)"
if [ -n "$_NMAP_BIN" ] && command -v getcap >/dev/null 2>&1; then
    # getcap may report on the resolved real file; follow the symlink so the
    # check matches what setcap writes to.
    _NMAP_REAL="$(readlink -f "$_NMAP_BIN" 2>/dev/null || echo "$_NMAP_BIN")"
    if getcap "$_NMAP_REAL" 2>/dev/null | grep -q cap_net_raw; then
        ok "nmap already has cap_net_raw ($_NMAP_REAL)"
    else
        warn "nmap lacks cap_net_raw, raw scans would fall back to a connect scan."
        if ask "grant nmap cap_net_raw now (sudo setcap on $_NMAP_REAL)?"; then
            if sudo setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip "$_NMAP_REAL"; then
                ok "granted, nigredo runs raw scans as a normal user (re-apply after nmap upgrades)"
            else
                warn "setcap failed, grant it manually: sudo setcap \
cap_net_raw,cap_net_admin,cap_net_bind_service+eip $_NMAP_REAL  (or run nigredo under sudo)"
            fi
        else
            warn "skipped, run nigredo under sudo, or grant later: sudo setcap \
cap_net_raw,cap_net_admin,cap_net_bind_service+eip $_NMAP_REAL"
        fi
    fi
fi

# ------------------------------------------------------ 3. sudo/PATH symlinks
# OPTIONAL fallback: with the nmap capability above, nigredo runs as a normal
# user and Go tools in ~/go/bin resolve normally, no symlinks needed. These
# symlinks only matter if you deliberately run nigredo under sudo (where Go
# tools in ~/go/bin fall off root's PATH).
say "Sudo PATH fix (only needed if you run under sudo):"
NEED_LINK=()
for b in subfinder shuffledns dnsx nuclei ffuf feroxbuster gitleaks trufflehog sns; do
    src="$(command -v "$b" 2>/dev/null)"
    [ -n "$src" ] && [ ! -e "/usr/local/bin/$b" ] && NEED_LINK+=("$b|$src")
done
if [ "${#NEED_LINK[@]}" -gt 0 ]; then
    warn "${#NEED_LINK[@]} Go tool(s) not in /usr/local/bin, they'll be invisible under sudo."
    if ask "symlink them into /usr/local/bin so they work under sudo?"; then
        for entry in "${NEED_LINK[@]}"; do
            IFS='|' read -r b src <<< "$entry"
            sudo ln -s "$src" "/usr/local/bin/$b" && ok "linked $b" || warn "link $b failed"
        done
    fi
else
    ok "Go tools already resolve under sudo (or none installed yet)"
fi

# ------------------------------------------------------------------- summary
echo
say "Setup summary:"
ok "venv: source $VENV_NAME/bin/activate"
if [ "${#STILL_MISSING[@]}" -eq 0 ]; then
    ok "all external tools present"
else
    warn "still missing: ${STILL_MISSING[*]}"
fi
if [ "${#SUDO_NOTES[@]}" -gt 0 ]; then
    echo
    warn "No terminal to answer a sudo password prompt, so these privileged steps \
were SKIPPED. Run them yourself (copy-paste), then re-run ./setup.sh if needed:"
    for _c in "${SUDO_NOTES[@]}"; do echo "      $_c"; done
fi
echo
say "Next:  ./nigredo.sh init"

# ---- external tools ----
# For the full external toolset (subfinder, nuclei, ffuf, feroxbuster, gitleaks,
# trufflehog, cloud-enum, jsluice, patchright, serpapi, etc.), use the built-in
# interactive installer, which knows the exact install command for each and
# handles Go PATH setup. The wrapper routes it THROUGH uv so it installs into
# THIS venv (and as your user, so `go install` lands in ~/go/bin, not /root):
#
#     ./nigredo.sh tools
#     # (wraps: uv run --active python run.py install-missing)
#
echo ""
echo "[setup] For external tools, run:  ./nigredo.sh tools"
