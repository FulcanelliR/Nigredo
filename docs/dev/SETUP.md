# nigredo, setup

## Quick start

```bash
./setup.sh                       # create the venv, install Python deps, then
                                 # OFFER to install each missing external tool [Y/n]
chmod +x nigredo.sh              # once, after unzipping (zip drops the +x bit)
./nigredo.sh init                # set up the engagement + enter targets
./nigredo.sh start               # start the run
```

The `nigredo.sh` launcher runs the pipeline **as your normal user** inside the
`uv` virtualenv, no sudo. Raw nmap scans work because `setup.sh` grants nmap
the `cap_net_raw` capability (see below). To adjudicate a finished run:

```bash
./nigredo.sh adjudicator --folder results/<engagement>              # full
./nigredo.sh adjudicator --folder results/<engagement> --audit-only # verdict only
```

## What setup.sh does

1. **Creates a `uv` virtualenv** named `nigredo-venv` (falls back to `python -m
   venv` if `uv` isn't installed, it'll tell you how to get uv).
2. **Installs the Python dependencies** from `requirements.txt` into the venv.
3. **Installs the Playwright browser** (Chromium) that FunnelWeb needs.
4. **Checks every external tool** and, for each missing one, **offers to run its
   Kali install command right then**, you answer [Y/n] per tool.
5. **Grants nmap the `cap_net_raw` capability** (ask-gated) so raw scans run
   without root. Installs `libcap2-bin` if `setcap`/`getcap` are missing.
6. **Offers an optional `/usr/local/bin` symlink fix** for the Go tools, only
   needed if you deliberately run under `sudo` (where `~/go/bin` falls off PATH).

## setup.sh flags

| Flag | Effect |
|------|--------|
| *(none)* | interactive, offers each install/symlink as it's found [Y/n] |
| `--yes` / `-y` | auto-accept every install/symlink prompt (no questions) |
| `--check-only` | only report what's present/missing, install nothing |

## Why the venv

The pipeline pulls in a fair number of Python packages. A virtualenv keeps that
isolated from your system Python, no version conflicts. `uv` is used because
it's fast and it's the project's workflow. The venv is named `nigredo-venv` (not
`nigredo`) to avoid a folder-vs-venv name collision.

## The privilege model, no sudo, nmap gets a capability

nmap's raw scans (`-sS`, stealth `-sA/-sF/-sN/-sX`, `-sU`, `-O`) need raw
sockets, which normally means root. Running the **whole** pipeline as root is a
needless escalation risk (external tools resolved from your user-writable
`~/go/bin` would run as root). So nigredo instead grants **only nmap** the
capability it needs and runs everything as your user:

```bash
sudo setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip $(which nmap)
```

`setup.sh` does this for you (ask-gated). With it in place:

- `nigredo.sh` runs as **you**: nothing can be escalated to root.
- `subfinder` reads **your** `~/.config/subfinder/provider-config.yaml` keys
  (under sudo it would read `/root/.config` instead, a common gotcha).
- Output files are owned by you, not root.

At run time nigredo passes nmap `--privileged` on raw scans so it uses the
capability as a non-root user, and a **preflight check hard-stops the run**
(printing the exact `setcap` command) before any scanning if the capability is
missing, so a missing prerequisite fails fast at the start instead of nmap
erroring deep into the run or silently degrading to a connect scan. (It also
stops if it can't verify the capability because `getcap` is absent; install
`libcap2-bin` or run under sudo.) Running as root or with `--dry-run` skips the
check.

> **Re-apply after every nmap upgrade.** `apt` replaces the nmap binary and the
> capability is wiped with it. Re-run `./setup.sh` (or the `setcap` line above).

### Running under sudo instead (optional fallback)

You can still run under root if you prefer (the capability is then moot):

```bash
sudo -E env "PATH=$PATH" ./nigredo.sh start
```

In that case `sudo` resets PATH and Go tools in `~/go/bin` fall off it, so
`setup.sh`'s optional `/usr/local/bin` symlink step (step 6) keeps them
resolvable on root's PATH. Note the escalation caveat above applies only on this
path, the default no-sudo path is safe by construction.

## Tools you supply yourself (script-path)

Not auto-installable, set their path in `recon_config.json`:

- **PartyOn.py**: `partyon_script` (phase 2 breach/credential lookup)
- **FunnelWeb-RV5.py**: `funnelweb_script` (phase 1 crawler)
- **cloud_enum.py**: `cloud_enum_script` (phase 1 bucket brute-force)

## External tools by category

**Go tools:** subfinder, shuffledns, dnsx, nuclei, ffuf, feroxbuster, gitleaks,
trufflehog, sns, katana, gau, nomore403
**System tools:** nmap, dnsrecon, dnstwist, dig (dnsutils), git, testssl.sh,
ssh-audit, exiftool, libmagic

## API keys (set in `recon_config.json` or as env vars)

SERPAPI_KEY, SNOV_CLIENT_ID, SNOV_CLIENT_SECRET, GRAYHAT_API_KEY, GITHUB_TOKEN,
DEHASHED_API_KEY (PartyOn prompts and offers to save on first run if unset).

## The uv details (what the launcher does under the hood)

Deps live in a uv venv named `nigredo-venv`. `uv run` only auto-discovers a
`.venv`, so the launcher first activates `nigredo-venv`, then runs through uv
with `--active` (prefer the active venv), as your user:

```bash
source nigredo-venv/bin/activate
uv run --active python run.py engagement-init
uv run --active python run.py engagement
uv run --active python -m prima_materia.adjudicator --folder <path>
```

`nigredo.sh` does the activation and runs exactly these for you.

### If you use the sudo fallback: making `sudo uv` work (secure_path)

Only relevant when you deliberately run under sudo. Kali's sudo uses a locked
`secure_path` that ignores your user dirs, so `sudo uv` may say "command not
found" even when uv is installed. Two fixes:

- **Full path:** `sudo /home/<user>/.local/bin/uv run --active python run.py ...`
  (with `nigredo-venv` activated)
- **Permanent (on a pentest VM):** symlink uv into `/usr/local/bin`
  (`sudo ln -s $(which uv) /usr/local/bin/uv`), then add `:/usr/local/bin` to the
  `secure_path=` line via `sudo visudo`. On a single-user/disposable pentest VM
  this is safe, `/usr/local/bin` is root-owned (not user-writable), so it adds
  no privilege-escalation vector and is a standard secure_path entry anyway.
