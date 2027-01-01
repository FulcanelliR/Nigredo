# nigredo — setup, privilege model, and API keys

Target platform: **Kali/Debian-family Linux**. No root needed to run (nmap gets one capability
instead — see below).

## Install

```bash
./setup.sh            # create the uv venv, install Python deps, offer to install each tool
chmod +x nigredo.sh   # once, after unzipping (zip drops the +x bit)
```

`setup.sh`:
1. Creates a `uv` virtualenv `nigredo-venv` (falls back to `python -m venv`).
2. Installs Python deps from `requirements.txt`; verifies critical imports (aiohttp/aiofiles/patchright/dns).
3. Installs **Patchright** (undetected Chromium, + Chrome for `--stealth`) and `xvfb` (invisible `--stealth` display).
4. Checks every external tool; for each missing one, **offers to run its install command** (`[Y/n]` per tool).
   Flags: `--yes`/`-y` auto-accepts; `--check-only` reports without installing.
5. Fetches the bundled script tools: **FunnelWeb.py** (ships in the package), **cloud_enum**, and
   **PartyOn** (git-cloned, patched to read the DeHashed key from the environment).
6. Offers to grant nmap the `cap_net_raw` capability so the pipeline runs as your normal user.

Re-run the installer anytime with `./nigredo.sh tools` (alias `install-missing`).

### External tools by category
- **Go:** subfinder, shuffledns, dnsx, nuclei, ffuf, trufflehog, sns, jsluice
- **apt:** feroxbuster, gitleaks, nmap, dnsrecon, dnstwist, dig (dnsutils), git, ssh-audit, exiftool
- **npm:** retire (retire.js) · **pip:** semgrep, jsbeautifier
- **Special:** testssl.sh (git clone + symlink), FunnelWeb.py (bundled), PartyOn.py (auto-cloned)

## Privilege model (why a run may hard-stop before scanning)

nmap's raw scans (`-sS`, stealth, `-sU`, `-O`) need raw sockets. Rather than run everything as root,
`setup.sh` grants **only nmap** the capability, so nigredo runs as the normal user — nothing
escalates, subfinder reads *your* `~/.config` keys, and output files are owned by you:

```bash
sudo setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip $(which nmap)
```

**Re-apply this after every nmap upgrade** (apt replaces the binary and wipes the capability). A
run-time preflight **hard-stops the run** (printing the exact `setcap` command) if the capability is
missing — fix it then re-run. You *can* run under `sudo` instead (capability moot); then
`setup.sh`'s optional `/usr/local/bin` symlinks keep Go tools (`~/go/bin`) on root's stripped PATH.

## API keys

Set in `recon_config.json` or as environment variables (**env wins**). **Every tool works without
its key — it just skips that source.** Optional per-tool `*_credit_cap` fields default to uncapped;
a credit ledger tracks and reports API spend regardless.

| Env var | Config field | Used by |
|---|---|---|
| `SERPAPI_KEY` | `serpapi_key` | fileenum, LinkThief, Snyk enrichment |
| `SNOV_CLIENT_ID` / `SNOV_CLIENT_SECRET` | — | SnovFall (Snov.io) |
| `GRAYHAT_API_KEY` | `grayhat_api_key` | buckets (GrayHatWarfare) |
| `SHODAN_API_KEY` | `shodan_api_key` | Shodan host lookup / on-demand scan (InternetDB is free, no key) |
| `PDCP_API_KEY` | `cvemap_api_key` | cvemap (ProjectDiscovery Cloud; relieves rate limits) |
| `GITHUB_TOKEN` | `github_token` | trufflehog, gitleaks |
| `DEHASHED_API_KEY` | `dehashed_api_key` | PartyOn (DeHashed) |

### Which keys to set up first
Free/cheap first — these widen coverage the most. Confirm billing against each provider's live page
(the models change, and prices are not listed here):
- **GitHub PAT** (free) — trufflehog/gitleaks org scanning + higher rate limits — github.com/settings/tokens
- **ProjectDiscovery Cloud / PDCP** (free) — cvemap without aggressive throttling; Chaos subdomain data — cloud.projectdiscovery.io
- **Shodan** — host lookups + on-demand scans (InternetDB needs no key) — account.shodan.io/register
- **SerpAPI** — Google dorking (fileenum) + LinkedIn email enum (LinkThief) — serpapi.com/pricing
- **Snov.io** — domain email enumeration — snov.io/pricing
- **GrayHatWarfare** — cloud bucket/file search — grayhatwarfare.com/packages
- **DeHashed** (paid, recurring for API) — breach/credential lookup via PartyOn — dehashed.com/api

### subfinder's own key store (separate, high value)
subfinder keeps its OWN passive-source keys — nigredo does not manage them, and populating that
store is one of the cheapest coverage wins (many sources give free keys). Keys live in
`~/.config/subfinder/provider-config.yaml` (run `subfinder` once to generate the template). Sources
with free keys include Shodan, Chaos (PDCP), VirusTotal, Censys, SecurityTrails, GitHub
(Censys/PassiveTotal use a composite `id:secret`). See subfinder's provider-config docs for the
current source list and formats.
