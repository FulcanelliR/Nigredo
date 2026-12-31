# Third-Party Notices

nigredo is distributed under the GNU AGPL-3.0-or-later (see `LICENSE`). It also
incorporates, or derives data and patterns from, the projects listed below. Each
is used under its own license, reproduced or linked here. Where a source is also
named in the relevant module's docstring or header, this file supplies the
copyright and permission text that the license requires on redistribution.

------------------------------------------------------------------------
Component: gitleaks secret-detection ruleset
Used in:   secret_scan.py (regex patterns, entropy thresholds, keyword prefilters)
Source:    https://github.com/gitleaks/gitleaks
License:   MIT

  MIT License

  Copyright (c) 2019 Zachary Rice

  Permission is hereby granted, free of charge, to any person obtaining a copy
  of this software and associated documentation files (the "Software"), to deal
  in the Software without restriction, including without limitation the rights
  to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
  copies of the Software, and to permit persons to whom the Software is
  furnished to do so, subject to the following conditions:

  The above copyright notice and this permission notice shall be included in all
  copies or substantial portions of the Software.

  THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
  IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
  FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
  AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
  LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
  OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
  SOFTWARE.

------------------------------------------------------------------------
Component: SecretFinder regex patterns (two vendor key formats)
Used in:   secret_scan.py, FunnelWeb.py
Source:    https://github.com/m4ll0k/SecretFinder
License:   GPL-3.0. Full text: https://www.gnu.org/licenses/gpl-3.0.txt
           GPLv3 section 13 permits the combination with AGPL-3.0, so there is
           no license conflict with nigredo's own license.

------------------------------------------------------------------------
Component: cloud_enum bucket-name mutation list (curated subset)
Used in:   prima_materia/cloud_enum_mutations_basic.txt
Source:    https://github.com/initstring/cloud_enum (enum_tools/fuzz.txt)
License:   MIT, Copyright (c) 2022 initstring
           (full MIT permission text as reproduced for gitleaks above)

------------------------------------------------------------------------
Component: MailFail DKIM selector list
Used in:   dkim_selectors.txt and prima_materia/__main__.py (_DEFAULT_DKIM_SELECTORS)
Source:    https://github.com/ACK-J/MailFail (DKIM_Selectors.txt)
License:   AGPL-3.0-or-later. Full text: https://www.gnu.org/licenses/agpl-3.0.txt

------------------------------------------------------------------------
Component: SecLists wordlists (raft directory/file lists and selector/password
           lists used by the content-discovery and auth stages)
Used in:   wordlist_select.py / ext_select.py (SecLists paths); installed by setup.sh
Source:    https://github.com/danielmiessler/SecLists
License:   MIT, Copyright (c) Daniel Miessler, Jason Haddix, g0tmi1k
           (full MIT permission text as reproduced for gitleaks above)

------------------------------------------------------------------------
Component: Assetnote wordlists (per-technology content-discovery lists)
Used in:   installed by setup.sh (opt-in heavy second content-discovery pass)
Source:    https://github.com/assetnote/wordlists  (https://wordlists.assetnote.io/)
License:   Apache License 2.0, Copyright (c) 2020 Assetnote
           Full text: https://www.apache.org/licenses/LICENSE-2.0

------------------------------------------------------------------------
Component: First-name and surname frequency lists (name-recovery data)
Used in:   prima_materia/names_first.txt, prima_materia/names_surnames.txt (azoth.py)
Source:    First names -- U.S. Social Security Administration, Popular Baby Names
           (https://www.ssa.gov/oact/babynames). Surnames -- U.S. Census Bureau,
           Frequently Occurring Surnames from the 2010 Census
           (https://www2.census.gov/topics/genealogy/2010surnames/).
License:   Public domain (U.S. Government works); credited as the data source.

------------------------------------------------------------------------
Acknowledgment: external tools invoked by nigredo (NOT bundled; the operator
installs each via setup.sh and it runs under its own license). nigredo only
orchestrates them and parses their output, the scanning credit is theirs:

  nmap (nmap.org); the ProjectDiscovery suite -- subfinder, dnsx, shuffledns,
  nuclei, httpx, katana, vulnx (github.com/projectdiscovery); ffuf
  (github.com/ffuf/ffuf); feroxbuster (github.com/epi052/feroxbuster); gau
  (github.com/lc/gau); gitleaks (github.com/gitleaks/gitleaks); trufflehog
  (github.com/trufflesecurity/trufflehog); jsluice (github.com/BishopFox/jsluice);
  nomore403 (github.com/devploit/nomore403); sns (github.com/sw33tLie/sns);
  shortscan (github.com/bitquark/shortscan); cloud_enum
  (github.com/initstring/cloud_enum); testssl.sh (github.com/drwetter/testssl.sh);
  retire.js (github.com/retirejs/retire.js); dnsrecon; dnstwist; semgrep;
  exiftool (exiftool.org).

Acknowledgment: data sources / APIs queried (the operator supplies the keys):
  Shodan / InternetDB, DeHashed (via PartyOn), SerpAPI, Snov.io, SecurityTrails,
  Censys, ProjectDiscovery Chaos, GitHub, and the passive URL sources gau draws
  on (Wayback Machine, Common Crawl, AlienVault OTX, URLScan).

Acknowledgment: the Microsoft 365 user-realm check used for passive provider
detection (augury.py) is a widely documented security-research
technique (the getuserrealm realm-type lookup); nigredo performs only the
passive, unauthenticated query.
------------------------------------------------------------------------
