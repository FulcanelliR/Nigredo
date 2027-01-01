---
name: nigredo-credits
description: >-
  Steward Nigredo's paid-API spend: the per-API credit ledger + caps, which stages cost what,
  and the free fallbacks that spare quota. Use before a run that touches paid providers, or to set caps.
---
# Nigredo credit stewardship
- **Per-API caps** (`*_credit_cap`, default ~100, PER-CLIENT) are ON by default so an unconfigured run can't overspend: `serpapi_credit_cap`, `snov_credit_cap`, `grayhat_credit_cap`, `shodan_credit_cap`. Tighten for a demo (e.g. serpapi 30). Each client in a campaign meters its own `.api_credits.json`.
- **Cost by stage:** salt (SerpApi filetype dorks, a few/credits), **mercurius** (SerpApi LinkedIn harvest — `--max-results` UNCAPPED, so the cap is what bounds it), origin (SecurityTrails historical-A = **1 credit**/domain; VirusTotal passive-DNS = FREE), subfinder+ST (1 credit/domain), buckets (GrayHatWarfare), partyon (DeHashed per lookup; stage-1 ≈ 1), snov (SnovFall).
- **SecurityTrails** = 50 queries/month free. Spend on the high-value origin historical-A (finds pre-CDN origin IPs crt.sh/current DNS miss) + subfinder subdomains (~1 each). Keep reverse-IP / associated-domains OPT-IN. Check quota free via `/v1/ping` + `/v1/account/usage` (don't count).
- **Free fallbacks spare quota:** DuckDuckGo (keyless), VirusTotal passive-DNS, Wayback CDX, crt.sh, Shodan InternetDB. The seam auto-selects serpapi first then alternates.
- Keys are **ENV/CONFIG only**, never in code or a bundle. Never rate-probe third parties to "measure" — owned targets + published tiers only.
