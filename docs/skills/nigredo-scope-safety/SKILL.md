---
name: nigredo-scope-safety
description: >-
  The authorization/scope rules that keep a Nigredo run from touching anything you don't own:
  passive-domains vs active-targets separation, the scope guard, owned-only active scanning,
  discovered-not-scanned origins, read-only apiroute. Use before launching any active scan.
---
# Nigredo scope safety
- **`domains.txt` = PASSIVE engine** (recon1/2: OSINT over search/DNS/crt.sh). It never sends traffic to the target's own servers — safe for real clients. NOT gated by the scope guard because it isn't scanning.
- **`targets.txt` = ACTIVE scan scope** (phase-0). The scope guard validates every active target against this allowlist (`[scope] N targets validated against allowlist`). Only hosts you OWN / are explicitly authorized to actively scan go here (e.g. an owned lab droplet).
- Active phase-0 runs ONLY with `--with-scan` (or a campaign run). Plain `recon` = passive + email only.
- **Mixing a real client + an owned lab in one run:** client apex → `domains.txt`; owned IP → `targets.txt`. The active engine structurally cannot reach the passive-only domain.
- **Always `--dry-run` first** and confirm the phase-0 target list = ONLY your owned scope before dropping `--dry-run`.
- **Discovered-not-scanned:** the `origin` stage surfaces candidate origin IPs but tags them DISCOVERED-NOT-SCANNED — report them, never actively probe them (`--validate` off by default; it would bypass the CDN to hit the origin directly).
- **apiroute** replays discovered API routes READ-ONLY by default (GET/HEAD/OPTIONS; writes only with explicit opt-in + a warning). Never rate-probe or scan third parties for calibration — owned targets + published numbers only.
