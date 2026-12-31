# Nigredo — Safe Practice Targets (learning on-ramp)

A short, sanctioned set of practice targets for learning to drive Nigredo, each
mapped to the stage it exercises. Use these to see a stage light up with real
output before you run a live engagement.

## Rule zero: authorization first

Never point Nigredo's **active** engine (`--with-scan` / phase-0) at anything
you do not own or lack **written** authorization to test. The hosts below are
public targets whose owners *explicitly permit* testing — but each has its own
limits, and those limits are the authorization. Respect them. For a full
active-pipeline run, prefer a **local lab you control** (bottom of this page):
you own it, so there is nothing to authorize.

Verify each target's current terms yourself before using it — owners can change
or withdraw them.

## Public targets (owner-sanctioned)

| Target | Exercises (Nigredo stage) | Sanctioned by | Limits / notes |
|---|---|---|---|
| `scanme.nmap.org` | `portscan` (nmap sweep/deep) | The Nmap Project | **Nmap scanning only** — no exploits or DoS. Keep to **~a dozen scans/day**. Abuse gets it taken down. |
| `zonetransfer.me` (NS `nsztm1`/`nsztm2.digi.ninja`) | `dns-mail` (AXFR / record audit) | Robin Wood (DigiNinja) | Deliberately zone-transfer-open for teaching. `dig axfr zonetransfer.me @nsztm1.digi.ninja`. |
| `badssl.com` (+ its subdomains) | `tls-ssh` (TLS posture) | Chromium | Serves deliberately broken certs/configs. Subdomains can change without notice. |
| `testphp.vulnweb.com`, `testasp.vulnweb.com`, `testaspnet.vulnweb.com` | `web-probe`, `content-discovery`, `nuclei`, `crawl` | Acunetix | Intentionally insecure apps published for tool testing. |
| `flaws.cloud`, `flaws2.cloud` | `buckets` / cloud-storage enum | Scott Piper | AWS-misconfiguration CTF (Attacker + Defender tracks). |

## Local labs (you own them → full active pipeline, nothing to authorize)

These run on your own machine, so the whole active chain (nmap → probe → httpx
→ nuclei → ffuf → feroxbuster → testssl) is fair game with no remote
authorization question.

- **Metasploitable 2**, **OWASP Juice Shop**, **DVWA** — deliberately
  vulnerable VMs/apps. Run locally; give a loopback container a resolvable name
  with `<ip>.nip.io` so host validation feeds the web chain (see the operator
  field notes, "coverage gotchas").
- **`leaky-repo`** (and similar fixture repos) — clone locally to exercise the
  `github` secret-scan stage against planted secrets, no remote host involved.

## What to confirm before any run

1. The target is on this list (or you have written authorization for it).
2. You are inside that target's stated limits (e.g. scanme's per-day cap).
3. You are running the stage the target is meant for — don't aim the active web
   chain at a host published only for DNS or TLS practice.

---
Targets and limits were checked against each owner's own statement; verify
current terms yourself before use.
