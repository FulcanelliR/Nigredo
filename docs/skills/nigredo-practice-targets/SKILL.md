---
name: nigredo-practice-targets
description: >-
  Sanctioned public and local targets for exercising a Nigredo stage safely without a real
  engagement. Use when asked to try, demo, or smoke-test a stage and there is no written
  authorization for a real host.
---
# Nigredo practice targets

Sanctioned targets for exercising a Nigredo stage safely (demos, learning, a
smoke test of one stage). Load this when asked to "try", "demo", or "test" a
stage without a real engagement authorization.

## Hard rules

- **Authorization is the scope.** The active engine (`--with-scan`, phase-0)
  may point ONLY at a host you own or have WRITTEN authorization for. The public
  targets below are the sole exceptions, and each one's stated limit *is* its
  authorization — stay inside it.
- **Never generalize.** A target sanctioned for one stage is not sanctioned for
  another, and this list does not extend to any other host.
- **Prefer a local lab** for a full active pipeline (you own it → no remote
  authorization question).
- No exploitation or DoS against any public practice target — reconnaissance /
  scanning only.

## Public targets (stage -> target -> limit)

- **portscan** -> `scanme.nmap.org` — Nmap Project. Nmap scanning only; **~12
  scans/day max**; no exploits/DoS.
- **dns-mail (AXFR)** -> `zonetransfer.me` (NS `nsztm1`/`nsztm2.digi.ninja`) —
  DigiNinja; deliberately zone-transfer-open.
- **tls-ssh** -> `badssl.com` + subdomains — Chromium; broken-cert test site,
  subdomains may change.
- **web-probe / content-discovery / nuclei / crawl** -> `testphp.vulnweb.com`,
  `testasp.vulnweb.com`, `testaspnet.vulnweb.com` — Acunetix intentional apps.
- **buckets / cloud-enum** -> `flaws.cloud`, `flaws2.cloud` — Scott Piper AWS CTF.

## Local labs (own them -> full pipeline)

Metasploitable 2 / OWASP Juice Shop / DVWA (give a loopback container a name via
`<ip>.nip.io`); `leaky-repo` cloned locally for the `github` secret-scan stage.

## Before running

Confirm: (1) target is on this list or you hold written authorization; (2) you
are within its limit; (3) you are running the stage the target is published for.
Owners can change terms — treat this list as a starting point, not a guarantee.
