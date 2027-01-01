---
name: nigredo-dns-mail
description: >-
  Nigredo DNS + mail-posture stages: dnsrecon, dnstwist, dkim, record_audit (SPF/DMARC/DNSSEC), asnmap.
  Use when running/validating these passive stages or reading their findings.
---
# Nigredo DNS / mail posture
- **dnsrecon** — enumerate DNS records (A/MX/NS/TXT/SRV), attempt zone transfer.
- **dnstwist** — typosquat / lookalike-domain permutations (phishing-infra discovery) with DNS/MX checks.
- **dkim** — probe common DKIM selectors; flag missing/weak keys.
- **record_audit** — mail/DNS security posture: SPF (missing/`+all`/too-many-lookups), DMARC
  (missing/`p=none`), DNSSEC, MX sanity. The "is this domain spoofable" sheet.
- **asnmap** — map the org's IPs → ASN → owned netblocks (feeds buckets/cloud_enum + origin context).
All passive OSINT over the recon domains — no active traffic to the target.
