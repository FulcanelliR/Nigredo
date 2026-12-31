---
name: nigredo-remediation
description: >-
  Nigredo remediation advisor: per-finding fix guidance (internal leak -> plug the source;
  breach-sourced -> invalidate and harden), each step sourced to the current RFC or vendor doc.
  Advice only; runs no tool and changes no client system. Use after triage (nigredo-interpret).
---
# Nigredo remediation advisor

Use this after triage (see `nigredo-interpret`), when the operator wants, for each
finding, what to tell the client to DO about it. This skill produces remediation
advice only: it changes no scan, runs no tool, and never touches a client system.
Read the findings from the artifacts (the report workbook and `run_summary.json`),
never from memory. The guidance below is a sourced starting point; the operator
tailors it to the client's stack and the engagement's rules of engagement, and
cites the source so the client can verify.

Research current as of 2026-12-26. Several governing documents changed recently and
are reflected below (DMARC is now RFC 9989, DNSSEC algorithm guidance moved to the
IANA registry per RFC 9904, NIST SP 800-81r3 and SP 800-63B-4 are the current
editions). Re-check a citation before printing it verbatim.

## The one decision that splits everything: who controls the source?

Every exposure Nigredo surfaces is one of two kinds, and the right advice differs:

- **Internal leak (the client controls the source).** The information is exposed from
  the client's own systems: a secret in their repository, an open storage bucket,
  source served instead of executed, a document on their public site, a weak DNS or
  email record, a dangling subdomain. The fix is to PLUG THE SOURCE: correct the
  exposure, rotate anything that was exposed, and prevent recurrence.
- **Breach-sourced exposure (the client does NOT control the source).** The
  information came from, or also appears in, a third-party data breach: employee
  credentials returned by a breach-data lookup. The copy sits outside the client's
  control and cannot be recalled, so there is no source to plug. The response is to
  assume the credential is compromised, change what the client still relies on, and
  harden against reuse.

Decide per finding. Ask: does the client own or control the place the data was
found? If yes, internal-leak path. If it sits in an external breach corpus, breach
path. If the SAME value appears in both (for example a password found in the
client's repo that is also in a breach list), do both, and understand that fixing
the internal source does not make the breached copy safe: it must still be rotated
and treated as public.

A note on honesty: for breach-sourced items, do not tell the client the leak can be
"removed" or "taken down." It cannot. Even for an internal leak that has been cloned
or indexed, removing the original does not recall the copies (GitHub states removed
commits "may still be accessible elsewhere"; a file pulled from a site can persist in
search caches). The honest advice is always: invalidate what was exposed, then reduce
what the exposure can still reach.

## Internal leaks: plug the source

### Secrets committed to a Git repository (trufflehog / gitleaks; Secrets sheet)

The leak: a live credential in Git history. Assume it is compromised the moment it
was committed; removing it from the latest commit does not undo exposure, because
clones, forks, and cached views persist.

Plug it, in order:
1. **Revoke or rotate the credential first**, at the provider. This is the step that
   actually closes the exposure; do it before any history cleanup. (The cleartext for
   each candidate is in Nigredo's local `github_secrets_<org>.txt` sidecar, not the
   shareable workbook.)
2. **Only then decide whether to rewrite history.** GitHub's current guidance: once
   the secret is revoked or rotated you generally do NOT need to rewrite history, and
   rewriting is recommended only for data that cannot be rotated. For a scanner alert,
   mark it revoked and leave it in place.
3. **If you must rewrite** (unrotatable data, or client policy), use `git filter-repo`
   (GitHub's documented tool; `git filter-branch` is no longer recommended) or BFG
   Repo-Cleaner, then force-push. Expect side effects: later commit hashes change,
   signatures drop, closed-PR diffs are lost, and anyone who pulls an old clone and
   pushes re-contaminates history. Clean or delete forks separately.

Prevent recurrence: enable GitHub secret scanning and push protection; add a
pre-commit secret scanner (gitleaks or trufflehog); keep secrets in environment
variables or a secrets manager, never in source.

Sources: GitHub, Removing sensitive data from a repository
<https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository>;
GitHub, About secret scanning and push protection
<https://docs.github.com/en/code-security/secret-scanning/introduction/about-secret-scanning>;
OWASP Secrets Management Cheat Sheet
<https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html>.

### Secrets in client-side JavaScript or front-end content (jsluice, FunnelWeb; FunnelWeb Findings)

The leak: a secret shipped in browser-delivered code. Anything the browser receives
is readable by any visitor, so it cannot be hidden in place.

Plug it, in order:
1. **Classify the key first.** Some are public by design (a Stripe publishable `pk_`
   key, a restricted Google browser key); a true secret (`sk_`, server tokens) is the
   problem. Do not over-report a public-by-design key; check its restrictions instead.
2. **For a true secret: rotate or revoke it** at the provider. The old bundle is
   already cached, so removing it from the current JS is not enough.
3. **Move the secret server-side** and have the browser call your backend; if you
   proxy, require authentication and do not let clients relay arbitrary API calls.
4. **For a public-by-design key** that must stay client-side: restrict it (application
   and API restrictions, lower quotas) rather than trying to hide it.

Prevent recurrence: keep secrets out of source and build output; run the secret
scanners over built front-end bundles in CI.

Sources: OWASP WSTG, Review Web Page Content for Information Leakage
<https://wstg.owasp.org/latest/05-Information_Gathering/05-Review_Web_Page_Content_for_Information_Leakage>;
Stripe API keys <https://docs.stripe.com/keys>; OpenAI API key safety
<https://help.openai.com/en/articles/5112595-best-practices-for-api-key-safety>;
Google Maps Platform API security
<https://developers.google.com/maps/api-security-best-practices>.

### Source code or backup files served instead of executed (php_harvest; FunnelWeb Findings)

The leak: raw server-side source (for example a `.php` file served as text) or
leftover backups (`page.php.bak`, `login.asp.old`) the server returns as plain text.

Plug it, in order:
1. **Remove the backup and leftover files** from the web root, and check for archives
   of the same tree.
2. **Fix the handler mapping** so server-side files are executed, not served: on
   Apache map `.php` to PHP-FPM via `mod_proxy_fcgi`
   (`SetHandler "proxy:unix:/path/app.sock|fcgi://localhost/"` inside a
   `<FilesMatch "\.php$">` block); mod_php is legacy. Never enable the PHP source
   filter (`.phps`) on production.
3. **Deny backup/temp extensions** as defense in depth (a tested `<FilesMatch>` with
   `Require all denied` on Apache, or a regex `location { deny all; }` on nginx;
   compose and test it, there is no vendor-published snippet for this).
4. **Treat everything in the disclosed source as exposed**: rotate any credentials or
   connection strings it held (back to the Git-secret steps), and review the old copy
   for already-fixed vulnerabilities it re-exposes.

Prevent recurrence: no in-place editing on production; deploy from a clean build
artifact; keep data, logs, and config outside web-served directories.

Sources: OWASP WSTG, Review Old Backup and Unreferenced Files for Sensitive
Information
<https://wstg.owasp.org/latest/06-Configuration_and_Deployment_Management/03-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information>;
CWE-530 and CWE-540 <https://cwe.mitre.org/data/definitions/530.html>; Apache
mod_proxy_fcgi <https://httpd.apache.org/docs/2.4/mod/mod_proxy_fcgi.html>; PHP
manual, Apache 2.x install <https://www.php.net/manual/en/install.unix.apache2.php>.

### Publicly readable cloud storage (buckets, cloud_enum; Cloud Buckets / Cloud Assets)

The leak: a bucket or blob readable by anyone. Blocking public access and removing
the public grant are two separate steps: the block can be lifted later and re-expose
the old grant, so remove the grant too.

- **AWS S3:** turn on all four Block Public Access settings at the bucket and
  (preferably) the account level:
  `aws s3api put-public-access-block --bucket NAME --public-access-block-configuration "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"`.
  Then remove the public bucket-policy statement (`"Principal":"*"`) and public ACL
  grants; set Object Ownership to Bucket owner enforced to disable ACLs.
- **Azure Blob:** set the account's `AllowBlobPublicAccess` to false (this overrides
  all containers). If containers must be set Private, do that BEFORE disabling the
  account setting, because the per-container control greys out afterward. The `$web`
  static-site container stays public regardless.
- **Google Cloud Storage:** enforce public access prevention on the bucket, then
  remove the `allUsers` / `allAuthenticatedUsers` IAM bindings (the block only
  overrides them, it does not delete them), and enable uniform bucket-level access.

All providers: inventory what relies on public access first (static sites break), and
know that objects can linger in internet caches after the change.

Prevent recurrence: an organization-level public-access-prevention policy (S3
org-level BPA, Azure Policy deny, GCS org constraint), config/audit rules, and least
privilege.

Sources: AWS S3 Block Public Access
<https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html>;
Azure, prevent anonymous read access
<https://learn.microsoft.com/en-us/azure/storage/blobs/anonymous-read-access-prevent>;
GCS public access prevention
<https://docs.cloud.google.com/storage/docs/public-access-prevention>.

### Sensitive documents exposed on the public web (salt; Files sheet)

The leak: a document reachable on a public URL, indexed by search engines, often
carrying metadata (author, internal paths, tracked changes).

Plug it, in order:
1. **Fix the source**: remove the file (serve 404 or 410), or put it behind
   authentication. Password protection is stronger than `noindex`, and do not rely on
   robots.txt: a disallowed page can still be indexed if linked, and `noindex` only
   works if the page is NOT blocked in robots.txt.
2. **Clear the search result separately**, because removing the file does not clear
   the index on its own. As the site owner, use Google Search Console's Removals tool
   (temporary, about six months, so it must be paired with step 1); a non-owner uses
   the Refresh Outdated Content tool, which only updates Google's result and only if
   the page is gone or changed. For non-HTML files that must stay online, send
   `X-Robots-Tag: noindex`. These tools affect only the one search engine; repeat for
   others.
3. **Scrub metadata** before any replacement file is published: use Office "Inspect
   Document". Note ExifTool does not fully remove PDF metadata by its author's own
   statement (it keeps the original recoverable), so for PDFs use Acrobat Pro's
   Sanitize / Remove Hidden Information.

Prevent recurrence: keep sensitive files behind authentication; scrub metadata on a
copy before publishing; re-dork the client's own domains periodically.

Sources: Google Search Console, Removals tool
<https://support.google.com/webmasters/answer/9689846>; Google, block indexing
<https://developers.google.com/search/docs/crawling-indexing/block-indexing>;
Microsoft, remove hidden data and personal information
<https://support.microsoft.com/en-us/office/remove-hidden-data-and-personal-information-by-inspecting-documents-presentations-or-workbooks-356b7b5d-77af-44fe-a07f-9aa4d085966f>;
ExifTool <https://exiftool.org/>.

### DNS and email-authentication weaknesses (record_audit / email_identity; DNS Recon Audit, Email & Identity)

Each record is published or corrected at the client's authoritative DNS. Targets
below assume a normal corporate domain.

- **SPF missing, `+all`, or over the 10-lookup limit:** publish one TXT record, end it
  with `-all` (or `~all`), and keep DNS-querying terms at or under 10 (move senders to
  subdomains, each gets its own budget; do not flatten dynamic cloud ranges). Parked
  domains: `v=spf1 -all`. The `-all` vs `~all` choice is a real trade-off: `-all` can
  reject before DMARC reporting sees the message. Source: RFC 7208.
- **DMARC missing or `p=none`, or a weak subdomain policy (`sp=none`):** publish
  `_dmarc` with `rua` reporting, then ramp `p=none` to `quarantine` to `reject` (RFC
  9989 suggests at least a month at each step). Close the subdomain gap: remove any
  weaker `sp=`, and under RFC 9989 add `np=` for non-existent subdomains. Caveat:
  domains whose users post to mailing lists should be careful with `p=reject`. Source:
  RFC 9989 (obsoletes RFC 7489).
- **Weak DKIM key:** generate a 2048-bit RSA key under a NEW selector, publish it,
  switch signing, then retire the old selector. Under 1024 bits is invalid to
  verifiers; 2048 is the recommendation. On Microsoft 365 a rotation only upgrades the
  next selector, so rotate twice to bring both to 2048. Source: RFC 8301, RFC 6376.
- **DNSSEC not enabled:** sign the zone at the authoritative host and publish the DS
  record at the parent through the registrar (the chain is not complete until the DS
  is in the parent). Pick a recommended algorithm from the IANA registry (for example
  13 ECDSA P-256, or 8 RSA/SHA-256); avoid the SHA-1 algorithms. Source: NIST SP
  800-81r3; IANA DNSSEC algorithm registry (per RFC 9904).
- **CAA missing:** publish a CAA record at the registered domain listing only
  authorized CAs, for example `example.com. CAA 0 issue "letsencrypt.org"`; inventory
  every CA in use (including CDN and cloud) first, or issuance and renewal break.
  Source: RFC 8659; Let's Encrypt CAA docs.
- **MTA-STS and TLS-RPT missing:** publish TLS-RPT first (`_smtp._tls` TXT with `rua`),
  then MTA-STS (the `_mta-sts` TXT, the `mta-sts.<domain>` HTTPS policy file, and a
  valid certificate for that host), starting in `testing` mode and moving to `enforce`
  after reviewing reports. Source: RFC 8461, RFC 8460.
- **Zone transfer (AXFR) open to anyone:** restrict transfers to the secondaries,
  preferably with TSIG keys rather than IP alone (BIND `allow-transfer`, Windows
  `-SecureSecondaries`), and firewall TCP 53; re-test from an outside address against
  every name server. Source: RFC 5936; NIST SP 800-81r3.

Sources: RFC 7208 <https://www.rfc-editor.org/rfc/rfc7208.html>; RFC 9989
<https://www.rfc-editor.org/rfc/rfc9989.html>; RFC 8301
<https://www.rfc-editor.org/rfc/rfc8301.html>; NIST SP 800-81r3
<https://csrc.nist.gov/pubs/sp/800/81/r3/final>; IANA DNSSEC algorithm numbers
<https://www.iana.org/assignments/dns-sec-alg-numbers/dns-sec-alg-numbers.xhtml>; RFC
8659 <https://www.rfc-editor.org/rfc/rfc8659.html>; RFC 8461
<https://www.rfc-editor.org/rfc/rfc8461.html>; RFC 8460
<https://www.rfc-editor.org/rfc/rfc8460.html>; RFC 5936
<https://www.rfc-editor.org/rfc/rfc5936.html>.

### Subdomain takeover (takeover; Subdomain Takeovers)

The leak: a DNS record (usually a CNAME) pointing at a deprovisioned third-party
resource an attacker can claim, then serve content, obtain a valid certificate for the
name, and harvest cookies scoped to the parent domain or receive mail.

Plug it, in order:
1. **Remove the dangling record** from the zone (or re-provision a resource you own at
   the target, if removal cannot be immediate). Where the provider offers no ownership
   verification, removing the record is the only reliable fix.
2. **Investigate for compromise** during the exposure window: revoke certificates
   issued for the name, review OAuth/CORS/CSP allowlists and cookie scope, and scan
   other zones for the same pattern.

Prevent recurrence: decommission in the right order (remove or repoint the DNS record,
wait at least the TTL, then delete the resource; deleting the resource first is the
common mistake); keep an inventory mapping each record to its resource and owner;
monitor Certificate Transparency logs.

Sources: Microsoft, prevent dangling DNS and subdomain takeover
<https://learn.microsoft.com/en-us/azure/security/fundamentals/subdomain-takeover>;
OWASP Subdomain Takeover Prevention Cheat Sheet
<https://cheatsheetseries.owasp.org/cheatsheets/Subdomain_Takeover_Prevention_Cheat_Sheet.html>;
NIST SP 800-81r3 (sections 3.6.1, 3.6.2).

## Breach-sourced exposure: you cannot un-leak it

### Employee credentials in breach data (PartyOn / DeHashed; PartyOn, Spray List)

The finding: employee emails or credentials returned by a breach-data lookup. The
breached copy is already public and cannot be recalled, so the response is to
invalidate and harden, not to "remove" anything.

Respond, in order:
1. **Confirm scope and whether the credential is still live:** check whether the
   password was changed after the breach date and whether it was used for any access.
2. **Force a password reset** for the affected accounts. NIST SP 800-63B-4 treats
   appearance in a breach corpus as evidence of compromise, which is exactly when a
   forced change is warranted (and the same standard says NOT to force arbitrary
   periodic changes otherwise).
3. **Treat it as a reuse problem:** the same password is likely used elsewhere, so
   advise changing it on other services and watch for credential-stuffing; revoke
   active sessions and tokens if there is any sign of use.
4. **Screen new passwords against known-breached-password lists** (NIST SP 800-63B-4
   requires this at set or change; the HIBP Pwned Passwords range API does it with
   k-anonymity and no key). Compare the whole password, not substrings.
5. **Enforce MFA**, phishing-resistant (FIDO/WebAuthn) where feasible, and monitor
   authentication logs for abuse.

Do NOT, as part of remediation advice, say you will test the breached passwords
against the client's live systems: that is a separate rules-of-engagement and
account-lockout decision, not a remediation step.

Contrast with an internal leak: here there is no source to fix, only the credential to
invalidate and the account to harden; an internal leak additionally requires fixing
the source and preventing recurrence.

Sources: NIST SP 800-63B-4, section 3.1.1.2
<https://pages.nist.gov/800-63-4/sp800-63b.html>; CISA, credential-risk guidance
<https://www.cisa.gov/news-events/alerts/2025/04/16/cisa-releases-guidance-credential-risks-associated-potential-legacy-oracle-cloud-compromise>;
Have I Been Pwned, Pwned Passwords API <https://haveibeenpwned.com/API/v3>.

## Delivering the advice

Attach remediation to each finding in the triage digest (see `nigredo-interpret`), and
deliver it both live and on the async bridge so the client receives it on their own
time. Lead each item with the one action that closes the exposure (rotate, make
private, remove the record), then the supporting steps, then prevention. Keep the
source link so the client can verify the step against the vendor or RFC rather than
taking it on trust.

## Rules

- Read findings from the artifacts, never invent them; this skill advises, it does not
  scan or change anything.
- Classify every finding first: internal leak (plug the source) or breach-sourced
  (invalidate and harden). When in doubt, say which you assumed.
- Rotate or invalidate the exposed secret before any cleanup; removing a copy never
  recalls the copies already out.
- Never tell the client a breach, or an already-cloned or indexed exposure, can be
  "removed"; be honest that the fix is to invalidate and reduce reach.
- Do not over-report a public-by-design key (a Stripe publishable key, a restricted
  browser key); check its restrictions instead.
- Cite the originator (the RFC or vendor doc) for each fix, and prefer the current
  edition (DMARC = RFC 9989, DNSSEC algorithms = IANA registry per RFC 9904, NIST SP
  800-81r3 and SP 800-63B-4). Re-check before printing a step verbatim.
- This is advice for the operator to relay to the client; it authorizes no change to
  the client's systems.
