---
name: offensive-blind-sqli-sinks
description: "Blind SQL injection through NON-obvious sinks and free boolean oracles — when the app 'has no parameters', looks read-only, or the injectable value isn't a visible form field. Covers the multipart file-upload FILENAME as an injection sink (and the curl -F comma/semicolon pitfall that silently corrupts payloads), header sinks (User-Agent/Referer/X-Forwarded-For/Cookie written to audit tables = second-order), and the big one: treating ANY 'already exists / already taken / already uploaded / name in use' duplicate check as a ready-made TRUE/FALSE blind-SQLi oracle (registration, upload dedup, coupon/username availability, forgot-password email-exists). Plus SQLite fingerprinting + extraction (common in small PHP/Node apps, mobile, and CTF): sqlite_master schema dump, substr+unicode binary-search char reads, threading across character positions. Use for web/API SQLi, especially apps that look parameterless or read-only, and CTF blind-SQLi where the oracle is a status message."
---

# SKILL: Blind SQLi via unconventional sinks & boolean oracles

> Original — distilled from authorized engagement + CTF work (not from the forked checklist).
> DRAFT: complete enough to drive a test; see "Draft gaps" at the end.

## Core idea

**Two stable, distinguishable responses + one input that reaches a `WHERE` clause = blind boolean SQLi** —
even when the app looks read-only or "has no parameters." Most scanners only fuzz visible query params; the
wins below are the sinks they miss.

## Unconventional injection sinks

Map **every** value that reaches SQL, not just form fields:

- **Multipart `filename`** — an upload handler that records/looks-up the uploaded name
  (`INSERT`/`SELECT ... WHERE name='<filename>'`) injects through the *filename*, not a field.
  **Tooling pitfall:** `curl -F "x=@f;filename=<payload>"` mangles payloads containing `,` `;` `(` — curl's
  `-F` mini-language eats them, silently corrupting `substr(x,i,1)`. Build the multipart by hand or use a
  library (Python `requests` `files={"x":(payload, b"..")}`) so the filename is sent verbatim.
- **Headers**: `User-Agent`, `Referer`, `X-Forwarded-For`, `Cookie` values written to analytics/audit
  tables (classic second-order — fires later when an admin view reads the row).

## The "already exists" free boolean oracle

An app that answers *"that name is already taken / already uploaded"* vs *"ok / available"* is running
`SELECT ... WHERE x='<input>'` and **leaking its truth value**. Confirm:

```
x' OR '1'='1     → "exists" (TRUE)
x' OR '1'='2     → "not"    (FALSE)
'                → error / 500   (confirms it's in a quoted string)
```

No error output or UNION needed — the two human-readable messages are your TRUE/FALSE. This pattern hides in
registration, upload dedup, coupon/username availability, and "forgot password" email-exists checks.

## SQLite fingerprint + extraction (small PHP/Node apps, mobile, CTF)

Fingerprint by what MySQL/PG syntax **breaks**: no `@@version`, no `information_schema`, no `database()`, no
`ascii()`. If `1=1` works but those error, test SQLite:

```
unicode('A')=65                       -- SQLite (MySQL/PG use ascii())
sqlite_version() LIKE '3%'
(SELECT count(*) FROM sqlite_master)>=0
typeof(1)='integer'
'a'||'b'='ab'                         -- || concat (also PG)
```

Enumerate + extract (no information_schema — use `sqlite_master`; strings via `substr`+`unicode`):

```
-- tables & full schema in one shot
SELECT group_concat(name,'|')   FROM sqlite_master WHERE type='table'
SELECT group_concat(sql,' || ') FROM sqlite_master WHERE type='table'   -- CREATE TABLE text = every column
-- row dump
SELECT group_concat(col1||'~'||col2, ' ### ') FROM target
-- blind char read (binary-search the ascii code)
unicode(substr((<subquery>),<i>,1)) > <mid>
length((<subquery>))                 -- length-bound the loop
LIMIT <n>,1                          -- walk rows one at a time
```

Blind extraction is slow — binary-search each char (~7 requests/char) and **thread across character
positions** (they're independent); a flag drops in seconds, not minutes.

## Draft gaps (to flesh out next)
- A `scripts/` blind-oracle harness: pluggable TRUE/FALSE response matcher + threaded binary-search extractor.
- Per-DB variants of the "already exists" oracle (MySQL/PG/MSSQL concat + substring forms).
- Time-based fallback when the two messages are identical but timing differs.
- NoSQL duplicate-check analogue (Mongo `$ne`/`$regex` on the same availability endpoints).
- Worked CTF example (the upload-filename oracle this was distilled from), sanitized.
