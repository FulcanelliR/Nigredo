---
name: webget
description: Drive WebGet (FulcanelliR/WebGet), a single self-contained Python 3 script that turns an in-scope IP list plus a subdomain-enumeration file into a vetted list of live URLs (urls.txt) for AUTHORIZED pentest web testing. It correlates subdomains onto target IPs, re-resolves each FQDN against scope before writing, and probes survivors with ProjectDiscovery httpx. Use this whenever the user wants to build or scope a web-target/URL list from IPs + subdomains, author a urls.txt for fuzzing/nuclei/Burp, correlate subfinder/dnsx output against an authorization boundary, or run "WebGet" / webget.py — even if they just say "turn these subdomains into live URLs", "which of these hosts are in scope and alive", or "make me a scan URL list". Also use when debugging WebGet's httpx detection or its output files.
---

# WebGet

Standalone web-pool author: **IPs + subdomains → correlate → scope-gate → httpx-probe → `urls.txt`**.
It is the extracted standalone of nigredo's `host_validation.py` WebGet (same logic), usable on its
own. One stdlib-only Python 3 script; it shells out to `dig`/`host` and ProjectDiscovery **httpx**.

## Authorization first

WebGet derives scannable URLs and probes live hosts. Only run it when the user has explicit written
authorization to test everything in `targets.txt`. The scope gate is a safety aid, not a substitute
for that authorization. If authorization is unclear, ask before running.

## Where it lives / how to run

No `pip install` — zero Python deps (stdlib only). Needs three externals on PATH: `dig`, `host`,
and **ProjectDiscovery httpx** (the Go tool). `./install.sh` installs them (dig/host via the system
package manager; httpx via `go install …/httpx/cmd/httpx@latest` → `~/go/bin`). Python 3.6+.

```bash
# typical run (scope gate ON by default)
python3 webget.py -i targets.txt -s subs.txt -O out/ --resolve
# interactive (prompts for folders, picks files)
python3 webget.py
# correlation only, skip probing
python3 webget.py -i targets.txt -s subs.txt -O out/ --no-probe
# offline: classify a captured httpx -json instead of probing live
python3 webget.py -i targets.txt -s subs.txt -O out/ --json-in httpx.jsonl
```

## The httpx gotcha (check this first if probing looks wrong)

On Kali/Debian the bare command `httpx` is often the **Python HTTP library**, not the tool WebGet
needs. WebGet resolves the real Go httpx in order: (1) `~/go/bin/httpx`, (2) a PATH `httpx` **verified**
as ProjectDiscovery's (it checks the `-version` banner), (3) `httpx-toolkit` (Kali's package). If none
is found it falls back to a **built-in raw-socket prober** — works, but the Go tool gives materially
better results. Force a specific binary with `--httpx-bin /path/to/httpx`.

## The two inputs

- **`targets.txt`** (`-i`, required): the authorization boundary — IPs and/or CIDR blocks, one per
  line. This is the **spine**: a subdomain is kept only if it resolves onto one of these IPs. CIDRs
  are expanded (blocks larger than a /16 are refused). **IPv6 is not supported.**
- **subs file** (`-s`): subdomain-enum output. Lines like `name [A] ip`, `name [CNAME] fqdn`,
  `name,ip`, or bare `name` all parse.

## The scope gate (the safety feature)

**On by default.** Right before writing, every candidate FQDN is **re-resolved** and kept only if a
current A record is one of the target IPs — this catches DNS that drifted since enumeration. Disable
only deliberately with `--no-scope-check` (then it trusts correlation and probes everything it kept).

## Output files (all in `-O`)

`urls.txt` is the payoff — live URLs httpx confirmed, one line per answering scheme (no speculative
http+https guessing; httpx is the sole author). Everything else explains why a name did NOT make it:
`403.txt` (answered 403 — something's there), `redirects.txt` (origin live but redirects off-host),
`no_http_response.txt` (in scope, resolved, nothing answered), `out-of-scope.txt` (resolved to
non-target IPs, IPs listed), `unresolved.txt` (lookup succeeded, no A record / only out-of-scope),
`lookup_failed.txt` (**lookup timed out/errored — retry these, not a dead target**), `results.tsv`
(IP → PTR + matched subs), `fqdns.txt` (what gets probed), `rejected.txt` (target IPs with no name),
`unreliable.txt` (inconclusive PTR), `targets_expanded.txt` (CIDR expansion).

The distinction that matters most: `unresolved.txt` ("resolver said no record") vs `lookup_failed.txt`
("resolver didn't answer" — transient, re-run it).

## Known limitation (as of this writing — verify before relying on it)

**Correlation-stage out-of-scope/unresolved subdomains are counted but NOT written to a file.** The
startup line `"N subfinder entries out-of-scope/unresolved"` counts subs from the subs file that
resolved off-scope or didn't resolve, but those names are not persisted to `out-of-scope.txt` /
`unresolved.txt` (those files capture only the later scope-gate stage, which never sees them). So if
the summary shows a non-zero count but `out-of-scope.txt`/`unresolved.txt` look short, the missing
names are the off-scope subs from the subs file — don't assume they were in scope. (`webget.py`:
`correlate()` builds `unmatched`; `run_pipeline` only prints its length.)

## Key flags

`-i/--ips` (required) · `-s/--subs` · `-O/--outdir` (required) · `--resolve` (chase CNAME chains via
dig) · `--no-scope-check` (disable the write-time gate) · `--no-probe` (correlation only) ·
`--httpx-bin PATH` · `--ports` (httpx port list) · `-j/--jobs` (DNS workers, default 5; DNS is also
globally rate-paced ~0.15s apart — raise `DNS_MIN_INTERVAL` in the script if a resolver still
throttles) · `--threads` (httpx threads, default 50). `python3 webget.py --help` for the full list.

## Notes

- **Virtual hosting:** one IP serving many subdomains yields a hit per subdomain on shared ports —
  correct, not a false positive. WebGet counts FQDNs; a port scanner counts IPs, so the numbers differ.
- WebGet never modifies `targets.txt`, and by default won't emit a URL for a name it can't re-confirm
  points into scope.
