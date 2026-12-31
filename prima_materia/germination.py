# nigredo, a two-engine recon and active-scan orchestrator for authorized
# penetration testing.
# Copyright (C) 2026 Fulcanelli Rosetta
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option) any
# later version. It is distributed WITHOUT ANY WARRANTY; see the GNU AGPL for
# details <https://www.gnu.org/licenses/>.
"""Cross-signal candidate-generation layer (Tier 1: stop discarding).

Turns the path, parameter, JS-endpoint, and technology signals Nigredo already
harvests (and today throws away at the dedup step) into a per-host, ranked,
de-duplicated candidate stream that feeds the existing ffuf and feroxbuster
observed-path passes.

Opt-in and default OFF: with candidate_gen_enabled unset the pipeline never calls
the entry points here and no artifacts are written, so a default run is unchanged.

Scope of this module as shipped (Tier 1):
  - data model: Candidate, HostPool, SOURCE_TRUST
  - miners: mine_crawl_paths, mine_params (per-host observed path / param lists)
  - deterministic ranking: rank (the baseline a learned ranker must later beat)
  - insertion A entry point: run_crawl_mining (wired into the pipeline)

The live-hit feedback helpers (soft404_fingerprint, is_soft404, mine_hit_tokens,
predict_siblings, run_feedback_mining) are the Tier-2 insertion-B surface. They are
pure and injected-probe testable; the Tier-1 pipeline does not call run_feedback_mining
(it is the documented Tier-2 wiring point). They live here because the module owns
the whole candidate axis and because the gate-first soft-404 ordering must be real
and testable before Tier 2 wires it live.
"""
from __future__ import annotations

import csv
import json
import math
import re
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit, parse_qs

from .bigquery_wordlist import paths_from_rows, wordlist_filename, host_slug

# ranking: ceiling on the frequency term so volume cannot swamp source trust (C3).
# log1p(freq) reaches 2.0 at freq ~= 6.4, so anything seen more than a handful of
# times contributes the same frequency weight; trust/tech/hit signals then decide.
_FREQ_TERM_CAP = 2.0

# feedback: hard ceiling on siblings emitted per hit when BOTH the per-hit and
# per-host caps are unset (0), so a misconfiguration cannot emit unbounded siblings
# (R7). With either cap set, that cap binds and this ceiling never applies.
_SIBLING_HARD_CEILING = 500

# provenance -> trust weight in [0, 1]
SOURCE_TRUST = {
    "hit": 1.00,            # observed as a real ffuf/ferox hit this scan
    "jsluice_first": 0.95,  # first-party JS endpoint (app route from JS AST)
    "funnelweb_first": 0.90,  # first-party crawl link / JS endpoint
    "katana": 0.80,         # live first-party crawl
    "gau": 0.55,            # historical / archived (may be stale)
    "httparchive": 0.45,    # off-target HTTPArchive (crowd / global)
    "seclists": 0.20,       # static list baseline (reference only)
}


@dataclass
class Candidate:
    value: str                       # host-relative path or param name
    kind: str                        # "path" | "param"
    sources: set = field(default_factory=set)   # provenance tags, keys of SOURCE_TRUST
    freq: int = 0                    # total observed occurrences across signals
    first_party: bool = False        # in authorized scope / target-owned host
    tech_match: bool = False         # leading segment or extension matches the stack
    crawl_observed: bool = True      # seen in THIS scan's crawl (vs inferred/sibling)
    hit_adjacent: bool = False       # predicted sibling of a confirmed hit
    score: float = 0.0               # filled by rank()


@dataclass
class HostPool:
    host: str                        # canonical host key
    tech_blob: str = ""              # fused fingerprint string for this host
    paths: dict = field(default_factory=dict)    # value -> Candidate (kind=path)
    params: dict = field(default_factory=dict)   # value -> Candidate (kind=param)


# ---------------------------------------------------------------------------
# small shared helpers
# ---------------------------------------------------------------------------

def _host_of(url: str) -> str:
    """Return the lowercased host for a URL, or '' when it cannot be parsed."""
    try:
        p = urlsplit(url if "://" in url else "http://" + url)
    except ValueError:
        return ""
    return (p.hostname or "").lower()


def _read_lines(path) -> list:
    try:
        return [l.strip() for l in
                Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
                if l.strip()]
    except (OSError, TypeError):
        return []


def _is_first_party(host: str, base_domains) -> bool:
    """True when host equals or is a subdomain of one of the base domains."""
    h = (host or "").lower().split(":")[0]
    for b in base_domains or []:
        b = str(b).lower().split(":")[0].strip(".")
        if not b:
            continue
        if h == b or h.endswith("." + b):
            return True
    return False


def _scope_allows(host: str, scope) -> bool:
    """Best-effort: True when a ScopeGuard-like object admits this host."""
    if scope is None:
        return False
    check = getattr(scope, "check", None)
    if callable(check):
        try:
            check(host)
            return True
        except Exception:  # noqa: BLE001
            return False
    return False


def _host_allowed(host: str, base_domains, scope) -> bool:
    """First-party / in-scope gate. With neither constraint given, admit all."""
    if not host:
        return False
    if not base_domains and scope is None:
        return True
    return _is_first_party(host, base_domains) or _scope_allows(host, scope)


def _probe_host_allowed(host: str, base_domains, scope) -> bool:
    """Strict host gate for the LIVE-PROBE path ONLY (never for the crawl-file miners).

    Unlike _host_allowed this is deliberately NOT looser than the authorization list:
      - scope given  -> the host must be admitted by scope ALONE (first-party is not
        enough; the ScopeGuard is the authorization boundary for live traffic).
      - no scope     -> fall back to first-party base_domains.
      - neither      -> admit NOTHING (the only live-HTTP code here refuses to fetch
        an arbitrary host rather than hitting it).
    """
    if not host:
        return False
    if scope is not None:
        return _scope_allows(host, scope)
    if base_domains:
        return _is_first_party(host, base_domains)
    return False


def _origin_of(url: str) -> str:
    """Return scheme://netloc (lowercased) for a URL, or '' when unparseable."""
    try:
        p = urlsplit(url if "://" in url else "http://" + url)
    except ValueError:
        return ""
    return (p.scheme + "://" + p.netloc).lower() if p.netloc else ""


def _host_path_counts(urls) -> dict:
    """Group URLs by host and count host-relative path occurrences per host.

    Same normalization as bigquery_wordlist.paths_from_rows (query and fragment
    stripped, leading slash removed, whitespace-bearing paths rejected, bare root
    dropped) but keeps per-path occurrence counts so freq can accumulate.
    """
    out: dict = {}
    for u in urls or []:
        host = _host_of(u)
        if not host:
            continue
        try:
            path = urlsplit(u).path or ""
        except ValueError:
            continue
        path = path.split("?", 1)[0].split("#", 1)[0].strip()
        path = path.lstrip("/").strip()
        if not path or path == "/" or any(c.isspace() for c in path):
            continue
        out.setdefault(host, {})
        out[host][path] = out[host].get(path, 0) + 1
    return out


def _host_param_counts_from_urls(urls) -> dict:
    """Collect query-parameter names (with counts) per host from raw crawl URLs."""
    out: dict = {}
    for u in urls or []:
        host = _host_of(u)
        if not host:
            continue
        try:
            q = urlsplit(u).query
        except ValueError:
            continue
        if not q:
            continue
        for name in parse_qs(q, keep_blank_values=True).keys():
            name = (name or "").strip()
            if not name or any(c.isspace() for c in name):
                continue
            out.setdefault(host, {})
            out[host][name] = out[host].get(name, 0) + 1
    return out


def _params_from_note(note: str) -> list:
    """Recover jsluice query-param names from a FunnelWeb 'JS Endpoint' Notes cell.

    The cell format is fixed by jsluice_scan.JSUrl.as_row:
        [kind] via TYPE ?p1,p2 | src: ...
    The ' ?' marker appears only when jsluice populated queryParams, and a URL can
    never contain a literal space, so the first ' ?' unambiguously begins the param
    list; it is read up to the ' | src:' divider. (The one fragile seam per the
    build spec Appendix B: the names live in a human-note cell, not a structured
    field. If the note format changes, re-run jsluice for structured output.)
    """
    if not note:
        return []
    # C1: strip the ' | src: <js url>' snippet FIRST, so a '?' inside the source
    # URL's own query string is never mistaken for the jsluice param marker.
    head = note.split(" | src:", 1)[0]
    i = head.find(" ?")
    if i == -1:
        return []
    seg = head[i + 2:]
    bar = seg.find(" | ")
    if bar != -1:
        seg = seg[:bar]
    out = []
    for p in seg.split(","):
        p = p.strip()
        if p and not any(c.isspace() for c in p):
            out.append(p)
    return out


def _report_csvs(outdir) -> list:
    """FunnelWeb report CSV paths under the engagement dir (raw.csv wins per label)."""
    eng = Path(outdir)
    seen: set = set()
    found: list = []
    for name in ("raw.csv", "report.csv"):
        try:
            for csv_path in sorted(eng.glob("*/" + name)):
                label = csv_path.parent.name
                if label in seen:
                    continue
                seen.add(label)
                found.append(csv_path)
        except OSError:
            continue
    return found


def _js_endpoint_rows(outdir) -> list:
    """Return (url, note) for each 'JS Endpoint' row across FunnelWeb reports.

    The FunnelWeb report is a recon-engine product and may be absent in a scan-only
    rerun; that simply yields no rows, with no error (graceful degradation).
    """
    import html as _html
    rows: list = []
    for csv_path in _report_csvs(outdir):
        try:
            with open(csv_path, newline="", encoding="utf-8", errors="replace") as f:
                reader = csv.reader(f)
                try:
                    next(reader)
                except StopIteration:
                    continue
                for row in reader:
                    if not row or row[0] != "JS Endpoint":
                        continue
                    while len(row) < 5:
                        row.append("")
                    rows.append((_html.unescape(row[1]), row[4]))
        except OSError:
            continue
    return rows


def _cached(cache, key, producer):
    """Memoize producer() under key in the optional per-run cache dict (C2)."""
    if cache is None:
        return producer()
    if key not in cache:
        cache[key] = producer()
    return cache[key]


def _collect_param_sources(outdir, host: str, cache=None) -> dict:
    """Return {param_name -> (set(sources), freq)} for one host.

    The crawl files and the FunnelWeb report are parsed once and memoized in the
    optional per-run `cache`, so mining many hosts does not re-read every file per
    host (C2)."""
    acc: dict = {}

    def _bump(name, source, count):
        s, f = acc.get(name, (set(), 0))
        s.add(source)
        acc[name] = (s, f + count)

    for src, fname in (("katana", "katana_output.txt"), ("gau", "gau_output.txt")):
        counts = _cached(
            cache, ("param_counts", fname),
            lambda fname=fname: _host_param_counts_from_urls(
                _read_lines(Path(outdir) / fname))).get(host, {})
        for name, c in counts.items():
            _bump(name, src, c)
    for (url, note) in _cached(cache, "js_rows", lambda: _js_endpoint_rows(outdir)):
        if _host_of(url) != host:
            continue
        for name in _params_from_note(note):
            _bump(name, "jsluice_first", 1)
    return acc


# ---------------------------------------------------------------------------
# Tier 1 miners (section 3.2 / 3.3)
# ---------------------------------------------------------------------------

def mine_crawl_paths(outdir, scope=None, base_domains=None) -> dict:
    """Reduce katana/gau crawl URLs and FunnelWeb JS endpoints to per-host, sorted,
    de-duplicated, host-relative path lists. Returns {host -> [paths]}.

    Reuses bigquery_wordlist.paths_from_rows as the reducer. Hosts are restricted to
    first-party / in-scope when base_domains or scope is given; with neither, every
    host is kept. The FunnelWeb report may be absent (recon-engine product): the
    miner degrades to katana + gau alone, with no error.
    """
    base_domains = list(base_domains or [])
    outdir = Path(outdir)
    by_host: dict = {}

    def _add(urls):
        grouped: dict = {}
        for u in urls:
            host = _host_of(u)
            if not host or not _host_allowed(host, base_domains, scope):
                continue
            grouped.setdefault(host, []).append(u)
        for host, host_urls in grouped.items():
            by_host.setdefault(host, set()).update(paths_from_rows(host_urls))

    _add(_read_lines(outdir / "katana_output.txt"))
    _add(_read_lines(outdir / "gau_output.txt"))
    _add([u for (u, _n) in _js_endpoint_rows(outdir)])

    return {host: sorted(paths) for host, paths in by_host.items() if paths}


def mine_params(outdir, scope=None, base_domains=None) -> dict:
    """Collect parameter names per host from raw katana/gau query strings and from
    jsluice queryParams preserved in the FunnelWeb report 'JS Endpoint' Notes cell.
    Returns {host -> [sorted param names]}.

    Tier 1 only PRODUCES this list; it does not wire a parameter-fuzzing pass
    (confirming a hidden parameter needs a baseline-diffing harness, out of scope).
    """
    base_domains = list(base_domains or [])
    outdir = Path(outdir)
    by_host: dict = {}

    def _add_counts(counts):
        for host, names in counts.items():
            if not _host_allowed(host, base_domains, scope):
                continue
            by_host.setdefault(host, set()).update(names.keys())

    _add_counts(_host_param_counts_from_urls(_read_lines(outdir / "katana_output.txt")))
    _add_counts(_host_param_counts_from_urls(_read_lines(outdir / "gau_output.txt")))

    for (url, note) in _js_endpoint_rows(outdir):
        host = _host_of(url)
        if not host or not _host_allowed(host, base_domains, scope):
            continue
        params = _params_from_note(note)
        if params:
            by_host.setdefault(host, set()).update(params)

    return {host: sorted(names) for host, names in by_host.items() if names}


# ---------------------------------------------------------------------------
# fusion (section 2.1) and ranking (section 2.2)
# ---------------------------------------------------------------------------

def _tag_tech_match(pool: HostPool, host: str, tech_index) -> None:
    """Tag path candidates whose leading segment or extension matches the host's
    detected stack. Best-effort; never raises."""
    try:
        from . import ext_select
    except Exception:  # noqa: BLE001
        return
    blob = ""
    if isinstance(tech_index, dict):
        blob = (tech_index.get(host) or "").lower()
    if not blob:
        return
    try:
        prod = ext_select._detect_product(blob)
    except Exception:  # noqa: BLE001
        prod = None
    # C6: keep the FULL high-value path prefix (e.g. "wp-content/plugins"), not just
    # its first segment, so a candidate only counts as a tech match when it actually
    # sits under that prefix.
    hv_prefixes: set = set()
    if prod and len(prod) > 3:
        for hv in prod[3]:
            pref = str(hv).strip("/").lower()
            if pref:
                hv_prefixes.add(pref)
    ext_set: set = set()
    try:
        exts = ext_select.select_extensions("http://" + host, tech_index, "")
        ext_set = {e.strip().lower() for e in exts.split(",") if e.strip()}
    except Exception:  # noqa: BLE001
        ext_set = set()
    # C6: drop the generic markup/text extensions - they match almost everything and
    # over-tag, so they are not evidence of a specific stack.
    ext_set -= {"html", "htm", "txt"}
    if not hv_prefixes and not ext_set:
        return
    for c in pool.paths.values():
        val = c.value.strip("/").lower()
        leaf = c.value.rsplit("/", 1)[-1]
        ext = leaf.rsplit(".", 1)[1].lower() if "." in leaf else ""
        prefix_hit = any(val == p or val.startswith(p + "/") for p in hv_prefixes)
        if prefix_hit or (ext and ext in ext_set):
            c.tech_match = True


def build_pool(outdir, host, tech_index=None, *, base_domains=None, scope=None,
               cache=None) -> HostPool:
    """Fuse crawl paths, params, and JS endpoints for one host into a HostPool,
    preserving provenance (which signal produced each candidate) and accumulating
    frequency. Provenance is additive: the same value from two signals unions its
    source tags and accumulates freq; the strongest trust wins at ranking time.

    `cache` is an optional per-run dict: the host-independent crawl files and the
    FunnelWeb report are parsed once and reused across hosts (C2) instead of being
    re-read for every host.
    """
    outdir = Path(outdir)
    tech_index = tech_index or {}
    base_domains = list(base_domains or [])
    pool = HostPool(host=host)
    if isinstance(tech_index, dict):
        pool.tech_blob = (tech_index.get(host) or "").lower()
    first_party = (_host_allowed(host, base_domains, scope)
                   if (base_domains or scope is not None) else True)

    def _add_path(value, source, count):
        c = pool.paths.get(value)
        if c is None:
            c = Candidate(value=value, kind="path", crawl_observed=True,
                          first_party=first_party)
            pool.paths[value] = c
        c.sources.add(source)
        c.freq += int(count)

    katana_counts = _cached(
        cache, ("path_counts", "katana_output.txt"),
        lambda: _host_path_counts(_read_lines(outdir / "katana_output.txt"))
    ).get(host, {})
    for value, count in katana_counts.items():
        _add_path(value, "katana", count)
    gau_counts = _cached(
        cache, ("path_counts", "gau_output.txt"),
        lambda: _host_path_counts(_read_lines(outdir / "gau_output.txt"))
    ).get(host, {})
    for value, count in gau_counts.items():
        _add_path(value, "gau", count)
    for (url, _note) in _cached(cache, "js_rows", lambda: _js_endpoint_rows(outdir)):
        if _host_of(url) != host:
            continue
        for value in paths_from_rows([url]):
            _add_path(value, "jsluice_first", 1)

    _tag_tech_match(pool, host, tech_index)

    for name, (sources, freq) in _collect_param_sources(outdir, host, cache).items():
        c = Candidate(value=name, kind="param", crawl_observed=True,
                      first_party=first_party, freq=freq)
        c.sources |= set(sources)
        pool.params[name] = c

    return pool


def build_weights(tc) -> dict:
    """Assemble ranking weights, caps, and the trust filter from a ToolConfig."""
    return {
        "w_src": getattr(tc, "candidate_rank_w_src", 2.0),
        "w_freq": getattr(tc, "candidate_rank_w_freq", 1.0),
        "w_tech": getattr(tc, "candidate_rank_w_tech", 1.5),
        "w_obs": getattr(tc, "candidate_rank_w_obs", 1.0),
        "w_hit": getattr(tc, "candidate_rank_w_hit", 3.0),
        "min_source_trust": getattr(tc, "candidate_min_source_trust", 0.0),
        "per_host_cap": getattr(tc, "candidate_per_host_cap", 2000),
    }


def _weight(weights, key, default):
    try:
        return float(weights.get(key, default))
    except (TypeError, ValueError):
        return float(default)


def _trust(c: Candidate) -> float:
    return max((SOURCE_TRUST.get(s, 0.0) for s in c.sources), default=0.0)


def score_candidate(c: Candidate, weights: dict) -> float:
    """Deterministic additive log-linear score for one candidate (higher sorts first)."""
    # C3: cap the frequency term so archived-noise volume (a gau path seen thousands
    # of times) cannot swamp source trust and starve a once-seen first-party endpoint.
    freq_term = min(math.log1p(max(c.freq, 0)), _FREQ_TERM_CAP)
    return (_weight(weights, "w_src", 2.0) * _trust(c)
            + _weight(weights, "w_freq", 1.0) * freq_term
            + _weight(weights, "w_tech", 1.5) * (1.0 if c.tech_match else 0.0)
            + _weight(weights, "w_obs", 1.0) * (1.0 if c.crawl_observed else 0.0)
            + _weight(weights, "w_hit", 3.0) * (1.0 if c.hit_adjacent else 0.0))


def rank(pool: HostPool, weights: dict, *, ranker: str = "deterministic") -> list:
    """Return path candidates sorted by score desc, then value (byte-stable).

    Applies the min_source_trust drop filter and the per_host_cap top-N bound when
    present in `weights`. Only the deterministic ranker exists in this scope; any
    other `ranker` value falls back to it (a learned scorer is the documented
    drop-in behind this same signature, selected by candidate_ranker in Tier 3).
    """
    min_trust = _weight(weights, "min_source_trust", 0.0)
    cands = []
    for c in pool.paths.values():
        if _trust(c) < min_trust:
            continue
        c.score = score_candidate(c, weights)
        cands.append(c)
    cands.sort(key=lambda c: (-c.score, c.value))
    try:
        cap = int(weights.get("per_host_cap", 0) or 0)
    except (TypeError, ValueError):
        cap = 0
    if cap > 0:
        cands = cands[:cap]
    return cands


# ---------------------------------------------------------------------------
# artifact writing
# ---------------------------------------------------------------------------

def _candidate_dict(c: Candidate) -> dict:
    return {
        "value": c.value,
        "kind": c.kind,
        "sources": sorted(c.sources),   # sets are not JSON-serializable; sort = byte-stable
        "freq": c.freq,
        "tags": {
            "first_party": c.first_party,
            "tech_match": c.tech_match,
            "crawl_observed": c.crawl_observed,
            "hit_adjacent": c.hit_adjacent,
        },
        "score": round(c.score, 6),
    }


def write_pool(outdir, pool: HostPool, ranked: list, *,
               per_host_cap: int = 2000, feed_params: bool = True) -> dict:
    """Write crawl_paths_<host>.txt (ranked, capped), params_<host>.txt, and
    candidate_pool_<host>.json. Return the paths written. Candidate.sources
    serialize as a SORTED list so the report is byte-stable."""
    outdir = Path(outdir)
    host = pool.host
    out: dict = {}
    capped = (ranked[:per_host_cap] if per_host_cap and per_host_cap > 0
              else list(ranked))

    crawl_file = outdir / wordlist_filename("crawl_paths", host)
    try:
        crawl_file.write_text("\n".join(c.value for c in capped)
                              + ("\n" if capped else ""), encoding="utf-8")
        out["crawl_paths"] = str(crawl_file)
    except OSError:
        pass

    if feed_params and pool.params:
        names = sorted(pool.params.keys())
        pfile = outdir / wordlist_filename("params", host)
        try:
            pfile.write_text("\n".join(names) + ("\n" if names else ""),
                             encoding="utf-8")
            out["params"] = str(pfile)
        except OSError:
            pass

    pool_json = outdir / ("candidate_pool_%s.json" % host_slug(host))
    try:
        payload = {
            "host": host,
            "tech_blob": pool.tech_blob,
            "paths": [_candidate_dict(c) for c in capped],
            "params": [_candidate_dict(c) for c in
                       sorted(pool.params.values(), key=lambda c: c.value)],
        }
        pool_json.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        out["pool_json"] = str(pool_json)
    except OSError:
        pass

    return out


# ---------------------------------------------------------------------------
# insertion A: crawl mining (Tier 1 pipeline entry point)
# ---------------------------------------------------------------------------

def run_crawl_mining(tc, outdir, web_pool, katana_out, gau_out, *,
                     base_domains=None, scope=None, dry_run: bool = False) -> None:
    """Insertion A (Tier 1): mine the live crawl + JS endpoints into per-host,
    ranked, host-relative path lists (crawl_paths_<host>.txt) and parameter-name
    lists (params_<host>.txt), plus a candidate_pool_<host>.json audit trail that
    both the ffuf and feroxbuster 'mined' passes consume.

    No-op (returns None, writes nothing) unless candidate_gen_enabled, or in a
    dry-run. The FunnelWeb report may be absent; the miner degrades to katana+gau.
    """
    if not getattr(tc, "candidate_gen_enabled", False):
        return None
    if dry_run:
        return None
    if not getattr(tc, "candidate_crawl_mining_enabled", True):
        return None
    outdir = Path(outdir)
    base_domains = list(base_domains or [])
    try:
        from . import ext_select
        tech_index = ext_select.coagula_index(outdir)
    except Exception:  # noqa: BLE001
        tech_index = {}
    weights = build_weights(tc)
    feed_params = getattr(tc, "candidate_params_enabled", True)
    per_host_cap = int(getattr(tc, "candidate_per_host_cap", 2000) or 0)
    ranker = getattr(tc, "candidate_ranker", "deterministic")

    path_map = mine_crawl_paths(outdir, scope, base_domains)
    param_map = (mine_params(outdir, scope, base_domains) if feed_params else {})
    hosts = set(path_map) | set(param_map)
    written = 0
    for host in sorted(hosts):
        pool = build_pool(outdir, host, tech_index,
                          base_domains=base_domains, scope=scope)
        ranked = rank(pool, weights, ranker=ranker)
        write_pool(outdir, pool, ranked, per_host_cap=per_host_cap,
                   feed_params=feed_params)
        written += 1
    if written:
        print("[candidate-gen] mined %d host(s): crawl_paths_<host>.txt"
              " + params_<host>.txt (ranked observed paths, opt-in layer)" % written)
    return None


# ---------------------------------------------------------------------------
# Tier-2 insertion-B surface: soft-404 gate + live-hit feedback
# (pure and injected-probe testable; NOT wired into the Tier-1 pipeline)
# ---------------------------------------------------------------------------

def _probe_signature(resp, strategies: int = 4):
    """Reduce a probe response to a comparable signature tuple.

    Strategy order matches the Deparos 4-strategy wildcard check:
      1 exact status, 2 content-length bucket, 3 body signature, 4 redirect location.
    `resp` is a plain dict so tests inject synthetic responses with no network:
    {status, length, body, location}. The body signature uses crc32 for a stable
    (run-independent) cheap content fingerprint.
    """
    resp = resp or {}
    status = resp.get("status")
    body = resp.get("body", "") or ""
    try:
        length = int(resp.get("length", len(body)))
    except (TypeError, ValueError):
        length = len(body)
    length_bucket = length // 64
    body_sig = (len(body), zlib.crc32(body.encode("utf-8", "replace")) & 0xffffffff)
    location = resp.get("location", "") or ""
    full = (status, length_bucket, body_sig, location)
    n = max(1, min(int(strategies or 4), len(full)))
    return tuple(full[:n])


def soft404_fingerprint(base_url, probe_fn, *, probes: int = 3, strategies: int = 4):
    """Send `probes` random, non-existent paths under base_url via probe_fn and, if
    their signatures are stable across all probes, return the shared fingerprint
    (a dict); otherwise None.

    probe_fn(url) -> response dict (see _probe_signature). Injected so the classifier
    is unit-testable with synthetic responses and needs no network in tests.
    """
    import secrets
    base = (base_url or "").rstrip("/")
    sigs = []
    for _ in range(max(1, int(probes or 1))):
        rnd = "nigredo_probe_" + secrets.token_hex(8)
        try:
            resp = probe_fn(base + "/" + rnd)
        except Exception:  # noqa: BLE001
            return None
        # A failed / throttled / out-of-scope baseline probe (None, or a response
        # with no status) is UNCLASSIFIABLE: return None so the gate fails closed
        # rather than minting a false "empty" fingerprint that disables it (MUST-FIX
        # #3, consequence B).
        if resp is None or (isinstance(resp, dict) and resp.get("status") is None):
            return None
        sigs.append(_probe_signature(resp, strategies))
    first = sigs[0]
    if all(s == first for s in sigs):
        return {"base": base, "signature": first, "strategies": int(strategies or 4)}
    return None


def is_soft404(response, fingerprint) -> bool:
    """Pure classifier: does this response match the base's wildcard fingerprint?"""
    if not fingerprint:
        return False
    strategies = fingerprint.get("strategies", 4)
    return _probe_signature(response, strategies) == fingerprint.get("signature")


_PATH_TOKEN_RE = re.compile(r"[a-z0-9]+")


def mine_hit_tokens(hit_url: str) -> list:
    """Tokenize a hit path into reusable vocabulary tokens (segments, segment minus
    extension, and inner alnum tokens).

    Mirrors the shape of submutate._split_label, adapted to path separators. The
    caller MUST have already dropped soft-404 hits (is_soft404) before calling this;
    it performs no wildcard gating itself.
    """
    try:
        path = urlsplit(hit_url).path or ""
    except ValueError:
        return []
    tokens: list = []
    seen: set = set()

    def _emit(tok):
        tok = (tok or "").strip().lower()
        if len(tok) > 1 and tok not in seen:
            seen.add(tok)
            tokens.append(tok)

    for seg in path.split("/"):
        seg = seg.strip().lower()
        if not seg:
            continue
        _emit(seg)
        if "." in seg:
            _emit(seg.rsplit(".", 1)[0])
        for tok in _PATH_TOKEN_RE.findall(seg):
            _emit(tok)
    return tokens


def predict_siblings(hit_url, pool: HostPool, *, per_hit_cap: int = 50,
                     vocabulary=None, exclude=None) -> list:
    """Propose D/token siblings for a hit directory D, bounded by per_hit_cap and
    tagged hit_adjacent=True. Only call for soft-404-survivor hit directories.

    `vocabulary` is the observed token pool to cross onto D; when None it falls back
    to the pool's existing path-candidate leaf tokens. Siblings already present in
    the pool are not re-proposed. `exclude` is a set of host-relative paths (the
    confirmed hits) that must never be re-proposed as their own siblings (R9).

    The per-hit count is bounded: a positive per_hit_cap binds directly; when it is
    0 (unset) a hard ceiling applies so the output can never be unbounded (R7).
    """
    try:
        parts = urlsplit(hit_url)
    except ValueError:
        return []
    segs = [s for s in parts.path.split("/") if s]
    d = "/".join(segs[:-1]) if len(segs) > 1 else ""
    if vocabulary is None:
        vocabulary = []
        for c in pool.paths.values():
            leaf = c.value.rsplit("/", 1)[-1]
            if leaf:
                vocabulary.append(leaf)
    exclude = exclude or set()
    out: list = []
    seen: set = set()
    cap = max(0, int(per_hit_cap or 0)) or _SIBLING_HARD_CEILING   # R7: never unbounded
    for tok in vocabulary:
        tok = (tok or "").strip().strip("/").lower()
        if not tok or tok in seen:
            continue
        seen.add(tok)
        value = (d + "/" + tok) if d else tok
        value = value.lstrip("/")
        if value in pool.paths or value in exclude:   # R9: don't re-propose the hit
            continue
        out.append(Candidate(value=value, kind="path", sources={"hit"},
                             hit_adjacent=True, crawl_observed=False, freq=1))
        if len(out) >= cap:
            break
    return out


def run_feedback_mining(tc, outdir, web_pool, ffuf_hits, probe_fn, *,
                        base_domains=None, scope=None) -> dict:
    """Tier-2 insertion-B entry point (live-hit feedback), implemented here so the
    gate-first soft-404 ordering is real and injected-probe testable. The Tier-1
    pipeline does NOT call this; it is the documented Tier-2 wiring point. Returns
    a per-host summary dict and is a no-op (empty dict) unless candidate_gen_enabled
    and candidate_feedback_enabled.

    Ordering is load-bearing (build spec 2.3): for each hit's base directory the
    multi-probe soft-404 check runs FIRST. A hit whose response matches its base's
    wildcard fingerprint is DROPPED and contributes NO tokens and NO siblings, so a
    mixed / catch-all host cannot poison legitimate directories. Survivors mine
    tokens and seed siblings, bounded by candidate_per_hit_cap and
    candidate_per_host_cap. Validated siblings merge into crawl_paths_<host>.txt so
    the feroxbuster 'mined' pass picks up the hit-conditioned list.
    """
    summary: dict = {}
    if not getattr(tc, "candidate_gen_enabled", False):
        return summary
    if not getattr(tc, "candidate_feedback_enabled", True):
        return summary

    if isinstance(ffuf_hits, (str, Path)):
        hits = _read_lines(ffuf_hits)
    else:
        hits = [h for h in (ffuf_hits or []) if h]

    outdir = Path(outdir)
    base_domains = list(base_domains or [])
    probes = int(getattr(tc, "candidate_soft404_probes", 3) or 3)
    strategies = int(getattr(tc, "candidate_soft404_strategies", 4) or 4)
    per_hit_cap = int(getattr(tc, "candidate_per_hit_cap", 50) or 0)
    per_host_cap = int(getattr(tc, "candidate_per_host_cap", 2000) or 0)
    weights = build_weights(tc)
    cache: dict = {}   # C2: parse each crawl file / the report once, reuse per host
    try:
        from . import ext_select
        tech_index = ext_select.coagula_index(outdir)
    except Exception:  # noqa: BLE001
        tech_index = {}

    # Count every live probe request so the run can report its traffic (R8).
    _raw_probe = probe_fn
    req_count = {"n": 0}

    def probe_fn(url):   # noqa: F811  (wrap the injected probe with a request counter)
        req_count["n"] += 1
        return _raw_probe(url)

    by_host: dict = {}
    for h in hits:
        host = _host_of(h)
        # MUST-FIX #4: the live-probe path is scope-STRICT (scope alone when a scope
        # is set; never looser than the authorization list). The crawl-file miners
        # keep _host_allowed; only this live-traffic gate is tightened.
        if not host or not _probe_host_allowed(host, base_domains, scope):
            continue
        by_host.setdefault(host, []).append(h)

    cap_tripped = False
    for host, host_hits in by_host.items():
        info = {"dropped": [], "survivors": [], "siblings": []}
        fp_cache: dict = {}
        vocab: list = []
        vocab_seen: set = set()
        survivor_hits: list = []
        # GATE FIRST: drop soft-404 hits before any token mining
        for hit in host_hits:
            try:
                parts = urlsplit(hit)
            except ValueError:
                continue
            segs = [s for s in parts.path.split("/") if s]
            base_dir = (parts.scheme + "://" + parts.netloc + "/"
                        + "/".join(segs[:-1])) if len(segs) > 1 else \
                       (parts.scheme + "://" + parts.netloc)
            if base_dir not in fp_cache:
                fp_cache[base_dir] = soft404_fingerprint(
                    base_dir, probe_fn, probes=probes, strategies=strategies)
            fp = fp_cache[base_dir]
            # MUST-FIX #1: an unclassifiable base (no stable wildcard fingerprint -
            # catch-all that echoes the path / carries a nonce, or a probe that threw)
            # FAILS CLOSED. Drop the hit; never let it seed tokens or siblings.
            if fp is None:
                info["dropped"].append(hit)
                continue
            try:
                hit_resp = probe_fn(hit)
            except Exception:  # noqa: BLE001
                hit_resp = None
            # MUST-FIX #2: a failed / budget-cut / status-less hit fetch is DROPPED
            # before the soft-404 test, so a stable catch-all fingerprint can never
            # let a never-actually-fetched hit survive.
            if hit_resp is None or (isinstance(hit_resp, dict)
                                    and hit_resp.get("status") is None):
                info["dropped"].append(hit)
                continue
            if is_soft404(hit_resp, fp):
                info["dropped"].append(hit)
                continue
            survivor_hits.append(hit)
            for tok in mine_hit_tokens(hit):
                if tok not in vocab_seen:
                    vocab_seen.add(tok)
                    vocab.append(tok)

        if not survivor_hits:
            summary[host] = info
            continue

        pool = build_pool(outdir, host, tech_index,
                          base_domains=base_domains, scope=scope, cache=cache)
        # R9: the confirmed hit paths themselves are never re-proposed as siblings.
        hit_paths = set()
        for hit in survivor_hits:
            try:
                hp = urlsplit(hit).path.strip("/")
            except ValueError:
                hp = ""
            if hp:
                hit_paths.add(hp)
        emitted = 0
        for hit in survivor_hits:
            info["survivors"].append(hit)
            if per_host_cap and emitted >= per_host_cap:
                cap_tripped = True
                break
            room = (per_host_cap - emitted) if per_host_cap else per_hit_cap
            cap = min(per_hit_cap, room) if per_hit_cap else room
            for sib in predict_siblings(hit, pool, per_hit_cap=cap, vocabulary=vocab,
                                        exclude=hit_paths):
                if sib.value in pool.paths:
                    continue
                pool.paths[sib.value] = sib
                info["siblings"].append(sib.value)
                emitted += 1
                if per_host_cap and emitted >= per_host_cap:
                    cap_tripped = True
                    break

        ranked = rank(pool, weights,
                      ranker=getattr(tc, "candidate_ranker", "deterministic"))
        write_pool(outdir, pool, ranked, per_host_cap=per_host_cap,
                   feed_params=getattr(tc, "candidate_params_enabled", True))
        summary[host] = info

    # R8: one operator-visible summary line per feedback run (the caller must not
    # silently discard the returned summary either; see Pipeline.run).
    if by_host:
        total_dropped = sum(len(v["dropped"]) for v in summary.values())
        total_surv = sum(len(v["survivors"]) for v in summary.values())
        total_sib = sum(len(v["siblings"]) for v in summary.values())
        print("[candidate-feedback] %d host(s), %d probe request(s): "
              "%d dropped / %d survivor(s) / %d sibling(s)%s"
              % (len(by_host), req_count["n"], total_dropped, total_surv,
                 total_sib, " (per-host cap reached)" if cap_tripped else ""))

    return summary
