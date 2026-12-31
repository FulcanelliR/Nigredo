# nigredo, a two-engine recon and active-scan orchestrator for authorized
# penetration testing.
# Copyright (C) 2026 Fulcanelli Rosetta
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option) any
# later version. It is distributed WITHOUT ANY WARRANTY; see the GNU AGPL for
# details <https://www.gnu.org/licenses/>.
"""Replay an API-route corpus against the in-scope web pool and report live routes."""
from __future__ import annotations

import asyncio
import glob
import json
import os
import random
import statistics
import string
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

try:
    import httpx
except Exception:  # pragma: no cover
    httpx = None

try:
    import yaml
except Exception:  # pragma: no cover
    yaml = None


# Request building (pure)
def fill_path(path_template: str, param_samples: Dict[str, str]) -> str:
    """Replace {name} placeholders in a path template with sample values."""
    out = path_template
    for name, value in (param_samples or {}).items():
        out = out.replace("{%s}" % name, str(value))
    result = []
    i = 0
    while i < len(out):
        if out[i] == "{":
            end = out.find("}", i)
            if end != -1:
                result.append("1")
                i = end + 1
                continue
        result.append(out[i])
        i += 1
    return "".join(result)


def coagula_request(route: dict, base_url: str) -> dict:
    """Build a concrete request from a corpus route and a target base URL."""
    base = base_url.rstrip("/")
    path = fill_path(route.get("path_template", "/"), route.get("param_samples", {}))
    if not path.startswith("/"):
        path = "/" + path
    headers = dict(route.get("headers") or {})
    ct = route.get("content_type")
    body = route.get("body_skeleton")
    if ct and "Content-Type" not in headers:
        headers["Content-Type"] = ct
    return {
        "method": route.get("method", "GET").upper(),
        "url": base + path,
        "path": path,
        "headers": headers,
        "content_type": ct,
        "body": body,
        "query": route.get("query") or {},
    }


def serialize_body(content_type: Optional[str], body) -> Optional[bytes]:
    """Serialize a body skeleton to bytes per content-type. None if no body."""
    if body is None:
        return None
    if content_type and "json" in content_type:
        return json.dumps(body).encode("utf-8")
    if content_type and "x-www-form-urlencoded" in content_type:
        if isinstance(body, dict):
            from urllib.parse import urlencode
            return urlencode({k: str(v) for k, v in body.items()}).encode("utf-8")
    if isinstance(body, (bytes, bytearray)):
        return bytes(body)
    if isinstance(body, str):
        return body.encode("utf-8")
    return json.dumps(body).encode("utf-8")


# Response model + anomaly scoring (pure)
@dataclass
class Resp:
    status: int
    length: int
    words: int
    elapsed: float = 0.0


@dataclass
class Baseline:
    statuses: set = field(default_factory=set)
    median_length: float = 0.0
    median_words: float = 0.0
    median_elapsed: float = 0.0
    samples: int = 0


def summarize_baseline(resps: List[Resp]) -> Baseline:
    if not resps:
        return Baseline()
    return Baseline(
        statuses={r.status for r in resps},
        median_length=statistics.median([r.length for r in resps]),
        median_words=statistics.median([r.words for r in resps]),
        median_elapsed=statistics.median([r.elapsed for r in resps]),
        samples=len(resps),
    )


def _length_anomaly(resp: Resp, baseline: Baseline) -> bool:
    base = baseline.median_length
    delta = abs(resp.length - base)
    return delta > 32 and (base == 0 or delta > 0.05 * base)


def _word_anomaly(resp: Resp, baseline: Baseline) -> bool:
    base = baseline.median_words
    delta = abs(resp.words - base)
    return delta > 5 and (base == 0 or delta > 0.05 * base)


def score_response(resp: Resp, baseline: Baseline) -> Tuple[float, str]:
    """Score one response against the baseline. Returns (score in [0,1], signal)."""
    s = resp.status
    in_baseline = s in baseline.statuses
    len_anom = _length_anomaly(resp, baseline)
    word_anom = _word_anomaly(resp, baseline)

    if s in (401, 403) and not in_baseline:
        base, signal = 0.85, "auth-required-%d" % s
    elif s == 405:
        base, signal = 0.70, "method-not-allowed-405"
    elif s == 501:
        return 0.0, "unsupported-method-501"
    elif s in (429, 503):
        return 0.0, "rate-limited-%d" % s
    elif 200 <= s < 300 and not in_baseline:
        base, signal = 0.90, "success-%d" % s
    elif s in (400, 422) and not in_baseline:
        base, signal = 0.55, "input-validation-%d" % s
    elif not in_baseline:
        base, signal = 0.45, "status-anomaly-%d" % s
    elif len_anom or word_anom:
        base, signal = 0.35, "body-anomaly-%d" % s
    else:
        return 0.0, "baseline-match-%d" % s

    bonus = 0.0
    if (len_anom or word_anom) and not signal.startswith("body-anomaly"):
        bonus += 0.08
    if baseline.median_elapsed and resp.elapsed > 3 * baseline.median_elapsed and resp.elapsed > 0.3:
        bonus += 0.05
        signal += "+slow"
    return min(1.0, base + bonus), signal


# Corpus: OpenAPI/Swagger spec -> replayable routes (pure), plus a seed
_HTTP_METHODS = ("get", "put", "post", "delete", "patch", "head", "options", "trace")

_FORMAT_SAMPLES = {
    "uuid": "00000000-0000-0000-0000-000000000000",
    "email": "user@example.com",
    "date-time": "2020-01-01T00:00:00Z",
    "date": "2020-01-01",
    "hostname": "example.com",
    "ipv4": "127.0.0.1",
    "uri": "https://example.com",
    "byte": "c3RyaW5n",
    "password": "string",
}

# Bundled seed of common REST routes
SEED_ROUTES: List[dict] = [
    {"method": "GET", "path_template": "/api/v1/users", "param_samples": {}, "content_type": None, "body_skeleton": None, "headers": {"Accept": "application/json"}, "source": "seed"},
    {"method": "POST", "path_template": "/api/v1/users", "param_samples": {}, "content_type": "application/json", "body_skeleton": {"name": "string", "email": "user@example.com"}, "headers": {"Accept": "application/json"}, "source": "seed"},
    {"method": "GET", "path_template": "/api/v1/users/{id}", "param_samples": {"id": "1"}, "content_type": None, "body_skeleton": None, "headers": {"Accept": "application/json"}, "source": "seed"},
    {"method": "PUT", "path_template": "/api/v1/users/{id}", "param_samples": {"id": "1"}, "content_type": "application/json", "body_skeleton": {"name": "string", "email": "user@example.com"}, "headers": {"Accept": "application/json"}, "source": "seed"},
    {"method": "DELETE", "path_template": "/api/v1/users/{id}", "param_samples": {"id": "1"}, "content_type": None, "body_skeleton": None, "headers": {"Accept": "application/json"}, "source": "seed"},
    {"method": "POST", "path_template": "/api/v1/users/{id}/roles", "param_samples": {"id": "1"}, "content_type": "application/json", "body_skeleton": {"role": "string"}, "headers": {"Accept": "application/json"}, "source": "seed"},
    {"method": "GET", "path_template": "/api/v1/products", "param_samples": {}, "content_type": None, "body_skeleton": None, "headers": {"Accept": "application/json"}, "source": "seed"},
    {"method": "POST", "path_template": "/api/v1/products", "param_samples": {}, "content_type": "application/json", "body_skeleton": {"title": "string", "price": 1.0, "sku": "string"}, "headers": {"Accept": "application/json"}, "source": "seed"},
    {"method": "GET", "path_template": "/api/v1/products/{productId}", "param_samples": {"productId": "1"}, "content_type": None, "body_skeleton": None, "headers": {"Accept": "application/json"}, "source": "seed"},
    {"method": "GET", "path_template": "/api/v1/orders", "param_samples": {}, "content_type": None, "body_skeleton": None, "headers": {"Accept": "application/json"}, "source": "seed"},
    {"method": "POST", "path_template": "/api/v1/orders", "param_samples": {}, "content_type": "application/json", "body_skeleton": {"productId": 1, "quantity": 1}, "headers": {"Accept": "application/json"}, "source": "seed"},
    {"method": "POST", "path_template": "/api/v1/auth/login", "param_samples": {}, "content_type": "application/json", "body_skeleton": {"username": "string", "password": "string"}, "headers": {"Accept": "application/json"}, "source": "seed"},
    {"method": "POST", "path_template": "/api/v1/auth/logout", "param_samples": {}, "content_type": None, "body_skeleton": None, "headers": {"Accept": "application/json"}, "source": "seed"},
    {"method": "POST", "path_template": "/api/v1/auth/refresh", "param_samples": {}, "content_type": "application/json", "body_skeleton": {"refreshToken": "string"}, "headers": {"Accept": "application/json"}, "source": "seed"},
    {"method": "GET", "path_template": "/api/v1/account/profile", "param_samples": {}, "content_type": None, "body_skeleton": None, "headers": {"Accept": "application/json"}, "source": "seed"},
    {"method": "PATCH", "path_template": "/api/v1/account/profile", "param_samples": {}, "content_type": "application/json", "body_skeleton": {"displayName": "string"}, "headers": {"Accept": "application/json"}, "source": "seed"},
    {"method": "GET", "path_template": "/api/v1/health", "param_samples": {}, "content_type": None, "body_skeleton": None, "headers": {"Accept": "application/json"}, "source": "seed"},
    {"method": "GET", "path_template": "/api/v2/users/{id}", "param_samples": {"id": "00000000-0000-0000-0000-000000000000"}, "content_type": None, "body_skeleton": None, "headers": {"Accept": "application/json"}, "source": "seed"},
    {"method": "POST", "path_template": "/api/v2/files/{fileId}/share", "param_samples": {"fileId": "1"}, "content_type": "application/json", "body_skeleton": {"email": "user@example.com", "permission": "string"}, "headers": {"Accept": "application/json"}, "source": "seed"},
    {"method": "GET", "path_template": "/api/v1/search", "param_samples": {}, "content_type": None, "body_skeleton": None, "headers": {"Accept": "application/json"}, "source": "seed", "query": {"q": "test"}},
]


def _resolve_ref(spec, node, _depth=0):
    """Resolve a single local $ref ('#/...'). Non-local refs are left empty."""
    if _depth > 50:
        return {}
    if isinstance(node, dict) and "$ref" in node and isinstance(node["$ref"], str):
        ref = node["$ref"]
        if not ref.startswith("#/"):
            return {}
        target = spec
        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            if isinstance(target, dict) and part in target:
                target = target[part]
            else:
                return {}
        return _resolve_ref(spec, target, _depth + 1)
    return node


def sample_for_schema(spec, schema, _depth=0, _seen=()):
    """Deterministic sample value for a JSON Schema fragment."""
    if _depth > 6:
        return None
    if isinstance(schema, dict) and "$ref" in schema:
        ref = schema["$ref"]
        if ref in _seen:
            return None
        _seen = _seen + (ref,)
    schema = _resolve_ref(spec, schema or {}, 0)
    if not isinstance(schema, dict):
        return None
    if "example" in schema:
        return schema["example"]
    if "default" in schema:
        return schema["default"]
    if schema.get("enum"):
        return schema["enum"][0]
    for combiner in ("allOf", "oneOf", "anyOf"):
        if combiner in schema and isinstance(schema[combiner], list) and schema[combiner]:
            return sample_for_schema(spec, schema[combiner][0], _depth + 1, _seen)
    typ = schema.get("type")
    fmt = schema.get("format")
    if typ == "object" or "properties" in schema:
        out = {}
        for name, sub in schema.get("properties", {}).items():
            out[name] = sample_for_schema(spec, sub, _depth + 1, _seen)
        return out
    if typ == "array":
        item = sample_for_schema(spec, schema.get("items", {}), _depth + 1, _seen)
        return [item] if item is not None else []
    if typ == "integer":
        return 1
    if typ == "number":
        return 1.0
    if typ == "boolean":
        return True
    if typ == "string" or (typ is None and fmt):
        return _FORMAT_SAMPLES.get(fmt, "string")
    return "string"


def _param_sample_scalar(spec, param):
    schema = param.get("schema")
    if schema is None:
        schema = {k: param[k] for k in ("type", "format", "enum", "default") if k in param}
    val = sample_for_schema(spec, schema, 0)
    if isinstance(val, (dict, list)):
        return "1"
    if val is None:
        return "1"
    if isinstance(val, bool):
        return "true" if val else "false"
    return str(val)


def _collect_params(spec, raw_params):
    path_s, query_s, header_s = {}, {}, {}
    for p in raw_params or []:
        p = _resolve_ref(spec, p, 0)
        if not isinstance(p, dict):
            continue
        loc = p.get("in")
        name = p.get("name")
        if not name:
            continue
        if loc == "path":
            path_s[name] = _param_sample_scalar(spec, p)
        elif loc == "query" and p.get("required"):
            query_s[name] = _param_sample_scalar(spec, p)
        elif loc == "header" and p.get("required"):
            header_s[name] = _param_sample_scalar(spec, p)
    return path_s, query_s, header_s


def _body_openapi3(spec, operation):
    rb = _resolve_ref(spec, operation.get("requestBody", {}), 0)
    content = rb.get("content") if isinstance(rb, dict) else None
    if not content:
        return None, None
    ct = "application/json" if "application/json" in content else next(iter(content))
    media = content.get(ct, {})
    return ct, sample_for_schema(spec, media.get("schema", {}), 0)


def _body_swagger2(spec, operation):
    consumes = operation.get("consumes") or []
    ct = "application/json" if "application/json" in consumes else (consumes[0] if consumes else None)
    for p in operation.get("parameters", []):
        p = _resolve_ref(spec, p, 0)
        if isinstance(p, dict) and p.get("in") == "body":
            return ct or "application/json", sample_for_schema(spec, p.get("schema", {}), 0)
    form = [p for p in operation.get("parameters", []) if isinstance(p, dict) and p.get("in") == "formData"]
    if form:
        skel = {p["name"]: _param_sample_scalar(spec, p) for p in form if p.get("name")}
        return ct or "application/x-www-form-urlencoded", skel
    return None, None


def _base_path(spec):
    if "basePath" in spec and isinstance(spec["basePath"], str):
        return spec["basePath"].rstrip("/")
    servers = spec.get("servers")
    if isinstance(servers, list) and servers:
        url = servers[0].get("url", "")
        if "://" in url:
            rest = url.split("://", 1)[1]
            url = "/" + rest.split("/", 1)[1] if "/" in rest else ""
        if url.startswith("/"):
            return url.rstrip("/")
    return ""


def purify_spec(spec, source="spec") -> List[dict]:
    """Turn one loaded spec (Swagger 2 or OpenAPI 3) into a list of route dicts."""
    if not isinstance(spec, dict):
        return []
    is_v3 = str(spec.get("openapi", "")).startswith("3")
    paths = spec.get("paths") or {}
    base = _base_path(spec)
    routes = []
    for path, item in paths.items():
        item = _resolve_ref(spec, item, 0)
        if not isinstance(item, dict):
            continue
        shared_params = item.get("parameters", [])
        for method, operation in item.items():
            if method.lower() not in _HTTP_METHODS:
                continue
            operation = _resolve_ref(spec, operation, 0)
            if not isinstance(operation, dict):
                continue
            raw_params = list(shared_params) + list(operation.get("parameters", []))
            path_s, query_s, header_s = _collect_params(spec, raw_params)
            if is_v3:
                ct, body = _body_openapi3(spec, operation)
            else:
                ct, body = _body_swagger2(spec, operation)
            headers = {"Accept": "application/json"}
            headers.update(header_s)
            full_path = (base + path) if base else path
            route = {
                "method": method.upper(),
                "path_template": full_path,
                "param_samples": path_s,
                "content_type": ct,
                "body_skeleton": body,
                "headers": headers,
                "source": source,
            }
            if query_s:
                route["query"] = query_s
            routes.append(route)
    return routes


def dedupe_routes(routes: List[dict]) -> List[dict]:
    """Drop duplicate (method, path_template), keeping the first seen."""
    seen, out = set(), []
    for r in routes:
        key = (r.get("method"), r.get("path_template"))
        if key in seen:
            continue
        seen.add(key)
        out.append(r)
    return out


def _load_spec_text(text: str):
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    if yaml is None:
        return None
    try:
        return yaml.safe_load(text)
    except Exception:  # noqa: BLE001
        return None


def unveil_spec_files(outdir: Path) -> List[Path]:
    """Spec files the discovery stages may have fetched into the output dir."""
    pats = ("*openapi*.json", "*swagger*.json", "*api-docs*.json", "*apidocs*.json",
            "*openapi*.yaml", "*openapi*.yml", "*swagger*.yaml", "*swagger*.yml")
    found, seen = [], set()
    for pat in pats:
        for p in sorted(glob.glob(str(Path(outdir) / pat))):
            rp = Path(p).resolve()
            if rp not in seen and rp.is_file():
                seen.add(rp)
                found.append(Path(p))
    return found


def coagula_corpus(outdir: Path) -> List[dict]:
    """Union of routes parsed from discovered spec files + the bundled seed."""
    routes: List[dict] = []
    for spec_path in unveil_spec_files(outdir):
        try:
            spec = _load_spec_text(Path(spec_path).read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
        if spec is not None:
            routes.extend(purify_spec(spec, source=Path(spec_path).name))
    routes.extend(SEED_ROUTES)
    return dedupe_routes(routes)


# Write safety: default to read-only methods
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def split_by_safety(routes: List[dict]) -> Tuple[List[dict], List[dict]]:
    """Partition routes into (read_only, state_changing) by HTTP method."""
    read_only: List[dict] = []
    state_changing: List[dict] = []
    for r in routes:
        method = str(r.get("method", "")).upper()
        (read_only if method in SAFE_METHODS else state_changing).append(r)
    return read_only, state_changing


# Live scanning (async, httpx)
def _rand_path(depth: int = 1) -> str:
    parts = ["".join(random.choice(string.ascii_lowercase) for _ in range(12))
             for _ in range(max(1, depth))]
    return "/" + "/".join(parts)


class RateLimiter:
    """At most `rps` request starts per second."""

    def __init__(self, rps: float):
        self.min_interval = (1.0 / rps) if rps and rps > 0 else 0.0
        self._lock = asyncio.Lock()
        self._next = 0.0

    async def wait(self):
        if self.min_interval <= 0:
            return
        async with self._lock:
            now = time.monotonic()
            if now < self._next:
                await asyncio.sleep(self._next - now)
                now = time.monotonic()
            self._next = now + self.min_interval


def _make_client(proxy: str):
    """Build an httpx.AsyncClient, routing through `proxy` when given."""
    # apiroute replays discovered routes against the IN-SCOPE target, which on
    # internal/test hosts commonly serves a self-signed cert; verification is off
    # so the stage is not blanked by an SSL error. This is authorized in-scope
    # target replay, not a general TLS-off. (box rev16 --insecure fix)
    kw = dict(follow_redirects=False, verify=False)
    if proxy:
        try:
            return httpx.AsyncClient(proxy=proxy, **kw)
        except TypeError:
            return httpx.AsyncClient(proxies=proxy, **kw)
    return httpx.AsyncClient(**kw)


# Byte budget per response
_MAX_BODY = 8 * 1024 * 1024

async def _send_one(client, req: dict, timeout: float) -> Resp:
    body = serialize_body(req["content_type"], req["body"])
    start = time.monotonic()
    async with client.stream(req["method"], req["url"], headers=req["headers"],
                             params=req["query"] or None, content=body,
                             timeout=timeout) as r:
        buf = bytearray()
        async for chunk in r.aiter_bytes():
            if len(buf) >= _MAX_BODY:
                break
            buf.extend(chunk[: _MAX_BODY - len(buf)])
        status = r.status_code
    elapsed = time.monotonic() - start
    text = buf.decode("utf-8", "replace")
    return Resp(status=status, length=len(buf),
                words=len(text.split()), elapsed=elapsed)


async def probe_baseline(client, base_url, limiter, timeout, count=6) -> Baseline:
    resps = []
    for i in range(count):
        depth = (i % 3) + 1
        req = coagula_request({"method": "GET", "path_template": _rand_path(depth),
                             "headers": {"Accept": "application/json"}}, base_url)
        await limiter.wait()
        try:
            resps.append(await _send_one(client, req, timeout))
        except Exception:  # noqa: BLE001
            continue
    return summarize_baseline(resps)


async def scan_target(base_url, routes, proxy="", concurrency=10, rps=10.0,
                      timeout=10.0, threshold=0.5) -> List[dict]:
    """Scan one base URL with the corpus. Returns reported findings (sorted)."""
    if httpx is None:
        raise RuntimeError("httpx is required for live scanning (pip install httpx).")
    limiter = RateLimiter(rps)
    sem = asyncio.Semaphore(concurrency)
    findings: List[dict] = []

    async with _make_client(proxy) as client:
        baseline = await probe_baseline(client, base_url, limiter, timeout)
        if not baseline.samples:
            sys.stderr.write("[apiroute] %s: no baseline samples; scoring unreliable\n" % base_url)

        async def worker(route):
            req = coagula_request(route, base_url)
            await limiter.wait()
            async with sem:
                try:
                    resp = await _send_one(client, req, timeout)
                except Exception as e:  # noqa: BLE001
                    sys.stderr.write("[apiroute] error %s %s: %s\n" % (req["method"], req["path"], e))
                    return
            score, signal = score_response(resp, baseline)
            if score >= threshold:
                findings.append({
                    "target": base_url, "method": req["method"], "path": req["path"],
                    "status": resp.status, "length": resp.length,
                    "signal": signal, "score": round(score, 3),
                })

        await asyncio.gather(*(worker(r) for r in routes))

    findings.sort(key=lambda r: r["score"], reverse=True)
    return findings


def _base_urls(web_pool_file) -> List[str]:
    """Distinct scheme://host[:port] origins from the urls.txt pool."""
    out, seen = [], set()
    try:
        lines = Path(web_pool_file).read_text(errors="replace").splitlines()
    except OSError:
        return out
    for line in lines:
        u = line.strip()
        if not u:
            continue
        pu = urlparse(u)
        if not pu.scheme or not pu.hostname:
            continue
        origin = "%s://%s" % (pu.scheme, pu.netloc)
        if origin not in seen:
            seen.add(origin)
            out.append(origin)
    return out


def _safe_host(origin: str) -> str:
    pu = urlparse(origin)
    host = (pu.netloc or origin).replace(":", "_")
    return "".join(c if (c.isalnum() or c in "._-") else "_" for c in host)


def run_apiroute(tc, web_pool_file, outdir, command_log=None,
                 assume_yes: bool = False, dry_run: bool = False,
                 allow_writes: bool = False):
    """Replay the API-route corpus against the in-scope web pool."""
    outdir = Path(outdir)
    bases = _base_urls(web_pool_file)
    corpus = coagula_corpus(outdir)
    rps = float(getattr(tc, "apiroute_rps", 10.0))
    conc = int(getattr(tc, "apiroute_concurrency", 10))
    timeout = float(getattr(tc, "apiroute_timeout", 10.0))
    threshold = float(getattr(tc, "apiroute_threshold", 0.5))
    proxy = getattr(tc, "forward_proxy", "") or ""

    # Read-only by default: hold back state-changing routes unless opted in.
    allow_writes = bool(allow_writes or getattr(tc, "apiroute_allow_writes", False))
    read_routes, write_routes = split_by_safety(corpus)
    if allow_writes:
        routes = corpus
        safety_note = ("[apiroute] WARNING: state-changing methods ENABLED "
                       "(apiroute_allow_writes) - %d write route(s) "
                       "(PUT/POST/DELETE/PATCH/...) WILL be sent to the target"
                       % len(write_routes))
    else:
        routes = read_routes
        safety_note = ("[apiroute] read-only default: %d state-changing route(s) "
                       "(PUT/POST/DELETE/PATCH/...) held back "
                       "(set apiroute_allow_writes to send them)" % len(write_routes))

    nspec = len(unveil_spec_files(outdir))
    msg = ("[apiroute] %d route(s) (%d from discovered spec file(s) + seed) "
           "vs %d in-scope origin(s), rps=%s" % (len(routes), nspec, len(bases), rps))
    print(msg)
    if write_routes:
        print(safety_note)
    if command_log is not None:
        try:
            command_log.write("apiroute: %s\n" % msg)
            if write_routes:
                command_log.write("apiroute: %s\n" % safety_note)
        except Exception:  # noqa: BLE001
            pass

    if not bases:
        print("[apiroute] no web origins in the pool; nothing to do")
        return None
    if dry_run:
        print("[apiroute] dry-run: would replay %d route(s) against %d origin(s)"
              % (len(routes), len(bases)))
        return None
    if httpx is None:
        print("[apiroute] httpx not installed; skipping live scan")
        return None

    agg = outdir / "apiroute_findings.jsonl"
    total = 0
    with open(agg, "w", encoding="utf-8") as agg_fh:
        for base in bases:
            try:
                findings = asyncio.run(scan_target(
                    base, routes, proxy=proxy, concurrency=conc, rps=rps,
                    timeout=timeout, threshold=threshold))
            except Exception as e:  # noqa: BLE001
                print("[apiroute] %s failed: %s" % (base, e))
                continue
            per = outdir / ("apiroute_%s.jsonl" % _safe_host(base))
            with open(per, "w", encoding="utf-8") as fh:
                for rec in findings:
                    line = json.dumps(rec, sort_keys=True)
                    fh.write(line + "\n")
                    agg_fh.write(line + "\n")
            total += len(findings)
            print("[apiroute] %s: %d live route(s)" % (base, len(findings)))
    print("[apiroute] done: %d live route(s) across %d origin(s) -> %s"
          % (total, len(bases), agg.name))
    return agg


# Report parser (pure, stdlib)
def apiroute_findings(outdir: Path) -> List[dict]:
    """All reported routes across apiroute_<host>.jsonl, highest score first."""
    outdir = Path(outdir)
    rows: List[dict] = []
    files = sorted(glob.glob(str(outdir / "apiroute_*.jsonl")))
    agg = str(outdir / "apiroute_findings.jsonl")
    # Prefer the per-host files; fall back to the aggregate if those are absent.
    per_host = [f for f in files if os.path.abspath(f) != os.path.abspath(agg)]
    use = per_host if per_host else [f for f in files if os.path.abspath(f) == os.path.abspath(agg)]
    for jf in use:
        try:
            lines = Path(jf).read_text(errors="replace").splitlines()
        except OSError:
            continue
        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            rows.append({
                "target": rec.get("target", ""),
                "method": rec.get("method", ""),
                "path": rec.get("path", ""),
                "status": rec.get("status", ""),
                "length": rec.get("length", ""),
                "signal": rec.get("signal", ""),
                "score": rec.get("score", ""),
            })
    rows.sort(key=lambda r: (r.get("score") or 0), reverse=True)
    return rows
