#!/usr/bin/env python3
"""External JavaScript discovery, fetch, and save for FunnelWeb."""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse, urljoin

try:
    import aiohttp
    import aiofiles
except ImportError:
    aiohttp = None
    aiofiles = None

_SCRIPT_SRC_RE = re.compile(
    r"""<script[^>]*\bsrc\s*=\s*["']([^"']+)["']""",
    re.IGNORECASE,
)

def discover_js_urls(html_content: str, base_url: str) -> list[str]:
    """Extract and resolve every <script src> URL from a page's HTML."""
    if not html_content:
        return []
    parsed = urlparse(base_url)
    scheme = parsed.scheme or "https"

    seen: set[str] = set()
    out: list[str] = []
    for raw in _SCRIPT_SRC_RE.findall(html_content):
        src = raw.strip()
        if not src:
            continue
        if src.startswith(("http://", "https://")):
            resolved = src
        elif src.startswith("//"):
            resolved = f"{scheme}:{src}"
        elif src.startswith("/"):
            resolved = f"{scheme}://{parsed.netloc}{src}"
        else:
            resolved = urljoin(base_url, src)
        if not resolved.startswith(("http://", "https://")):
            continue
        resolved = resolved.split("#", 1)[0]
        if resolved not in seen:
            seen.add(resolved)
            out.append(resolved)
    return out

def _safe_js_filename(url: str) -> str:
    """Build a filesystem-safe filename for a JS URL."""
    parsed = urlparse(url)
    base = os.path.basename(parsed.path) or "script.js"
    if not base.lower().endswith((".js", ".mjs")):
        base += ".js"
    safe = "".join(c for c in base if c.isalnum() or c in "._-")
    if not safe or safe in (".js",):
        safe = "script.js"
    h = hashlib.sha1(url.encode("utf-8", "replace")).hexdigest()[:8]
    name, ext = os.path.splitext(safe)
    return f"{name}.{h}{ext}"

def _is_internal_ip(host: str) -> bool:
    """True if host is an internal IP literal: RFC1918 private, loopback,
    link-local (169.254/16 incl. 169.254.169.254, fe80::/10), or IPv6 ULA fc00::/7.
    shortcut: only IP literals are classified here; DNS-name internal targets are
    not resolved (record-time DNS would be a fetch-behavior/perf change)."""
    if not host:
        return False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local

@dataclass
class JSFile:
    """One harvested JS file and where it came from."""
    url: str
    local_path: str = ""
    referring_pages: set = field(default_factory=set)
    sha256: str = ""
    bytes_len: int = 0
    error: str = ""
    scope: str = ""        # "target" | "off-domain (1-hop)" | "unknown"
    internal: bool = False  # host is an internal IP literal (loud recon flag)

    def as_rows(self) -> list[list[str]]:
        """CSV rows for FunnelWeb's report."""
        ref = sorted(self.referring_pages)
        note = (f"referenced by {len(ref)} page(s)"
                + (f"; first: {ref[0]}" if ref else ""))
        if self.error:
            note = f"FETCH FAILED: {self.error}"
        # fold scope label + internal flag into the note; keep the 5-col contract
        tag = f"[scope: {self.scope or 'unknown'}]"
        if self.internal:
            tag = f"[INTERNAL ADDRESS] {tag}"
        note = f"{tag} {note}"
        return [["JavaScript", os.path.basename(self.local_path) or self.url,
                 self.url, self.local_path, note]]

class JSHarvester:
    """Fetches and saves unique JS files, tracking provenance."""

    def __init__(self, output_dir: Path, rate_delay: float = 0.3,
                 proxy: str = "", is_target_domain=None):
        self.output_dir = Path(output_dir)
        self.js_dir = self.output_dir / "js"
        self.js_dir.mkdir(parents=True, exist_ok=True)
        self.rate_delay = rate_delay
        self.proxy = proxy or None
        self.is_target_domain = is_target_domain
        self.files: dict[str, JSFile] = {}
        self._hashes: dict[str, str] = {}
        self._lock = asyncio.Lock()

    def _classify(self, url: str):
        """Label a JS URL's host: scope (target vs off-domain 1-hop) and whether
        it is an internal IP literal. Labeling only; does not gate the fetch."""
        try:
            parsed = urlparse(url)
        except Exception:  # noqa: BLE001
            return "unknown", False
        internal = _is_internal_ip(parsed.hostname or "")
        if self.is_target_domain is None:
            scope = "unknown"
        elif self.is_target_domain(parsed.netloc):
            scope = "target"
        else:
            scope = "off-domain (1-hop)"
        return scope, internal

    def note_urls(self, js_urls, referring_page: str) -> None:
        """Register discovered JS URLs and the page that referenced them."""
        for u in js_urls:
            jf = self.files.get(u)
            if jf is None:
                jf = JSFile(url=u)
                jf.scope, jf.internal = self._classify(u)
                self.files[u] = jf
            jf.referring_pages.add(referring_page)

    async def fetch_all(self, session=None) -> None:
        """Fetch every unique JS file once, save to js/, record hash/size."""
        if aiohttp is None:
            return
        own_session = session is None
        if own_session:
            timeout = aiohttp.ClientTimeout(total=30)
            session = aiohttp.ClientSession(timeout=timeout)
        try:
            for url, jf in self.files.items():
                await self._fetch_one(url, jf, session)
                if self.rate_delay:
                    await asyncio.sleep(self.rate_delay)
        finally:
            if own_session:
                await session.close()

    async def _fetch_one(self, url: str, jf: JSFile, session) -> None:
        try:
            kwargs = {}
            if self.proxy:
                kwargs["proxy"] = self.proxy
            async with session.get(url, **kwargs) as resp:
                if resp.status != 200:
                    jf.error = f"HTTP {resp.status}"
                    return
                body = await resp.read()
        except asyncio.TimeoutError:
            jf.error = "timeout"
            return
        except Exception as e:  # noqa: BLE001
            jf.error = f"{e.__class__.__name__}"
            return

        digest = hashlib.sha256(body).hexdigest()
        async with self._lock:
            if digest in self._hashes:
                twin_url = self._hashes[digest]
                twin = self.files.get(twin_url)
                if twin and twin.local_path:
                    jf.local_path = twin.local_path
                    jf.sha256 = digest
                    jf.bytes_len = len(body)
                    return
            self._hashes[digest] = url

        fname = _safe_js_filename(url)
        path = self.js_dir / fname
        counter = 1
        while path.exists():
            stem, ext = os.path.splitext(fname)
            path = self.js_dir / f"{stem}_{counter}{ext}"
            counter += 1
        try:
            if aiofiles is not None:
                async with aiofiles.open(path, "wb") as f:
                    await f.write(body)
            else:
                path.write_bytes(body)
        except Exception as e:  # noqa: BLE001
            jf.error = f"save failed: {e.__class__.__name__}"
            return
        jf.local_path = str(path)
        jf.sha256 = digest
        jf.bytes_len = len(body)

    def report_rows(self) -> list[list[str]]:
        """Rows to merge into FunnelWeb's report.csv (one per JS file)."""
        rows = []
        for jf in self.files.values():
            rows.extend(jf.as_rows())
        return rows

    def saved_files(self) -> list[str]:
        """Local paths of successfully-saved JS files (for Phase B consumers)."""
        seen = set()
        out = []
        for jf in self.files.values():
            if jf.local_path and jf.local_path not in seen:
                seen.add(jf.local_path)
                out.append(jf.local_path)
        return out

    def write_manifest(self) -> Path:
        """Write the full provenance manifest."""
        import csv
        manifest = self.js_dir / "js_manifest.csv"
        with open(manifest, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["JS URL", "Local Path", "SHA256", "Bytes",
                        "Scope", "Internal",
                        "Referring Page Count", "Referring Pages", "Error"])
            for jf in self.files.values():
                w.writerow([
                    jf.url, jf.local_path, jf.sha256, jf.bytes_len,
                    jf.scope or "unknown", "Y" if jf.internal else "",
                    len(jf.referring_pages),
                    " | ".join(sorted(jf.referring_pages)),
                    jf.error,
                ])
        return manifest

    def summary(self) -> str:
        total = len(self.files)
        saved = sum(1 for jf in self.files.values() if jf.local_path and not jf.error)
        failed = sum(1 for jf in self.files.values() if jf.error)
        return (f"JS harvest: {total} unique JS URL(s), {saved} saved, "
                f"{failed} failed -> {self.js_dir}/")
