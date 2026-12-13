"""cloud_harvest.py — find backend cloud-storage connections in crawled content.

FunnelWeb already pulls emails and API keys out of pages; this does the same for
cloud OBJECT-STORAGE endpoints (S3, Google Cloud Storage, Azure Blob, Cloudflare
R2, DigitalOcean Spaces, Backblaze B2, Wasabi, Firebase Storage). It records every
reference found in page HTML and in the harvested JS, then — for buckets that look
like they belong to the TARGET — does a safe, unauthenticated list check to label
each PUBLIC vs private, so the operator can tell the client "this is exposed, fix
it."

Design:
  - Detection is passive (regex over text). The ONLY network calls are the
    optional bucket-root GETs in probe_all(), which are unauthenticated,
    read-only, and capped to one small listing request per bucket.
  - Probing runs ONLY against target-linked buckets (operator choice), so we
    never hammer third-party infrastructure a page happens to reference.

Provider endpoint formats and the public-list checks are taken from each
provider's own documentation:
  AWS S3      https://docs.aws.amazon.com/AmazonS3/latest/userguide/VirtualHosting.html
  GCS         https://docs.cloud.google.com/storage/docs/request-endpoints
  Azure Blob  https://learn.microsoft.com/en-us/rest/api/storageservices/list-blobs
  Cloudflare  https://developers.cloudflare.com/r2/api/s3/api/
  DO Spaces   https://docs.digitalocean.com/reference/api/spaces/
  Backblaze   https://www.backblaze.com/docs/cloud-storage-call-the-s3-compatible-api
  Wasabi      https://docs.wasabi.com/docs/how-do-i-use-aws-cli-with-wasabi
  Firebase    https://firebase.google.com/docs/storage/web/download-files
"""
from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse


# --- probe styles -----------------------------------------------------------
# s3   : anon GET of the bucket root; a <ListBucketResult> body (HTTP 200) means
#        the bucket is publicly listable. 403 = exists but locked. (AWS, GCS XML,
#        DO Spaces, Backblaze B2, Wasabi are all S3-compatible here.)
# azure: anon GET container?restype=container&comp=list; <EnumerationResults>
#        (HTTP 200) means the container allows anonymous listing.
# none : endpoint needs authentication to query (R2 S3 endpoint) — detect only.
_S3, _AZURE, _NONE, _INFO = "s3", "azure", "none", "info"

# Markers that a 200 body is actually a public bucket listing, not an error page.
_LIST_MARKERS = (b"<ListBucketResult", b"<EnumerationResults")


@dataclass
class CloudRef:
    provider: str                 # "AWS S3", "GCS", "Azure Blob", ...
    bucket: str                   # bucket / container / account+container
    host: str                     # the host the reference used
    url: str                      # a usable https URL for the reference
    probe_url: str = ""           # the bucket-root URL we would GET to test access
    probe_style: str = _S3        # _S3 | _AZURE | _NONE
    target_linked: bool = False   # bucket/host ties to the target domain
    access: str = "not probed"    # set by probe_all()
    referring_pages: set = field(default_factory=set)

    def key(self) -> tuple:
        # S3/GCS bucket names are globally unique and Azure keys are
        # account/container, so (provider, bucket) collapses the same bucket
        # seen via both path-style and virtual-hosted URLs (probe/report once).
        return (self.provider, self.bucket)

    def as_row(self) -> list[str]:
        scope = "target-linked" if self.target_linked else "third-party"
        note = f"{self.access}; {scope}"
        return ["Cloud Storage", f"{self.provider}: {self.bucket}", self.url, "", note]


# Each matcher: (provider, compiled regex, builder(match)->CloudRef|None).
# Regexes are matched case-insensitively against raw page/JS text.
def _rx(pattern: str) -> "re.Pattern":
    return re.compile(pattern, re.IGNORECASE)


def _s3_vhost(provider, host_suffix):
    # <bucket>.s3[.-region][.dualstack...]. <suffix>
    # Trailing lookahead so bucket.s3.amazonaws.com.evil.com does not match.
    rx = _rx(r"\b([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])\.(s3(?:[.\-][a-z0-9\-]+)*\." + host_suffix + r")(?![a-z0-9.\-])")

    def build(m):
        bucket, endpoint = m.group(1), m.group(2)
        host = f"{bucket}.{endpoint}"
        return CloudRef(provider, bucket, host, f"https://{host}/",
                        probe_url=f"https://{host}/?max-keys=1", probe_style=_S3)
    return (provider, rx, build)


def _s3_path(provider, host_suffix):
    # Lookbehind so the endpoint is the HOST start, not the suffix of a
    # virtual-hosted host (else bucket.s3.amazonaws.com/object matches "object").
    rx = _rx(r"(?<![a-z0-9.\-])(s3(?:[.\-][a-z0-9\-]+)*\." + host_suffix + r")/([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])")

    def build(m):
        endpoint, bucket = m.group(1), m.group(2)
        return CloudRef(provider, bucket, endpoint, f"https://{endpoint}/{bucket}/",
                        probe_url=f"https://{endpoint}/{bucket}?max-keys=1", probe_style=_S3)
    return (provider, rx, build)


def _simple(provider, rx, build):
    return (provider, _rx(rx), build)


def _gcs_path(m):
    host, bucket = m.group(1), m.group(2)
    # storage.cloud.google.com needs auth even for public objects; probe the
    # anonymous XML endpoint instead.
    return CloudRef("GCS", bucket, host, f"https://{host}/{bucket}",
                    probe_url=f"https://storage.googleapis.com/{bucket}?max-keys=1",
                    probe_style=_S3)


def _gcs_vhost(m):
    bucket = m.group(1)
    host = f"{bucket}.storage.googleapis.com"
    return CloudRef("GCS", bucket, host, f"https://{host}/",
                    probe_url=f"https://storage.googleapis.com/{bucket}?max-keys=1",
                    probe_style=_S3)


def _azure(m):
    account, container = m.group(1), m.group(2)
    host = f"{account}.blob.core.windows.net"
    return CloudRef("Azure Blob", f"{account}/{container}", host,
                    f"https://{host}/{container}",
                    probe_url=f"https://{host}/{container}?restype=container&comp=list",
                    probe_style=_AZURE)


def _r2_s3(m):
    acct = m.group(1)
    host = f"{acct}.r2.cloudflarestorage.com"
    return CloudRef("Cloudflare R2", acct, host, f"https://{host}/",
                    probe_url="", probe_style=_NONE)  # needs auth


def _r2_dev(m):
    sub = m.group(1)
    host = f"{sub}.r2.dev"
    # An r2.dev URL only exists when the bucket's Public Development URL is
    # enabled, so its presence alone means public exposure. It serves objects
    # but does not support bucket listing, so don't probe it (a GET of / would
    # 404 and mislabel it). Report it as exposed.
    r = CloudRef("Cloudflare R2 (public dev)", sub, host, f"https://{host}/",
                 probe_url="", probe_style=_INFO)
    r.access = "PUBLIC dev URL (exposed; serves objects, no listing)"
    return r


def _firebase(m):
    bucket = m.group(1)
    return CloudRef("Firebase Storage", bucket, "firebasestorage.googleapis.com",
                    f"https://firebasestorage.googleapis.com/v0/b/{bucket}/o",
                    probe_url=f"https://storage.googleapis.com/{bucket}?max-keys=1",
                    probe_style=_S3)


# DigitalOcean Spaces: <space>.<region>[.cdn].digitaloceanspaces.com
def _do_vhost(m):
    space, region = m.group(1), m.group(2)
    host = m.group(0)
    return CloudRef("DO Spaces", space, host, f"https://{host}/",
                    probe_url=f"https://{space}.{region}.digitaloceanspaces.com/?max-keys=1",
                    probe_style=_S3)


def _do_path(m):
    region, space = m.group(1), m.group(2)
    host = f"{region}.digitaloceanspaces.com"
    return CloudRef("DO Spaces", space, host, f"https://{host}/{space}/",
                    probe_url=f"https://{host}/{space}?max-keys=1", probe_style=_S3)


MATCHERS = [
    _s3_vhost("AWS S3", r"amazonaws\.com"),
    _s3_path("AWS S3", r"amazonaws\.com"),
    _s3_vhost("Backblaze B2", r"backblazeb2\.com"),
    _s3_path("Backblaze B2", r"backblazeb2\.com"),
    _s3_vhost("Wasabi", r"wasabisys\.com"),
    _s3_path("Wasabi", r"wasabisys\.com"),
    _simple("GCS", r"(?<![a-z0-9.\-])((?:storage\.googleapis\.com|commondatastorage\.googleapis\.com|storage\.cloud\.google\.com))/([a-z0-9][a-z0-9._\-]{1,220}[a-z0-9])", _gcs_path),
    _simple("GCS", r"\b([a-z0-9][a-z0-9._\-]{1,220}[a-z0-9])\.storage\.googleapis\.com\b", _gcs_vhost),
    _simple("Azure Blob", r"\b([a-z0-9]{3,24})\.blob\.core\.windows\.net/([a-z0-9][a-z0-9\-]{1,61}[a-z0-9])", _azure),
    _simple("Cloudflare R2", r"\b([a-z0-9]{20,40})\.r2\.cloudflarestorage\.com\b", _r2_s3),
    _simple("Cloudflare R2 (public dev)", r"\b([a-z0-9][a-z0-9\-]{1,62})\.r2\.dev\b", _r2_dev),
    _simple("Firebase Storage", r"\bfirebasestorage\.googleapis\.com/v0/b/([a-z0-9][a-z0-9.\-]+\.(?:appspot\.com|firebasestorage\.app))", _firebase),
    _simple("Firebase Storage", r"storageBucket\s*[:=]\s*[\"']([a-z0-9][a-z0-9.\-]+\.(?:appspot\.com|firebasestorage\.app))[\"']", _firebase),
    _simple("DO Spaces", r"\b([a-z0-9][a-z0-9\-]{1,62})\.([a-z0-9\-]+)\.(?:cdn\.)?digitaloceanspaces\.com\b", _do_vhost),
    _simple("DO Spaces", r"(?<![a-z0-9.\-])([a-z0-9\-]+)\.digitaloceanspaces\.com/([a-z0-9][a-z0-9.\-]{1,62})", _do_path),
]


def discover_cloud_refs(text: str, referring_url: str = "") -> list[CloudRef]:
    """Scan arbitrary text (page HTML or JS) for cloud-storage references."""
    out: dict[tuple, CloudRef] = {}
    if not text:
        return []
    for provider, rx, build in MATCHERS:
        for m in rx.finditer(text):
            try:
                ref = build(m)
            except Exception:  # noqa: BLE001
                continue
            if ref is None or not ref.bucket:
                continue
            if referring_url:
                ref.referring_pages.add(referring_url)
            prev = out.get(ref.key())
            if prev is None:
                out[ref.key()] = ref
            else:
                prev.referring_pages |= ref.referring_pages
    return list(out.values())


def _target_labels(target_domain: str) -> set:
    """Distinctive labels of the target domain used to tie a bucket to it.
    Heuristic: domain labels of length >= 4 that are not a common TLD/SLD word."""
    stop = {"com", "net", "org", "www", "co", "io", "gov", "edu", "mil", "int",
            "info", "biz", "dev", "app", "cloud", "site", "online", "store"}
    labels = set()
    for part in (target_domain or "").lower().split("."):
        if len(part) >= 4 and part not in stop:
            labels.add(part)
    return labels


class CloudHarvester:
    """Collects cloud-storage references and probes target-linked ones.

    Usage (mirrors PHPHarvester):
        h = CloudHarvester(output_dir, target_domain=..., proxy=...)
        h.note_refs(discover_cloud_refs(content, url), url)
        h.ingest_text(js_text, source)          # for harvested JS
        await h.probe_all(session)
        rows = h.report_rows(); h.write_manifest()
    """

    def __init__(self, output_dir: Path, target_domain: str = "",
                 rate_delay: float = 0.3, proxy: str = "", probe: bool = True):
        self.out_dir = Path(output_dir)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.target_domain = (target_domain or "").lower()
        self._labels = _target_labels(self.target_domain)
        self.rate_delay = rate_delay
        self.proxy = proxy
        self.probe = probe
        self.refs: dict[tuple, CloudRef] = {}

    def _is_target_linked(self, ref: CloudRef) -> bool:
        hay = f"{ref.bucket} {ref.host}".lower()
        if self.target_domain and (self.target_domain in ref.host.lower()
                                   or self.target_domain in ref.bucket.lower()):
            return True
        return any(lbl in hay for lbl in self._labels)

    def note_refs(self, refs, referring_page: str = "") -> None:
        for ref in refs:
            if referring_page:
                ref.referring_pages.add(referring_page)
            ref.target_linked = self._is_target_linked(ref)
            prev = self.refs.get(ref.key())
            if prev is None:
                self.refs[ref.key()] = ref
            else:
                prev.referring_pages |= ref.referring_pages

    def ingest_text(self, text: str, source: str = "") -> None:
        """Pull refs out of already-harvested content (e.g. a saved JS file)."""
        self.note_refs(discover_cloud_refs(text, source), source)

    async def probe_all(self, session=None) -> None:
        """For each target-linked, anon-probeable bucket, do one safe list check."""
        probeable = [r for r in self.refs.values()
                     if r.target_linked and r.probe_style not in (_NONE, _INFO)
                     and r.probe_url]
        for r in self.refs.values():
            if r.probe_style == _INFO:
                continue  # access already set at detection (e.g. r2.dev)
            if r.probe_style == _NONE:
                r.access = "detected (needs auth to test)"
            elif not r.target_linked:
                r.access = "not probed (third-party)"
        if not self.probe or not probeable:
            if not self.probe:
                for r in probeable:
                    r.access = "not probed (probe disabled)"
            return
        try:
            import aiohttp
        except ImportError:
            for r in probeable:
                r.access = "not probed (aiohttp missing)"
            return
        own = session is None
        if own:
            session = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=20))
        try:
            for r in probeable:
                await self._probe_one(r, session)
                if self.rate_delay:
                    await asyncio.sleep(self.rate_delay)
        finally:
            if own:
                await session.close()

    async def _probe_one(self, ref: CloudRef, session) -> None:
        kwargs = {"proxy": self.proxy} if self.proxy else {}
        try:
            async with session.get(ref.probe_url, allow_redirects=True, **kwargs) as resp:
                status = resp.status
                body = await resp.content.read(4096)  # only the head of the listing
        except asyncio.TimeoutError:
            ref.access = "probe timeout"
            return
        except Exception as e:  # noqa: BLE001
            ref.access = f"probe error ({e.__class__.__name__})"
            return
        if status == 200 and any(mk in body for mk in _LIST_MARKERS):
            ref.access = "PUBLIC - listable (verify + report to client)"
        elif status == 200:
            ref.access = "HTTP 200 (reachable; not a public listing)"
        elif status in (401, 403):
            ref.access = f"private/locked (HTTP {status})"
        elif status == 404:
            ref.access = "not found (HTTP 404)"
        else:
            ref.access = f"HTTP {status}"

    def public_count(self) -> int:
        return sum(1 for r in self.refs.values() if r.access.startswith("PUBLIC"))

    def report_rows(self) -> list[list[str]]:
        # PUBLIC first, then target-linked, then the rest; stable by bucket.
        def rank(r: CloudRef):
            return (0 if r.access.startswith("PUBLIC") else
                    1 if r.target_linked else 2, r.provider, r.bucket)
        return [r.as_row() for r in sorted(self.refs.values(), key=rank)]

    def write_manifest(self) -> Path:
        import csv
        manifest = self.out_dir / "cloud_manifest.csv"
        with open(manifest, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["Provider", "Bucket", "Host", "URL", "Target-linked",
                        "Access", "Referring Pages"])
            for r in sorted(self.refs.values(), key=lambda r: (r.provider, r.bucket)):
                w.writerow([r.provider, r.bucket, r.host, r.url,
                            "Y" if r.target_linked else "", r.access,
                            " | ".join(sorted(r.referring_pages))])
        return manifest
