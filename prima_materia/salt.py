#!/usr/bin/env python3
"""File enumeration (phase 1 recon): find, download, and extract document metadata."""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import time
from dataclasses import dataclass, asdict, field
from io import BytesIO
from pathlib import Path
from urllib.parse import urlparse, unquote, parse_qs, urljoin

import requests

try:
    from bs4 import BeautifulSoup
except Exception:
    BeautifulSoup = None
try:
    from pypdf import PdfReader
except Exception:
    PdfReader = None
try:
    from docx import Document
except Exception:
    Document = None
try:
    import openpyxl
except Exception:
    openpyxl = None
try:
    from pptx import Presentation
except Exception:
    Presentation = None
try:
    import olefile
except Exception:
    olefile = None

import logging
logging.getLogger("pypdf").setLevel(logging.ERROR)

try:
    import serpapi
except Exception:
    serpapi = None

@dataclass
class FileRow:
    URL: str
    FileName: str
    FileType: str
    Platform: str
    Author: str = ""
    Creator: str = ""
    CreatorTool: str = ""
    Producer: str = ""
    LastModifiedBy: str = ""
    Company: str = ""
    Software: str = ""
    Template: str = ""
    Created: str = ""
    Modified: str = ""
    SHA256: str = ""
    LocalPath: str = ""
    TextFindings: str = ""
    Sensitive: str = ""
    Error: str = ""

_HERE = Path(__file__).resolve().parent


def imbibe_platforms(path: str = "") -> dict:
    """Load the data-driven platform/CDN classifier catalog (platforms.json)."""
    p = Path(path) if path else _HERE / "platforms.json"
    data = json.loads(p.read_text(encoding="utf-8"))
    return data.get("providers", data)


def imbibe_catalog(path: str = "") -> dict:
    """Load the content-scan catalog (secret_patterns.json)."""
    p = Path(path) if path else _HERE / "secret_patterns.json"
    return json.loads(p.read_text(encoding="utf-8"))


_PLATFORMS = None


def augur_platform(url: str) -> str:
    """Data-driven platform label from platforms.json; '' if none."""
    global _PLATFORMS
    if _PLATFORMS is None:
        try:
            _PLATFORMS = imbibe_platforms()
        except Exception:  # noqa: BLE001
            _PLATFORMS = {}
    u = (url or "").lower()
    for name, patterns in _PLATFORMS.items():
        for pat in patterns:
            if re.search(pat, u, re.IGNORECASE):
                return name
    return ""


_HANDLERS = None


def augur_handler(url: str) -> bool:
    """True when the URL is a known CMS file handler whose path does not carry
    the real file extension (platforms.json "handlers"); the response headers
    decide the type."""
    global _HANDLERS
    if _HANDLERS is None:
        try:
            data = json.loads((_HERE / "platforms.json").read_text(encoding="utf-8"))
            _HANDLERS = list(data.get("handlers", []))
        except Exception:  # noqa: BLE001
            _HANDLERS = []
    u = url or ""
    return any(re.search(pat, u, re.IGNORECASE) for pat in _HANDLERS)

FILE_EXT_RE = (r"\.(pdf|docx?|xlsx?|pptx?|csv|txt|rtf|odt|zip|bak|old|backup|swp|"
               r"tar|rar|7z|gz|tgz|env|config|conf|cfg|ini|ya?ml|json|xml|sql|db|"
               r"sqlite|mdb|accdb|log|key|pem|p12|pfx|crt|cer|asc|properties|"
               r"htpasswd|git)(?:\?|#|$)")

def forge_filename(url: str) -> str:
    name = os.path.basename(urlparse(url).path) or "download"
    name = unquote(name)
    name = re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-")
    return name or "download"

def _is_file_ext(ext: str) -> bool:
    """True when ext is one of the file types FILE_EXT_RE recognizes."""
    return bool(ext) and re.search(FILE_EXT_RE, "." + ext, re.I) is not None

def _name_ext(name: str) -> str:
    _, ext = os.path.splitext(unquote(name or "").strip().strip('"'))
    return ext.lower().lstrip(".")

def _hinted_ext(parsed, qs: dict) -> str:
    """File type carried outside the last path segment; '' if none.

    S3 response-content-* and Azure SAS rsct/rscd override the response
    headers, Google's /export takes format=, SharePoint download.aspx takes the
    document path in SourceUrl, and older Liferay URLs end in a UUID after the
    file name."""
    q = {k.lower(): v[0] for k, v in qs.items() if v}
    for key in ("response-content-type", "rsct"):
        mime = q.get(key, "").split(";")[0].strip().lower()
        if mime in MIME_TO_EXT:
            return MIME_TO_EXT[mime]
    for key in ("response-content-disposition", "rscd"):
        m = re.search(r"filename\*?=(?:UTF-8'')?\"?([^\";]+)", q.get(key, ""), re.I)
        if m and _is_file_ext(_name_ext(m.group(1))):
            return _name_ext(m.group(1))
    path = parsed.path.rstrip("/")
    if parsed.netloc.lower().endswith("docs.google.com") and path.endswith("/export"):
        fmt = q.get("format", "").lower().lstrip(".")
        if _is_file_ext(fmt):
            return fmt
    if path.lower().endswith("/download.aspx"):
        ext = _name_ext(urlparse(q.get("sourceurl", "")).path)
        if _is_file_ext(ext):
            return ext
    m = re.search(r"/documents/\d+/\d+/([^/]+)/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$",
                  path, re.I)
    if m and _is_file_ext(_name_ext(m.group(1))):
        return _name_ext(m.group(1))
    return ""

def augur_ext(url: str) -> str:
    parsed = urlparse(url)
    qs = parse_qs(parsed.query)
    if "_xt" in qs:
        return qs["_xt"][0].lower().lstrip(".")
    _, ext = os.path.splitext(forge_filename(url))
    ext = ext.lower().lstrip(".")
    if _is_file_ext(ext):
        return ext
    return _hinted_ext(parsed, qs) or ext

def is_candidate(url: str) -> bool:
    """A URL worth fetching as a document: a recognized file type, or a known
    CMS handler whose type only the response can tell."""
    return _is_file_ext(augur_ext(url)) or augur_handler(url)

def _normalize_url(url: str) -> str:
    """Canonical form for de-dup, keeping the query."""
    p = urlparse(url)
    scheme = p.scheme.lower()
    host = p.netloc.lower()
    path = p.path.rstrip("/")
    norm = f"{scheme}://{host}{path}"
    if p.query:
        norm += f"?{p.query}"
    return norm

def winnow_urls(urls) -> list[str]:
    """De-duplicate by normalized form, preserving first-seen original URL."""
    seen: set[str] = set()
    out: list[str] = []
    for u in urls:
        key = _normalize_url(u)
        if key in seen:
            continue
        seen.add(key)
        out.append(u)
    return out

def host_of(url: str) -> str:
    return urlparse(url).netloc.lower()

def _detect_encoding(sample: bytes) -> str:
    for enc in ("utf-8", "utf-16", "latin-1"):
        try:
            sample.decode(enc)
            return enc
        except Exception:  # noqa: BLE001
            continue
    return "latin-1"


_CATALOG = None


def _catalog() -> dict:
    global _CATALOG
    if _CATALOG is None:
        try:
            _CATALOG = imbibe_catalog()
        except Exception:  # noqa: BLE001
            _CATALOG = {"categories": [], "keywords": []}
    return _CATALOG


def reduce(items, max_samples: int = 5):
    """Return (unique_count, first_samples) after de-duplicating all items."""
    unique = list(dict.fromkeys(items))
    return len(unique), unique[:max_samples]


def _xlsx_text(content: bytes, limit: int = 2_000_000) -> str:
    """Flatten an xlsx/xlsm to text, bounded by limit."""
    wb = openpyxl.load_workbook(BytesIO(content), read_only=True, data_only=True)
    out: list[str] = []
    total = 0
    try:
        for ws in wb.worksheets:
            for row in ws.iter_rows(values_only=True):
                line = " ".join(str(c) for c in row if c is not None)
                if not line:
                    continue
                out.append(line)
                total += len(line) + 1
                if total >= limit:
                    return "\n".join(out)
    finally:
        wb.close()
    return "\n".join(out)


def _pptx_text_from_zip(content: bytes) -> str:
    """Last-resort pptx text: pull <a:t> runs from the slide/notes XML."""
    import zipfile
    import html as _html
    try:
        zf = zipfile.ZipFile(BytesIO(content))
    except Exception:  # noqa: BLE001
        return ""
    runs: list[str] = []
    try:
        for name in zf.namelist():
            if (name.startswith("ppt/slides/slide") or
                    name.startswith("ppt/notesSlides/")) and name.endswith(".xml"):
                try:
                    xml = zf.read(name).decode("utf-8", errors="replace")
                except Exception:  # noqa: BLE001
                    continue
                runs += re.findall(r"<a:t>(.*?)</a:t>", xml, flags=re.S)
    finally:
        zf.close()
    return "\n".join(_html.unescape(r) for r in runs)


def distill_text(content: bytes, ext: str, sample_limit: int = 2_000_000) -> str:
    """Pull plain text from a document; '' if unsupported or a parser is missing."""
    ext = (ext or "").lower()
    try:
        if ext in ("txt", "csv", "log", "json", "xml", "yml", "yaml", "ini",
                   "conf", "cfg", "env", "properties"):
            sample = content[:sample_limit]
            return sample.decode(_detect_encoding(sample), errors="replace")
        if ext == "pdf" and PdfReader is not None:
            return "\n".join((pg.distill_text() or "")
                             for pg in PdfReader(BytesIO(content)).pages[:50])
        if ext == "docx" and Document is not None:
            return "\n".join(p.text for p in Document(BytesIO(content)).paragraphs)
        if ext in ("xlsx", "xlsm") and openpyxl is not None:
            return _xlsx_text(content, sample_limit)
        if ext == "pptx":
            txt = ""
            if Presentation is not None:
                try:
                    prs = Presentation(BytesIO(content))
                    txt = "\n".join(sh.text for sl in prs.slides for sh in sl.shapes
                                    if hasattr(sh, "text"))
                except Exception:  # noqa: BLE001
                    txt = ""
            return txt if txt.strip() else _pptx_text_from_zip(content)
    except Exception:  # noqa: BLE001
        return ""
    return ""


def _keyword_hit(kw: str, hay: str) -> bool:
    """Word-boundary keyword match."""
    left = r"(?<!\w)" if (kw[:1].isalnum() or kw[:1] == "_") else ""
    right = r"(?!\w)" if (kw[-1:].isalnum() or kw[-1:] == "_") else ""
    return re.search(left + re.escape(kw) + right, hay) is not None


def sift_text(content, catalog=None, max_samples: int = 5) -> dict:
    """Catalog-driven content scan; accepts extracted text or raw bytes."""
    if isinstance(content, (bytes, bytearray)):
        sample = bytes(content[:500_000])
        text = sample.decode(_detect_encoding(sample), errors="replace")
    else:
        text = content or ""
    _runs = re.findall(r"\\+", text)
    if _runs and all(len(r) % 2 == 0 for r in _runs):
        text = re.sub(r"\\{2}", r"\\", text)
    text = re.sub(r"(?<![\\\w:])\\([A-Za-z0-9_.$-]+\\[^\s\"'<>|]{2,})", r"\\\\\1", text)
    catalog = catalog if catalog is not None else _catalog()
    structured: dict[str, object] = {}
    parts: list[str] = []
    for cat in catalog.get("categories", []):
        hits = re.findall(cat["regex"], text)
        flat = ["".join(h) if isinstance(h, tuple) else h for h in hits]
        count, samples = reduce(flat, max_samples)
        if not count:
            continue
        shown = samples
        structured[cat["name"]] = {"count": count, "samples": shown,
                                   "kind": cat.get("kind", "osint")}
        parts.append(f"{cat['name']}={count} {shown}")
    lower = text.lower()
    kw = sorted({k for k in catalog.get("keywords", []) if _keyword_hit(k.lower(), lower)})
    if kw:
        structured["keywords"] = kw
        parts.append(f"keywords={kw}")
    structured["TextFindings"] = "; ".join(parts)
    return structured

def _norm_dt(dt) -> str:
    if not dt:
        return ""
    try:
        return dt.isoformat()
    except Exception:
        return str(dt)

def distill_pdf(content: bytes) -> dict:
    if PdfReader is None:
        raise RuntimeError("pypdf not installed")
    md = {}
    meta = PdfReader(BytesIO(content)).metadata
    if meta:
        md = {str(k): ("" if v is None else str(v)) for k, v in dict(meta).items()}
    return {
        "Author": md.get("/Author", ""),
        "Creator": md.get("/Creator", ""),
        "CreatorTool": md.get("/Producer", ""),
        "LastModifiedBy": "",
        "Company": "",
        "Created": md.get("/CreationDate", ""),
        "Modified": md.get("/ModDate", ""),
    }

def distill_docx(content: bytes) -> dict:
    if Document is None:
        raise RuntimeError("python-docx not installed")
    cp = Document(BytesIO(content)).core_properties
    return {
        "Author": cp.author or "",
        "Creator": cp.author or "",
        "CreatorTool": getattr(cp, "application", "") or "",
        "LastModifiedBy": cp.last_modified_by or "",
        "Company": getattr(cp, "company", "") or "",
        "Created": _norm_dt(cp.created),
        "Modified": _norm_dt(cp.modified),
    }

def distill_xlsx(content: bytes) -> dict:
    if openpyxl is None:
        raise RuntimeError("openpyxl not installed")
    p = openpyxl.load_workbook(filename=BytesIO(content), read_only=True, data_only=True).properties
    return {
        "Author": p.creator or "",
        "Creator": p.creator or "",
        "CreatorTool": getattr(p, "application", "") or "",
        "LastModifiedBy": p.lastModifiedBy or "",
        "Company": getattr(p, "company", "") or "",
        "Created": _norm_dt(p.created),
        "Modified": _norm_dt(p.modified),
    }

def distill_pptx(content: bytes) -> dict:
    if Presentation is None:
        raise RuntimeError("python-pptx not installed")
    cp = Presentation(BytesIO(content)).core_properties
    return {
        "Author": cp.author or "",
        "Creator": cp.author or "",
        "CreatorTool": getattr(cp, "application", "") or "",
        "LastModifiedBy": cp.last_modified_by or "",
        "Company": getattr(cp, "company", "") or "",
        "Created": _norm_dt(cp.created),
        "Modified": _norm_dt(cp.modified),
    }

def distill_ole(content: bytes) -> dict:
    if olefile is None:
        raise RuntimeError("olefile not installed")
    ole = olefile.OleFileIO(BytesIO(content))
    meta = olefile.OleMetadata()
    meta.parse(ole)
    ole.close()
    return {
        "Author": meta.author or "",
        "Creator": meta.author or "",
        "CreatorTool": meta.creating_application or "",
        "LastModifiedBy": meta.last_saved_by or "",
        "Company": meta.company or "",
        "Created": _norm_dt(getattr(meta, "create_time", None)),
        "Modified": _norm_dt(getattr(meta, "last_saved_time", None)),
    }

METADATA_EXTRACTORS = {
    "pdf": distill_pdf, "docx": distill_docx, "xlsx": distill_xlsx,
    "pptx": distill_pptx, "doc": distill_ole, "xls": distill_ole, "ppt": distill_ole,
}
TEXT_TYPES = {"txt", "csv"}

BASIC_FILE_TYPES = ["pdf", "docx", "doc", "xlsx", "xls", "pptx", "ppt", "csv"]

MIME_TO_EXT = {
    "application/pdf": "pdf",
    "application/msword": "doc",
    "application/vnd.ms-excel": "xls",
    "application/vnd.ms-powerpoint": "ppt",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": "docx",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": "xlsx",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation": "pptx",
    "text/csv": "csv", "text/plain": "txt",
}

def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()

def glean_fetch(url: str, timeout, max_bytes: int, user_agent: str, proxies=None):
    headers = {"User-Agent": user_agent}
    if isinstance(timeout, (int, float)):
        to = (min(10, timeout), max(90, timeout))
    else:
        to = timeout
    with requests.get(url, headers=headers, timeout=to, stream=True,
                      allow_redirects=True, proxies=proxies) as r:
        r.raise_for_status()
        ct = r.headers.get("Content-Type", "").split(";")[0].strip()
        cl = r.headers.get("Content-Length")
        if cl and cl.isdigit() and int(cl) > max_bytes:
            raise ValueError(f"declared length {cl} is past the {max_bytes}-byte cap")
        buf = BytesIO()
        total = 0
        for chunk in r.iter_content(chunk_size=65536):
            if not chunk:
                continue
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"stream ran past the {max_bytes}-byte cap")
            buf.write(chunk)
        return buf.getvalue(), ct, r.url

_serpapi_call_count = 0

SENSITIVE_DORKS = [
    'intitle:"index of" "parent directory"',
    'filetype:env "DB_PASSWORD"',
    'filetype:env "API_KEY"',
    'filetype:config "password"',
    'filetype:log "password" | "username"',
    'filetype:sql "INSERT INTO" "VALUES"',
    'filetype:json "api_key" | "apikey" | "api-key"',
    'ext:yml "password" | "passwd" | "pwd"',
    'inurl:backup | inurl:dump | inurl:old',
    'intitle:"index of" .git',
    'filetype:txt "BEGIN RSA PRIVATE KEY"',
    'filetype:pem "BEGIN"',
    '"-----BEGIN PRIVATE KEY-----"',
    'filetype:properties "password"',
    'filetype:xml "password" | "connectionString"',
]

def divine_sensitive(domain: str, api_key: str, sleep_s: float,
                          ledger=None) -> dict:
    """Run the sensitive-dork pass via SerpAPI. Returns {url: dork_that_found_it}."""
    global _serpapi_call_count
    if serpapi is None:
        raise RuntimeError("serpapi not installed")
    client = serpapi.Client(api_key=api_key)
    from .tally import BudgetExceeded
    _capped = ledger is not None and ledger.caps.get("serpapi") is not None
    found: dict[str, str] = {}
    for dork in SENSITIVE_DORKS:
        q = f"site:{domain} {dork}"
        for start in range(0, 30, 10):
            if ledger is not None and not ledger.gate("serpapi", 1):
                print("[salt] serpapi budget reached (held by policy), stopping sensitive-dork pass")
                return found
            print(f"[+] (sensitive) {dork[:40]} offset {start}")
            params = {"engine": "google", "q": q,
                      "start": start, "num": 10}
            _serpapi_call_count += 1
            try:
                results = client.search(params)
            except Exception as e:  # noqa: BLE001
                print(f"    dork search error: {e}")
                break
            if _capped:
                try:
                    ledger.record("serpapi", 1, kind="estimated",
                                  note=f"site:{domain} sensitive-dork")
                except BudgetExceeded as e:
                    print(f"[salt] {e}")
                    return found
            organic = results.get("organic_results", [])
            if not organic:
                break
            for r in organic:
                link = (r.get("link") or "").strip()
                if link and link not in found:
                    found[link] = dork
            time.sleep(sleep_s)
    return found

def divine_filetype(domain: str, ext: str, api_key: str,
                         max_results: int, sleep_s: float, ledger=None) -> set[str]:
    global _serpapi_call_count
    if serpapi is None:
        raise RuntimeError("serpapi not installed")
    client = serpapi.Client(api_key=api_key)
    from .tally import BudgetExceeded
    _capped = ledger is not None and ledger.caps.get("serpapi") is not None
    q = f"site:{domain} filetype:{ext}"
    urls: set[str] = set()
    for start in range(0, max_results, 10):
        if ledger is not None and not ledger.gate("serpapi", 1):
            print(f"[salt] serpapi budget reached (held by policy), stopping filetype:{ext}")
            break
        print(f"[+] ({ext}) SerpAPI offset {start}")
        params = {"engine": "google", "q": q,
                  "start": start, "num": 10}
        _serpapi_call_count += 1
        results = client.search(params)
        organic = results.get("organic_results", [])
        for r in organic:
            link = (r.get("link") or "").strip()
            if link:
                urls.add(link)
        if _capped:
            try:
                ledger.record("serpapi", 1, kind="estimated",
                              note=f"site:{domain} filetype:{ext}")
            except BudgetExceeded as e:
                print(f"[salt] {e}")
                break
        if not organic:
            break
        time.sleep(sleep_s)
    return urls

def distill_allowlist(serp_urls, apex_domains: list[str]) -> set[str]:
    """In-scope hosts: the target apex domain(s) only."""
    return {d.lower() for d in apex_domains}

def within_allowlist(url: str, allowlist: set[str]) -> bool:
    host = host_of(url)
    for allowed in allowlist:
        if host == allowed or host.endswith("." + allowed):
            return True
    return False

def _funnelweb_file_urls(outdir, allowlist: set[str], out_of_scope: set[str]) -> set[str]:
    """Harvest scope-filtered file-extension URLs from FunnelWeb's output."""
    found: set[str] = set()
    base = Path(outdir)
    targets: list[Path] = []
    for pat in ("funnelweb_*", "*funnelweb*"):
        for hit in base.glob(pat):
            if hit.is_file():
                targets.append(hit)
            elif hit.is_dir():
                targets.extend(p for p in hit.rglob("*") if p.is_file())
    for f in targets:
        try:
            text = f.read_text(errors="replace")
        except Exception:  # noqa: BLE001
            continue
        for m in re.finditer(r'https?://[^\s"\'<>)]+', text):
            u = m.group(0)
            if not re.search(FILE_EXT_RE, u, re.I) and not is_candidate(u):
                continue
            if within_allowlist(u, allowlist):
                found.add(u)
            else:
                out_of_scope.add(u)
    return found

CLEANED_COLUMNS = ["URL", "FileName", "FileType", "Platform", "Author",
                   "Creator", "CreatorTool", "Producer", "LastModifiedBy",
                   "Company", "Software", "Template", "Created", "Modified"]
RAW_COLUMNS = CLEANED_COLUMNS + ["SHA256", "TextFindings", "Error"]

def _run_exiftool_batch(files_dir, rows) -> None:
    """Run exiftool once over the saved-files folder and merge results into the rows."""
    import shutil as _sh
    import subprocess as _orc
    import json as _json
    from pathlib import Path as _P

    files_dir = _P(files_dir)
    if not files_dir.is_dir():
        return
    if _sh.which("exiftool") is None:
        print("[salt] exiftool not installed, skipping metadata augment "
              "(install libimage-exiftool-perl for GPS/Manager/Software fields)")
        return

    by_path = {}
    for r in rows:
        if getattr(r, "LocalPath", ""):
            by_path[str(_P(r.LocalPath).resolve())] = r

    fields = ["-Author", "-Creator", "-CreatorTool", "-Producer", "-Title",
              "-Template", "-LastModifiedBy", "-Company", "-Manager", "-Software",
              "-DocumentID", "-InstanceID", "-CreateDate", "-ModifyDate",
              "-GPSLatitude", "-GPSLongitude", "-GPSPosition"]
    cmd = ["exiftool", "-json", "-r", *fields, str(files_dir)]
    try:
        res = _orc.run(cmd, capture_output=True, text=True, errors="replace", timeout=600)
    except (_orc.TimeoutExpired, OSError) as e:
        print(f"[salt] exiftool run failed: {e}")
        return
    if not res.stdout.strip():
        return
    try:
        meta_list = _json.loads(res.stdout)
    except ValueError:
        return

    _map = {"Author": "Author", "Creator": "Creator", "CreatorTool": "CreatorTool",
            "Producer": "Producer", "LastModifiedBy": "LastModifiedBy",
            "Company": "Company", "Software": "Software", "Template": "Template",
            "CreateDate": "Created", "ModifyDate": "Modified"}
    for m in meta_list:
        src = m.get("SourceFile", "")
        row = by_path.get(str(_P(src).resolve())) if src else None
        if row is None:
            continue
        for ex_key, row_attr in _map.items():
            val = m.get(ex_key)
            if val and hasattr(row, row_attr) and not getattr(row, row_attr):
                setattr(row, row_attr, str(val))
        extras = []
        for k in ("GPSPosition", "GPSLatitude", "GPSLongitude", "Manager",
                  "Software", "DocumentID"):
            if m.get(k):
                extras.append(f"{k}={m[k]}")
        if extras:
            cur = getattr(row, "TextFindings", "")
            row.TextFindings = (cur + " | " if cur else "") + "; ".join(extras)

    def _write_meta_txt(folder):
        folder = _P(folder)
        if not folder.is_dir():
            return
        sub = [m for m in meta_list
               if str(_P(m.get("SourceFile", "")).parent.resolve())
               == str(folder.resolve())]
        if not sub:
            return
        try:
            with open(folder / "metadata.txt", "w") as f:
                for m in sub:
                    f.write("=" * 60 + "\n")
                    f.write(f"File: {_P(m.get('SourceFile','')).name}\n")
                    f.write("=" * 60 + "\n")
                    for k, v in m.items():
                        if k != "SourceFile" and v:
                            f.write(f"  {k}: {v}\n")
                    f.write("\n")
        except OSError:
            pass

    _write_meta_txt(files_dir)
    _write_meta_txt(files_dir / "sensitive")
    print(f"[salt] exiftool: metadata written for {len(meta_list)} file(s)")

def _seam_search_urls(query: str, provider_cfg, ledger=None,
                      max_results: int = 50) -> list:
    """Fallback web search through the shared provider seam; returns result URLs."""
    from . import oracle as _orc
    if provider_cfg is None:
        return []
    active = _orc.active_oracle(provider_cfg)
    if not active:
        return []
    if ledger is not None and not ledger.gate(active, 1):
        print(f"[salt] {active} budget reached (held by policy)")
        return []

    def _meter(name, n):
        if ledger is None:
            return
        try:
            ledger.record(name, n, kind="estimated", note=f"{name} salt")
        except Exception as e:  # noqa: BLE001
            print(f"[salt] {e}")

    links = [r["link"] for r in _orc.divine(query, provider_cfg,
                                            max_results=max_results, on_call=_meter)
             if r.get("link")]
    m = re.search(r"\bfiletype:(\w+)", query, re.I)
    if m:
        want = m.group(1).lower()
        links = [u for u in links if augur_ext(u) == want
                 or (augur_handler(u) and not _is_file_ext(augur_ext(u)))]
    return links


def transmute_files(domain: str, outdir, api_key: str, types: list[str],
                  apex_domains: list[str], max_results: int = 700,
                  sleep_s: float = 1.0, timeout: int = 20,
                  max_bytes: int = 20_000_000,
                  user_agent: str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
                  use_crawler: bool = True, ledger=None,
                  sensitive_dorks: bool = True, provider_cfg=None,
                  proxy: str = ""):
    from pathlib import Path
    global _serpapi_call_count
    _serpapi_start = _serpapi_call_count
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    safe = domain.replace("/", "_")
    files_dir = outdir / f"salt_{safe}_files"
    review_dir = outdir / f"salt_{safe}_review"
    _proxies = {"http": proxy, "https": proxy} if proxy else None
    redirect_review: list[tuple] = []  # source, final, host, local_path

    _use_serp = bool(api_key) and serpapi is not None
    serp_urls: set[str] = set()
    for ext in types:
        if _use_serp:
            serp_urls |= divine_filetype(domain, ext, api_key, max_results,
                                              sleep_s, ledger=ledger)
        else:
            serp_urls |= set(_seam_search_urls(f"site:{domain} filetype:{ext}",
                                               provider_cfg, ledger=ledger))

    sensitive_map: dict = {}
    if sensitive_dorks:
        try:
            if _use_serp:
                sensitive_map = divine_sensitive(domain, api_key, sleep_s,
                                                       ledger=ledger)
            else:
                for dork in SENSITIVE_DORKS:
                    for u in _seam_search_urls(f"site:{domain} {dork}",
                                               provider_cfg, ledger=ledger):
                        sensitive_map.setdefault(u, dork)
            if sensitive_map:
                print(f"[salt] sensitive-dork pass: {len(sensitive_map)} "
                      f"flagged URL(s) (will be scope-filtered before use)")
        except Exception as e:  # noqa: BLE001
            print(f"[salt] sensitive-dork pass error (continuing): {e}")

    allowlist = distill_allowlist(serp_urls, apex_domains)
    print(f"[i] derived allowlist ({len(allowlist)} hosts): {sorted(allowlist)}")

    out_of_scope: set[str] = set()
    if sensitive_map:
        for u in sensitive_map:
            if within_allowlist(u, allowlist):
                serp_urls.add(u)
            else:
                out_of_scope.add(u)

    all_urls = set(u for u in serp_urls if within_allowlist(u, allowlist))
    out_of_scope |= (serp_urls - all_urls)

    if use_crawler:
        all_urls |= _funnelweb_file_urls(outdir, allowlist, out_of_scope)

    ordered = winnow_urls(sorted(all_urls))
    print(f"[i] {len(ordered)} unique in-scope file URLs after dedupe")

    if out_of_scope:
        (outdir / f"salt_{safe}.out_of_scope.txt").write_text(
            "\n".join(sorted(out_of_scope)) + "\n")
        print(f"[i] {len(out_of_scope)} out-of-allowlist URLs logged for review")

    rows: list[FileRow] = []
    retry_later: list[str] = []

    def _fetch_one(url: str) -> FileRow:
        ext = augur_ext(url) or "unknown"
        row = FileRow(URL=url, FileName=forge_filename(url),
                      FileType=ext, Platform=augur_platform(url))
        try:
            from . import sensitive_patterns as _orc
            cat = _orc.categorize(row.FileName, url)
        except Exception:  # noqa: BLE001
            cat = ""
        dork = sensitive_map.get(url, "") if sensitive_dorks else ""
        if cat and dork:
            row.Sensitive = f"{cat}; dork:{dork[:40]}"
        elif cat:
            row.Sensitive = cat
        elif dork:
            row.Sensitive = f"dork:{dork[:40]}"
        try:
            content, ct, final_url = glean_fetch(url, timeout, max_bytes,
                                                 user_agent, _proxies)
            redirected = not within_allowlist(final_url, allowlist)
            if ext not in METADATA_EXTRACTORS and ext not in TEXT_TYPES and ct in MIME_TO_EXT:
                ext = MIME_TO_EXT[ct]
                row.FileType = ext
            if (augur_handler(url) and not _is_file_ext(ext)
                    and ct.lower() in ("text/html", "application/xhtml+xml")):
                row.Error = "handler URL served a web page, not a document"
                return row
            if _is_file_ext(ext) and not _is_file_ext(_name_ext(row.FileName)):
                row.FileName = f"{row.FileName}.{ext}"
            row.SHA256 = sha256_bytes(content)
            try:
                if redirected:
                    dest_dir = review_dir
                else:
                    dest_dir = files_dir / "sensitive" if row.Sensitive else files_dir
                dest_dir.mkdir(parents=True, exist_ok=True)
                fname = row.FileName or f"file_{row.SHA256[:12]}.{ext}"
                dest = dest_dir / fname
                n = 1
                while dest.exists():
                    stem = dest.stem
                    dest = dest_dir / f"{stem}_{n}{dest.suffix}"
                    n += 1
                dest.write_bytes(content)
                row.LocalPath = str(dest)
                if redirected:
                    redirect_review.append(
                        (url, final_url, host_of(final_url), row.LocalPath))
            except OSError as _se:
                row.Error = (row.Error + f" | save failed: {_se}").strip(" |")
            if ext in METADATA_EXTRACTORS:
                md = METADATA_EXTRACTORS[ext](content)
                for k, v in md.items():
                    if hasattr(row, k) and v:
                        setattr(row, k, str(v))
                text = distill_text(content, ext)
                if text:
                    row.TextFindings = sift_text(text).get("TextFindings", "")
            elif ext in TEXT_TYPES:
                row.TextFindings = sift_text(content).get("TextFindings", "")
            else:
                row.Error = f"no extractor for {ext}"
        except Exception as e:
            row.Error = str(e)
        return row

    def _is_transient(err: str) -> bool:
        e = (err or "").lower()
        return any(s in e for s in (
            "timeout", "timed out", "503", "429", "connection reset",
            "connection aborted", "connectionreset", "temporarily",
            "too many requests", "read timed out"))

    for idx, url in enumerate(ordered, 1):
        print(f"[+] ({idx}/{len(ordered)}) {url}")
        row = _fetch_one(url)
        if row.Error and _is_transient(row.Error):
            retry_later.append(url)
            print(f"    deferred (will retry after main pass): {row.Error}")
        else:
            rows.append(row)

    for rpass in range(1, 3):
        if not retry_later:
            break
        print(f"[salt] deferred retry pass {rpass}: "
              f"{len(retry_later)} URL(s)")
        still_failing: list[str] = []
        for url in retry_later:
            print(f"[retry {rpass}] {url}")
            row = _fetch_one(url)
            if row.Error and _is_transient(row.Error) and rpass < 2:
                still_failing.append(url)
            else:
                rows.append(row)
        retry_later = still_failing

    if redirect_review:
        _rv = ["# source_url\tfinal_url\tfinal_host\tlocal_path"]
        _rv += ["\t".join(x) for x in redirect_review]
        (outdir / f"salt_{safe}.redirect_review.txt").write_text(
            "\n".join(_rv) + "\n")
        print(f"[salt] {len(redirect_review)} file(s) followed a redirect "
              f"off-domain -> saved to {review_dir.name}/ and logged for review")

    try:
        _run_exiftool_batch(files_dir, rows)
    except Exception as e:  # noqa: BLE001
        print(f"[salt] exiftool pass skipped: {e}")

    raw_csv = outdir / f"salt_{safe}.raw.csv"
    clean_csv = outdir / f"salt_{safe}.clean.csv"
    with open(raw_csv, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=RAW_COLUMNS)
        w.writeheader()
        for r in rows:
            w.writerow({k: getattr(r, k) for k in RAW_COLUMNS})
    with open(clean_csv, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=CLEANED_COLUMNS)
        w.writeheader()
        for r in rows:
            w.writerow({k: getattr(r, k) for k in CLEANED_COLUMNS})

    print(f"[ok] raw: {raw_csv}  |  cleaned: {clean_csv}")
    if ledger is not None and ledger.caps.get("serpapi") is None:
        used = _serpapi_call_count - _serpapi_start
        if used > 0:
            try:
                ledger.record("serpapi", used, kind="estimated",
                              note=f"{used} search(es) / {domain} filetypes")
            except Exception as e:  # noqa: BLE001
                print(f"[salt] {e}")
    return clean_csv
