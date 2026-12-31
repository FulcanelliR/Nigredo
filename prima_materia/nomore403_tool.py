"""nomore403 runner and output parser for 403 bypass testing."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

# Dot plus a content-discovery extension.
_DOTEXT_NOISE_RE = re.compile(r"^\.(php|html?|txt|asp|aspx|jsp|json|xml)$", re.I)

def _is_dotext_noise(url: str) -> bool:
    from urllib.parse import urlparse
    seg = urlparse((url or "").strip()).path.rstrip("/").rsplit("/", 1)[-1]
    return bool(_DOTEXT_NOISE_RE.match(seg))

# Read-only methods kept in safe mode.
READ_ONLY_METHODS = {"GET", "HEAD", "OPTIONS", "TRACE", "TRACK"}

# State-changing or request-smuggling techniques, excluded from safe mode.
UNSAFE_TECHNIQUES = {
    "method-override", "raw-desync", "raw-duplicates", "raw-authority",
}

# Read-only bypass techniques used in safe mode.
SAFE_TECHNIQUES = [
    "verbs", "verbs-case",
    "headers", "endpaths", "midpaths", "double-encoding", "http-versions",
    "path-case", "header-confusion", "host-override", "forwarded-trust",
    "proto-confusion", "ip-encoding", "hop-by-hop", "unicode",
    "path-normalization", "suffix-tricks", "http-parser", "absolute-uri",
]

def prepare_safe_payloads(src_payloads: Path, dest: Path) -> Path | None:
    """Copy the payloads folder and reduce httpmethods to READ_ONLY_METHODS."""
    import os
    import stat
    import shutil as _sh
    src = Path(src_payloads)
    if not src.is_dir():
        return None
    dest = Path(dest)
    try:
        if dest.exists():
            _sh.rmtree(dest)
        _sh.copytree(src, dest)
    except OSError:
        return None
    # Make the copied tree writable.
    for root, dirs, files in os.walk(dest):
        for name in dirs + files:
            fp = Path(root) / name
            try:
                os.chmod(fp, os.stat(fp).st_mode | stat.S_IWUSR)
            except OSError:
                pass
    methods_file = dest / "httpmethods"
    if not methods_file.is_file():
        return None
    try:
        kept = []
        for ln in methods_file.read_text(errors="replace").splitlines():
            m = ln.strip()
            if m and m.upper() in READ_ONLY_METHODS:
                kept.append(m)
        methods_file.write_text("\n".join(kept) + "\n")
    except OSError:
        return None
    return dest

def collect_403_urls(outdir: Path, extra_403_file=None) -> list[str]:
    """Return unique 403 URLs from feroxbuster and ffuf output, plus optional extra list."""
    import glob
    urls: list[str] = []
    seen = set()

    def _add(url: str):
        if url and url not in seen:
            seen.add(url)
            urls.append(url)

    if extra_403_file:
        try:
            for line in Path(extra_403_file).read_text(errors="replace").splitlines():
                s = line.strip()
                if s and not s.startswith("#"):
                    _add(s)
        except OSError:
            pass

    for jf in sorted(glob.glob(str(Path(outdir) / "feroxbuster_*.json"))):
        try:
            lines = Path(jf).read_text(errors="replace").splitlines()
        except OSError:
            continue
        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if obj.get("type") == "response" and obj.get("status") == 403:
                u = obj.get("url", "")
                if not _is_dotext_noise(u):
                    _add(u)

    for jf in sorted(glob.glob(str(Path(outdir) / "ffuf_*.json"))):
        try:
            data = json.loads(Path(jf).read_text(errors="replace"))
        except (ValueError, OSError):
            continue
        for r in data.get("results", []) or []:
            if r.get("status") == 403:
                u = r.get("url", "")
                if not _is_dotext_noise(u):
                    _add(u)

    return urls

def collect_discovered_urls(outdir: Path) -> list[str]:
    """All URLs feroxbuster/ffuf surfaced, any status, deduped."""
    import glob
    seen: set[str] = set()
    out: list[str] = []

    def _add(u: str):
        u = (u or "").strip()
        if u and u not in seen:
            seen.add(u)
            out.append(u)

    for jf in sorted(glob.glob(str(Path(outdir) / "feroxbuster_*.json"))):
        try:
            lines = Path(jf).read_text(errors="replace").splitlines()
        except OSError:
            continue
        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if obj.get("type") == "response":
                _add(obj.get("url", ""))
    for jf in sorted(glob.glob(str(Path(outdir) / "ffuf_*.json"))):
        try:
            data = json.loads(Path(jf).read_text(errors="replace"))
        except (ValueError, OSError):
            continue
        for r in data.get("results", []) or []:
            _add(r.get("url", ""))
    return out

def _dir_roots(urls) -> list[str]:
    """Normalize discovered URLs to directory roots, deduped and order-preserving."""
    from urllib.parse import urlparse, urlunparse
    seen: set[str] = set()
    out: list[str] = []
    for raw in urls:
        p = urlparse((raw or "").strip())
        if not p.scheme or not p.netloc:
            continue
        path = p.path or "/"
        seg = path.rstrip("/").rsplit("/", 1)[-1]
        if "." in seg:
            path = path.rstrip("/").rsplit("/", 1)[0] or "/"
        if not path.endswith("/"):
            path += "/"
        norm = urlunparse((p.scheme, p.netloc, path, "", "", ""))
        if norm not in seen:
            seen.add(norm)
            out.append(norm)
    return out

def reprobe_403_dirs(outdir: Path, fetch=None, timeout: int = 10) -> list[str]:
    """Direct-GET each discovered directory root; return those answering 403."""
    cands = _dir_roots(collect_discovered_urls(outdir))
    if not cands:
        return []
    if fetch is None:
        def fetch(u: str) -> int:
            try:
                import requests
                r = requests.get(u, allow_redirects=False, timeout=timeout,
                                  verify=False)
                return r.status_code
            except Exception:  # noqa: BLE001
                return 0
    found: list[str] = []
    for u in cands:
        try:
            if fetch(u) == 403:
                found.append(u)
        except Exception:  # noqa: BLE001
            continue
    return found

def _supported_flags(script: str) -> set:
    """Return the set of long-flag names nomore403 --help advertises. Cached per process."""
    global _FLAG_CACHE
    try:
        return _FLAG_CACHE
    except NameError:
        pass
    flags = set()
    try:
        import subprocess as _sp
        out = _sp.run([script, "--help"], capture_output=True, text=True,
                      timeout=10, errors="replace")
        text = (out.stdout or "") + (out.stderr or "")
        import re as _re
        flags = set(_re.findall(r"--([a-z][a-z0-9-]+)", text))
    except Exception:
        flags = set()
    _FLAG_CACHE = flags
    return flags

def coagula_command(script: str, out_jsonl: Path, proxy: str = "",
                  payloads_dir: str = "", safe_mode: bool = True,
                  methods_sanitized: bool = True) -> list[str]:
    """Build the nomore403 command reading URLs from stdin, writing JSONL."""
    supported = _supported_flags(script)
    out_flag = "--jsonl" if "jsonl" in supported else (
        "--json" if "json" in supported else "--jsonl")
    cmd = [script, out_flag, "-o", str(out_jsonl)]
    if safe_mode:
        techs = list(SAFE_TECHNIQUES)
        if not methods_sanitized:
            techs = [t for t in techs if t not in ("verbs", "verbs-case")]
        cmd += ["-k", ",".join(techs)]
    if proxy:
        cmd += ["-x", proxy]
    if payloads_dir:
        cmd += ["-f", payloads_dir]
    supported = _supported_flags(script)
    if "retry-count" in supported:
        cmd += ["--retry-count", "2"]
    if "retry-backoff-ms" in supported:
        cmd += ["--retry-backoff-ms", "500"]
    if "host-delay" in supported:
        cmd += ["--host-delay", "150"]
    return cmd

EXPECTED_PAYLOAD_FILES = (
    "httpmethods", "headers", "simpleheaders", "ips",
    "endpaths", "midpaths", "useragents",
)

def _warn_incomplete_payloads(folder: Path) -> list[str]:
    """Return the names of expected payload files missing from the folder."""
    missing = [f for f in EXPECTED_PAYLOAD_FILES
               if not (Path(folder) / f).is_file()]
    if missing:
        print(f"[nomore403] WARNING: payloads folder {folder} is missing "
              f"{', '.join(missing)}; those techniques run empty. Install the "
              "full payloads dir (git clone the repo, or -f a complete folder).")
    return missing

def _raw_record_count(path: Path) -> int:
    """Count the raw result objects nomore403 wrote."""
    try:
        raw = Path(path).read_text(errors="replace").strip()
    except OSError:
        return 0
    if not raw:
        return 0
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError:
        return sum(1 for ln in raw.splitlines() if ln.strip())
    if isinstance(doc, list):
        return sum(1 for o in doc if isinstance(o, dict))
    if isinstance(doc, dict):
        inner = doc.get("results") or doc.get("findings")
        return len(inner) if isinstance(inner, list) else 1
    return 0

def run_nomore403(outdir: Path, command_log: Path,
                  script: str = "nomore403", proxy: str = "",
                  payloads_dir: str = "",
                  safe_mode: bool = True, dry_run: bool = False,
                  extra_403_file=None, reprobe: bool = True) -> Path | None:
    """Run nomore403 over the 403 URLs. Returns the JSONL path, or None if skipped."""
    resolved = shutil.which(script) or (str(Path(script).resolve())
                                        if Path(script).is_file() else "")
    if not resolved:
        print("[nomore403] not installed, skipping 403 bypass "
              "(go install github.com/devploit/nomore403@latest, or git clone)")
        return None

    urls = collect_403_urls(outdir, extra_403_file=extra_403_file)
    if reprobe and not dry_run:
        known = set(urls)
        recovered = [u for u in reprobe_403_dirs(outdir) if u not in known]
        if recovered:
            print(f"[nomore403] 403 re-probe recovered {len(recovered)} forbidden "
                  "directory(ies) feroxbuster logged as redirects")
            urls += recovered
    if not urls:
        print("[nomore403] no 403 URLs from feroxbuster, nothing to test")
        return None

    out_jsonl = Path(outdir) / "nomore403.jsonl"
    urls_file = Path(outdir) / "nomore403_targets.txt"
    urls_file.write_text("\n".join(urls) + "\n")

    eff_payloads = payloads_dir
    methods_sanitized = False
    if safe_mode:
        src = None
        for cand in (payloads_dir, "/opt/nomore403/payloads",
                     str(Path(resolved).resolve().parent / "payloads")):
            if cand and Path(cand).is_dir():
                src = cand
                break
        if src:
            safe_dir = prepare_safe_payloads(Path(src), Path(outdir) / "nomore403_safe_payloads")
            if safe_dir:
                eff_payloads = str(safe_dir)
                methods_sanitized = True
        if not methods_sanitized:
            print("[nomore403] safe mode: couldn't find source payloads to "
                  "sanitize methods, dropping verbs/verbs-case for safety")

    if eff_payloads:
        _warn_incomplete_payloads(Path(eff_payloads))
    cmd = coagula_command(resolved, out_jsonl, proxy=proxy,
                        payloads_dir=eff_payloads, safe_mode=safe_mode,
                        methods_sanitized=methods_sanitized)

    with open(command_log, "a") as log:
        log.write(f"cat {urls_file} | " + " ".join(cmd)
                  + f"   # {len(urls)} forbidden URL(s)\n")
    if dry_run:
        print(f"[dry-run] cat {urls_file} | " + " ".join(cmd))
        return None

    mode = ("SAFE mode (read-only techniques)" if safe_mode
            else "FULL mode (INCLUDES method tampering + desync, aggressive)")
    print(f"[nomore403] testing {len(urls)} forbidden URL(s) for 403 bypasses "
          f",  {mode}")
    run_log = Path(outdir) / "nomore403.log"
    try:
        with open(urls_file) as f, open(run_log, "wb") as lf:
            lf.write(b"$ " + " ".join(cmd).encode("utf-8", "replace")
                     + f"\n# {len(urls)} forbidden URL(s)\n\n".encode())
            lf.flush()
            subprocess.run(cmd, stdin=f, stdout=lf,
                           stderr=subprocess.STDOUT, check=False)
        print(f"[nomore403] output logged -> {run_log}")
    except OSError as e:
        print(f"[nomore403] failed to run: {e}")
        return None
    if out_jsonl.is_file() and _raw_record_count(out_jsonl) == 0:
        print("[nomore403] WARNING (DEGRADED): tool ran but wrote 0 result "
              "records. Likely the -k techniques are not recognized by the "
              "installed build, or the payloads folder is incomplete. Check "
              "`nomore403 --help` for supported technique names.")
    return out_jsonl if out_jsonl.is_file() else None

@dataclass
class BypassFinding:
    url: str = ""
    technique: str = ""
    status_from: str = ""
    status_to: str = ""
    score: str = ""
    length: str = ""
    item: str = ""
    curl: str = ""
    why: str = ""
    # v2.x context fields.
    content_type: str = ""
    server: str = ""
    body_hash: str = ""

    def as_row(self) -> list:
        transition = (f"{self.status_from}=>{self.status_to}"
                      if self.status_from or self.status_to else "")
        return [self.url, transition, self.score, self.technique,
                self.item, self.why, self.curl]

def _field(obj: dict, *names, default=""):
    for n in names:
        if n in obj and obj[n] not in (None, ""):
            return obj[n]
    return default

def _suspicious_mutation(item: str) -> bool:
    """True for a mutation that commonly produces a false 403=>200."""
    s = item or ""
    return (".." in s) or ("#" in s)

def solve_results(jsonl_path: Path) -> list[BypassFinding]:
    """Parse nomore403 output into bypass findings."""
    out: list[BypassFinding] = []
    p = Path(jsonl_path)
    if not p.is_file():
        return out
    raw = p.read_text(errors="replace")
    records: list = []
    try:
        doc = json.loads(raw)
        if isinstance(doc, list):
            records = [o for o in doc if isinstance(o, dict)]
        elif isinstance(doc, dict):
            inner = doc.get("results") or doc.get("findings")
            records = inner if isinstance(inner, list) else [doc]
    except json.JSONDecodeError:
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                o = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(o, dict):
                records.append(o)

    current_target = ""
    baseline_status = "403"
    for obj in records:
        technique = str(_field(obj, "technique", "alias", "name", default=""))
        explicit_target = str(_field(obj, "url", "uri", "target", default=""))
        status = str(_field(obj, "status", "status_to", "status_code",
                            "result_status", "response_status", default=""))
        if technique.lower() == "default":
            current_target = explicit_target or str(_field(obj, "payload", default=""))
            if status:
                baseline_status = status
            continue
        target = explicit_target or current_target
        mutation = str(_field(obj, "payload", "item", "header", default=""))
        status_from = str(_field(obj, "baseline", "status_from",
                                 "baseline_status", default="")) or baseline_status or "403"
        score = str(_field(obj, "likelihood", "score", "confidence", "severity", default=""))
        status_changed = bool(status) and status != status_from
        interesting = (status_changed and status[:1] in ("2", "3")) \
            or ("HIGH" in score.upper()) or ("100" in score)
        if not interesting:
            continue
        why = str(_field(obj, "score_reason", "why", "reason", "evidence", default=""))
        if _suspicious_mutation(mutation):
            note = ("likely false positive: `..`/`#` resolves to the parent or "
                    "bare path server-side; confirm the body differs from the 403")
            why = f"{why}; {note}" if why else note
        ctype = str(_field(obj, "content_type", "contentType", default=""))
        server = str(_field(obj, "server", default=""))
        ctx = ", ".join(x for x in (f"ctype={ctype}" if ctype else "",
                                    f"server={server}" if server else "") if x)
        if ctx:
            why = f"{why} ({ctx})" if why else f"({ctx})"
        out.append(BypassFinding(
            url=target,
            technique=technique,
            status_from=status_from,
            status_to=status,
            score=score,
            length=str(_field(obj, "content_length", "length", "size", default="")),
            item=mutation,
            curl=str(_field(obj, "repro_curl", "curl", "replay", "command", default="")),
            why=why,
            content_type=ctype,
            server=server,
            body_hash=str(_field(obj, "body_hash", "bodyHash", default="")),
        ))
    def rank(f: BypassFinding):
        s = 0 if f.status_to[:1] == "2" else (1 if f.status_to[:1] == "3" else 2)
        susp = 1 if _suspicious_mutation(f.item) else 0
        h = 0 if "HIGH" in f.score.upper() or "100" in f.score else 1
        return (s, susp, h, f.url)
    out.sort(key=rank)
    return out
