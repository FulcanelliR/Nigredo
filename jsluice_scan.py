#!/usr/bin/env python3
"""jsluice integration for harvested JavaScript."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

_REQUEST_TYPES = {
    "locationAssignment", "e.get", "e.post", "e.ajax", "fetch", "xhr",
    "XMLHttpRequest.open", "$.get", "$.post", "$.ajax", "axios.get",
    "axios.post", "navigator.sendBeacon",
}

def jsluice_available() -> bool:
    return shutil.which("jsluice") is not None

_MD_LINK = re.compile(r"\[([^\]]+)\]\((?:[^)]+)\)")

def _unwrap_md(s: str) -> str:
    """Turn a markdown-linkified '[text](url)' back into plain 'text'."""
    if not s:
        return s
    return _MD_LINK.sub(r"\1", s).replace("\\(", "(").replace("\\)", ")").replace("\\", "")

@dataclass
class JSUrl:
    url: str
    type: str = ""
    method: str = ""
    query_params: list = field(default_factory=list)
    source: str = ""
    filename: str = ""

    @property
    def is_request(self) -> bool:
        return self.type in _REQUEST_TYPES

    def rank(self) -> int:
        if self.is_request:
            return 0
        if self.method:
            return 1
        return 2

    def as_row(self) -> list:
        """CSV row: Category, Detail(url), Source URL(js file), Local Path, Notes."""
        kind = "request" if self.is_request else "reference"
        q = f" ?{','.join(self.query_params)}" if self.query_params else ""
        note = f"[{kind}] via {self.type}{q} | src: {self.source[:120]}"
        return ["JS Endpoint", self.url, self.filename, "", note]

_ARG_BATCH = 400

def _chunks(seq, n):
    for i in range(0, len(seq), n):
        yield seq[i:i + n]

def run_urls(js_paths: list[str], resolve_base: str = "") -> list[JSUrl]:
    """Run `jsluice urls` across the given js files and return ranked JSUrls."""
    if not jsluice_available() or not js_paths:
        return []

    best: dict[str, JSUrl] = {}
    for batch in _chunks(list(js_paths), _ARG_BATCH):
        cmd = ["jsluice", "urls", "-S"]
        if resolve_base:
            cmd += ["-R", resolve_base]
        cmd += batch
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        except (subprocess.TimeoutExpired, OSError):
            continue
        for line in proc.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            url = _unwrap_md(obj.get("url", ""))
            if not url:
                continue
            ju = JSUrl(
                url=url,
                type=obj.get("type", ""),
                method=obj.get("method", ""),
                query_params=obj.get("queryParams", []) or [],
                source=_unwrap_md(obj.get("source", "")),
                filename=obj.get("filename", ""),
            )
            prev = best.get(url)
            if prev is None or ju.rank() < prev.rank():
                best[url] = ju
    return sorted(best.values(), key=lambda u: (u.rank(), u.url))

def run_secrets_raw(js_paths: list[str], out_file: Path) -> bool:
    """Run `jsluice secrets`, save the raw output, and return True if non-empty."""
    if not jsluice_available() or not js_paths:
        out_file.write_text("")
        return False
    parts: list[str] = []
    for batch in _chunks(list(js_paths), _ARG_BATCH):
        cmd = ["jsluice", "secrets", *batch]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        except (subprocess.TimeoutExpired, OSError):
            continue
        if proc.stdout:
            parts.append(proc.stdout)
    combined = "".join(parts)
    out_file.write_text(combined)
    return bool(combined.strip())

def summary_url_rows(urls: list[JSUrl]) -> list[list]:
    return [u.as_row() for u in urls]
