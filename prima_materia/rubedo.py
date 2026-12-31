"""Final report collation into one multi-tab xlsx workbook."""
from __future__ import annotations

import csv
import glob
import os
import re
from pathlib import Path

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment

from .chronicle import get_logger

log = get_logger("report")

def _safe_sheet_title(title: str, wb=None) -> str:
    """Make a string safe and unique as an Excel worksheet name."""
    s = str(title or "Sheet")
    for ch in ':\\/?*[]':
        s = s.replace(ch, "_")
    s = s.replace("'", "")
    s = s.strip() or "Sheet"
    s = s[:31]
    if wb is not None:
        existing = {t.lower() for t in wb.sheetnames}
        if s.lower() in existing:
            base, n = s, 2
            while s.lower() in existing:
                suffix = f" ({n})"
                s = base[:31 - len(suffix)] + suffix
                n += 1
    return s

FONT = "Roboto"
FONT_SIZE = 11
HEADER_FILL = PatternFill("solid", start_color="1F2937")
HEADER_FONT = Font(name=FONT, size=FONT_SIZE, bold=True, color="FFFFFF")
BODY_FONT = Font(name=FONT, size=FONT_SIZE)
BOLD_FONT = Font(name=FONT, size=FONT_SIZE, bold=True)

_email_re = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[A-Za-z]{2,}")

def _read_csv(path: Path) -> tuple[list[str], list[list[str]]]:
    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        rows = [r for r in csv.reader(f) if r]
    if not rows:
        return ([], [])
    return (rows[0], rows[1:])

def _glob(outdir: Path, pattern: str) -> list[Path]:
    return [Path(p) for p in sorted(glob.glob(str(outdir / pattern)))]

def _funnelweb_csvs(outdir: Path) -> list[Path]:
    """FunnelWeb per-host CSVs, preferring raw.csv over report.csv."""
    seen: set = set()
    out: list[Path] = []
    base = Path(outdir)
    for name in ("raw.csv", "report.csv"):
        for p in sorted(base.glob(f"*/{name}")):
            if p.parent in seen:
                continue
            seen.add(p.parent)
            out.append(p)
    return out

def collect_spray(outdir: Path, spray_domains=None) -> tuple[list[str], list[list[str]]]:
    """The combined unique email list, domain-filtered, lowercased, deduplicated."""
    all_emails: set[str] = set()

    _, merged_rows = collect_emails(outdir)
    for r in merged_rows:
        if r and r[0]:
            all_emails.add(r[0].strip().lower())

    try:
        all_emails |= _partyon_unique_emails(outdir)
    except Exception:  # noqa: BLE001
        log.warning("PartyOn unique-emails read failed, spray list may be incomplete",
                    exc_info=True)

    for p in list(_glob(outdir, "*_valid_usernames.txt")) + \
            sorted(Path(outdir).rglob("*_valid_usernames.txt")):
        try:
            for line in p.read_text(errors="replace").splitlines():
                e = line.strip().lower()
                if e and "@" in e:
                    all_emails.add(e)
        except OSError:
            continue

    domains = [d.strip().lower().lstrip("@") for d in (spray_domains or []) if d and d.strip()]
    if domains:
        suffixes = tuple("@" + d for d in domains)
        filtered = {e for e in all_emails if e.endswith(suffixes)}
        dropped = len(all_emails) - len(filtered)
        if dropped:
            print(f"[spray] filtered to {', '.join(domains)}: kept {len(filtered)}, "
                  f"dropped {dropped} off-domain address(es)")
        all_emails = filtered
    else:
        print("[spray] no spray_domains given, spray list NOT domain-filtered "
              "(includes any address found)")

    final = sorted(all_emails)

    try:
        (Path(outdir) / "spray_emails.txt").write_text(
            "\n".join(final) + ("\n" if final else ""))
    except OSError:
        pass

    return (["email"], [[e] for e in final])

def collect_emails(outdir: Path) -> tuple[list[str], list[list[str]]]:
    """Merge non-DeHashed emails into unique addresses with a sources list."""
    sources: dict[str, set[str]] = {}

    def add(email: str, src: str):
        e = email.strip().lower()
        if e and "@" in e:
            sources.setdefault(e, set()).add(src)

    for p in _glob(outdir, "snov_*.emails.txt"):
        for line in p.read_text().splitlines():
            add(line, "snov")

    for pattern in ("linkthief_*.csv", "emails_*.csv"):
        for p in _glob(outdir, pattern):
            header, rows = _read_csv(p)
            if "attempted_email" in [h.lower() for h in header]:
                idx = [h.lower() for h in header].index("attempted_email")
                for r in rows:
                    if len(r) > idx and r[idx]:
                        add(r[idx], "linkedin")

    for p in _glob(outdir, "salt_*.raw.csv"):
        text = p.read_text(errors="replace")
        for m in _email_re.findall(text):
            add(m, "salt")

    for p in _funnelweb_csvs(outdir):
        header, rows = _read_csv(p)
        low = [h.lower() for h in header]
        if "category" in low and "detail" in low:
            ci, di = low.index("category"), low.index("detail")
            for r in rows:
                if len(r) > max(ci, di) and r[ci].strip().lower() == "email":
                    add(r[di], "funnelweb")

    headers = ["email", "sources"]
    out_rows = [[email, ", ".join(sorted(srcs))]
                for email, srcs in sorted(sources.items())]
    return (headers, out_rows)

def _dewrap_list_cell(v) -> str:
    """Unwrap a str(list) cell into a bare or newline-joined value."""
    if v is None:
        return ""
    s = str(v)
    st = s.strip()
    if st.startswith("[") and st.endswith("]"):
        import ast
        try:
            parsed = ast.literal_eval(st)
        except (ValueError, SyntaxError):
            return s
        if isinstance(parsed, (list, tuple)):
            return "\n".join(str(x) for x in parsed if str(x) != "")
        return str(parsed)
    return s

_PARTYON_XLSX = "*_dehashed_report.xlsx"
_DEHASHED_16 = ["email", "ip_address", "username", "password", "hashed_password",
                "name", "dob", "license_plate", "address", "phone", "company",
                "url", "social", "cryptocurrency_address", "database_name",
                "raw_record"]

def _partyon_reports(outdir: Path) -> list[Path]:
    """Every PartyOn workbook under the engagement dir. PartyOn names it
    <domain>.xlsx beside <domain>_raw_api_dump.json; older builds used
    *_dehashed_report.xlsx. Match both, anchoring the current name on the
    raw-dump sibling so the engagement report itself is never picked up."""
    seen: dict[str, Path] = {}
    for p in list(_glob(outdir, _PARTYON_XLSX)) + \
            sorted(Path(outdir).rglob(_PARTYON_XLSX)):
        seen.setdefault(str(p.resolve()), p)
    for dump in sorted(Path(outdir).rglob("*_raw_api_dump.json")):
        xlsx = dump.with_name(dump.name.replace("_raw_api_dump.json", ".xlsx"))
        if xlsx.is_file():
            seen.setdefault(str(xlsx.resolve()), xlsx)
    return list(seen.values())

def _domain_from_partyon(path: Path) -> str:
    n = path.name
    suf = "_dehashed_report.xlsx"
    return n[:-len(suf)] if n.lower().endswith(suf) else path.stem

def _partyon_unique_emails(outdir: Path) -> set[str]:
    """Pull breach emails from each PartyOn workbook's 'Unique Emails' sheet."""
    emails: set[str] = set()
    try:
        from openpyxl import load_workbook
    except Exception:  # noqa: BLE001
        return emails
    for rpt in _partyon_reports(Path(outdir)):
        try:
            ext = load_workbook(rpt, data_only=True, read_only=True)
        except Exception:  # noqa: BLE001
            log.debug("partyon workbook unreadable, skipped", exc_info=True)
            continue
        try:
            sheet = None
            for s in ext.sheetnames:
                low = s.lower()
                if low == "unique emails" or low.startswith("unique email"):
                    sheet = ext[s]
                    break
            if sheet is None:
                continue
            for row in sheet.iter_rows(values_only=True):
                for c in row:
                    if c and "@" in str(c):
                        emails.add(str(c).strip().lower())
        finally:
            try:
                ext.close()
            except Exception:  # noqa: BLE001
                pass
    return emails

def add_partyon_sheets(wb, outdir: Path, client_domain: str = "") -> int:
    """Build one PartyOn (DeHashed) tab per domain; returns the tab count."""
    from openpyxl import load_workbook
    outdir = Path(outdir)
    reports = _partyon_reports(outdir)
    if not reports:
        return 0
    multi = len(reports) > 1
    made = 0

    for rpt in reports:
        domain = _domain_from_partyon(rpt)
        try:
            ext = load_workbook(rpt, data_only=True, read_only=True)
        except Exception as e:  # noqa: BLE001
            log.warning("PartyOn workbook unreadable (%s): %s", rpt.name, e, exc_info=True)
            continue

        sheets = {s.lower(): ext[s] for s in ext.sheetnames}

        def _find(*names):
            for want in names:
                for key, ws in sheets.items():
                    if key == want or key.startswith(want):
                        return ws
            return None

        title = "PartyOn (DeHashed)" if not multi else f"PartyOn (DeHashed) {domain}"
        dst = wb.create_sheet(_safe_sheet_title(title, wb))
        r = 1

        def _section(label: str, count=None):
            nonlocal r
            hc = dst.cell(row=r, column=1, value=_scrub(f"===== {label} ====="))
            try:
                hc.font = HEADER_FONT
                hc.fill = HEADER_FILL
            except Exception:  # noqa: BLE001
                log.debug("non-fatal report step failed", exc_info=True)
            r += 1
            if count is not None:
                dst.cell(row=r, column=1, value=f"{label}: {count}")
                r += 1

        def _row(values):
            nonlocal r
            for c, v in enumerate(values, 1):
                if v not in (None, ""):
                    dst.cell(row=r, column=c, value=v)
            r += 1

        bc = dst.cell(row=r, column=1, value=f"PartyOn (DeHashed), {domain}")
        try:
            bc.font = HEADER_FONT
        except Exception:  # noqa: BLE001
            log.debug("non-fatal report step failed", exc_info=True)
        r += 2

        va = []
        for p in (list(_glob(outdir, f"{domain}_valid_usernames.txt")) +
                  sorted(Path(outdir).rglob(f"{domain}_valid_usernames.txt"))):
            try:
                va = [ln.strip() for ln in p.read_text(errors="replace").splitlines()
                      if ln.strip()]
            except OSError:
                va = []
            if va:
                break
        _section("Valid Accounts")
        for e in va:
            _row([e])
        if not va:
            _row(["(none)"])
        r += 1

        la = []
        for p in (list(_glob(outdir, f"{domain}_locked_accounts.txt")) +
                  sorted(Path(outdir).rglob(f"{domain}_locked_accounts.txt"))):
            try:
                la = [ln.strip() for ln in p.read_text(errors="replace").splitlines()
                      if ln.strip()]
            except OSError:
                la = []
            if la:
                break
        _section("Locked Accounts", count=len(la))
        for e in la:
            _row([e])
        r += 1

        combo = _find("combo lists", "combo list")
        combo_rows = []
        if combo is not None:
            for row in combo.iter_rows(values_only=True):
                cell = next((c for c in row if c not in (None, "")), None)
                if cell is None:
                    continue
                txt = str(cell)
                if "\t" in txt:
                    email, pw = txt.split("\t", 1)
                else:
                    email, pw = txt, ""
                combo_rows.append([email.strip(), pw.strip()])
        _section("Combo Lists", count=sum(1 for cr in combo_rows if "@" in cr[0]))
        _row(["email", "password"])
        for cr in combo_rows:
            _row(cr)
        r += 1

        uniq = _find("unique emails", "unique email")
        uniq_rows = []
        if uniq is not None:
            for row in uniq.iter_rows(values_only=True):
                vals = [("" if v is None else v) for v in row]
                if any(str(v) != "" for v in vals):
                    uniq_rows.append(vals)
        u_count = sum(1 for row in uniq_rows if any("@" in str(c) for c in row))
        _section("Unique Emails", count=u_count)
        for ur in uniq_rows:
            _row(ur)
        r += 1

        omit = _find("omitted backups", "omitted backup")
        _section("Omitted Backups")
        _row(_DEHASHED_16)
        if omit is not None:
            first = True
            for row in omit.iter_rows(values_only=True):
                if first:
                    first = False
                    continue
                if any(v not in (None, "") for v in row):
                    _row([_dewrap_list_cell(v) for v in row])
        r += 1

        breach = _find("breach records", "breach record", "dehashed results")
        _section("Breach Records")
        _row(_DEHASHED_16)
        if breach is not None:
            first = True
            for row in breach.iter_rows(values_only=True):
                if first:
                    first = False
                    continue
                if any(v not in (None, "") for v in row):
                    _row([_dewrap_list_cell(v) for v in row])

        dst.column_dimensions["A"].width = 42
        try:
            ext.close()
        except Exception:  # noqa: BLE001
            log.debug("non-fatal report step failed", exc_info=True)
        made += 1

        _add_dehashed_raw_tab(wb, outdir, domain, multi)

    if made:
        print(f"[report] built {made} PartyOn (DeHashed) tab(s)")
    return made

def _add_dehashed_raw_tab(wb, outdir: Path, domain: str, multi: bool) -> None:
    """Pretty-print <domain>_raw_api_dump.json into a back-of-book tab."""
    import json as _json
    src = None
    for p in (list(_glob(outdir, f"{domain}_raw_api_dump.json")) +
              sorted(Path(outdir).rglob(f"{domain}_raw_api_dump.json"))):
        src = p
        break
    if src is None:
        return
    try:
        raw = src.read_text(errors="replace")
    except OSError:
        return
    try:
        text = _json.dumps(_json.loads(raw), indent=2, ensure_ascii=False)
    except ValueError:
        text = raw
    title = "DeHashed Raw Results" if not multi else f"DeHashed Raw {domain}"
    ws = wb.create_sheet(_safe_sheet_title(title, wb))
    ws.cell(row=1, column=1, value=f"Raw DeHashed API dump, {domain}").font = HEADER_FONT
    _CAP = 50_000
    lines = text.splitlines()
    for i, ln in enumerate(lines[:_CAP], start=3):
        ws.cell(row=i, column=1, value=ln)
    if len(lines) > _CAP:
        ws.cell(row=_CAP + 4, column=1,
                value=f"[truncated, {len(lines) - _CAP} more line(s); "
                      f"see {src.name} on disk]")
    ws.column_dimensions["A"].width = 100

def add_testssl_sheet(wb, outdir: Path) -> int:
    """Stack every testssl endpoint into one testssl tab; returns 1 if created, else 0."""
    outdir = Path(outdir)
    from .distillation import iter_testssl_endpoints, split_testssl_findings
    endpoints = list(iter_testssl_endpoints(outdir))
    if not endpoints:
        return 0
    ws = wb.create_sheet(_safe_sheet_title("testssl", wb))
    r = 1
    _CAP = 50_000

    def _emit_group(title, rows, r):
        tc = ws.cell(row=r, column=1, value=title)
        try:
            tc.font = HEADER_FONT
        except Exception:  # noqa: BLE001
            log.debug("non-fatal report step failed", exc_info=True)
        r += 1
        for col, head in enumerate(("id", "severity", "finding", "note"), start=1):
            ws.cell(row=r, column=col, value=head)
        r += 1
        if not rows:
            ws.cell(row=r, column=1, value="(none)")
            return r + 1
        for item in rows:
            if r > _CAP:
                break
            ws.cell(row=r, column=1, value=_scrub(str(item.get("id", ""))))
            ws.cell(row=r, column=2, value=_scrub(str(item.get("severity", ""))))
            ws.cell(row=r, column=3, value=_scrub(str(item.get("finding", ""))[:1000]))
            ws.cell(row=r, column=4, value=_scrub(str(item.get("note", ""))[:300]))
            r += 1
        return r

    for hp, host, _port, leaf in endpoints:
        if r > _CAP:
            ws.cell(row=r, column=1, value="[truncated, testssl output exceeded cap]")
            break
        hc = ws.cell(row=r, column=1, value=_scrub(hp))
        try:
            hc.font = HEADER_FONT
            hc.fill = HEADER_FILL
        except Exception:  # noqa: BLE001
            log.debug("non-fatal report step failed", exc_info=True)
        r += 1
        if leaf:
            env, issues = split_testssl_findings(host, leaf)
            r = _emit_group("VULNERABILITIES & INFORMATION DISCLOSURES", issues, r)
            r += 1
            r = _emit_group("ENVIRONMENT", env, r)
        else:
            ws.cell(row=r, column=1, value="(no findings parsed for this endpoint)")
            r += 1
        r += 1
    ws.column_dimensions["A"].width = 40
    ws.column_dimensions["B"].width = 12
    ws.column_dimensions["C"].width = 100
    ws.column_dimensions["D"].width = 48
    print("[report] built testssl tab")
    return 1

def _collect_other_quickwins(outdir: Path) -> list[list[str]]:
    """Non-CVSS quick-win leads (takeovers, login portals, 403 bypasses)."""
    rows: list[list[str]] = []
    try:
        from .takeover import solve_takeover, takeover_label
        for f in solve_takeover(outdir):
            row = f.as_row()
            sub = row[0] if len(row) > 0 else ""
            svc = row[1] if len(row) > 1 else ""
            tmpl = row[2] if len(row) > 2 else ""
            sev = (getattr(f, "severity", "") or "").strip()
            rows.append([sev.capitalize() if sev else "", "", "takeover", sub,
                         takeover_label(sev), f"{svc} / {tmpl}".strip(" /")])
    except Exception:  # noqa: BLE001
        log.warning("subdomain takeover rows skipped, findings may be incomplete",
                    exc_info=True)
    seen = set()
    for p in _funnelweb_csvs(outdir):
        try:
            _, rrows = _read_csv(p)
        except OSError:
            continue
        for r in rrows:
            if r and len(r) >= 2 and r[0].strip().lower() == "login portal":
                url = r[1].strip()
                k = url.rstrip("/").lower()
                if url and k not in seen:
                    seen.add(k)
                    rows.append(["", "", "funnelweb", url, "Login Portal",
                                 "auth surface, cred testing"])
    try:
        from . import nomore403_tool
        for p in sorted(Path(outdir).glob("nomore403*.jsonl")):
            for b in nomore403_tool.solve_results(p):
                rows.append(["", "", "nomore403", b.url,
                             f"403 Bypass ({b.status_from}=>{b.status_to})",
                             b.why or b.technique or "possible protection bypass"])
    except Exception:  # noqa: BLE001
        log.debug("non-fatal report step failed", exc_info=True)
    return rows

def collect_files(outdir: Path) -> tuple[list[str], list[list[str]]]:
    """Merge salt and funnelweb document rows into one schema, deduped by source URL."""
    headers = ["URL", "FileName", "FileType", "Platform",
               "Author", "Creator", "CreatorTool", "Producer", "LastModifiedBy",
               "Company", "Software", "Template", "Created", "Modified", "Source"]
    out: list[list[str]] = []
    seen_urls: set[str] = set()
    _NCOLS = 14

    def _norm_url(u: str) -> str:
        return (u or "").strip().rstrip("/").lower()

    for p in _glob(outdir, "salt_*.clean.csv"):
        header, rows = _read_csv(p)
        hlow = [h.strip().lower() for h in (header or [])]
        want = ["url", "filename", "filetype", "platform", "author", "creator",
                "creatortool", "producer", "lastmodifiedby", "company",
                "software", "template", "created", "modified"]
        idx = {w: hlow.index(w) for w in want if w in hlow}
        for r in rows:
            vals = [r[idx[w]] if w in idx and idx[w] < len(r) else "" for w in want]
            key = _norm_url(vals[0])
            if key and key in seen_urls:
                continue
            if key:
                seen_urls.add(key)
            out.append(vals + ["salt"])

    for p in _funnelweb_csvs(outdir):
        header, rows = _read_csv(p)
        low = [h.lower() for h in header]
        if "category" not in low:
            continue
        ci = low.index("category")
        di = low.index("detail") if "detail" in low else 1
        si = low.index("source url") if "source url" in low else 2
        for r in rows:
            if len(r) <= max(ci, di, si):
                continue
            if r[ci].strip() in ("Document", "CDN Document"):
                fname = r[di]
                url = r[si]
                key = _norm_url(url)
                if key and key in seen_urls:
                    continue
                if key:
                    seen_urls.add(key)
                ext = os.path.splitext(fname)[1].lstrip(".").lower()
                row = [url, fname, ext] + [""] * (_NCOLS - 3)
                out.append(row + ["funnelweb"])

    return (headers, out)

def collect_dnstwist(outdir: Path) -> tuple[list[str], list[list[str]]]:
    headers = ["type", "domain", "registrar", "ns_records", "source_domain"]
    out: list[list[str]] = []
    for p in _glob(outdir, "dnstwist_*.csv"):
        src = p.stem.replace("dnstwist_", "")
        _, rows = _read_csv(p)
        for r in rows:
            r = (r + [""] * 4)[:4]
            out.append(r + [src])
    return (headers, out)

def collect_subdomains(outdir: Path) -> tuple[list[str], list[list[str]]]:
    headers = ["subdomain", "type", "value", "source_domain"]
    out: list[list[str]] = []
    seen: set[str] = set()
    # 1) structured rows from the cleaned CSVs (subdomain, type, value)
    for p in _glob(outdir, "subdomains_*.clean.csv"):
        src = p.stem.replace("subdomains_", "").replace(".clean", "")
        _, rows = _read_csv(p)
        for r in rows:
            r = (r + [""] * 3)[:3]
            host = (r[0] or "").strip().lower()
            if host and host != "subdomain":
                seen.add(host)
            out.append(r + [src])
    # 2) fold in the raw enumeration lists so the Subdomains sheet is complete
    #    on its own and the "Subdomains (Raw)" tab can be dropped; a bare
    #    hostname with no record data gets empty type/value.
    for pat in ("subdomains_*.subfinder.txt", "subdomains_*.raw.txt",
                "subdomains_*.raw.csv"):
        for p in _glob(outdir, pat):
            src = (p.stem.replace("subdomains_", "")
                   .replace(".subfinder", "").replace(".raw", ""))
            is_csv = p.suffix == ".csv"
            try:
                text = p.read_text(errors="replace")
            except OSError:
                continue
            for ln in text.splitlines():
                s = ln.strip()
                if not s:
                    continue
                host = (s.split(",", 1)[0] if is_csv else s).strip().lower()
                if not host or host == "subdomain" or host in seen:
                    continue
                seen.add(host)
                out.append([host, "", "", src])
    out.sort(key=lambda r: r[0])
    return (headers, out)

def collect_text_reports(outdir: Path, pattern: str) -> list[tuple[str, str]]:
    """Return (domain, text) for each matching .txt report (dnsrecon, dkim)."""
    out = []
    for p in _glob(outdir, pattern):
        out.append((p.stem, p.read_text(errors="replace")))
    return out

def _style_sheet(ws, headers: list[str]):
    for c, name in enumerate(headers, 1):
        cell = ws.cell(row=1, column=c, value=name)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
        cell.alignment = Alignment(horizontal="left", vertical="center")
    ws.freeze_panes = "A2"

def _client_header_row(ws, client_domain: str, ncols: int):
    """Insert a client-primary-domain header row spanning the tool's columns."""
    from openpyxl.styles import Font, PatternFill, Alignment
    r = ws.max_row + 1 if ws.max_row > 1 else 1
    cell = ws.cell(row=r, column=1, value=f"◆ CLIENT: {client_domain}")
    cell.font = Font(name=FONT, size=FONT_SIZE + 1, bold=True, color="FFFFFF")
    cell.fill = PatternFill("solid", fgColor="404040")
    cell.alignment = Alignment(horizontal="left")
    if ncols > 1:
        ws.merge_cells(start_row=r, start_column=1, end_row=r, end_column=ncols)
    return r

from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE as _ILLEGAL_RE

def _scrub(v):
    """Make a string safe for an .xlsx cell; non-strings pass through."""
    if not isinstance(v, str):
        return v
    s = _ILLEGAL_RE.sub("", v)
    if s and (s[0] in "=@" or (s[0] in "+-" and not s[1:2].isdigit())):
        s = "'" + s
    return s

def _add_table_sheet(wb, title: str, headers: list[str], rows: list[list[str]],
                     note: str = "", client_domain: str = ""):
    ws = wb.create_sheet(_safe_sheet_title(title, wb))
    if client_domain:
        _client_header_row(ws, client_domain, len(headers))
        hrow = ws.max_row + 1
        for c, h in enumerate(headers, 1):
            cell = ws.cell(row=hrow, column=c, value=h)
            cell.font = HEADER_FONT
            cell.fill = HEADER_FILL
        for r in rows:
            ws.append([_scrub(v) for v in r])
        for row in ws.iter_rows(min_row=hrow + 1):
            for cell in row:
                cell.font = BODY_FONT
    else:
        _style_sheet(ws, headers)
        for r in rows:
            ws.append([_scrub(v) for v in r])
        for row in ws.iter_rows(min_row=2):
            for cell in row:
                cell.font = BODY_FONT
    from openpyxl.utils import get_column_letter
    for c in range(1, len(headers) + 1):
        maxlen = len(headers[c - 1])
        for r in rows[:200]:
            if c - 1 < len(r):
                maxlen = max(maxlen, len(str(r[c - 1])))
        ws.column_dimensions[get_column_letter(c)].width = min(maxlen + 2, 60)
    if note:
        ws.append([])
        ws.append([note])
    return ws

def _add_tool_scribe_sheet(wb, cl, _wbk):
    """One sheet per tool with concise/raw/error/command columns."""
    disp = cl.get("display") or cl.get("tool") or "tool"
    title = _safe_sheet_title(f"{disp[:22]} (Raw)", wb)
    ws = wb.create_sheet(title)

    headers = ["Concise", "Raw report", "Error log", "Target + Command"]
    for c, h in enumerate(headers, 1):
        ws.cell(row=1, column=c, value=h)

    concise_lines: list[str] = []

    raw_lines: list[str] = []
    for f in cl.get("raw_files", []):
        raw_lines.append(f"=== {f.name} ===")
        raw_lines.extend(_wbk._read_text(f, limit_lines=5000))
        raw_lines.append("")

    err_lines = list(cl.get("errors", []) or [])
    cmd_lines = list(cl.get("commands", []) or [])

    for col, lines in enumerate(
            (concise_lines, raw_lines, err_lines, cmd_lines), start=1):
        r = 2
        for line in lines:
            ws.cell(row=r, column=col, value=_scrub(str(line))[:32000])
            r += 1

    ws.column_dimensions["A"].width = 40
    ws.column_dimensions["B"].width = 100
    ws.column_dimensions["C"].width = 60
    ws.column_dimensions["D"].width = 80
    return ws

def _add_text_sheet(wb, title: str, sections: list[tuple[str, str]]):
    ws = wb.create_sheet(_safe_sheet_title(title, wb))
    ws.cell(row=1, column=1, value=f"{title} (per-domain reports)").font = HEADER_FONT
    ws.cell(row=1, column=1).fill = HEADER_FILL
    row = 3
    for name, text in sections:
        ws.cell(row=row, column=1, value=_scrub(name)).font = BOLD_FONT
        row += 1
        for line in text.splitlines():
            ws.cell(row=row, column=1, value=_scrub(line)).font = BODY_FONT
            row += 1
        row += 2
    ws.column_dimensions["A"].width = 100
    return ws

def collect_buckets(outdir: Path) -> tuple[list[str], list[list[str]]]:
    """Merge GrayHatWarfare bucket CSVs across domains."""
    headers = ["Provider", "Bucket URL", "Status", "File Count",
               "First Discovered", "source_domain"]
    out: list[list[str]] = []
    for p in _glob(outdir, "grayhat_*.buckets.csv"):
        src = p.stem.replace("grayhat_", "").replace(".buckets", "")
        _, rows = _read_csv(p)
        for r in rows:
            r = (r + [""] * 5)[:5]
            out.append(r + [src])
    return (headers, out)

def collect_bucket_files(outdir: Path) -> tuple[list[str], list[list[str]]]:
    """Merge GrayHatWarfare file CSVs across domains."""
    headers = ["Provider", "Bucket URL", "Filename", "Full Path", "File URL",
               "Size", "Sensitive", "Category", "source_domain"]
    out: list[list[str]] = []
    for p in _glob(outdir, "grayhat_*.files.csv"):
        src = p.stem.replace("grayhat_", "").replace(".files", "")
        _, rows = _read_csv(p)
        for r in rows:
            r = (r + [""] * 8)[:8]
            out.append(r + [src])
    out.sort(key=lambda r: (r[6] != "Y", r[1], r[2]))
    return (headers, out)

def _login_provider_tech(url: str) -> tuple[str, str]:
    """Best-effort IdP provider and auth tech inferred from a login URL."""
    u = (url or "").lower()
    host = u.split("://", 1)[-1].split("/", 1)[0]
    provider = "Self"
    for needle, name in (
            ("login.microsoftonline.com", "Microsoft"),
            ("microsoftonline.com", "Microsoft"), ("adfs", "Microsoft ADFS"),
            ("okta.com", "Okta"), ("oktapreview.com", "Okta"),
            ("accounts.google.com", "Google"), ("onelogin.com", "OneLogin"),
            ("auth0.com", "Auth0"), ("pingidentity.com", "Ping"),
            ("duosecurity.com", "Duo"), ("jumpcloud.com", "JumpCloud"),
            ("salesforce.com", "Salesforce")):
        if needle in host:
            provider = name
            break
    techs = []
    for needle, tech in (
            ("saml", "SAML"), ("oauth", "OAuth"), ("openid", "OIDC"),
            ("/sso", "SSO"), ("wsfed", "WS-Fed"), ("adfs", "ADFS"),
            ("response_type=", "OAuth"), ("/api", "API")):
        if needle in u and tech not in techs:
            techs.append(tech)
    return provider, ", ".join(techs)


def collect_funnelweb_findings(outdir):
    """Ingest FunnelWeb categories not pulled elsewhere; returns (header, rows)."""
    header = ["Category", "Detail", "Source URL", "Extra"]
    rows = []
    already_handled = {"email", "document", "cdn document", "login portal"}
    for p in _funnelweb_csvs(outdir):
        h, rr = _read_csv(p)
        low = [x.lower() for x in h]
        if "category" not in low:
            continue
        ci = low.index("category")
        di = low.index("detail") if "detail" in low else 1
        si = low.index("source url") if "source url" in low else 2
        for r in rr:
            if len(r) <= max(ci, di, si):
                continue
            cat = r[ci].strip()
            if cat.lower() in already_handled:
                continue
            extra = ""
            if len(r) > max(ci, di, si) + 1:
                extra = " | ".join(c for c in r[max(ci, di, si) + 1:] if c)
            rows.append([cat, r[di], r[si], extra])

    for p in _glob(outdir, "*/js/jsluice_secrets.txt"):
        try:
            body = Path(p).read_text(errors="replace").strip()
        except OSError:
            continue
        if body:
            for line in body.splitlines():
                if line.strip():
                    rows.append(["JS Secret (jsluice)", line.strip(), str(p), ""])

    return header, rows

def _dns_pipe_rows(outdir):
    """Build DNS rows (col1, type, col3) from dnsrecon JSON, grouped by record type."""
    import json as _json
    from pathlib import Path
    _ORDER = ["SOA", "NS", "MX", "A", "AAAA", "CNAME", "CAA", "SRV", "TXT", "SPF", "PTR"]
    by_type = {}
    for jp in Path(outdir).glob("dnsrecon_*.json"):
        try:
            data = _json.loads(jp.read_text(errors="replace"))
        except (ValueError, OSError):
            continue
        recs = data if isinstance(data, list) else data.get("records", data)
        if not isinstance(recs, list):
            continue
        for rec in recs:
            if not isinstance(rec, dict):
                continue
            rtype = str(rec.get("type", "")).upper()
            if (not rtype or "Version" in rec
                    or rtype.lower() in ("scaninfo", "scan_info", "info")):
                continue
            addr = rec.get("address", "")
            name = rec.get("name", "") or rec.get("domain", "")
            target = (rec.get("target") or rec.get("exchange") or rec.get("mname")
                      or rec.get("strings") or rec.get("address") or "")
            if rtype in ("A", "AAAA", "NS", "MX", "PTR", "SRV") and addr:
                c1, c3 = addr, (name or target)
                if rtype in ("NS", "MX", "SRV"):
                    c1, c3 = addr, target
            else:
                c1, c3 = (name or rec.get("domain", "")), target
            if isinstance(c1, list):
                c1 = " ".join(map(str, c1))
            if isinstance(c3, list):
                c3 = " ".join(map(str, c3))
            by_type.setdefault(rtype, []).append((str(c1), rtype, str(c3)))
    ordered = []
    for t in _ORDER:
        if t in by_type:
            ordered.extend(sorted(by_type[t]))
    for t in sorted(by_type):
        if t not in _ORDER:
            ordered.extend(sorted(by_type[t]))
    return ordered

def _dkim_pipe_rows(outdir):
    """DKIM as (record name, record) pairs for the DNS tab."""
    from pathlib import Path
    rows = []
    for fp in Path(outdir).glob("dkim_*.txt"):
        try:
            lines = fp.read_text(errors="replace").splitlines()
        except OSError:
            continue
        cur_name = ""
        for ln in lines:
            t = ln.strip()
            low = t.lower()
            if low.startswith("name:"):
                cur_name = t.split(":", 1)[1].strip()
            elif low.startswith("record:"):
                rec = t.split(":", 1)[1].strip()
                if cur_name:
                    rows.append((cur_name, rec))
    return rows

def add_dns_records_sheet(wb, outdir):
    """DNS records tab, grouped by type with DKIM at the bottom."""
    from openpyxl.styles import Font
    rows = _dns_pipe_rows(outdir)
    dkim = _dkim_pipe_rows(outdir)
    if not rows and not dkim:
        return False
    ws = wb.create_sheet("DNS")
    ws.cell(row=1, column=1, value="Value / Host")
    ws.cell(row=1, column=2, value="Type")
    ws.cell(row=1, column=3, value="Target / Record")
    for c in (1, 2, 3):
        ws.cell(row=1, column=c).font = Font(bold=True)
    _type_rank = {"A": 0, "AAAA": 1, "CNAME": 2, "MX": 3, "NS": 4, "SOA": 5,
                  "TXT": 6, "PTR": 7, "SRV": 8, "CAA": 9}
    def _ip_key(v):
        import ipaddress
        try:
            return (0, int(ipaddress.ip_address(str(v).strip())))
        except ValueError:
            return (1, str(v).strip().lower())
    rows = sorted(rows, key=lambda t: (_type_rank.get(str(t[1]).upper(), 99),
                                       _ip_key(t[0]), str(t[2]).lower()))
    r = 2
    last_type = None
    for c1, rtype, c3 in rows:
        if last_type is not None and rtype != last_type:
            r += 1
        ws.cell(row=r, column=1, value=c1)
        ws.cell(row=r, column=2, value=rtype)
        ws.cell(row=r, column=3, value=c3)
        last_type = rtype
        r += 1
    if dkim:
        r += 2
        h = ws.cell(row=r, column=1, value="DKIM")
        h.font = Font(bold=True)
        r += 1
        for name, rec in dkim:
            ws.cell(row=r, column=1, value=name)
            ws.cell(row=r, column=2, value="DKIM")
            ws.cell(row=r, column=3, value=rec)
            r += 1
    ws.column_dimensions["A"].width = 40
    ws.column_dimensions["B"].width = 10
    ws.column_dimensions["C"].width = 90
    return True

def merge_external_workbooks(wb, outdir):
    """Fold other tools' .xlsx workbooks into the final report."""
    from pathlib import Path
    from openpyxl import load_workbook
    outdir = Path(outdir)
    existing = {s.lower() for s in wb.sheetnames}

    fw_files = [p for p in sorted(outdir.rglob("*_report.xlsx"))
                if not p.name.lower().endswith("_dehashed_report.xlsx")]
    fw_stacked = 0
    if fw_files:
        title = "FunnelWeb Raw"
        if title.lower() not in existing:
            dst = wb.create_sheet(title)
            existing.add(title.lower())
            r = 1
            for path in fw_files:
                try:
                    ext = load_workbook(path, data_only=True, read_only=True)
                except Exception:  # noqa: BLE001
                    log.debug("funnelweb workbook unreadable, skipped", exc_info=True)
                    continue
                for sname in ext.sheetnames:
                    src = ext[sname]
                    hc = dst.cell(row=r, column=1, value=f"===== {sname} =====")
                    try:
                        hc.font = HEADER_FONT
                        hc.fill = HEADER_FILL
                    except Exception:  # noqa: BLE001
                        log.debug("non-fatal report step failed", exc_info=True)
                    r += 1
                    for row in src.iter_rows(values_only=True):
                        if any(v is not None for v in row):
                            for c, v in enumerate(row, 1):
                                if v is not None:
                                    dst.cell(row=r, column=c, value=v)
                            r += 1
                    r += 2
                    fw_stacked += 1
                try:
                    ext.close()
                except Exception:  # noqa: BLE001
                    log.debug("non-fatal report step failed", exc_info=True)
            dst.column_dimensions["A"].width = 60
        if fw_stacked:
            print(f"[report] stacked {fw_stacked} FunnelWeb sheet(s) into "
                  f"'FunnelWeb Raw'")

    merged = 0
    _ROW_CAP = 1_000_000           # stay under Excel's row ceiling
    for path in outdir.glob("*.xlsx"):
        nm = path.name.lower()
        if nm == "scan_summary.xlsx" or nm.startswith("final_report"):
            continue
        tool = path.stem
        try:
            ext = load_workbook(path, data_only=True, read_only=True)
        except Exception:  # noqa: BLE001
            log.debug("external workbook unreadable, skipped", exc_info=True)
            continue
        for sname in ext.sheetnames:
            src = ext[sname]
            title = f"{tool} - {sname}"[:31].replace(":", "-")
            base, n = title, 2
            while title.lower() in existing:
                suf = f"_{n}"
                title = base[:31 - len(suf)] + suf
                n += 1
            existing.add(title.lower())
            dst = wb.create_sheet(title)
            _rows = 0
            for row in src.iter_rows(values_only=True):
                if _rows >= _ROW_CAP:
                    dst.append([f"[truncated: sheet exceeded {_ROW_CAP} rows]"])
                    break
                dst.append(list(row))
                _rows += 1
            merged += 1
        try:
            ext.close()
        except Exception:  # noqa: BLE001
            log.debug("non-fatal report step failed", exc_info=True)
    if merged:
        print(f"[report] merged {merged} other external workbook sheet(s)")
    return fw_stacked + merged

def collect_spray_results(outdir) -> tuple[list[str], list[list[str]]]:
    """Password-spray outcomes for the report: Email, Password, Date/Time,
    Result. Reads the spray tool's success/tested/locked output from the
    engagement dir (or its results/ subdir); file mtime gives the time."""
    import datetime as _dt
    outdir = Path(outdir)
    headers = ["Email", "Password", "Date/Time", "Result"]
    dirs = []
    for marker in ("spray_report.txt", "success.txt", "tested.txt"):
        for hit in [outdir / "results" / marker, outdir / marker] + \
                sorted(outdir.rglob(marker)):
            if hit.is_file() and hit.parent not in dirs:
                dirs.append(hit.parent)
    rows = []
    for d in dirs:
        def _pairs(fn):
            p = d / fn
            if not p.is_file():
                return [], ""
            ts = _dt.datetime.fromtimestamp(p.stat().st_mtime).strftime("%Y-%m-%d %H:%M")
            out = []
            for ln in p.read_text(errors="replace").splitlines():
                ln = ln.strip()
                if ln and ":" in ln:
                    a, b = ln.split(":", 1)
                    out.append((a.strip(), b.strip()))
            return out, ts
        valid, ts_v = _pairs("success.txt")
        locked, ts_l = _pairs("locked.txt")
        tested, ts_t = _pairs("tested.txt")
        vset = {a for a, _ in valid}
        lset = {a for a, _ in locked}
        for a, b in valid:
            rows.append([a, b, ts_v, "pass"])
        for a, b in locked:
            rows.append([a, b, ts_l, "locked"])
        for a, b in tested:
            if a not in vset and a not in lset:
                rows.append([a, b, ts_t, "fail"])
    seen, uniq = set(), []
    for r in rows:
        k = (r[0], r[1], r[3])
        if k not in seen:
            seen.add(k)
            uniq.append(r)
    return (headers, uniq)

def collect_credstuff_results(outdir) -> tuple[list[str], list[list[str]]]:
    """Credential-stuffing outcomes for the report: User, Password, Date/Time,
    Result, Note. Reads the tool's successes/locked output from the engagement
    dir (or its CredStuffing subdir)."""
    import datetime as _dt
    outdir = Path(outdir)
    headers = ["User", "Password", "Date/Time", "Result", "Note"]
    sdirs = [outdir, outdir / "CredStuffing", outdir / "DeHashed_Engagements"]
    succ, lock = [], []
    for d in sdirs:
        if d.is_dir():
            succ += sorted(d.glob("*_successes.txt"))
            lock += sorted(d.glob("*_locked_accounts.txt"))
    succ += sorted(outdir.rglob("*_successes.txt"))
    lock += sorted(outdir.rglob("*_locked_accounts.txt"))
    rows, done = [], set()
    for p in succ:
        k = str(p.resolve())
        if k in done or not p.is_file():
            continue
        done.add(k)
        ts = _dt.datetime.fromtimestamp(p.stat().st_mtime).strftime("%Y-%m-%d %H:%M")
        for ln in p.read_text(errors="replace").splitlines():
            ln = ln.strip()
            if not ln:
                continue
            note = ""
            if " - " in ln:
                ln, note = ln.split(" - ", 1)
            if ":" in ln:
                u, pw = ln.split(":", 1)
            else:
                u, pw = ln, ""
            res = "mfa" if "mfa" in note.lower() else "pass"
            rows.append([u.strip(), pw.strip(), ts, res, note.strip()])
    for p in lock:
        k = str(p.resolve())
        if k in done or not p.is_file():
            continue
        done.add(k)
        ts = _dt.datetime.fromtimestamp(p.stat().st_mtime).strftime("%Y-%m-%d %H:%M")
        for ln in p.read_text(errors="replace").splitlines():
            u = ln.strip()
            if u:
                rows.append([u, "", ts, "dead account", ""])
    seen, uniq = set(), []
    for r in rows:
        key = (r[0], r[1], r[3])
        if key not in seen:
            seen.add(key)
            uniq.append(r)
    return (headers, uniq)

def _credstuff_sheet(wb, outdir, spray_domains, client):
    """Cred Stuff tab: the tool's results if present, else the target-email list."""
    h, r = collect_credstuff_results(outdir)
    if r:
        _add_table_sheet(wb, "Cred Stuff", h, r, client_domain=client)
    else:
        _add_table_sheet(wb, "Cred Stuff",
                         *collect_spray(outdir, spray_domains=spray_domains),
                         client_domain=client)

def add_spray_list_sheet(wb, outdir, spray_domains=None):
    """Password Spray tab: the spray tool's per-attempt results if present,
    otherwise the candidate target-email list (pre-attack)."""
    outdir = Path(outdir)
    _rh, _rr = collect_spray_results(outdir)
    if _rr:
        _add_table_sheet(wb, "Password Spray", _rh, _rr)
        return True
    from openpyxl.styles import Font, PatternFill
    doms = [d.strip().lstrip("@").lower() for d in (spray_domains or []) if d and d.strip()]
    emails = set()
    try:
        _hdr, rows = collect_emails(outdir)
        for r in rows:
            if r and "@" in str(r[0]):
                emails.add(str(r[0]).strip().lower())
    except Exception:  # noqa: BLE001
        log.warning("email collection failed, spray list may be incomplete",
                    exc_info=True)
    for p in list(_glob(outdir, "*_valid_usernames.txt")) + \
            sorted(outdir.rglob("*_valid_usernames.txt")):
        try:
            for ln in p.read_text(errors="replace").splitlines():
                e = ln.strip().lower()
                if "@" in e:
                    emails.add(e)
        except OSError:
            continue
    try:
        emails |= _partyon_unique_emails(outdir)
    except Exception:  # noqa: BLE001
        log.warning("PartyOn unique-emails read failed, spray list may be incomplete",
                    exc_info=True)
    if doms:
        emails = {e for e in emails if e.rsplit("@", 1)[-1] in doms}
    if not emails:
        return False
    final = sorted(emails)
    ws = wb.create_sheet("Password Spray")
    hc = ws.cell(row=1, column=1, value=f"Password Spray ({len(final)} addresses)")
    hc.font = Font(bold=True)
    for i, e in enumerate(final, 2):
        ws.cell(row=i, column=1, value=e)
    ws.column_dimensions["A"].width = 44
    return True

def add_record_audit_sheet(wb, outdir):
    """Render the record-audit findings as one sheet; returns 1 if created, else 0."""
    import csv
    import glob
    outdir = Path(outdir)
    rows: list[list[str]] = []
    for fp in sorted(glob.glob(str(outdir / "record_audit_*.csv"))):
        try:
            with open(fp, newline="", encoding="utf-8", errors="replace") as fh:
                r = csv.reader(fh)
                next(r, None)
                for row in r:
                    rows.append(row)
        except OSError:
            continue
    if not rows:
        return 0
    headers = ["Domain", "Category", "Severity", "Issue", "Recommendation",
               "Reference", "Record"]
    _add_table_sheet(wb, "DNS Recon Audit", headers, rows)
    return 1


def add_email_identity_sheet(wb, outdir):
    """Render the mail/identity provider sidecars as one sheet; returns 1 if created, else 0."""
    import glob
    import json
    outdir = Path(outdir)
    rows: list[list] = []
    for fp in sorted(glob.glob(str(outdir / "record_audit_identity_*.json"))):
        try:
            d = json.loads(Path(fp).read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            continue
        mp = d.get("mail_provider", {}) or {}
        sc = d.get("spoofability", {}) or {}
        idp = d.get("identity", {}) or {}
        rows.append([
            d.get("domain", ""),
            mp.get("primary", ""),
            mp.get("spf_backend", ""),
            sc.get("grade", ""),
            sc.get("score", ""),
            sc.get("policy", ""),
            sc.get("spf_all", ""),
            idp.get("identity_provider", ""),
            idp.get("tenant_guid", ""),
            idp.get("cloud_instance", ""),
            "; ".join(sc.get("reasons", []) or []),
        ])
    if not rows:
        return 0
    headers = ["Domain", "Mail Provider", "SPF Backend", "Spoof Grade", "Score",
               "DMARC Policy", "SPF all", "Identity Provider", "Tenant GUID",
               "Cloud", "Spoofability Reasons"]
    _add_table_sheet(wb, "Email & Identity", headers, rows)
    return 1


def add_asn_sheet(wb, outdir):
    """Render discovered ASN netblocks; returns 1 if the tab was created, else 0."""
    from .asnmap_tool import asn_findings
    rows = [[r["domain"], r["asn"], r["as_name"], r["cidr"], r["source"], r["note"]]
            for r in asn_findings(Path(outdir))]
    if not rows:
        return 0
    _add_table_sheet(wb, "ASN Netblocks",
                     ["Domain", "ASN", "AS Name", "CIDR (discovered)", "Source", "Note"],
                     rows)
    return 1


def add_origin_sheet(wb, outdir):
    """Render candidate WAF/CDN origin IPs; returns 1 if the tab was created, else 0."""
    from .origin_tool import origin_findings
    rows = [[r["domain"], r["candidate_ip"], r["from_cert_names"],
             r["internetdb_ports"], r["internetdb_hostnames"],
             r["validated_http_status"], r["note"]]
            for r in origin_findings(Path(outdir))]
    if not rows:
        return 0
    _add_table_sheet(wb, "Origin Candidates",
                     ["Domain", "Candidate IP", "From Cert Names", "InternetDB Ports",
                      "InternetDB Hostnames", "Validated HTTP", "Note"],
                     rows)
    return 1


def _nmap_meta(outdir: Path) -> list:
    """nmap version / command / scan times from the first readable scan XML."""
    import xml.etree.ElementTree as ET
    out = []
    for xf in (sorted(Path(outdir).glob("phase*.xml"))
               + sorted(Path(outdir).glob("reconcile_*.xml"))):
        try:
            root = ET.parse(xf).getroot()
        except Exception:  # noqa: BLE001
            continue
        if root.tag != "nmaprun":
            continue
        out.append(("nmap version", root.get("version", "")))
        out.append(("nmap command", root.get("args", "")))
        out.append(("scan started", root.get("startstr", "") or root.get("start", "")))
        fin = root.find("runstats/finished")
        if fin is not None:
            out.append(("scan finished", fin.get("timestr", "")))
            out.append(("scan elapsed (s)", fin.get("elapsed", "")))
        out.append(("scan xml", xf.name))
        break
    return out


def add_metadata_sheet(wb, outdir, spray_domains=None) -> int:
    """Engagement + run metadata: client, scan command/version/times, scope,
    stages run, cost and integrity. Returns 1 if created, else 0."""
    from . import colophon as _rs
    import time as _t
    import json as _j
    outdir = Path(outdir)
    try:
        summary = _rs.coagula_run_summary(outdir)
    except Exception:  # noqa: BLE001
        summary = {}

    rows = []

    def sec(title):
        rows.append((f"── {title} ──", ""))

    sec("Engagement")
    client = ""
    if spray_domains:
        doms = [d.strip().lstrip("@") for d in spray_domains if d and d.strip()]
        client = ", ".join(doms[:3]) if doms else ""
    rows.append(("Client / scope", client or summary.get("client", outdir.name)))
    rows.append(("Report generated", _t.strftime("%Y-%m-%d %H:%M")))
    rows.append(("Run completed", "yes" if summary.get("completed") else "no / partial"))
    rows.append(("Stages with output", str(summary.get("stage_count", ""))))

    nm = _nmap_meta(outdir)
    if nm:
        sec("Scan (nmap)")
        rows.extend(nm)

    sec("Targets")
    try:
        rj = outdir / "results.json"
        nhosts = len(_j.loads(rj.read_text())) if rj.is_file() else 0
        rows.append(("Hosts in results.json", str(nhosts)))
    except Exception:  # noqa: BLE001
        pass
    for tname in ("targets.txt", "scope.txt", "domains.txt"):
        p = outdir / tname
        if p.is_file():
            vals = [l.strip() for l in p.read_text(errors="replace").splitlines() if l.strip()]
            if vals:
                rows.append((tname, ", ".join(vals[:20]) + (" ..." if len(vals) > 20 else "")))

    stages = summary.get("stages", {}) or {}
    if stages:
        sec("Stages run (engine / files / lines)")
        for key, st in stages.items():
            rows.append((st.get("label", key),
                         f"{st.get('engine', '')} / {len(st.get('files', []))} files"
                         f" / {st.get('lines', 0)} lines"))

    sec("Cost & integrity")
    try:
        led = _j.loads((outdir / ".api_credits.json").read_text())
        rows.append(("API cost (total)", str(led.get("total", led.get("spent", "")))))
    except Exception:  # noqa: BLE001
        pass
    rows.append(("Error logs present", "yes" if summary.get("has_errors") else "no"))
    if summary.get("error_logs"):
        rows.append(("Error logs", ", ".join(summary["error_logs"][:10])))
    held = summary.get("held_for_approval") or []
    if held:
        rows.append(("Held for approval",
                     "; ".join(f"{h.get('tool', '')}: {h.get('note', '')}" for h in held[:8])))

    sec("Tool versions")
    rows.append(("(note)", "per-tool versions are not captured during the run yet"))

    ws = wb.create_sheet("Metadata")
    for c, h in enumerate(("Field", "Value"), 1):
        cell = ws.cell(row=1, column=c, value=h)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
    r = 2
    for k, v in rows:
        a = ws.cell(row=r, column=1, value=_scrub(str(k)))
        ws.cell(row=r, column=2, value=_scrub(str(v))).font = BODY_FONT
        a.font = BOLD_FONT if str(k).startswith("──") else BODY_FONT
        r += 1
    ws.column_dimensions["A"].width = 30
    ws.column_dimensions["B"].width = 90
    ws.freeze_panes = "A2"
    return 1


def coagula_report(outdir, report_path=None, funnelweb_summaries=None,
                 spray_domains=None, ledger=None) -> Path:
    outdir = Path(outdir)
    report_path = Path(report_path) if report_path else outdir / "final_report.xlsx"

    wb = Workbook()
    wb.remove(wb.active)

    _build_ok = True
    try:
        _build_report_body(wb, outdir, report_path, funnelweb_summaries,
                           spray_domains, ledger)
    except Exception as e:  # noqa: BLE001
        _build_ok = False
        log.error("*** a sheet-builder crashed mid-report: %s, saving the "
                  "partial report with whatever completed ***", e, exc_info=True)
        try:
            from . import scribe as _audit
            _audit._furnace_alert("report", f"failed to build report body: {e}")
        except Exception:  # noqa: BLE001
            log.debug("furnace alert failed", exc_info=True)

    if not wb.sheetnames:
        ws = wb.create_sheet("Report")
        ws.cell(row=1, column=1,
                value="Report generation failed before any sheet was built, "
                      "run the Adjudicator to rebuild from files on disk.")
    try:
        wb.save(report_path)
        print(f"[report] wrote {report_path}" if _build_ok
              else f"[report] wrote PARTIAL report to {report_path} "
                   f"(some sheets missing, see errors above)")
    except Exception as e:  # noqa: BLE001
        log.error("*** FAILED TO SAVE REPORT to %s: %s ***", report_path, e, exc_info=True)
        try:
            from . import scribe as _audit
            _audit._furnace_alert("report", f"failed to save {report_path}: {e}")
        except Exception:  # noqa: BLE001
            log.debug("furnace alert failed", exc_info=True)
        return report_path

    try:
        from . import codex as _wbk
        rd_files = _wbk.run_data_files(outdir)
        n = _wbk.embed_files_in_xlsx(report_path, rd_files)
        if n:
            print(f"[report] embedded {n} log/data file(s) into the workbook "
                  f"archive as a backup (extract with any unzip tool)")
    except Exception as e:  # noqa: BLE001
        log.warning("file embedding skipped: %s", e, exc_info=True)
    return report_path

def _restyle_all_sheets(wb, outdir, funnelweb_summaries):
    """Apply one uniform styling pass over every sheet."""
    import time as _time
    from . import illumination as S
    from openpyxl.styles import Font as _Font, PatternFill as _Fill, Alignment as _Al

    client = None
    dfile = outdir / "domains.txt"
    try:
        if dfile.is_file():
            first = [l.strip() for l in dfile.read_text().splitlines()
                     if l.strip() and not l.startswith("#")]
            client = first[0] if first else None
    except OSError:
        pass
    if not client:
        client = outdir.name
    ran_at = _time.strftime("%Y-%m-%d %H:%M")

    _cut = []
    for ws in wb.worksheets:
        t = ws.title.lower()
        # Drop raw tool-dump tabs: anything titled "... (Raw)" plus the
        # FunnelWeb/DeHashed raw dumps. Concise/passive/analyst sheets
        # (e.g. "feroxbuster (200s)", "Shodan (passive)", httpx, nuclei) are
        # kept because they do not end in "(raw)".
        if ("(raw)" in t
                or t == "funnelweb raw"
                or t.startswith("dehashed raw")):
            _cut.append(ws)
    for ws in _cut:
        del wb[ws.title]

    banner_fill = _Fill("solid", fgColor="111827")
    banner_font = _Font(name=S.FONT, size=S.FONT_SIZE, bold=True, color="FFFFFF")
    for ws in wb.worksheets:
        ncols = max(ws.max_column, 1)
        ws.insert_rows(1)
        b = ws.cell(row=1, column=1,
                    value=f"{client}   ·   scanned {ran_at}")
        b.font = banner_font
        b.fill = banner_fill
        b.alignment = _Al(horizontal="left", vertical="center")
        if ncols > 1:
            ws.merge_cells(start_row=1, start_column=1, end_row=1, end_column=ncols)
        for c in range(1, ncols + 1):
            ws.cell(row=1, column=c).fill = banner_fill
        try:
            S.style_header(ws, ncols, row=2)
            S.band_rows(ws, ncols, start=3)
            S.autofit(ws, ncols)
        except Exception:  # noqa: BLE001
            log.debug("style pass failed on %s", ws.title, exc_info=True)
        if ws.max_row <= 2:
            ws.cell(row=3, column=1, value="No findings for this target.").font = \
                _Font(name=S.FONT, size=S.FONT_SIZE, italic=True, color="6B7280")

_REPORT_HEADLINE = [
    ("Scan targets", ["Runtime Targets", "External Attack Surface"]),
    ("Severity findings", ["Severity Findings", "Findings"]),
    ("Harvested emails", ["Emails"]),
    ("Password spray", ["Password Spray"]),
    ("Cloud files", ["Cloud Files"]),
    ("Subdomains", ["Subdomains"]),
]

def _build_report_body(wb, outdir, report_path, funnelweb_summaries,
                       spray_domains, ledger):
    """All sheet-building."""
    outdir = Path(outdir)

    def _try(label, fn):
        """Run one sheet builder, logging and skipping on failure."""
        try:
            return fn()
        except Exception as e:  # noqa: BLE001
            log.warning("%s sheet skipped: %s", label, e, exc_info=True)
            return None

    _client = ""
    if spray_domains:
        doms = [d.strip().lstrip("@") for d in spray_domains if d and d.strip()]
        if doms:
            _client = doms[0] if len(doms) == 1 else ", ".join(doms[:3])
    if not _client:
        _client = outdir.name

    if funnelweb_summaries:
        try:
            from .distillation import add_at_a_glance_sheet
            add_at_a_glance_sheet(wb, funnelweb_summaries, outdir=outdir,
                                  spray_domains=spray_domains)
        except Exception as e:  # noqa: BLE001
            log.warning("At a Glance tab skipped: %s", e, exc_info=True)
    try:
        add_metadata_sheet(wb, outdir, spray_domains)
    except Exception as e:  # noqa: BLE001
        log.warning("Metadata tab skipped: %s", e, exc_info=True)
        try:
            from .distillation import add_funnelweb_raw_sheets
            add_funnelweb_raw_sheets(wb, funnelweb_summaries)
        except Exception as e:  # noqa: BLE001
            log.warning("FunnelWeb raw tabs skipped: %s", e, exc_info=True)

    try:
        from . import distillation as _ss
    except Exception:  # noqa: BLE001
        _ss = None
    if _ss is not None:
        for _name, _fn in (
            ("targets grid", lambda: _ss.add_targets_grid_sheet(wb, outdir)),
            ("analyst synthesis", lambda: _ss.add_analyst_synthesis_sheets(wb, outdir)),
            ("nuclei by host", lambda: _ss.add_nuclei_by_host_sheet(wb, outdir)),
            ("manual retest", lambda: _ss.add_manual_retest_sheet(wb, outdir)),
            ("hosts by port", lambda: _ss.add_hosts_by_port_sheet(wb, outdir)),
            ("takeover", lambda: _ss.add_takeover_sheet(wb, outdir)),
            ("shodan", lambda: _ss.add_shodan_sheet(wb, outdir)),
            ("httpx", lambda: _ss.add_httpx_sheet(wb, outdir)),
            ("waf/cdn", lambda: _ss.add_waf_cdn_sheet(wb, outdir)),
            ("api routes", lambda: _ss.add_apiroute_sheet(wb, outdir)),
            ("api spec", lambda: _ss.add_apispec_sheet(wb, outdir)),
            ("graphql", lambda: _ss.add_graphql_sheet(wb, outdir)),
            ("nuclei network", lambda: _ss.add_nuclei_network_sheet(wb, outdir)),
            ("api protocols", lambda: _ss.add_apiproto_sheet(wb, outdir)),
            ("grpc", lambda: _ss.add_grpc_sheet(wb, outdir)),
            ("virtual hosts", lambda: _ss.add_vhostfinder_sheet(wb, outdir)),
            ("favicon pivot", lambda: _ss.add_favicon_sheet(wb, outdir)),
            ("katana", lambda: _ss.add_katana_sheet(wb, outdir)),
            ("gau", lambda: _ss.add_gau_sheet(wb, outdir)),
            ("ssh-audit", lambda: _ss.add_sshaudit_sheet(wb, outdir)),
            ("subdomain inventory",
             lambda: _ss.add_subdomain_inventory_sheet(wb, outdir)),
            ("feroxbuster", lambda: _ss.add_feroxbuster_sheet(wb, outdir)),
            ("feroxbuster 200s", lambda: _ss.add_feroxbuster_concise_sheet(wb, outdir)),
            ("403 hotspots", lambda: _ss.add_feroxbuster_403_hotspots_sheet(wb, outdir)),
            ("403 bypasses", lambda: _ss.add_nomore403_sheet(wb, outdir)),
            ("ffuf raw", lambda: _ss.add_ffuf_raw_sheet(wb, outdir)),
            ("feroxbuster raw", lambda: _ss.add_feroxbuster_raw_sheet(wb, outdir)),
            ("severity matrix",
             lambda: _ss.add_severity_matrix_sheet_from_disk(wb, outdir)),
            ("nessus vs nmap",
             lambda: _ss.add_nessus_vs_nmap_sheet_from_disk(wb, outdir)),
            ("cloud assets", lambda: _ss.add_cloud_assets_sheet(wb, outdir)),
            ("live urls", lambda: _ss.add_live_urls_sheet_from_disk(wb, outdir)),
            ("secrets", lambda: _ss.add_secrets_sheet(wb, outdir)),
            ("secrets sidecar", lambda: _ss.fix_secrets_sidecar(outdir)),
            ("linkthief emails", lambda: _ss.add_linkthief_emails_sheet(wb, outdir, spray_domains)),
        ):
            try:
                _fn()
            except Exception as e:  # noqa: BLE001
                log.warning("phase-0 '%s' sheet skipped: %s", _name, e, exc_info=True)
        try:
            add_spray_list_sheet(wb, outdir, spray_domains)
        except Exception as e:  # noqa: BLE001
            log.warning("password spray skipped: %s", e, exc_info=True)

    _try("Emails", lambda: _add_table_sheet(
        wb, "Emails", *collect_emails(outdir), client_domain=_client))

    _try("Cred Stuff", lambda: _credstuff_sheet(wb, outdir, spray_domains, _client))

    try:
        add_partyon_sheets(wb, outdir, client_domain=_client)
    except Exception as e:  # noqa: BLE001
        log.warning("PartyOn ingest skipped: %s", e, exc_info=True)

    try:
        add_testssl_sheet(wb, outdir)
    except Exception as e:  # noqa: BLE001
        log.warning("testssl ingest skipped: %s", e, exc_info=True)

    _try("Files", lambda: _add_table_sheet(
        wb, "Files", *collect_files(outdir), client_domain=_client))

    _try("Domain Squatting", lambda: _add_table_sheet(
        wb, "Domain Squatting", *collect_dnstwist(outdir), client_domain=_client))

    _try("Subdomains", lambda: _add_table_sheet(
        wb, "Subdomains", *collect_subdomains(outdir), client_domain=_client))

    _try("Cloud Buckets", lambda: _add_table_sheet(
        wb, "Cloud Buckets", *collect_buckets(outdir), client_domain=_client))
    _try("Cloud Files", lambda: _add_table_sheet(
        wb, "Cloud Files", *collect_bucket_files(outdir), client_domain=_client))

    try:
        add_dns_records_sheet(wb, outdir)
    except Exception as e:  # noqa: BLE001
        log.warning("DNS tab skipped: %s", e, exc_info=True)
    _try("DNS Recon Audit", lambda: add_record_audit_sheet(wb, outdir))
    _try("Email & Identity", lambda: add_email_identity_sheet(wb, outdir))
    _try("ASN Netblocks", lambda: add_asn_sheet(wb, outdir))
    _try("Origin Candidates", lambda: add_origin_sheet(wb, outdir))
    _try("DKIM", lambda: _add_text_sheet(
        wb, "DKIM", collect_text_reports(outdir, "dkim_*.txt")))

    try:
        merge_external_workbooks(wb, outdir)
    except Exception as e:  # noqa: BLE001
        log.warning("external workbook merge skipped: %s", e, exc_info=True)

    try:
        from . import burp_export
        _primary = []
        try:
            from . import aspect as runmode
            _primary = list(runmode.answer("_domains", []) or [])
        except Exception:  # noqa: BLE001
            _primary = []
        if not _primary and _client:
            _primary = [_client]
        burp_export.coagula_scope_json(outdir, _primary)
        _bpath, _burls = burp_export.coagula_url_feed(outdir)
        if _burls:
            ws_b = wb.create_sheet("Burp Target URLs")
            hb = ws_b.cell(row=1, column=1, value="Discovered URL (Burp feed)")
            hb.font = HEADER_FONT
            hb.fill = HEADER_FILL
            for i, u in enumerate(_burls, start=2):
                ws_b.cell(row=i, column=1, value=u).font = BODY_FONT
            ws_b.column_dimensions["A"].width = 90
            ws_b.freeze_panes = "A2"
    except Exception as e:  # noqa: BLE001
        log.warning("Burp export skipped: %s", e, exc_info=True)

    try:
        fwh, fwr = collect_funnelweb_findings(outdir)
        if fwr:
            _add_table_sheet(wb, "FunnelWeb Findings", fwh, fwr, client_domain=_client)
    except Exception as e:  # noqa: BLE001
        log.warning("FunnelWeb Findings sheet skipped: %s", e, exc_info=True)

    try:
        cvemap_csv = Path(outdir) / "cvemap_findings.csv"
        if cvemap_csv.is_file():
            ch, cr = _read_csv(cvemap_csv)
            _add_table_sheet(wb, "CVEs (tech)", ch, cr, client_domain=_client)
    except Exception as e:  # noqa: BLE001
        log.warning("CVEs (tech) sheet skipped: %s", e, exc_info=True)

    try:
        iis_rows = []
        for p in sorted(Path(outdir).glob("iis_*.txt")):
            for line in p.read_text(errors="replace").splitlines():
                parts = [x.strip() for x in line.split("|")]
                if len(parts) >= 3:
                    iis_rows.append(parts[:3])
        if iis_rows:
            _add_table_sheet(wb, "IIS Recon", ["Type", "URL", "Detail"], iis_rows)
    except Exception as e:  # noqa: BLE001
        log.warning("IIS Recon sheet skipped: %s", e, exc_info=True)

    try:
        from . import snyk_enrich
        import os as _os
        serp_key = _os.getenv("SERPAPI_KEY", "")
        retire_rows = snyk_enrich.enrich(outdir, api_key=serp_key)
        if retire_rows:
            _add_table_sheet(wb, "JS Vulns (retire.js)",
                             ["Component", "Version", "Severity", "CVE", "GHSA",
                              "Snyk URL", "Source File"], retire_rows)
    except Exception as e:  # noqa: BLE001
        log.warning("retire.js/Snyk tab skipped: %s", e, exc_info=True)

    try:
        login_rows = []
        for p in _funnelweb_csvs(outdir):
            try:
                _, rows = _read_csv(p)
                for r in rows:
                    if r and len(r) >= 2 and r[0].strip() == "Login Portal":
                        url = r[1]
                        prov, tech = _login_provider_tech(url)
                        login_rows.append([url, prov, tech,
                                           r[-1] if len(r) > 4 else ""])
            except OSError:
                pass
        if login_rows:
            seen_l, uniq = set(), []
            for lr in login_rows:
                k = lr[0].rstrip("/").lower()
                if k not in seen_l:
                    seen_l.add(k)
                    uniq.append(lr)
            _add_table_sheet(wb, "Login Portals",
                             ["URL", "Provider", "Tech", "Details"], uniq)
    except Exception as e:  # noqa: BLE001
        log.warning("Login Portals sheet skipped: %s", e, exc_info=True)

    try:
        from .aspect import get_notes
        notes = get_notes()
    except Exception:  # noqa: BLE001
        notes = []
    if notes:
        ws = wb.create_sheet("Run Notes")
        ws.cell(row=1, column=1, value="Run Notes / Caveats").font = Font(bold=True)
        for i, note in enumerate(notes, start=2):
            ws.cell(row=i, column=1, value=f"• {note}")
        ws.column_dimensions["A"].width = 100

    try:
        rows = []
        if ledger is not None:
            rows = ledger.summary_rows()
        if not rows:
            led_file = outdir / ".api_credits.json"
            if led_file.is_file():
                from .tally import CreditLedger
                rows = CreditLedger(outdir).summary_rows()
        if rows:
            _add_table_sheet(wb, "API Credits",
                             ["Tool", "Credits", "Source"], rows)
    except Exception as e:  # noqa: BLE001
        log.warning("API Credits tab skipped: %s", e, exc_info=True)

    try:
        fork_rows = []
        for ff in sorted(outdir.glob("gitleaks_*_forks.txt")):
            for line in ff.read_text(errors="replace").splitlines():
                line = line.strip()
                if not line:
                    continue
                parts = line.split("\t")
                name = parts[0] if parts else line
                url = parts[1] if len(parts) > 1 else ""
                fork_rows.append([name, url, "catalogued (not scanned)"])
        if fork_rows:
            _add_table_sheet(wb, "Forks (not scanned)",
                             ["Fork (owner/repo)", "URL", "Status"], fork_rows)
    except Exception as e:  # noqa: BLE001
        log.warning("Forks tab skipped: %s", e, exc_info=True)

    try:
        results_tsv = outdir / "results.tsv"
        pairs_file = outdir / "fqdn_pairs.json"
        if results_tsv.is_file():
            fqdn_rows = []
            for _ln in results_tsv.read_text(errors="replace").splitlines():
                _cols = [c.strip() for c in _ln.split("\t") if c.strip()]
                if len(_cols) < 2:
                    continue
                _ip = _cols[0]
                _names = []
                for _name in _cols[1:]:
                    _n = _name.split("=", 1)[1] if _name.startswith(("ptr=", "sub=")) else _name
                    if _n and _n != "NO_PTR":
                        _names.append(_n)
                if _names:
                    fqdn_rows.append([_ip, ", ".join(sorted(set(_names))),
                                      "WebGet (resolve+scope-confirm)"])
            if fqdn_rows:
                _add_table_sheet(wb, "FQDN Pairs",
                                 ["IP", "FQDN(s)", "Source"],
                                 fqdn_rows)
        elif pairs_file.is_file():
            import json as _json
            data = _json.loads(pairs_file.read_text())
            fqdn_rows = []
            for tier, label in (("confirmed_1to1", "1:1 confirmed (full scan)"),
                                ("confirmed_multi", "multi (harvest-only)"),
                                ("unconfirmed", "unconfirmed (report-only)")):
                for p in data.get(tier, []):
                    fqdn_rows.append([
                        p.get("ip", ""), p.get("fqdn", ""),
                        ", ".join(p.get("sources", [])),
                        str(len(set(p.get("sources", [])))), label,
                    ])
            if fqdn_rows:
                _add_table_sheet(wb, "FQDN Pairs",
                                 ["IP", "FQDN", "Confirmed by", "Votes", "Tier"],
                                 fqdn_rows)
    except Exception as e:  # noqa: BLE001
        log.warning("FQDN Pairs tab skipped: %s", e, exc_info=True)

    try:
        cache_file = outdir / "cache_pocs.json"
        if cache_file.is_file():
            import json as _json
            data = _json.loads(cache_file.read_text())
            cache_rows = []
            for kind_filter in ("cve", "tech"):
                for entry in data:
                    if entry.get("kind") != kind_filter:
                        continue
                    for p in entry.get("pocs", []):
                        cache_rows.append([
                            entry.get("query", ""),
                            entry.get("kind", ""),
                            p.get("url", ""),
                            str(p.get("stars", 0)),
                            (p.get("description", "") or "")[:200],
                        ])
            if cache_rows:
                _add_table_sheet(
                    wb, "Cache",
                    ["Query (CVE/Tech)", "Type", "PoC URL", "Stars", "Description"],
                    cache_rows,
                    note=("PoCs are third-party. Some may be FAKE or MALWARE. "
                          "Review the source before executing. CVE results are "
                          "precise; tech-name results (bottom) are best-effort."))
    except Exception as e:  # noqa: BLE001
        log.warning("Cache tab skipped: %s", e, exc_info=True)

    try:
        from . import cloud_enum as _ce
        ce_rows = _ce.solve_findings(outdir)
        if ce_rows:
            _add_table_sheet(
                wb, "Cloud Enum",
                ["Provider", "Status", "Resource URL"],
                ce_rows,
                note="Active brute-force discoveries (AWS/Azure/GCP). OPEN/PUBLIC "
                     "resources may expose data, verify access scope manually.")
    except Exception as e:  # noqa: BLE001
        log.warning("Cloud Enum tab skipped: %s", e, exc_info=True)

    try:
        lt_rows = []
        for pattern in ("linkthief_*.csv", "emails_*.csv"):
            for p in _glob(outdir, pattern):
                header, rows = _read_csv(p)
                hl = [h.lower() for h in header]
                def _col(name):
                    return hl.index(name) if name in hl else -1
                ci, ui = _col("category"), _col("linkedin_url")
                fi, li = _col("parsed_first"), _col("parsed_last")
                ei, ri = _col("attempted_email"), _col("reason")
                for r in rows:
                    def g(i):
                        return r[i] if 0 <= i < len(r) else ""
                    lt_rows.append([g(ci), g(fi), g(li), g(ei), g(ui), g(ri)])
        if lt_rows:
            _add_table_sheet(
                wb, "LinkThief",
                ["Category", "First", "Last", "Attempted Email",
                 "LinkedIn URL", "Reason"],
                lt_rows,
                note="Confident guesses (clean) first, then altered, then rejected. "
                     "Verify confident ones and resolve rejects by visiting the URLs "
                     ",  confident guesses can still be wrong. This is the manual "
                     "augmentation worklist for building the true master list.")
    except Exception as e:  # noqa: BLE001
        log.warning("LinkThief tab skipped: %s", e, exc_info=True)

    try:
        from . import codex as _wbk

        try:
            elog = _wbk.fix_aggregated_error_log(outdir)
            if elog:
                print(f"[report] aggregated error log -> {elog.name}")
        except Exception:  # noqa: BLE001
            log.debug("non-fatal report step failed", exc_info=True)

        try:
            from .colophon import fix_run_summary
            rs = fix_run_summary(outdir)
            if rs:
                print(f"[report] run summary -> {rs.name}")
        except Exception:  # noqa: BLE001
            log.debug("run_summary step failed", exc_info=True)

        findings = _wbk.collect_severity_findings(outdir)
        scored = [f for f in findings
                  if f.get("severity") in ("Critical", "High", "Medium", "Low")]
        other = _collect_other_quickwins(outdir)
        if scored or other:
            fw = wb.create_sheet(_safe_sheet_title("Findings", wb))
            hdr = ["Severity", "CVSS", "Source", "Target", "Finding", "Detail"]
            for c, h in enumerate(hdr, 1):
                cell = fw.cell(row=1, column=c, value=h)
                cell.font = HEADER_FONT
                cell.fill = HEADER_FILL
            rr = 2
            for f in scored:
                for c, v in enumerate([f["severity"], str(f["score"]), f["source"],
                                       f["target"], f["name"], f["detail"]], 1):
                    fw.cell(row=rr, column=c, value=_scrub(v))
                rr += 1
            if other:
                dv = fw.cell(row=rr + 1, column=1,
                             value="── Other Quick Wins (no CVSS score) ──")
                dv.font = BOLD_FONT
                rr += 2
                for row in other:
                    for c, v in enumerate(row, 1):
                        if v:
                            fw.cell(row=rr, column=c, value=_scrub(v))
                    rr += 1
            for col, w in zip("ABCDEF", (12, 8, 12, 40, 34, 60)):
                fw.column_dimensions[col].width = w
            fw.freeze_panes = "A2"
            summ = _wbk.severity_summary(findings)
            sev_rows = [[k, str(v)] for k, v in summ.items() if v]
            _add_table_sheet(wb, "At a Glance Summary",
                             ["Severity", "Count"], sev_rows)
    except Exception as e:  # noqa: BLE001
        log.warning("Findings/summary tabs skipped: %s", e, exc_info=True)

    try:
        mt = _wbk.collect_master_targets(outdir)
        if mt:
            _add_table_sheet(wb, "Runtime Targets", ["Tool", "Target"], mt)

        me = _wbk.collect_master_errors(outdir)
        if me:
            _add_table_sheet(wb, "Master Errors", ["Tool", "Error"], me)
    except Exception as e:  # noqa: BLE001
        log.warning("Master Targets/Errors tabs skipped: %s", e, exc_info=True)

    try:
        an_rows = []
        if ledger is not None:
            try:
                for row in (ledger.summary_rows() or []):
                    an_rows.append(["API cost"] + [str(x) for x in row][:2])
            except Exception:  # noqa: BLE001
                log.debug("non-fatal report step failed", exc_info=True)
        rl = outdir / "resource_log.txt"
        if rl.is_file():
            an_rows.append(["resource_log", "see Run Data tab", "CPU/RAM samples"])
        for done in _glob(outdir, "*.done"):
            an_rows.append(["completed", done.stem, "ok"])
        if an_rows:
            _add_table_sheet(wb, "Analytics",
                             ["Metric", "Item", "Value"], an_rows)
    except Exception as e:  # noqa: BLE001
        log.warning("Analytics tab skipped: %s", e, exc_info=True)

    try:
        rd_files = _wbk.run_data_files(outdir)
        if rd_files:
            sections = []
            for f in rd_files:
                text = "\n".join(_wbk._read_text(f, limit_lines=2000))
                sections.append((f.name, text))
            _add_text_sheet(wb, "Run Data", sections)

        clusters = _wbk.per_tool_clusters(outdir)
        for cl in clusters:
            try:
                _add_tool_scribe_sheet(wb, cl, _wbk)
            except Exception as e:  # noqa: BLE001
                print(f"[report] scribe sheet for {cl.get('tool','?')} "
                      f"skipped: {e}")
    except Exception as e:  # noqa: BLE001
        log.warning("workbook structure tabs skipped: %s", e, exc_info=True)

    try:
        _restyle_all_sheets(wb, outdir, funnelweb_summaries)
    except Exception as e:  # noqa: BLE001
        log.warning("workbook restyle skipped: %s", e, exc_info=True)

    try:
        _front = ["At a Glance", "At a Glance Summary", "Metadata", "External Attack Surface",
                  "testssl", "Findings", "Runtime Targets", "Burp Target URLs",
                  "API Credits", "Master Errors", "Analytics"]
        front_order = {name: i for i, name in enumerate(_front)}
        BIG = 10_000

        def _key(ws):
            t = ws.title
            tl = t.lower()
            if t == "Run Data":
                return (3, "")
            if tl.startswith("dehashed raw"):
                return (4, tl)
            if t in front_order:
                return (0, f"{front_order[t]:04d}")
            if tl.startswith("partyon (dehashed)"):
                return (1, "dehashed  " + tl)
            return (1, tl)
        wb._sheets.sort(key=_key)
    except Exception as e:  # noqa: BLE001
        log.warning("tab reorder skipped: %s", e, exc_info=True)

    try:
        from . import illumination as S
        S.apply_tab_colors(wb)
    except Exception as e:  # noqa: BLE001
        log.warning("tab colouring skipped: %s", e, exc_info=True)
    try:
        import time as _t
        from . import illumination as S
        _client = None
        _df = outdir / "domains.txt"
        try:
            if _df.is_file():
                _d = [l.strip() for l in _df.read_text().splitlines()
                      if l.strip() and not l.startswith("#")]
                _client = _d[0] if _d else None
        except OSError:
            pass
        S.coagula_cover_sheet(wb, client=_client or outdir.name,
                            ran_at=_t.strftime("%Y-%m-%d %H:%M"),
                            headline=_REPORT_HEADLINE, header_rows=2)
    except Exception as e:  # noqa: BLE001
        log.warning("cover sheet skipped: %s", e, exc_info=True)
