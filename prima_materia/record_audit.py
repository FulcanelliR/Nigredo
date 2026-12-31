"""Passive DNS and email-record vulnerability analyzer."""
from __future__ import annotations

import base64
from dataclasses import dataclass

# Order used to sort a findings list most-severe first.
_SEV_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

# Mechanisms in an SPF record that cost a DNS lookup (RFC 7208 limit of 10).
_SPF_LOOKUP_MECHANISMS = ("include", "a", "mx", "ptr", "exists", "redirect")


@dataclass
class RecordFinding:
    domain: str
    category: str
    severity: str
    issue: str
    recommendation: str
    reference: str
    record: str = ""


def _tlv(data: bytes, i: int):
    """Read one DER tag-length-value at offset i."""
    tag = data[i]
    i += 1
    length = data[i]
    i += 1
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(data[i:i + n], "big")
        i += n
    return tag, length, i, i + length


def _int_bits(b: bytes) -> int:
    """Bit length of a big-endian DER INTEGER, ignoring the sign/leading zero."""
    j = 0
    while j < len(b) and b[j] == 0:
        j += 1
    b = b[j:]
    if not b:
        return 0
    return (len(b) - 1) * 8 + b[0].bit_length()


def _rsa_modulus_bits(der: bytes) -> int | None:
    """RSA modulus bit length from a DER public key, or None."""
    try:
        tag, length, vs, _ = _tlv(der, 0)
        if tag != 0x30:
            return None
        body = der[vs:vs + length]
        t2, l2, vs2, nxt2 = _tlv(body, 0)
        if t2 == 0x30:
            t3, l3, vs3, _ = _tlv(body, nxt2)
            if t3 != 0x03:
                return None
            inner = body[vs3 + 1:vs3 + l3]
            t4, l4, vs4, _ = _tlv(inner, 0)
            if t4 != 0x30:
                return None
            seq = inner[vs4:vs4 + l4]
            tm, lm, vsm, _ = _tlv(seq, 0)
            if tm != 0x02:
                return None
            return _int_bits(seq[vsm:vsm + lm])
        if t2 == 0x02:
            return _int_bits(body[vs2:vs2 + l2])
    except (IndexError, ValueError):
        return None
    return None


def dkim_key_bits(p_b64: str) -> int | None:
    """RSA modulus bit length from a DKIM p= value, or None."""
    if not p_b64:
        return None
    raw = "".join(p_b64.split())
    try:
        der = base64.b64decode(raw, validate=False)
    except Exception:                        # noqa: BLE001
        return None
    return _rsa_modulus_bits(der)


def _semi_tags(record: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for part in record.split(";"):
        part = part.strip()
        if "=" in part:
            k, _, v = part.partition("=")
            tags[k.strip().lower()] = v.strip()
    return tags


# --------------------------------------------------------------------------- #
# Pure analyzers
# --------------------------------------------------------------------------- #
def analyze_dkim_record(domain: str, record: str, selector: str = "") -> list[RecordFinding]:
    """Flag weaknesses in one DKIM key record. Empty list = no concern."""
    out: list[RecordFinding] = []
    where = f"{domain} (selector {selector})" if selector else domain
    tags = _semi_tags(record)
    k = (tags.get("k", "") or "rsa").lower()   # RFC 6376: absent k means rsa
    p = tags.get("p", None)

    if p is not None and p == "":
        out.append(RecordFinding(
            where, "DKIM", "INFO", "DKIM key is revoked (empty p=)",
            "Confirm the revocation is intended; remove stale selectors.",
            "RFC 6376", record))
        return out

    if tags.get("t", "").lower().startswith("y"):
        out.append(RecordFinding(
            where, "DKIM", "LOW", "DKIM in test mode (t=y)",
            "Receivers ignore failures in test mode; remove t=y once validated.",
            "RFC 6376", record))

    h = tags.get("h", "").lower()
    if h and all(part.strip() == "sha1" for part in h.split(":") if part.strip()):
        out.append(RecordFinding(
            where, "DKIM", "LOW", "DKIM advertises only the SHA-1 hash (h=sha1)",
            "Allow sha256; SHA-1 is deprecated for DKIM and weakens signatures.",
            "RFC 8301", record))

    if k == "rsa" and p:
        bits = dkim_key_bits(p)
        if bits is None:
            out.append(RecordFinding(
                where, "DKIM", "INFO", "DKIM RSA key present but could not be parsed",
                "Verify the p= value is a valid base64 DER public key.",
                "RFC 8301", record))
        elif bits < 1024:
            out.append(RecordFinding(
                where, "DKIM", "HIGH", f"DKIM RSA key is {bits}-bit (below the 1024 floor)",
                "Re-key to at least 2048-bit RSA; verifiers treat <1024 as invalid.",
                "RFC 8301", record))
        elif bits < 2048:
            out.append(RecordFinding(
                where, "DKIM", "LOW", f"DKIM RSA key is {bits}-bit (below the 2048 recommendation)",
                "Re-key to 2048-bit RSA; 1024 is the minimum, 2048 is recommended.",
                "RFC 8301", record))
    return out


def analyze_spf(record: str, domain: str = "", record_count: int = 1) -> list[RecordFinding]:
    """Flag SPF weaknesses. Pass record='' when the domain publishes no SPF.
    record_count > 1 means more than one SPF record was found (a PermError)."""
    out: list[RecordFinding] = []
    if not record:
        out.append(RecordFinding(
            domain, "SPF", "HIGH", "No SPF record published",
            "Publish an SPF record ending in -all so receivers can reject spoofed mail.",
            "RFC 7208"))
        return out

    if record_count > 1:
        out.append(RecordFinding(
            domain, "SPF", "HIGH", f"{record_count} SPF records published (only one is valid)",
            "Keep a single v=spf1 record; multiple records evaluate to PermError.",
            "RFC 7208", record))

    terms = record.split()
    lookups = 0
    all_qual = None
    has_ptr = False
    has_redirect = False
    for term in terms[1:]:                      # skip the v=spf1 token
        t = term.lower()
        mech = t.lstrip("+-~?")
        if mech == "all":                        # the all MECHANISM only, never a
            all_qual = t[0] if t and t[0] in "+-~?" else "+"   # name ending "all"
        name = mech.split(":", 1)[0].split("=", 1)[0].split("/", 1)[0]
        if name in _SPF_LOOKUP_MECHANISMS:
            lookups += 1
        if name == "ptr":
            has_ptr = True
        if name == "redirect":
            has_redirect = True

    if all_qual == "+":
        out.append(RecordFinding(
            domain, "SPF", "HIGH", "SPF ends in +all (passes every sender)",
            "Change the final mechanism to -all (fail) or at least ~all (softfail).",
            "RFC 7208", record))
    elif all_qual == "?":
        out.append(RecordFinding(
            domain, "SPF", "MEDIUM", "SPF ends in ?all (neutral, no enforcement)",
            "Use -all (fail) once the authorized senders are confirmed.",
            "RFC 7208", record))
    elif all_qual == "~":
        out.append(RecordFinding(
            domain, "SPF", "INFO", "SPF ends in ~all (softfail)",
            "Acceptable during rollout; -all (hardfail) is stronger once validated.",
            "RFC 7208", record))
    elif all_qual is None and not has_redirect:
        out.append(RecordFinding(
            domain, "SPF", "LOW", "SPF has no 'all' mechanism (defaults to neutral)",
            "Add a terminating -all (or ~all) so unlisted senders are not neutral.",
            "RFC 7208", record))

    if lookups > 10:
        out.append(RecordFinding(
            domain, "SPF", "HIGH", f"SPF needs {lookups} DNS lookups (limit is 10)",
            "Flatten includes; exceeding 10 lookups evaluates to PermError.",
            "RFC 7208", record))
    if has_ptr:
        out.append(RecordFinding(
            domain, "SPF", "LOW", "SPF uses the deprecated ptr mechanism",
            "Remove ptr; RFC 7208 discourages it (slow and unreliable).",
            "RFC 7208", record))
    return out


def analyze_dmarc(record: str, domain: str = "", record_count: int = 1) -> list[RecordFinding]:
    """Flag DMARC weaknesses."""
    out: list[RecordFinding] = []
    if not record:
        out.append(RecordFinding(
            domain, "DMARC", "HIGH", "No DMARC record published",
            "Publish _dmarc with p=reject (or p=quarantine) to stop spoofing.",
            "RFC 9989"))
        return out

    if record_count > 1:
        out.append(RecordFinding(
            domain, "DMARC", "HIGH", f"{record_count} DMARC records published (all ignored)",
            "Keep a single v=DMARC1 record; receivers discard all of them when >1 exists.",
            "RFC 9989", record))

    tags = _semi_tags(record)
    p = tags.get("p", "").lower()
    sp = tags.get("sp", "").lower()

    if not p:
        out.append(RecordFinding(
            domain, "DMARC", "HIGH", "DMARC record has no p= policy (invalid)",
            "Add p=reject or p=quarantine; a record without p is ignored.",
            "RFC 9989", record))
    elif p == "none":
        out.append(RecordFinding(
            domain, "DMARC", "MEDIUM", "DMARC p=none (monitoring only, no enforcement)",
            "Move to p=quarantine then p=reject once reports look clean.",
            "RFC 9989", record))
    elif p not in ("quarantine", "reject"):
        out.append(RecordFinding(
            domain, "DMARC", "HIGH", f"DMARC p={p} is not a valid policy (ignored)",
            "Use p=none, p=quarantine or p=reject; any other value is treated as no policy.",
            "RFC 9989", record))

    if sp == "none" and p in ("quarantine", "reject"):
        out.append(RecordFinding(
            domain, "DMARC", "MEDIUM", "DMARC sp=none leaves subdomains unprotected",
            "Set sp=reject (or remove sp so subdomains inherit the domain policy).",
            "RFC 9989", record))

    if not tags.get("rua"):
        out.append(RecordFinding(
            domain, "DMARC", "LOW", "DMARC has no rua (no aggregate reporting)",
            "Add rua=mailto: to receive aggregate reports and spot abuse.",
            "RFC 9989", record))

    if "pct" in tags:
        out.append(RecordFinding(
            domain, "DMARC", "INFO", "DMARC uses pct (removed in RFC 9989)",
            "pct was ambiguous and is dropped in RFC 9989; plan to remove it.",
            "RFC 9989", record))
    return out


def analyze_dnssec(state, domain: str = "") -> list[RecordFinding]:
    """DNSSEC signing status from the tri-state signed flag."""
    if state is None or state:
        return []
    return [RecordFinding(
        domain, "DNSSEC", "LOW", "DNSSEC not enabled (no DNSKEY)",
        "Enable DNSSEC so resolvers can detect forged/poisoned DNS answers.",
        "RFC 4033")]


def analyze_caa(records: list[str], domain: str = "") -> list[RecordFinding]:
    if records:
        return []
    return [RecordFinding(
        domain, "CAA", "LOW", "No CAA record (any CA may issue certificates)",
        "Publish a CAA record naming your authorized certificate authorities.",
        "RFC 8659")]


def analyze_mta_sts(record: str, domain: str = "") -> list[RecordFinding]:
    if record:
        return []
    return [RecordFinding(
        domain, "MTA-STS", "LOW", "No MTA-STS policy (SMTP TLS can be downgraded)",
        "Publish an MTA-STS policy so senders require TLS to your mail servers.",
        "RFC 8461")]


def analyze_tls_rpt(record: str, domain: str = "") -> list[RecordFinding]:
    if record:
        return []
    return [RecordFinding(
        domain, "TLS-RPT", "INFO", "No TLS-RPT record (no SMTP TLS failure reports)",
        "Publish _smtp._tls TLS-RPT to receive reports of TLS delivery failures.",
        "RFC 8460")]


def _tlsa_usage(record) -> "int | None":
    """Certificate-usage field (first token) of a TLSA rdata string."""
    try:
        return int(str(record).split()[0])
    except (ValueError, IndexError):
        return None


def analyze_dane(tlsa_by_mx: dict, dnssec_signed, domain: str = "") -> list[RecordFinding]:
    """DANE/TLSA posture for SMTP."""
    out: list[RecordFinding] = []
    any_tlsa = any(recs for recs in tlsa_by_mx.values())
    if not any_tlsa:
        if dnssec_signed is True:
            out.append(RecordFinding(
                domain, "DANE", "INFO",
                "No DANE/TLSA records for SMTP (MX servers are not DANE-protected)",
                "Publish TLSA per MX so senders can pin TLS; the zone is already "
                "DNSSEC-signed, so DANE is deployable.",
                "RFC 7672"))
        return out
    if dnssec_signed is False:
        out.append(RecordFinding(
            domain, "DANE", "MEDIUM",
            "TLSA records published but the zone is not DNSSEC-signed (DANE is ignored)",
            "DANE requires a DNSSEC-validated chain; sign the zone or senders disregard TLSA.",
            "RFC 7672"))
    for mx, recs in sorted(tlsa_by_mx.items()):
        for rec in recs:
            if _tlsa_usage(rec) in (0, 1):
                out.append(RecordFinding(
                    domain, "DANE", "LOW",
                    f"TLSA for {mx} uses a PKIX certificate usage (discouraged for SMTP)",
                    "Use DANE-EE(3) or DANE-TA(2); RFC 7672 says PKIX usages 0/1 "
                    "SHOULD NOT be used on port 25.",
                    "RFC 7672", str(rec)))
    return out


def analyze_bimi(record: str, dmarc_policy: str = "", domain: str = "") -> list[RecordFinding]:
    """BIMI posture; absence is not flagged."""
    if not record:
        return []
    out: list[RecordFinding] = []
    tags = _semi_tags(record)
    l_uri = tags.get("l", None)
    a_uri = tags.get("a", None)
    if l_uri == "" and a_uri == "":
        return [RecordFinding(
            domain, "BIMI", "INFO",
            "BIMI record explicitly declines participation (empty l= and a=)",
            "Intentional opt-out; no action unless brand indicators are wanted.",
            "AuthIndicators WG BIMI draft", record)]
    if dmarc_policy not in ("quarantine", "reject"):
        out.append(RecordFinding(
            domain, "BIMI", "LOW",
            "BIMI is published but DMARC is not enforced, so BIMI is never evaluated",
            "BIMI applies only to DMARC-passing mail at p=quarantine/reject; raise the policy.",
            "AuthIndicators WG BIMI draft", record))
    if l_uri and not l_uri.lower().startswith("https://"):
        out.append(RecordFinding(
            domain, "BIMI", "LOW",
            "BIMI l= logo URL is not HTTPS (the indicator will not be displayed)",
            "Serve the SVG/SVGZ logo over HTTPS; receivers require HTTPS for the l= URI.",
            "AuthIndicators WG BIMI draft", record))
    return out


def analyze_axfr(succeeded: bool, domain: str = "") -> list[RecordFinding]:
    if not succeeded:
        return []
    return [RecordFinding(
        domain, "AXFR", "HIGH", "Zone transfer (AXFR) allowed to the public",
        "Restrict AXFR to authorized secondaries; it discloses the entire zone.",
        "RFC 5936")]


def sort_findings(findings: list[RecordFinding]) -> list[RecordFinding]:
    """Sort findings most severe first, then by category."""
    return sorted(findings, key=lambda f: (_SEV_RANK.get(f.severity, 9), f.category))


def _resolver(lifetime: float):
    import dns.resolver
    r = dns.resolver.Resolver()
    r.lifetime = lifetime
    return r


def _txt(name: str, lifetime: float = 3.0) -> "list[str] | None":
    """TXT strings at name; [] = absent, None = lookup incomplete."""
    try:
        import dns.resolver
    except Exception:                            # noqa: BLE001
        return None
    try:
        answers = _resolver(lifetime).resolve(name, "TXT")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except Exception:                            # noqa: BLE001
        return None
    out: list[str] = []
    for rdata in answers:
        try:
            out.append("".join(
                s.decode("utf-8", "replace") if isinstance(s, bytes) else str(s)
                for s in rdata.strings))
        except AttributeError:
            out.append(str(rdata).strip('"'))
    return out


def _dnssec_state(domain: str, lifetime: float = 3.0) -> "bool | None":
    """Tri-state DNSSEC signing status: True signed, False unsigned, None undetermined."""
    try:
        import dns.resolver
    except Exception:                            # noqa: BLE001
        return None
    try:
        _resolver(lifetime).resolve(domain, "DNSKEY")
        return True
    except dns.resolver.NoAnswer:
        return False
    except Exception:                            # noqa: BLE001
        return _dnssec_from_auth(domain, lifetime)


def _dnssec_from_auth(domain: str, lifetime: float = 3.0) -> "bool | None":
    """Ask the zone's authoritative nameservers for DNSKEY; tri-state result."""
    try:
        import dns.query
        import dns.message
        import dns.rdatatype
        import dns.rcode
        import dns.flags
    except Exception:                            # noqa: BLE001
        return None
    try:
        ns_names = [str(r.target).rstrip(".")
                    for r in _resolver(lifetime).resolve(domain, "NS")]
    except Exception:                            # noqa: BLE001
        return None
    q = dns.message.make_query(domain, "DNSKEY", want_dnssec=True)
    saw_noerror = False
    for ns in ns_names:
        try:
            ns_ips = [str(a) for a in _resolver(lifetime).resolve(ns, "A")]
        except Exception:                        # noqa: BLE001
            continue
        for ip in ns_ips:
            try:
                resp = dns.query.udp(q, ip, timeout=lifetime)
                if resp.flags & dns.flags.TC:
                    resp = dns.query.tcp(q, ip, timeout=lifetime)
            except Exception:                    # noqa: BLE001
                continue
            if resp.rcode() != dns.rcode.NOERROR:
                continue
            saw_noerror = True
            if any(rr.rdtype == dns.rdatatype.DNSKEY for rr in resp.answer):
                return True
    return False if saw_noerror else None


def _caa(name: str, lifetime: float = 3.0) -> "list[str] | None":
    """CAA rdata strings at name; [] = absent, None = lookup incomplete."""
    try:
        import dns.resolver
    except Exception:                            # noqa: BLE001
        return None
    try:
        answers = _resolver(lifetime).resolve(name, "CAA")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except Exception:                            # noqa: BLE001
        return None
    return [str(a) for a in answers]


def _tlsa(name: str, lifetime: float = 3.0) -> "list[str] | None":
    """TLSA rdata strings at name; [] = absent, None = undetermined."""
    try:
        import dns.resolver
    except Exception:                            # noqa: BLE001
        return None
    try:
        answers = _resolver(lifetime).resolve(name, "TLSA")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except Exception:                            # noqa: BLE001
        return None
    return [str(a) for a in answers]


def _mx_hosts(domain: str, lifetime: float = 3.0) -> list[str]:
    """MX exchange hostnames for domain."""
    try:
        import dns.resolver  # noqa: F401
        ans = _resolver(lifetime).resolve(domain, "MX")
        return [str(getattr(r, "exchange", r)).rstrip(".") for r in ans]
    except Exception:                            # noqa: BLE001
        return []


def _axfr_ok(domain: str, lifetime: float = 5.0) -> bool:
    """True if ANY authoritative nameserver allows a full zone transfer."""
    try:
        import dns.resolver
        import dns.query
        import dns.zone
    except Exception:                            # noqa: BLE001
        return False
    try:
        ns_names = [str(r.target).rstrip(".")
                    for r in _resolver(lifetime).resolve(domain, "NS")]
    except Exception:                            # noqa: BLE001
        return False
    for ns in ns_names:
        try:
            ns_ips = [str(a) for a in _resolver(lifetime).resolve(ns, "A")]
        except Exception:                        # noqa: BLE001
            continue
        for ip in ns_ips:
            try:
                z = dns.zone.from_xfr(dns.query.xfr(ip, domain, lifetime=lifetime))
                if z is not None:
                    return True
            except Exception:                    # noqa: BLE001
                continue
    return False


def audit_domain(domain: str, *, lifetime: float = 3.0,
                 dkim_records: list[str] | None = None, dkim_wordlist: str = "",
                 do_dkim: bool = True, check_axfr: bool = True) -> list[RecordFinding]:
    """Run every record check against one domain and return sorted findings."""
    findings: list[RecordFinding] = []

    def _txt_or_note(name: str, label: str) -> "list[str] | None":
        recs = _txt(name, lifetime)
        if recs is None:
            findings.append(RecordFinding(
                domain, label, "INFO",
                f"{label} record could not be determined (DNS lookup failed/timeout); "
                "NOT reported as absent",
                "Re-run when DNS is reachable to confirm presence/absence.", ""))
        return recs

    spf_raw = _txt_or_note(domain, "SPF")
    if spf_raw is not None:
        spf_records = [t for t in spf_raw if t.lower().startswith("v=spf1")]
        findings += analyze_spf(spf_records[0] if spf_records else "",
                                domain, record_count=len(spf_records))

    dmarc_policy = ""
    dmarc_raw = _txt_or_note(f"_dmarc.{domain}", "DMARC")
    if dmarc_raw is not None:
        dmarc = [t for t in dmarc_raw if t.lower().startswith("v=dmarc1")]
        dmarc_rec = dmarc[0] if dmarc else ""
        dmarc_policy = _semi_tags(dmarc_rec).get("p", "").lower()
        findings += analyze_dmarc(dmarc_rec, domain, record_count=len(dmarc))

    dnssec = _dnssec_state(domain, lifetime)
    findings += analyze_dnssec(dnssec, domain)

    caa_raw = _caa(domain, lifetime)
    if caa_raw is None:
        findings.append(RecordFinding(
            domain, "CAA", "INFO",
            "CAA record could not be determined (DNS lookup failed/timeout); "
            "NOT reported as absent",
            "Re-run when DNS is reachable to confirm.", ""))
    else:
        findings += analyze_caa(caa_raw, domain)

    mta_raw = _txt_or_note(f"_mta-sts.{domain}", "MTA-STS")
    if mta_raw is not None:
        mta = [t for t in mta_raw if t.lower().startswith("v=stsv1")]
        findings += analyze_mta_sts(mta[0] if mta else "", domain)

    tlsrpt_raw = _txt_or_note(f"_smtp._tls.{domain}", "TLS-RPT")
    if tlsrpt_raw is not None:
        tlsrpt = [t for t in tlsrpt_raw if t.lower().startswith("v=tlsrptv1")]
        findings += analyze_tls_rpt(tlsrpt[0] if tlsrpt else "", domain)

    mx = _mx_hosts(domain, lifetime)
    if mx:
        tlsa_by_mx = {h: (_tlsa(f"_25._tcp.{h}", lifetime) or []) for h in mx}
        findings += analyze_dane(tlsa_by_mx, dnssec, domain)

    bimi_raw = _txt(f"default._bimi.{domain}", lifetime)
    if bimi_raw is not None:
        bimi = [t for t in bimi_raw if t.lower().startswith("v=bimi1")]
        findings += analyze_bimi(bimi[0] if bimi else "", dmarc_policy, domain)

    if do_dkim:
        records = dkim_records
        if records is None:
            try:
                from . import dkim
                hits = dkim.brute_dkim(domain, dkim.imbibe_selectors(dkim_wordlist))
                records = [(h.selector, h.record) for h in hits]
            except Exception:                    # noqa: BLE001
                records = []
        else:
            records = [("", r) for r in records]
        for selector, rec in records:
            findings += analyze_dkim_record(domain, rec, selector)

    if check_axfr:
        findings += analyze_axfr(_axfr_ok(domain, max(lifetime, 5.0)), domain)

    return sort_findings(findings)


def purify_report(domain: str, findings: list[RecordFinding]) -> str:
    """Human-readable per-domain record-audit report string."""
    lines = [f"=== Record audit for {domain} ==="]
    if not findings:
        lines.append("  (no record weaknesses found)")
        return "\n".join(lines) + "\n"
    for f in sort_findings(findings):
        lines.append(f"\n  [{f.severity}] {f.category}: {f.issue}")
        lines.append(f"    fix:  {f.recommendation}")
        lines.append(f"    ref:  {f.reference}")
        if f.record:
            lines.append(f"    rec:  {f.record}")
    return "\n".join(lines) + "\n"


def fix_report_files(outdir, domain: str, findings: list[RecordFinding]) -> None:
    """Write the record-audit .txt and .csv output files."""
    import csv
    from pathlib import Path
    outdir = Path(outdir)
    safe = domain.replace("/", "_")
    (outdir / f"record_audit_{safe}.txt").write_text(purify_report(domain, findings))
    with open(outdir / f"record_audit_{safe}.csv", "w", newline="",
              encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["domain", "category", "severity", "issue", "recommendation",
                    "reference", "record"])
        for f in sort_findings(findings):
            w.writerow([f.domain, f.category, f.severity, f.issue,
                        f.recommendation, f.reference, f.record])
