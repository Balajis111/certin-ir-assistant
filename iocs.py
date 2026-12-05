"""Extract, classify and defang indicators of compromise (IOCs).

Libraries do the real work:
  * ioc-fanger  (ioc_fanger.fang / ioc_fanger.defang) - converts between
    defanged text like 'hxxp://evil[.]com' and live text, and back.
  * iocextract  - finds IPv4s, URLs, emails and MD5/SHA1/SHA256 hashes.

Steps:
  1. fang() the pasted text, so analysts can paste already-defanged IOCs.
  2. Run iocextract on the normalised text.
  3. iocextract has no domain extractor, so bare domains use one small regex
     (with a filter for file names such as invoice.pdf).
  4. defang() every value for safe display in reports.
"""
import ipaddress
import re
from urllib.parse import urlparse

import ioc_fanger
import iocextract

CATEGORIES = ["ipv4", "domain", "url", "email", "md5", "sha1", "sha256"]
LABELS = {
    "ipv4": "IPv4 address", "domain": "Domain", "url": "URL", "email": "Email address",
    "md5": "MD5 hash", "sha1": "SHA1 hash", "sha256": "SHA256 hash",
}

_DOMAIN_RE = re.compile(
    r"(?<![@\w.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})(?![\w-])",
    re.IGNORECASE,
)
# Common file extensions that look like TLDs - skip "invoice.pdf", "run.ps1", etc.
_FILE_EXTS = {
    "exe", "dll", "pdf", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx",
    "zip", "rar", "7z", "iso", "img", "lnk", "js", "vbs", "ps1", "bat", "cmd", "hta",
    "html", "htm", "php", "asp", "aspx", "jsp", "txt", "log", "csv", "json", "xml",
    "png", "jpg", "jpeg", "gif", "msi", "sys", "tmp", "dat", "py", "sh", "jar",
}


def _unique(items):
    seen, out = set(), []
    for i in items:
        if i and i not in seen:
            seen.add(i)
            out.append(i)
    return out


def _valid_ipv4(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
        return True
    except ValueError:
        return False


def _standalone(ip: str, text: str) -> bool:
    """True if the IP appears on its own, not inside a longer number.

    iocextract's IPv4 regex has no left boundary, so in '999.1.1.1' it finds
    '99.1.1.1'. This check rejects such partial matches.
    """
    return re.search(rf"(?<![\d.]){re.escape(ip)}(?![\d])", text) is not None


def _domains(text: str, exclude: set[str]) -> list[str]:
    found = []
    for m in _DOMAIN_RE.finditer(text):
        d = m.group(1).lower().rstrip(".")
        if d.rsplit(".", 1)[-1] in _FILE_EXTS:
            continue
        if d in exclude:
            continue
        found.append(d)
    return _unique(found)


def extract(text: str) -> dict:
    """Return {category: [values]} with live (fanged) values, de-duplicated."""
    if not text or not text.strip():
        return {c: [] for c in CATEGORIES}
    clean = ioc_fanger.fang(text)

    urls = _unique(u.rstrip(".,);]") for u in iocextract.extract_urls(clean, refang=False)
                   if "://" in u)
    ips = _unique(i for i in iocextract.extract_ipv4s(clean, refang=False)
                  if _valid_ipv4(i) and _standalone(i, clean))
    raw_emails = list(iocextract.extract_emails(clean, refang=False))
    emails = _unique(e.lower() for e in raw_emails)
    sha256 = _unique(h.lower() for h in iocextract.extract_sha256_hashes(clean))
    sha1 = _unique(h.lower() for h in iocextract.extract_sha1_hashes(clean))
    md5 = _unique(h.lower() for h in iocextract.extract_md5_hashes(clean))

    # Domains: strip URLs and emails out first so their hosts are not double-counted.
    rest = clean
    for v in urls + raw_emails:
        rest = rest.replace(v, " ")
    domains = _domains(rest, exclude=set())

    return {"ipv4": ips, "domain": domains, "url": urls, "email": emails,
            "md5": md5, "sha1": sha1, "sha256": sha256}


def defang(value: str) -> str:
    return ioc_fanger.defang(value)


def grouped_defanged(text: str) -> list[dict]:
    """IOCs grouped by type, defanged, ready for tables. Only non-empty groups."""
    found = extract(text)
    return [
        {"type": c, "label": LABELS[c], "entries": [defang(v) for v in found[c]]}
        for c in CATEGORIES if found[c]
    ]


def _hosts_of(found: dict) -> list[str]:
    """Hostnames inside listed URLs and email addresses (attacker infrastructure)."""
    hosts = [urlparse(u).hostname or "" for u in found["url"]]
    hosts += [e.rsplit("@", 1)[-1] for e in found["email"]]
    return [h for h in hosts if h]


def defang_text(text: str, ioc_source: str) -> str:
    """Defang, inside free text, only the IOCs listed in ioc_source.

    Only the analyst's declared IOCs (plus the hosts of listed URLs/emails) are
    defanged, so the organisation's own hostnames and emails stay readable.
    Hashes are left alone (they are not clickable). Longest values are matched
    first so a URL is defanged as a whole, not piece by piece.
    """
    if not text or not ioc_source:
        return text
    found = extract(ioc_source)
    values = found["url"] + found["email"] + found["domain"] + found["ipv4"] + _hosts_of(found)
    values = sorted(set(v for v in values if v), key=len, reverse=True)
    if not values:
        return text
    pattern = re.compile(
        r"(?<![\w.@-])(?:" + "|".join(re.escape(v) for v in values) + r")(?![\w-]|\.\w)",
        re.IGNORECASE,
    )
    return pattern.sub(lambda m: defang(m.group(0)), text)


def count(text: str) -> int:
    return sum(len(v) for v in extract(text).values())


def all_values(text: str) -> list[str]:
    found = extract(text)
    return [v for c in CATEGORIES for v in found[c]]
