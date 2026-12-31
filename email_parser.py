"""Email and pasted-text parser.

Accepts pasted email text (headers are optional), raw RFC 5322-style
messages, or plain messages. It splits headers from the body, extracts the
sender, reply-to, subject, links, mentioned attachments and any
SPF/DKIM/DMARC results that the message already carries in its
Authentication-Results header. No network calls are made.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from email.utils import getaddresses, parseaddr

from Risk.severity import extract_urls

_HEADER_RE = re.compile(r"^([A-Za-z][A-Za-z0-9-]*):[ \t]*(.*)$")
_KNOWN_HEADERS = {
    "from", "to", "cc", "bcc", "reply-to", "return-path", "subject", "date",
    "message-id", "received", "received-spf", "authentication-results",
    "dkim-signature", "content-type", "mime-version", "x-mailer",
    "x-originating-ip", "x-sender", "sender", "list-unsubscribe",
}

ATTACHMENT_EXTENSIONS = {
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "zip", "rar", "7z",
    "exe", "scr", "js", "vbs", "bat", "cmd", "ps1", "iso", "lnk", "msi",
    "html", "htm", "svg", "apk", "jar", "hta", "rtf", "txt", "csv",
}

_ATTACHMENT_LINE_RE = re.compile(r"(?im)^\s*(?:attachments?|attached(?:\s+files?)?)\s*:\s*(.+)$")
_ATTACHMENT_NAME_RE = re.compile(
    r"(?i)\b([\w][\w.\- ()]{0,60}\.(?:" + "|".join(sorted(ATTACHMENT_EXTENSIONS)) + r"))\b"
)
_ANCHOR_RE = re.compile(r"""(?is)<a\b[^>]*?href\s*=\s*["']([^"']+)["'][^>]*>(.*?)</a>""")
_TAG_RE = re.compile(r"(?s)<[^>]+>")


@dataclass
class ParsedLink:
    url: str
    text: str = ""  # visible link text (from HTML <a> tags), if any
    origin: str = "body"


@dataclass
class AuthResults:
    spf: str | None = None
    dkim: str | None = None
    dmarc: str | None = None
    raw: dict[str, str] = field(default_factory=dict)

    @property
    def present(self) -> bool:
        return any([self.spf, self.dkim, self.dmarc])

    def as_dict(self) -> dict:
        return {"spf": self.spf, "dkim": self.dkim, "dmarc": self.dmarc}


@dataclass
class ParsedEmail:
    raw: str
    headers: dict[str, str] = field(default_factory=dict)
    from_name: str = ""
    from_address: str = ""
    from_domain: str = ""
    reply_to: str = ""
    return_path: str = ""
    subject: str = ""
    date: str = ""
    body: str = ""
    body_text: str = ""  # HTML tags removed, for language checks
    links: list[ParsedLink] = field(default_factory=list)
    attachments: list[str] = field(default_factory=list)
    auth: AuthResults = field(default_factory=AuthResults)
    has_headers: bool = False
    warnings: list[str] = field(default_factory=list)


def _split_headers_and_body(raw: str) -> tuple[dict[str, str], str, bool]:
    """Return (headers, body, has_headers).

    A header block is only accepted when the first line looks like a known
    mail header and a blank line separates it from the body.
    """
    text = (raw or "").replace("\r\n", "\n").replace("\r", "\n")
    headers: dict[str, str] = {}
    lines = text.split("\n")
    first = _HEADER_RE.match(lines[0]) if lines else None
    if not first or first.group(1).lower() not in _KNOWN_HEADERS:
        return headers, text.strip(), False

    body_start = len(lines)
    current: str | None = None
    for index, line in enumerate(lines):
        if line.strip() == "":
            body_start = index + 1
            break
        if line[:1] in (" ", "\t") and current:
            headers[current] += " " + line.strip()
            continue
        match = _HEADER_RE.match(line)
        if not match:
            # First non-header line. Everything from here is the body.
            body_start = index
            break
        current = match.group(1).lower()
        value = match.group(2).strip()
        if current in headers:
            headers[current] += " " + value
        else:
            headers[current] = value
    else:
        # No blank line. Headers end at the last header line.
        body_start = len(lines)

    body = "\n".join(lines[body_start:]).strip()
    return headers, body, bool(headers)


def _parse_address(value: str) -> tuple[str, str]:
    """Return (display_name, address_lower) for a header like 'Name <a@b.com>'."""
    name, address = parseaddr(value or "")
    return (name or "").strip().strip('"'), (address or "").strip().lower()


def _parse_auth_results(headers: dict[str, str]) -> AuthResults:
    auth = AuthResults()
    combined = " ".join(
        v for k, v in headers.items() if k in ("authentication-results", "received-spf", "dkim-signature")
    )
    auth.raw = {k: headers[k] for k in ("authentication-results", "received-spf") if k in headers}

    # The top-most Authentication-Results header is the closest to the receiver.
    ar = headers.get("authentication-results", "")
    for key in ("spf", "dkim", "dmarc"):
        match = re.search(rf"\b{key}\s*=\s*([A-Za-z]+)", ar, re.IGNORECASE)
        if match:
            setattr(auth, key, match.group(1).lower())
    if not auth.spf and headers.get("received-spf"):
        match = re.search(r"^\s*([A-Za-z]+)", headers["received-spf"])
        if match:
            auth.spf = match.group(1).lower()
    if not auth.dkim and "dkim-signature" in headers:
        auth.dkim = "signed"  # A signature exists, but it was not verified.
    return auth


def _extract_links(body: str) -> list[ParsedLink]:
    links: list[ParsedLink] = []
    seen: set[tuple[str, str]] = set()

    def add(url: str, text: str = "", origin: str = "body") -> None:
        url = url.strip().rstrip(".,;:!?)]}'\"")
        if not url:
            return
        scheme = url.split(":", 1)[0].lower() if ":" in url else ""
        if scheme in ("mailto", "tel", "data", "javascript"):
            return
        if url.lower().startswith("www."):
            url = "http://" + url
        if not url.lower().startswith(("http://", "https://")):
            return
        key = (url.lower(), " ".join(text.split())[:120])
        if key in seen:
            return
        seen.add(key)
        links.append(ParsedLink(url=url, text=" ".join(text.split())[:160], origin=origin))

    # 1. HTML anchors: keep visible text so it can be compared with the real target.
    for match in _ANCHOR_RE.finditer(body or ""):
        href = match.group(1).strip()
        visible = _TAG_RE.sub(" ", match.group(2))
        visible = " ".join(visible.split())
        add(href, visible, origin="html_anchor")
        visible_urls = extract_urls(visible)
        for visible_url in visible_urls:
            add(visible_url, "", origin="html_text")

    # 2. URLs written in the visible text / plain body.
    plain = _TAG_RE.sub(" ", body or "") if re.search(r"(?i)<(?:html|body|div|p|br|a)\b", body or "") else (body or "")
    for url in extract_urls(plain):
        add(url)

    return links


def _extract_attachments(text: str) -> list[str]:
    names: list[str] = []
    for match in _ATTACHMENT_LINE_RE.finditer(text):
        for part in re.split(r"[,;]|\band\b", match.group(1)):
            part = part.strip(" \t\"'<>[]")
            if part and len(part) <= 120:
                names.append(part)
    for match in _ATTACHMENT_NAME_RE.finditer(text):
        name = match.group(1).strip()
        # Skip URLs and email addresses matched by accident.
        start = match.start(1)
        window = text[max(0, start - 10):match.end(1) + 3].lower()
        if "@" in window or "http" in window or "://" in window:
            continue
        if not any(ch.isalpha() for ch in name):
            continue
        names.append(name)
    # De-duplicate while keeping order.
    unique: list[str] = []
    for name in names:
        low = name.lower()
        if low not in {n.lower() for n in unique}:
            unique.append(name)
    return unique[:20]


def parse_email(raw: str) -> ParsedEmail:
    """Parse raw email text into structured fields."""
    headers, body, has_headers = _split_headers_and_body(raw or "")
    parsed = ParsedEmail(raw=raw or "", headers=headers, body=body, has_headers=has_headers)

    if has_headers:
        parsed.from_name, parsed.from_address = _parse_address(headers.get("from", ""))
        if parsed.from_address and "@" in parsed.from_address:
            parsed.from_domain = parsed.from_address.rsplit("@", 1)[-1].lower()
        reply_name, reply_addr = _parse_address(headers.get("reply-to", ""))
        parsed.reply_to = reply_addr
        _, return_addr = _parse_address(headers.get("return-path", ""))
        parsed.return_path = return_addr
        parsed.subject = headers.get("subject", "")
        parsed.date = headers.get("date", "")
        parsed.auth = _parse_auth_results(headers)
    else:
        parsed.warnings.append("No email headers were found. Sender checks did not run.")

    html_like = bool(re.search(r"(?i)<(?:html|body|div|p|br|a|table)\b", body))
    parsed.body_text = _TAG_RE.sub(" ", body) if html_like else body
    parsed.body_text = re.sub(r"[ \t]+", " ", parsed.body_text)
    parsed.links = _extract_links(body)
    parsed.attachments = _extract_attachments(body if not has_headers else (parsed.subject + "\n" + body))
    if html_like:
        parsed.warnings.append("HTML content was converted to plain text for language checks.")
    return parsed


def parse_address_list(value: str) -> list[str]:
    """Return lower-case addresses from a To/Cc style header."""
    return [addr.lower() for _, addr in getaddresses([value or ""]) if addr]
