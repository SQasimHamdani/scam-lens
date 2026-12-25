"""Email checks: read a raw message, look at who sent it, then analyse the words and links.

Everything comes from the message itself; nothing is looked up. Headers can be forged, so a clean
result says nothing about who really sent the message.
"""

from __future__ import annotations

import email
import re
from email.header import decode_header
from html.parser import HTMLParser
from typing import List, Optional, Sequence, Tuple

from .analyzer import Finding, Report, _snippet, _uses_brand, _verdict_for, analyze, without_lone_supporting
from .rules import Brand, Pack, load_pack
from .urls import belongs_to, skeleton

_FREE_MAIL = frozenset({
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com", "aol.com",
    "icloud.com", "proton.me", "protonmail.com", "gmx.com", "mail.com", "yandex.com",
})
_ADDRESS = re.compile(r"[\w.+-]+@((?:[\w-]+\.)+[\w-]{2,})")
_MAX_HEADER = 2000
_BLOCKS = frozenset({"br", "p", "div", "li", "tr", "table", "h1", "h2", "h3", "h4", "ul", "ol"})


class _Html(HTMLParser):
    """The readable text of an HTML part, plus the addresses its links go to."""

    def __init__(self):
        super().__init__()
        self.text: List[str] = []
        self.links: List[str] = []
        self._hidden = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._hidden += 1
        elif tag in _BLOCKS:
            self.text.append("\n")
        elif tag in ("a", "area"):
            href = (dict(attrs).get("href") or "").strip()
            if href.lower().startswith(("http://", "https://")):
                self.links.append(href)

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self._hidden = max(0, self._hidden - 1)
        elif tag in _BLOCKS:
            self.text.append("\n")

    def handle_data(self, data):
        if not self._hidden:
            self.text.append(data)


def _decode(data: bytes, charset: Optional[str]) -> str:
    try:
        return data.decode(charset or "utf-8", "replace")
    except (LookupError, ValueError):
        return data.decode("utf-8", "replace")


def _header(message, name: str) -> str:
    """One header as readable text, with encoded words and raw UTF-8 decoded."""
    for key, value in message.raw_items():
        if key.lower() == name:
            raw = str(value).encode("utf-8", "surrogateescape").decode("utf-8", "replace")
            raw = " ".join(raw.split())
            if len(raw) > _MAX_HEADER:  # keep both ends: the real address usually comes last
                raw = raw[: _MAX_HEADER // 2] + " " + raw[-_MAX_HEADER // 2 :]
            try:
                parts = decode_header(raw)
            except (ValueError, email.errors.HeaderParseError):  # a broken encoded word
                return raw
            return "".join(
                _decode(part, charset) if isinstance(part, bytes) else part for part, charset in parts
            )
    return ""


def _split_address(value: str) -> Tuple[str, str]:
    """(display name, domain of the address). Lenient on purpose: scam headers are often malformed."""
    angled = list(re.finditer(r"<([^<>]*)>", value))
    if angled:
        name, address = value[: angled[-1].start()], angled[-1].group(1)
    else:
        name, address = "", value
    found = _ADDRESS.search(address)
    return name.strip().strip('"').strip(), found.group(1).lower().rstrip(".") if found else ""


def _site(domain: str) -> str:
    """The part of a domain that somebody registers, approximately."""
    labels = domain.split(".")
    two_part = len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in {"co", "com", "org", "net", "gov", "edu", "ac"}
    return ".".join(labels[-3 if two_part else -2:])


def _sender_findings(sender: str, reply_to: str, brands: Sequence[Brand]) -> List[Finding]:
    name, domain = _split_address(sender)
    findings: List[Finding] = []
    if not domain:
        return findings

    replies = [d.lower() for d in _ADDRESS.findall(reply_to)]
    elsewhere = [d for d in replies if _site(d) != _site(domain)]
    if elsewhere:
        reply_domain = next((d for d in elsewhere if d in _FREE_MAIL), elsewhere[0])
        free = reply_domain in _FREE_MAIL and domain not in _FREE_MAIL
        findings.append(Finding(
            "reply-to-mismatch", "Replies go to a different address", 2 if free else 1,
            f"The message is from {domain} but a reply would go to {reply_domain}. Mailing services do "
            "this too, so check that you expect it.",
            reply_to,
        ))

    shown = _ADDRESS.search(name)
    if shown and _site(shown.group(1).lower()) != _site(domain):
        findings.append(Finding(
            "sender-name-address", "Sender name shows a different email address", 3,
            f"The name reads like an address at {shown.group(1)}, but the message is from {domain}.",
            sender,
        ))

    for brand in brands:
        if any(belongs_to(domain, d) for d in brand.domains):
            continue
        official = ", ".join(brand.domains)
        title = brand.name.title()
        if _uses_brand(skeleton(domain), brand.name):
            findings.append(Finding(
                f"sender-lookalike-{brand.name}", f"Sender's domain imitates the {title} name", 3,
                f"{domain} is not an official {title} domain ({official}).", sender,
            ))
        elif re.search(rf"(?<![\w-]){re.escape(brand.name)}\b", name.lower()):
            findings.append(Finding(
                f"sender-brand-{brand.name}", f"Sender's name claims to be {title}", 2,
                f"The name says {title} but the address is at {domain}, not an official domain ({official}).",
                sender,
            ))
    for finding in findings:
        finding.evidence = _snippet(finding.evidence, 0, len(finding.evidence))
    return findings


def _body(message) -> str:
    """Text of the readable parts, followed by any link targets from HTML. Attachments are skipped."""
    texts: List[str] = []
    links: List[str] = []
    stack = [message]
    while stack:
        part = stack.pop(0)
        if part.get_content_disposition() == "attachment":
            continue
        if part.is_multipart():
            stack[:0] = part.get_payload()
            continue
        kind = part.get_content_type()
        if kind not in ("text/plain", "text/html"):
            continue
        content = _decode(part.get_payload(decode=True) or b"", part.get_content_charset())
        if kind == "text/html":
            html = _Html()
            try:
                html.feed(content)
                html.close()
                content = "".join(html.text)
            except (AssertionError, NotImplementedError):  # broken markup: keep the source, minus tags
                content = re.sub(r"<[^<>]*>", " ", content)
            links += html.links
        texts.append(content)
    return "\n".join(texts + links)


def analyze_email(data: bytes, packs: Optional[Sequence[Pack]] = None) -> Report:
    """Analyse a raw email (headers and body). Raises ``ValueError`` if there is no From header."""
    if packs is None:
        packs = [load_pack("global")]
    try:
        message = email.message_from_bytes(data.lstrip(b"\xef\xbb\xbf \t\r\n"))
    except RecursionError:
        raise ValueError("this email is nested too deeply to read") from None
    sender = _header(message, "from")
    if not sender:
        raise ValueError("this does not look like an email: there is no From: header")

    report = analyze(_header(message, "subject") + "\n" + _body(message), packs, _hold_supporting=True)
    brands = [b for pack in packs for b in pack.brands]
    seen = {f.rule_id for f in report.findings}
    extra = [f for f in _sender_findings(sender, _header(message, "reply-to"), brands) if f.rule_id not in seen]
    report.findings = sorted(report.findings + list({f.rule_id: f for f in extra}.values()),
                             key=lambda f: (-f.weight, f.rule_id))
    report.findings = without_lone_supporting(report.findings, packs)
    report.score = sum(f.weight for f in report.findings)
    report.verdict = _verdict_for(report.score)
    return report
