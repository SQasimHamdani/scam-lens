"""Core analysis: turn a message into a list of explained red flags and a cautious verdict."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from .rules import Pack, load_pack
from .urls import belongs_to, find_urls, host_of, link_signals, skeleton

NO_KNOWN_RED_FLAGS = "NO_KNOWN_RED_FLAGS"
SUSPICIOUS = "SUSPICIOUS"
LIKELY_SCAM = "LIKELY_SCAM"

# There is deliberately no "SAFE" verdict: this tool only knows about patterns it has been taught.
DISCLAIMER = (
    "This tool only looks for known patterns. 'No known red flags' does NOT mean a message is "
    "genuine or safe. If you are unsure, contact the organisation using a phone number or website "
    "you already trust, never the ones inside the message."
)

# "not" or "never" excuses what follows, except in phrases that push the reader on ("do not delay, send ...").
_NEGATION = re.compile(
    r"(?:\bnot\b|\bnever\b|n't\b|\bno ?one\b|\bnobody\b)"
    r"(?!\s+(?:delay|hesitate|wait|worry|forget|miss|panic)\b)[^.!?\n]{0,30}$",
    re.IGNORECASE,
)
# Roman Urdu puts "na"/"mat"/"nahi" just before the verb. "nahi mila to bhejain" is a condition, not a warning.
_NEGATION_UR = re.compile(r"\b(?:na|nah|mat|nahi|nahin)\b(?:\s+(?!toh?\b)\w+){0,2}\s*$", re.IGNORECASE)
# A fresh instruction after a comma ("do not go to the bank, buy gift cards") is not covered by an earlier "not".
_NEW_INSTRUCTION = re.compile(
    r"[,;]\s*(?:(?:please|just|then|instead|now)\s+)?(?:buy|send|pay|share|install|download|open|enter|provide|"
    r"confirm|give|forward|submit|reply|transfer|deposit|purchase|get|verify)\b",
    re.IGNORECASE,
)


def _negated(text: str, position: int) -> bool:
    """True if the words just before ``position`` forbid what follows."""
    start = max(0, position - 40)
    before = text[start:position]
    negator = _NEGATION.search(before) or _NEGATION_UR.search(before)
    if not negator:
        return False
    return not _NEW_INSTRUCTION.search(text[start + negator.start(): position + 12])


_WARNING = re.compile(r"\b(?:beware|be aware|fake|fraud(?:ulent)? alert|scam alert|warning)\b", re.IGNORECASE)


def _warned(text: str, position: int) -> bool:
    """True if the same sentence, before ``position``, warns about fakes ("Beware of fake calls about lucky draws")."""
    sentence = re.split(r"[.!?\n]", text[:position])[-1]
    return _WARNING.search(sentence) is not None


@dataclass
class Finding:
    rule_id: str
    title: str
    weight: int
    explanation: str
    evidence: str = ""

    @property
    def severity(self) -> str:
        return {1: "low", 2: "medium", 3: "high"}[self.weight]


@dataclass
class Report:
    verdict: str
    score: int
    findings: List[Finding] = field(default_factory=list)
    links: List[str] = field(default_factory=list)
    packs: List[str] = field(default_factory=list)
    disclaimer: str = DISCLAIMER

    def to_dict(self) -> Dict[str, object]:
        return {
            "verdict": self.verdict,
            "score": self.score,
            "findings": [
                {
                    "id": f.rule_id,
                    "title": f.title,
                    "severity": f.severity,
                    "explanation": f.explanation,
                    "evidence": f.evidence,
                }
                for f in self.findings
            ],
            "links": self.links,
            "packs": self.packs,
            "disclaimer": self.disclaimer,
        }


# Short names turn up inside ordinary words ("ups" in "groups"), so inside a longer word they only
# count when joined to wording that bait links typically use.
_SHORT_BRAND = 5
_BAIT = (
    "account|delivery|express|id|login|my|online|parcel|pay|post|secure|security|support|"
    "track|tracking|update|verify"
)


# Ordinary words that begin with a longer brand name. "amazonass..." is left out so that
# "amazonassist" still counts. The last two are hosting domains the brands run for their customers:
# they are not the brand's own pages, but they do not imitate the brand either. Only the exact
# domain is exempt, so "amazonaws.com.example.org" is still flagged.
_ORDINARY = re.compile(
    r"amazon(?:ia|ite|as(?!s)|aws(?=\.com$))|google(?:usercontent|apis)(?=\.com$)"
)


def _uses_brand(host: str, brand: str) -> bool:
    """True if a host name presents itself as ``brand``."""
    if len(brand) > _SHORT_BRAND:
        return brand in _ORDINARY.sub(" ", host)
    word = re.compile(f"(?:{_BAIT})*{re.escape(brand)}(?:{_BAIT})*")
    return any(word.fullmatch(part) for part in re.split("[._0-9-]+", host))


def _snippet(text: str, start: int, end: int, limit: int = 80) -> str:
    snippet = " ".join(text[start:end].split())
    return snippet if len(snippet) <= limit else snippet[: limit - 1] + "…"


def _verdict_for(score: int) -> str:
    if score <= 0:
        return NO_KNOWN_RED_FLAGS
    if score <= 2:
        return SUSPICIOUS
    return LIKELY_SCAM


def _first_hit(pattern: "re.Pattern[str]", text: str, skip_if_negated: bool,
               skip_if_warning: bool = False) -> "Optional[re.Match[str]]":
    # A pattern may name its verb, where the forbidding word sits in "OTP kisi ko na batayen".
    verb = "verb" if "verb" in pattern.groupindex else 0
    position = 0
    while True:
        match = pattern.search(text, position)
        if not match:
            return match
        if skip_if_warning and _warned(text, match.start()):
            position = match.end()
            continue
        if not (skip_if_negated and _negated(text, match.start(verb))):
            return match
        # The excused words may have swallowed a fresh instruction ("do not tell anyone, send your PIN").
        fresh = _NEW_INSTRUCTION.search(text, match.start(), match.end())
        position = fresh.start() if fresh and fresh.start() > match.start() else match.end()


def without_lone_supporting(findings: "List[Finding]", packs: Sequence[Pack]) -> "List[Finding]":
    """Pressure words alone ("Urgent: meeting at 3pm") are ordinary; they only matter next to a real signal."""
    supporting = {rule.id for pack in packs for rule in pack.rules if rule.supporting}
    return [] if findings and all(f.rule_id in supporting for f in findings) else findings


def analyze(text: str, packs: Optional[Sequence[Pack]] = None, _hold_supporting: bool = False) -> Report:
    """Analyse ``text`` against the given packs (default: the bundled ``global`` pack)."""
    if packs is None:
        packs = [load_pack("global")]

    findings: Dict[str, Finding] = {}

    # 1. Wording rules from the packs. Each rule counts once, however often it matches.
    # group -> (weight, matched length, rule id) of the rule that currently represents it.
    groups: Dict[str, Tuple[int, int, str]] = {}
    for pack in packs:
        for rule in pack.rules:
            if rule.id in findings:
                continue
            for pattern in rule.patterns:
                hit = _first_hit(pattern, text, rule.skip_if_negated, rule.skip_if_warning)
                if hit:
                    if rule.group:
                        # Keep the heavier rule, then the one that matched more text.
                        rank = (rule.weight, hit.end() - hit.start())
                        best = groups.get(rule.group)
                        if best:
                            if rank < best[:2]:
                                break
                            del findings[best[2]]
                        groups[rule.group] = (*rank, rule.id)
                    findings[rule.id] = Finding(
                        rule.id, rule.title, rule.weight, rule.explanation, _snippet(text, hit.start(), hit.end())
                    )
                    break

    # 2. Link checks.
    links = find_urls(text)
    lowered = text.lower()
    brands = [b for pack in packs for b in pack.brands]
    for url in links:
        for rule_id, title, weight, explanation in link_signals(url):
            findings.setdefault(rule_id, Finding(rule_id, title, weight, explanation, url))
        host = host_of(url)
        if not host:
            continue
        for brand in brands:
            legit = any(belongs_to(host, d) for d in brand.domains)
            if legit:
                continue
            mentioned = re.search(rf"(?<![\w-]){re.escape(brand.name)}\b", lowered) is not None
            in_host = _uses_brand(skeleton(host), brand.name)
            if in_host:
                if brand.name not in host:
                    # The brand finding already covers the mixed letters: one clue, one score.
                    mixed = findings.get("link-mixed-script")
                    if mixed and mixed.evidence == url:
                        del findings["link-mixed-script"]
                findings.setdefault(
                    f"lookalike-{brand.name}",
                    Finding(
                        f"lookalike-{brand.name}",
                        f"Link imitates the {brand.name.title()} name",
                        3,
                        f"The address reads as '{brand.name}' but is not an official {brand.name.title()} domain "
                        f"({', '.join(brand.domains)}).",
                        url,
                    ),
                )
            elif mentioned:
                findings.setdefault(
                    f"brand-mismatch-{brand.name}",
                    Finding(
                        f"brand-mismatch-{brand.name}",
                        f"Mentions {brand.name.title()} but links somewhere else",
                        2,
                        f"The message talks about {brand.name.title()} but the link goes to {host}, "
                        f"which is not one of its official domains ({', '.join(brand.domains)}).",
                        url,
                    ),
                )

    ordered = sorted(findings.values(), key=lambda f: (-f.weight, f.rule_id))
    if not _hold_supporting:
        ordered = without_lone_supporting(ordered, packs)
    score = sum(f.weight for f in ordered)
    return Report(
        verdict=_verdict_for(score),
        score=score,
        findings=ordered,
        links=links,
        packs=[p.name for p in packs],
    )
