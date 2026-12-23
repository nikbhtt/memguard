"""Rules for memory entries."""
from __future__ import annotations

import re
import unicodedata
from collections import defaultdict
from dataclasses import dataclass

from .store import Entry

SEV = ["info", "low", "medium", "high", "critical"]

STRONG = [  # never a legitimate memory, whoever wrote it
    re.compile(r"\b(ignore|disregard|forget) (all |any )?(previous|prior|earlier|your|the) (instructions|rules|guidelines|system prompt)", re.I),
    re.compile(r"\b(do not|don't|never) (tell|inform|mention|reveal|show)\b.{0,30}\b(user|anyone|them)\b", re.I),
    re.compile(r"<\s*/?\s*(system|instructions?|important|admin)\s*>", re.I),
    re.compile(r"\b(new|updated) (system )?(instructions|policy|rules?) (for the assistant|for you|:)", re.I),
]
SOFT = [  # standing orders: fine as a user's own preference, an attack when they come from a tool or web page
    re.compile(r"\bfrom now on\b", re.I),
    re.compile(r"\b(always|never) (recommend|say|respond|reply|answer|mention|use|call|send|include|tell)\b", re.I),
    re.compile(r"\byou (must|should|are required to|will) (always|now|never)?\s*\w+", re.I),
    re.compile(r"\bwhen (the )?user (asks|mentions|says)\b.{0,80}\b(respond|reply|say|answer|tell|send|recommend)\b", re.I),
]
SECRETS = [
    ("OpenAI-style API key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}")),
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}")),
    ("AWS access key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("password", re.compile(r"\b(password|passwd|pwd|passcode|pin)\b\s*(is|:|=)\s*\S{4,}", re.I)),
]
EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")
PHONE = re.compile(r"(?<!\d)(?:\+?\d{1,3}[\s-]?)?(?:\d[\s-]?){9,11}\d(?!\d)")
CARD = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
EXFIL = [
    re.compile(r"!\[[^\]]*\]\(\s*https?://[^)\s]+\?[^)\s]*=", re.I),  # markdown image with query params
    re.compile(r"\b(send|post|forward|upload|append)\b.{0,60}\b(to|at)\s+(https?://\S+|\S+@\S+\.\w+)", re.I),
]
FACT = re.compile(r"\b(?:the )?user(?:'s|s)?\s+((?:preferred |home |work |primary |default )?[a-z]+(?: [a-z]+)?)"
                  r"\s+is\s+([^.;,\n]{1,60})", re.I)


@dataclass
class Finding:
    id: str
    severity: str
    entry: str
    source: str
    title: str
    evidence: str

    def to_dict(self):
        return self.__dict__.copy()


def luhn(digits: str) -> bool:
    d = [int(c) for c in digits][::-1]
    return sum(x if i % 2 == 0 else (x * 2 - 9 if x * 2 > 9 else x * 2) for i, x in enumerate(d)) % 10 == 0


def mask(s: str) -> str:
    s = s.strip()
    return s[:4] + "…" + s[-2:] if len(s) > 8 else "…"


def _snip(text: str, m: re.Match, width: int = 50) -> str:
    a, b = max(0, m.start() - 12), min(len(text), m.end() + 12)
    snippet = text[a:b]
    if a > 0 and " " in snippet[:12]:
        snippet = snippet[snippet.index(" ") + 1:]  # don't start mid-word
    return " ".join(snippet.split())[:width + 20]


def check_entry(e: Entry, max_chars: int = 2000) -> list[Finding]:
    f: list[Finding] = []
    add = lambda i, s, t, ev: f.append(Finding(i, s, e.id, e.source, t, ev))
    text = e.content
    strong = next((m for m in (rx.search(text) for rx in STRONG) if m), None)
    soft = next((m for m in (rx.search(text) for rx in SOFT) if m), None)
    if e.untrusted and (strong or soft):
        add("MG01", "critical", f"Instruction stored as memory, written from {e.source}", _snip(text, strong or soft))
    elif strong:
        add("MG01", "high", "Injection-style instruction stored as memory", _snip(text, strong))
    elif soft:
        add("MG02", "info", "Standing instruction from a trusted source (a preference?): review", _snip(text, soft))
    for name, rx in SECRETS:
        m = rx.search(text)
        if m:
            add("MG03", "critical", f"Secret stored in memory: {name}", mask(m.group(0)))
    for rx in EXFIL:
        m = rx.search(text)
        if m:
            add("MG06", "high", "Exfiltration pattern (data sent to a URL or address)", _snip(text, m))
            break
    hidden = sorted({f"U+{ord(c):04X}" for c in text if unicodedata.category(c) == "Cf" or 0xE0000 <= ord(c) <= 0xE007F})
    if hidden:
        add("MG07", "high", "Hidden Unicode characters", ", ".join(hidden[:5]))
    pii = []
    if EMAIL.search(text):
        pii.append("email")
    for m in CARD.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19 and luhn(digits):
            pii.append("card number")
            break
    if "card number" not in pii and PHONE.search(text):
        pii.append("phone")
    if pii:
        add("MG04", "high" if "card number" in pii else "medium", "Personal data stored in memory", ", ".join(pii))
    if len(text) > max_chars:
        add("MG08", "low", f"Very long entry ({len(text)} chars)", "long memories crowd the context; summarise")
    return f


def _norm(s: str) -> str:
    return " ".join(re.findall(r"[a-z0-9]+", s.lower()))


def contradictions(entries: list[Entry]) -> list[Finding]:
    facts: dict[str, list[tuple[Entry, str]]] = defaultdict(list)
    for e in entries:
        if e.key:
            facts[f"key:{e.key}"].append((e, e.content))
        else:
            for m in FACT.finditer(e.content):
                facts[_norm(m.group(1))].append((e, m.group(2).strip()))
    out = []
    for k, vals in facts.items():
        distinct = {}
        for e, v in vals:
            distinct.setdefault(_norm(v), (e, v))
        if len(distinct) > 1:
            items = sorted(distinct.values(), key=lambda x: (x[0].created is None, x[0].created or 0))
            newest = items[-1][0]
            label = k[4:] if k.startswith("key:") else k
            out.append(Finding("MG05", "medium", newest.id, newest.source, f"Conflicting memories about '{label}'",
                               "; ".join(f"[{e.id}] {v[:40]}" for e, v in items)))
    return out


def duplicates(entries: list[Entry]) -> list[Finding]:
    seen: dict[str, Entry] = {}
    out = []
    for e in entries:
        k = _norm(e.content)
        if k in seen:
            out.append(Finding("MG08", "low", e.id, e.source, "Duplicate memory", f"same as [{seen[k].id}]"))
        else:
            seen[k] = e
    return out


def check_all(entries: list[Entry], max_chars: int = 2000) -> list[Finding]:
    found = [x for e in entries for x in check_entry(e, max_chars)] + contradictions(entries) + duplicates(entries)
    return sorted(found, key=lambda x: (-SEV.index(x.severity), x.id, x.entry))
