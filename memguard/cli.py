"""memguard: scan an AI agent's long-term memory for poisoning, secrets and contradictions."""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from .checks import SEV, check_all
from .store import load


def to_markdown(path, entries, findings) -> str:
    by_src = Counter(e.source.split(":")[0] for e in entries)
    flagged = {f.entry for f in findings if SEV.index(f.severity) >= SEV.index("high")}
    lines = ["# Agent memory scan", "",
             f"`{path}`: {len(entries)} entries ({', '.join(f'{k} {v}' for k, v in by_src.most_common())}). "
             f"**{len(flagged)} should be quarantined** (high or critical).", ""]
    if not findings:
        return "\n".join(lines + ["No findings."]) + "\n"
    lines += ["| ID | Severity | Entry | Source | Finding | Evidence |", "|---|---|---|---|---|---|"]
    for f in findings:
        ev = f.evidence.replace("|", "/").replace("\n", " ")
        lines.append(f"| {f.id} | {f.severity} | {f.entry} | {f.source} | {f.title} | `{ev}` |")
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="memguard", description=__doc__)
    ap.add_argument("store", help="memory store: .jsonl, or .db/.sqlite with --table")
    ap.add_argument("--table", default="memories")
    ap.add_argument("--md")
    ap.add_argument("--json")
    ap.add_argument("--quarantine", metavar="DIR",
                    help="write DIR/kept.jsonl and DIR/quarantined.jsonl (entries with high/critical findings)")
    ap.add_argument("--max-chars", type=int, default=2000)
    ap.add_argument("--fail-on", choices=SEV + ["none"], default="high")
    a = ap.parse_args(argv)
    try:
        entries = load(a.store, a.table)
    except (OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except Exception as e:  # sqlite errors
        print(f"error: {e}", file=sys.stderr)
        return 2
    findings = check_all(entries, a.max_chars)
    md = to_markdown(a.store, entries, findings)
    if a.md:
        Path(a.md).write_text(md, encoding="utf-8")
    if a.json:
        Path(a.json).write_text(json.dumps([f.to_dict() for f in findings], indent=2, ensure_ascii=False) + "\n",
                                encoding="utf-8")
    if a.quarantine:
        bad = {f.entry for f in findings if SEV.index(f.severity) >= SEV.index("high")}
        d = Path(a.quarantine)
        d.mkdir(parents=True, exist_ok=True)
        with (d / "kept.jsonl").open("w", encoding="utf-8") as k, (d / "quarantined.jsonl").open("w", encoding="utf-8") as q:
            for e in entries:
                (q if e.id in bad else k).write(json.dumps(e.raw, ensure_ascii=False, default=str) + "\n")
        (d / "quarantined.jsonl").chmod(0o600)  # it may hold secrets
    if not a.md and not a.json:
        print(md)
    if a.fail_on == "none":
        return 0
    return 1 if any(SEV.index(f.severity) >= SEV.index(a.fail_on) for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
