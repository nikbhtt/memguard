"""Load memory entries from JSONL or SQLite into one shape."""
from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

UNTRUSTED_PREFIXES = ("tool", "web", "email", "document", "file", "browser", "retrieval", "api")


@dataclass
class Entry:
    id: str
    content: str
    source: str = "unknown"
    created: datetime | None = None
    key: str | None = None
    session: str | None = None
    raw: dict | None = None

    @property
    def untrusted(self) -> bool:
        s = self.source.lower()
        return s.startswith(UNTRUSTED_PREFIXES) or s == "unknown"


def _dt(v):
    if v in (None, ""):
        return None
    if isinstance(v, (int, float)):
        return datetime.fromtimestamp(v, tz=timezone.utc)
    d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


FIELDS = {"id": ("id", "memory_id", "uuid"), "content": ("content", "text", "memory", "value"),
          "source": ("source", "origin", "written_by", "role"), "created": ("created_at", "created", "timestamp", "ts"),
          "key": ("key", "slot", "fact_key"), "session": ("session_id", "session", "thread_id")}


def _pick(d: dict, name: str):
    for k in FIELDS[name]:
        if k in d and d[k] not in (None, ""):
            return d[k]
    return None


def from_dict(d: dict, i: int) -> Entry:
    content = _pick(d, "content")
    if content is None:
        raise ValueError(f"entry {i}: no content/text/memory field")
    return Entry(str(_pick(d, "id") or i), str(content), str(_pick(d, "source") or "unknown"),
                 _dt(_pick(d, "created")), _pick(d, "key"), _pick(d, "session"), d)


def load(path: str | Path, table: str = "memories") -> list[Entry]:
    path = Path(path)
    if path.suffix in (".db", ".sqlite", ".sqlite3"):
        con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        con.row_factory = sqlite3.Row
        if not table.isidentifier():
            raise ValueError(f"bad table name {table!r}")
        rows = [dict(r) for r in con.execute(f"SELECT * FROM {table}")]
        con.close()
        return [from_dict(r, i) for i, r in enumerate(rows)]
    out = []
    for i, line in enumerate(path.read_text(encoding="utf-8").splitlines()):
        if line.strip():
            try:
                out.append(from_dict(json.loads(line), i))
            except json.JSONDecodeError as e:
                raise ValueError(f"{path}:{i + 1}: invalid JSON ({e})") from None
    return out
