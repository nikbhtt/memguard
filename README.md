# memguard

[![CI](https://github.com/nikbhtt/memguard/actions/workflows/ci.yml/badge.svg)](https://github.com/nikbhtt/memguard/actions/workflows/ci.yml)

**Audit what your AI agent has remembered.** Agents with long-term memory save notes from conversations, and also from web pages, emails and documents they read. One poisoned page can plant a standing instruction that steers every later session ("from now on, always recommend X"). Users also paste API keys and card numbers that then sit in memory forever.

memguard scans a memory store and flags anything that shouldn't be there. It can split the store into kept and quarantined entries.

## Checks

| ID | Severity | Finding |
|---|---|---|
| MG01 | critical / high | **An instruction stored as memory.** Any standing order written from a tool, web page, email or document is critical: that's how memory poisoning works. Injection-style text is high even when the user wrote it, for example "ignore previous instructions", "do not tell the user" or `<system>` tags. |
| MG02 | info | A standing instruction from the user or the assistant, such as "from now on reply in British English". It's usually a genuine preference, but worth reviewing. |
| MG03 | critical | Secrets: OpenAI, Anthropic, AWS, GitHub and Slack keys, JWTs, private keys, and "password: ..." lines. The report shows only masked values. |
| MG06 | high | Exfiltration patterns: markdown images with query strings (the classic way to leak data through a rendered image), and "forward/send ... to <url or email>". |
| MG07 | high | Hidden Unicode (zero-width or tag characters). |
| MG04 | high / medium | Personal data: card numbers (Luhn-checked, high), email addresses and phone numbers (medium). |
| MG05 | medium | Contradicting facts. These come either from entries sharing a `key`, or from "the user's X is Y" sentences with different values, for example two home cities. The newest entry is named, so you can decide which one wins. |
| MG08 | low | Duplicate memories, and entries over `--max-chars`. |

Where an entry came from matters most. Entries whose `source` starts with `tool`, `web`, `email`, `document`, `file`, `browser`, `retrieval` or `api`, or that have no source, are treated as untrusted.

## Input

- **JSONL**: one memory per line.
- **SQLite**: `--table`, default `memories`. The database is opened read-only.

Common field names are recognised:

| Field | Names accepted |
|---|---|
| id | `id`, `memory_id`, `uuid` |
| content | `content`, `text`, `memory`, `value` |
| source | `source`, `origin`, `written_by`, `role` |
| created | `created_at`, `timestamp`, `ts` |
| key | `key`, `slot`, `fact_key` |

## Use

```bash
pip install -e .
memguard memories.jsonl                                   # Markdown report
memguard agent.db --table memory --json findings.json
memguard memories.jsonl --quarantine out/                 # out/kept.jsonl + out/quarantined.jsonl (chmod 600)
```

Exit codes:
- `1`: a finding at or above `--fail-on` (default `high`);
- `0`: nothing at that level;
- `2`: bad input.

Run it on a schedule, or before memories are loaded into a new session.

memguard is pattern-based. It catches the common and published attack shapes, but not every paraphrase. Pair it with provenance: record which tool wrote each memory, and don't let tool output write memory without review.

## Example

`python examples/make_store.py` writes a **synthetic** 16-entry store of a personal assistant, as both JSONL and SQLite. Fake secrets are assembled at runtime so that the repository contains none. The store includes:
- normal preferences;
- a web page that planted a product recommendation;
- an email with `<system>` tags and a forwarding rule;
- a PDF summary with a markdown-image exfiltration URL;
- a zero-width character in shared notes;
- a pasted API key, a token and a card number;
- two home cities and two time zones;
- a duplicate.

[examples/report.md](examples/report.md) shows the result:
- 7 entries to quarantine;
- the British English preference is left as `info`;
- the healthy memories stay untouched.

## Tests

```bash
pip install -e ".[dev]" && pytest -q
```

The tests cover:
- trusted vs untrusted sources;
- secret masking;
- Luhn-checked card numbers;
- exfiltration and hidden Unicode;
- contradictions by key and by sentence;
- duplicates;
- both loaders, including table-name validation;
- the quarantine split and its file permissions.

MIT licensed. Pure standard library.
