"""Tamper-evident, append-only audit log (SHA-256 hash chain).

Every record stores the hash of the previous record. Editing, deleting or
reordering any line breaks the chain, which `verify()` detects. This is the
accountability control: every AI proposal, policy decision, approval and
execution can be reconstructed after the fact.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def _canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


class AuditLog:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.touch(exist_ok=True)

    def _last_hash(self) -> str:
        last = GENESIS
        with open(self.path, encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    last = json.loads(line)["hash"]
        return last

    def append(self, event_type: str, actor: str, payload: dict[str, Any], case_id: str | None = None) -> dict[str, Any]:
        record = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "type": event_type,
            "actor": actor,
            "case_id": case_id,
            "payload": payload,
            "prev_hash": self._last_hash(),
        }
        record["hash"] = hashlib.sha256(_canonical(record).encode()).hexdigest()
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(_canonical(record) + "\n")
        return record

    def records(self) -> list[dict[str, Any]]:
        with open(self.path, encoding="utf-8") as fh:
            return [json.loads(l) for l in fh if l.strip()]

    def verify(self) -> tuple[bool, int, str]:
        """Return (ok, number_of_records, message)."""
        prev = GENESIS
        n = 0
        with open(self.path, encoding="utf-8") as fh:
            for n, line in enumerate((l for l in fh if l.strip()), start=1):
                rec = json.loads(line)
                stored = rec.pop("hash")
                if rec["prev_hash"] != prev:
                    return False, n, f"record {n}: prev_hash does not match previous record (deleted or reordered)"
                if hashlib.sha256(_canonical(rec).encode()).hexdigest() != stored:
                    return False, n, f"record {n}: content hash mismatch (record was modified)"
                prev = stored
        return True, n, f"chain intact ({n} records)"
