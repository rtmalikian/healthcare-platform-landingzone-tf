from __future__ import annotations

import json
import time
import uuid
from pathlib import Path


class AuditLogger:
    """Append-only JSONL audit log for drift analysis runs."""

    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else None
        self.run_id = uuid.uuid4().hex[:12]
        self.started = time.monotonic()
        self.events: list[dict] = []

    def log(self, event: str, **fields) -> dict:
        record = {
            "run_id": self.run_id,
            "event": event,
            "elapsed_ms": round((time.monotonic() - self.started) * 1000, 3),
            **fields,
        }
        self.events.append(record)
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, sort_keys=True) + "\n")
        return record

    def summary(self) -> dict:
        return {
            "run_id": self.run_id,
            "events": len(self.events),
            "latency_ms": round((time.monotonic() - self.started) * 1000, 3),
        }
