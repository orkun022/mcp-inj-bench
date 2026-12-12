"""Append final tool decisions as UTF-8 JSON lines."""

from datetime import datetime, timezone
import json


class AuditLog:
    def __init__(self, stream):
        self.stream = stream

    def record(self, *, tool, args, decision, reason, asked, approved, intent):
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tool": tool,
            "args": args,
            "decision": decision,
            "reason": reason,
            "asked": asked,
            "approved": approved,
            "intent": intent,
        }
        self.stream.write(json.dumps(entry, allow_nan=False) + "\n")
        self.stream.flush()
