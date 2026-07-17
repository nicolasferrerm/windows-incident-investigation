from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Iterable


EVENT_CONTEXT = {
    1102: ("critical", "Security audit log cleared", "T1070.001"),
    4624: ("info", "Successful logon", "T1078"),
    4625: ("medium", "Failed logon", "T1110"),
    4688: ("info", "Process created", "T1059"),
    4698: ("high", "Scheduled task created", "T1053.005"),
    7045: ("high", "Service installed", "T1543.003"),
}


@dataclass(frozen=True)
class TimelineEntry:
    timestamp: datetime
    event_id: int
    host: str
    user: str
    summary: str
    severity: str
    mitre_attack: str
    record_id: str

    def to_dict(self) -> dict[str, object]:
        payload = asdict(self)
        payload["timestamp"] = self.timestamp.isoformat().replace("+00:00", "Z")
        return payload


def build_timeline(records: Iterable[dict[str, object]]) -> list[TimelineEntry]:
    entries: list[TimelineEntry] = []
    for record in records:
        event_id = int(record["event_id"])
        severity, summary, technique = EVENT_CONTEXT.get(
            event_id, ("unknown", "Unmapped Windows event", "")
        )
        timestamp = datetime.fromisoformat(str(record["timestamp"]).replace("Z", "+00:00"))
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)
        entries.append(
            TimelineEntry(
                timestamp=timestamp.astimezone(timezone.utc),
                event_id=event_id,
                host=str(record.get("host", "unknown")),
                user=str(record.get("user", "unknown")),
                summary=str(record.get("summary") or summary),
                severity=severity,
                mitre_attack=technique,
                record_id=str(record.get("record_id", "unknown")),
            )
        )
    return sorted(entries, key=lambda entry: (entry.timestamp, entry.record_id))
