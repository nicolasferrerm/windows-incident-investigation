from windows_ir.timeline import build_timeline


def test_timeline_is_utc_sorted_and_enriched():
    records = [
        {
            "timestamp": "2026-07-01T10:05:00-06:00",
            "event_id": 1102,
            "host": "ws01",
            "user": "alice",
            "record_id": "2",
        },
        {
            "timestamp": "2026-07-01T15:59:00Z",
            "event_id": 4625,
            "host": "ws01",
            "user": "alice",
            "record_id": "1",
        },
    ]

    timeline = build_timeline(records)

    assert [entry.event_id for entry in timeline] == [4625, 1102]
    assert timeline[1].severity == "critical"
    assert timeline[1].mitre_attack == "T1070.001"


def test_unknown_event_is_preserved_for_analyst_review():
    timeline = build_timeline(
        [{"timestamp": "2026-07-01T00:00:00Z", "event_id": 9999, "record_id": "7"}]
    )

    assert timeline[0].severity == "unknown"
    assert timeline[0].summary == "Unmapped Windows event"
