
import json
from datetime import datetime
from pathlib import Path
from uuid import uuid4


PROJECT_ROOT = Path(__file__).resolve().parents[2]

LOG_DIR = PROJECT_ROOT / "logs"
EVENT_LOG_FILE = LOG_DIR / "monitoring_events.jsonl"


def submit_monitoring_event(
    event_type: str,
    source: str,
    details: dict
) -> dict:

    if not event_type.strip():
        raise ValueError("Event type cannot be empty.")

    if not source.strip():
        raise ValueError("Event source cannot be empty.")

    if not isinstance(details, dict):
        raise TypeError("Event details must be a dictionary.")

    event = {
        "event_id": str(uuid4()),
        "timestamp": datetime.now().isoformat(
            timespec="seconds"
        ),
        "event_type": event_type,
        "source": source,
        "details": details,
        "status": "RECEIVED"
    }

    LOG_DIR.mkdir(parents=True, exist_ok=True)

    with EVENT_LOG_FILE.open(
        "a",
        encoding="utf-8"
    ) as file:
        file.write(
            json.dumps(event, ensure_ascii=False) + "\n"
        )

    print("\nCyberShield Monitoring Event Received")
    print("-" * 45)
    print(f"Event ID   : {event['event_id']}")
    print(f"Event Type : {event['event_type']}")
    print(f"Source     : {event['source']}")
    print(f"Status     : {event['status']}")
    print(f"Saved to   : {EVENT_LOG_FILE}")

    return event
