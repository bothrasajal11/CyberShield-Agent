
import json
from pathlib import Path


# Project root: C:\CyberShield-Agent
PROJECT_ROOT = Path(__file__).resolve().parents[2]

# Log file location
LOG_DIR = PROJECT_ROOT / "logs"
LOG_FILE = LOG_DIR / "security_alerts.jsonl"


def save_alert(alert: dict) -> None:
    """
    Save a security alert as one JSON record.
    New alerts are appended without deleting previous records.
    """

    LOG_DIR.mkdir(parents=True, exist_ok=True)

    with LOG_FILE.open("a", encoding="utf-8") as file:
        file.write(json.dumps(alert, ensure_ascii=False) + "\n")

    print(f"\nAlert saved successfully: {LOG_FILE}")
