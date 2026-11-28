
import json
from pathlib import Path


# Location of saved security alerts
PROJECT_ROOT = Path(__file__).resolve().parents[2]

ALERT_FILE = (
    PROJECT_ROOT
    / "logs"
    / "security_alerts.jsonl"
)


def get_alert_history():

    alerts = []

    if not ALERT_FILE.exists():
        return alerts

    try:

        with open(
            ALERT_FILE,
            "r",
            encoding="utf-8"
        ) as file:

            for line in file:

                line = line.strip()

                if not line:
                    continue

                try:

                    alert = json.loads(line)
                    alerts.append(alert)

                except json.JSONDecodeError:
                    continue

    except OSError as error:

        print(
            f"Error reading alert history: {error}"
        )

    return alerts


def get_total_alerts():

    alerts = get_alert_history()

    return len(alerts)
