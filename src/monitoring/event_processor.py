
import json
from datetime import datetime
from pathlib import Path

from src.investigation.threat_investigator import (
    investigate_alert,
    save_investigation,
    display_investigation,
)

from src.agent.agent_brain import (
    run_agent,
    save_agent_decision,
    display_agent_result,
)


PROJECT_ROOT = Path(__file__).resolve().parents[2]

LOG_DIR = PROJECT_ROOT / "logs"
PROCESSED_EVENTS_FILE = LOG_DIR / "processed_events.jsonl"


def get_event_risk(event_type: str) -> int:
    """
    Assign a temporary risk score based on event type.

    These are demonstration rules, not a trained
    model or a verified threat assessment.
    """

    event_type = event_type.upper()

    if event_type in [
        "SUSPICIOUS_PROCESS",
        "MALWARE_DETECTED",
        "RANSOMWARE_DETECTED",
    ]:
        return 75

    elif event_type in [
        "SUSPICIOUS_DOWNLOAD",
        "SUSPICIOUS_BROWSER_ACTIVITY",
        "SUSPICIOUS_NETWORK_ACTIVITY",
    ]:
        return 60

    else:
        return 30


def process_monitoring_event(event: dict) -> dict:
    """
    Process a monitoring event through the existing
    Investigation Engine and Agent Brain.
    """

    if not isinstance(event, dict):
        raise TypeError("Event must be a dictionary.")

    event_type = event.get("event_type", "UNKNOWN")
    source = event.get("source", "UNKNOWN")
    details = event.get("details", {})

    if not isinstance(details, dict):
        details = {}

    # Step 1: Create a compatible security alert
    risk_score = get_event_risk(event_type)

    if risk_score >= 70:
        severity = "HIGH"
    elif risk_score >= 40:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    reasons = [
        f"Monitoring event received: {event_type}",
        f"Event source: {source}",
    ]

    if details.get("reason"):
        reasons.append(str(details["reason"]))

    alert = {
        "url": details.get(
            "url",
            f"Monitoring event: {event_type}"
        ),
        "risk_score": risk_score,
        "severity": severity,
        "reasons": reasons,
        "recommendation": (
            "Review this event before taking any action."
        ),
    }

    # Step 2: Investigation Engine
    investigation_report = investigate_alert(alert)

    save_investigation(investigation_report)
    display_investigation(investigation_report)

    # Step 3: Agent Brain
    agent_result = run_agent(investigation_report)

    save_agent_decision(agent_result)
    display_agent_result(agent_result)

    # Step 4: Save integration result
    result = {
        "event_id": event.get("event_id"),
        "event_type": event_type,
        "source": source,
        "risk_score": risk_score,
        "investigation": investigation_report,
        "agent_decision": agent_result,
        "processed_at": datetime.now().isoformat(
            timespec="seconds"
        ),
        "status": "PROCESSED",
        "execution_note": (
            "Recommendations generated only. "
            "No system action was executed."
        ),
    }

    LOG_DIR.mkdir(parents=True, exist_ok=True)

    with PROCESSED_EVENTS_FILE.open(
        "a",
        encoding="utf-8"
    ) as file:
        file.write(
            json.dumps(result, ensure_ascii=False) + "\n"
        )

    print("\nCyberShield Event Processing Complete")
    print("-" * 45)
    print(f"Event Type : {event_type}")
    print(f"Risk Score : {risk_score}/100")
    print(f"Status     : PROCESSED")
    print(f"Saved to   : {PROCESSED_EVENTS_FILE}")

    return result
