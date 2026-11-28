
import json
from datetime import datetime
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[2]
LOG_FILE = PROJECT_ROOT / "logs" / "agent_decisions.jsonl"


def run_agent(investigation_report):
    score = investigation_report.get("risk_score", 0)

    if score >= 70:
        decision = "HIGH_RISK_THREAT"
        action_plan = [
            "Do not open the suspicious URL",
            "Warn the user",
            "Review the investigation report"
        ]

    elif score >= 40:
        decision = "SUSPICIOUS_ACTIVITY"
        action_plan = [
            "Avoid entering personal information",
            "Review suspicious URL features",
            "Verify the website independently"
        ]

    elif score >= 20:
        decision = "REVIEW_REQUIRED"
        action_plan = [
            "Review the URL carefully",
            "Check the website domain"
        ]

    else:
        decision = "LOW_RISK_ACTIVITY"
        action_plan = [
            "No major warning was detected by the current rules"
        ]

    result = {
        "timestamp": datetime.now().isoformat(),
        "url": investigation_report.get("url"),
        "risk_score": score,
        "decision": decision,
        "action_plan": action_plan
    }

    return result


def save_agent_decision(result):
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)

    with open(LOG_FILE, "a", encoding="utf-8") as file:
        file.write(json.dumps(result) + "\n")


def display_agent_result(result):
    print("\n========== AI AGENT DECISION ==========")
    print("URL:", result.get("url"))
    print("Risk Score:", result.get("risk_score"))
    print("Decision:", result.get("decision"))

    print("\nRecommended Actions:")
    for action in result.get("action_plan", []):
        print("-", action)

    print("======================================")
