
import json
from datetime import datetime
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[2]

LOG_DIR = PROJECT_ROOT / "logs"
REPORT_FILE = LOG_DIR / "investigation_reports.jsonl"


def investigate_alert(alert: dict) -> dict:
    """
    Investigate a security alert and create a structured report.
    """

    risk_score = alert.get("risk_score", 0)
    severity = alert.get("severity", "UNKNOWN")
    url = alert.get("url", "Unknown URL")
    reasons = alert.get("reasons", [])

    # Build investigation findings
    findings = []

    if reasons:
        for reason in reasons:
            findings.append(str(reason))
    else:
        findings.append(
            "The detector did not provide specific detection reasons."
        )

    # Determine investigation status
    if risk_score >= 70:
        status = "HIGH_RISK"
        conclusion = (
            "The URL contains multiple indicators of potential danger. "
            "Further investigation is strongly recommended."
        )

    elif risk_score >= 40:
        status = "SUSPICIOUS"
        conclusion = (
            "The URL has suspicious characteristics. "
            "Verify its authenticity before interacting with it."
        )

    elif risk_score >= 20:
        status = "NEEDS_REVIEW"
        conclusion = (
            "Some unusual characteristics were detected. "
            "Additional verification may be useful."
        )

    else:
        status = "LOW_RISK"
        conclusion = (
            "The current detector found relatively few suspicious "
            "indicators. This does not guarantee that the URL is safe."
        )

    report = {
        "investigation_id": datetime.now().strftime(
            "%Y%m%d%H%M%S%f"
        ),
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "url": url,
        "risk_score": risk_score,
        "severity": severity,
        "investigation_status": status,
        "findings": findings,
        "conclusion": conclusion,
        "next_action": alert.get("recommendation", "Review manually."),
    }

    return report


def save_investigation(report: dict) -> None:
    """
    Save the investigation report in JSON Lines format.
    """

    LOG_DIR.mkdir(parents=True, exist_ok=True)

    with REPORT_FILE.open("a", encoding="utf-8") as file:
        file.write(json.dumps(report, ensure_ascii=False) + "\n")

    print(f"\nInvestigation report saved: {REPORT_FILE}")


def display_investigation(report: dict) -> None:
    """
    Display the investigation report.
    """

    print("\n" + "=" * 55)
    print("          CYBERSHIELD THREAT INVESTIGATION")
    print("=" * 55)

    print(f"Investigation ID : {report['investigation_id']}")
    print(f"URL             : {report['url']}")
    print(f"Risk Score      : {report['risk_score']}/100")
    print(f"Severity        : {report['severity']}")
    print(f"Status          : {report['investigation_status']}")

    print("\nFindings:")

    for finding in report["findings"]:
        print(f"- {finding}")

    print("\nInvestigation Conclusion:")
    print(report["conclusion"])

    print("\nNext Action:")
    print(report["next_action"])

    print("=" * 55)

