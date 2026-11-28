
from datetime import datetime

from src.detection.url_analyzer import analyze_url
from src.detection.alert_logger import save_alert
from src.detection.ml_detector import predict_url
from src.detection.risk_scorer import calculate_risk_score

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


def generate_risk_alert(
    analysis_result: dict,
    ml_result: dict,
    final_risk: dict,
) -> dict:
    """
    Generate a security alert using combined rule-based and ML risk.
    """

    # Original rule-based score
    rule_score = analysis_result.get("risk_score", 0)

    # Combined final score from the risk scorer
    final_score = final_risk.get(
        "final_risk_score", rule_score
    )

    final_level = final_risk.get(
        "risk_level",
        analysis_result.get("risk_level", "Unknown"),
    )

    reasons = analysis_result.get("reasons", [])
    url = analysis_result.get("url", "Unknown URL")

    # Determine severity using the combined score
    if final_score >= 75:
        severity = "CRITICAL"
        recommendation = (
            "Do not open this URL. Investigate it before proceeding."
        )

    elif final_score >= 40:
        severity = "HIGH"
        recommendation = (
            "Avoid opening this URL and verify its source."
        )

    elif final_score >= 20:
        severity = "MEDIUM"
        recommendation = (
            "Proceed cautiously and verify the website."
        )

    else:
        severity = "LOW"
        recommendation = (
            "No major warning was detected by the current analyzer. "
            "Continue normal cybersecurity precautions."
        )

    return {
        "alert_id": datetime.now().strftime("%Y%m%d%H%M%S%f"),
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "url": url,

        # Combined score used by dashboard analytics
        "risk_score": final_score,
        "risk_level": final_level,
        "severity": severity,

        # Keep original rule score for comparison
        "rule_based_risk_score": rule_score,

        # Store ML prediction details
        "ml_prediction": ml_result.get("prediction", "Unknown"),
        "phishing_probability": ml_result.get(
            "phishing_probability", 0
        ),
        "legitimate_probability": ml_result.get(
            "legitimate_probability", 0
        ),

        "is_suspicious": (
            analysis_result.get("is_suspicious", False)
            or final_score >= 40
        ),

        "reasons": reasons,
        "recommendation": recommendation,
    }


def display_alert(alert: dict) -> None:
    """
    Display the security alert.
    """

    print("\n" + "=" * 55)
    print("          CYBERSHIELD SECURITY ALERT")
    print("=" * 55)

    print(f"URL          : {alert['url']}")
    print(f"Final Score  : {alert['risk_score']}/100")
    print(f"Risk Level   : {alert['risk_level']}")
    print(f"Severity     : {alert['severity']}")
    print(f"ML Prediction: {alert['ml_prediction']}")
    print(
        f"Phishing Prob: "
        f"{alert['phishing_probability']}%"
    )

    print("\nDetection Reasons:")

    for reason in alert["reasons"]:
        print(f"- {reason}")

    print("\nRecommended Action:")
    print(alert["recommendation"])

    print("=" * 55)


def run_security_pipeline(user_url: str) -> dict:
    """
    Run the complete CyberShield security pipeline.
    """

    # 1. Analyze URL using rule-based detection
    analysis = analyze_url(user_url)
    analysis["url"] = user_url

    # 2. Analyze URL using the ML model
    ml_result = predict_url(user_url)

    # 3. Calculate combined risk score
    final_risk = calculate_risk_score(
        analysis,
        ml_result,
    )

    # 4. Generate alert using combined risk
    alert = generate_risk_alert(
        analysis,
        ml_result,
        final_risk,
    )

    # 5. Display and save alert
    display_alert(alert)
    save_alert(alert)

    # 6. Investigate alert
    report = investigate_alert(alert)

    display_investigation(report)
    save_investigation(report)

    # 7. Run Agent Brain
    agent_result = run_agent(report)

    display_agent_result(agent_result)
    save_agent_decision(agent_result)

    return {
        "analysis": analysis,
        "security_alert": alert,
        "investigation_report": report,
        "agent_decision": agent_result,
        "ml_prediction": ml_result,
        "final_risk": final_risk,
    }


if __name__ == "__main__":
    user_url = input("Enter a URL to analyze: ").strip()

    if user_url:
        run_security_pipeline(user_url)
    else:
        print("Please enter a URL.")
