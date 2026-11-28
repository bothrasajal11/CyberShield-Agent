
def calculate_risk_score(rule_analysis, ml_result):
    """
    Calculate the final cybersecurity risk score
    using rule-based analysis and ML prediction.
    """

    # Extract rule-based risk score
    rule_score = rule_analysis.get("risk_score", 0)

    # Extract ML phishing probability
    phishing_probability = ml_result.get(
        "phishing_probability", 0
    )

    # Convert probability into percentage if required
    if isinstance(phishing_probability, float) and phishing_probability <= 1:
        phishing_probability = phishing_probability * 100

    # Combine rule-based and ML scores
    final_score = (rule_score * 0.4) + (
        phishing_probability * 0.6
    )

    final_score = round(final_score, 2)

    # Determine risk level
    if final_score >= 75:
        risk_level = "HIGH"
    elif final_score >= 40:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return {
        "final_risk_score": final_score,
        "risk_level": risk_level
    }
