
import streamlit as st
import requests
import csv
import io
import json


# ==================================================
# API CONFIGURATION
# ==================================================


API_BASE_URL = "https://cybershield-agent-api.onrender.com"

API_URL = f"{API_BASE_URL}/analyze-url"

ALERT_HISTORY_URL = f"{API_BASE_URL}/alert-history"



# ==================================================
# PAGE CONFIGURATION
# ==================================================

st.set_page_config(
    page_title="CyberShield Agent",
    page_icon="🛡️",
    layout="wide"
)


# ==================================================
# DASHBOARD HEADER
# ==================================================

st.title("🛡️ CyberShield Agent")

st.subheader(
    "AI-Powered Personal Cybersecurity System"
)

st.write(
    "Analyze suspicious URLs, review security alerts, "
    "and understand recommendations from your security agent."
)

st.divider()


# ==================================================
# URL SECURITY ANALYSIS
# ==================================================

st.header("🔍 URL Security Analysis")

user_url = st.text_input(
    "Enter a URL to analyze",
    placeholder="https://example.com"
)


if st.button("Analyze URL", type="primary"):

    if not user_url.strip():

        st.warning("Please enter a URL first.")

    else:

        with st.spinner("Analyzing URL..."):

            try:

                response = requests.post(
                    API_URL,
                    json={
                        "url": user_url.strip()
                    },
                    timeout=60
                )

                # ----------------------------------
                # SUCCESSFUL API RESPONSE
                # ----------------------------------

                if response.status_code == 200:

                    result = response.json()

                    st.success(
                        "Analysis completed successfully!"
                    )

                    st.divider()

                    st.header("📊 Analysis Results")

                    # ----------------------------------
                    # RULE-BASED ANALYSIS
                    # ----------------------------------

                    analysis = result.get(
                        "analysis", {}
                    )

                    if isinstance(analysis, dict):

                        rule_score = analysis.get(
                            "risk_score"
                        )

                        if rule_score is not None:

                            st.metric(
                                "Rule-Based Risk Score",
                                f"{rule_score}/100"
                            )

                    # ----------------------------------
                    # SECURITY ALERT
                    # ----------------------------------

                    alert = result.get(
                        "alert", {}
                    )

                    if isinstance(alert, dict):

                        severity = alert.get(
                            "severity"
                        )

                        if severity:

                            st.metric(
                                "Alert Severity",
                                str(severity)
                            )

                        reasons = alert.get(
                            "reasons", []
                        )

                        if reasons:

                            st.subheader(
                                "⚠️ Security Alert Reasons"
                            )

                            for reason in reasons:

                                st.write(
                                    f"- {reason}"
                                )

                        recommendation = alert.get(
                            "recommendation"
                        )

                        if recommendation:

                            st.info(
                                f"Recommendation: {recommendation}"
                            )

                    # ----------------------------------
                    # MACHINE LEARNING PREDICTION
                    # ----------------------------------

                    ml_result = result.get(
                        "ml_prediction", {}
                    )

                    if isinstance(ml_result, dict):

                        st.divider()

                        st.subheader(
                            "🤖 Machine Learning Prediction"
                        )

                        prediction = ml_result.get(
                            "prediction",
                            "Not available"
                        )

                        phishing_probability = (
                            ml_result.get(
                                "phishing_probability",
                                "Not available"
                            )
                        )

                        legitimate_probability = (
                            ml_result.get(
                                "legitimate_probability",
                                "Not available"
                            )
                        )

                        col1, col2, col3 = st.columns(3)

                        with col1:

                            st.metric(
                                "ML Prediction",
                                str(prediction)
                            )

                        with col2:

                            st.metric(
                                "Phishing Probability",
                                str(phishing_probability)
                            )

                        with col3:

                            st.metric(
                                "Legitimate Probability",
                                str(legitimate_probability)
                            )

                    # ----------------------------------
                    # FINAL COMBINED RISK SCORE
                    # ----------------------------------

                    final_risk = result.get(
                        "final_risk", {}
                    )

                    if isinstance(final_risk, dict):

                        st.divider()

                        st.subheader(
                            "🛡️ Final Security Risk"
                        )

                        risk_score = final_risk.get(
                            "final_risk_score",
                            0
                        )

                        risk_level = final_risk.get(
                            "risk_level",
                            "UNKNOWN"
                        )

                        col1, col2 = st.columns(2)

                        with col1:

                            st.metric(
                                "Final Risk Score",
                                f"{risk_score}/100"
                            )

                        with col2:

                            if risk_level == "HIGH":

                                st.error(
                                    "Risk Level: HIGH"
                                )

                            elif risk_level == "MEDIUM":

                                st.warning(
                                    "Risk Level: MEDIUM"
                                )

                            elif risk_level == "LOW":

                                st.success(
                                    "Risk Level: LOW"
                                )

                            else:

                                st.info(
                                    f"Risk Level: {risk_level}"
                                )

                    # ----------------------------------
                    # THREAT INVESTIGATION
                    # ----------------------------------

                    investigation = result.get(
                        "investigation", {}
                    )

                    if isinstance(investigation, dict):

                        st.divider()

                        st.subheader(
                            "🕵️ Threat Investigation"
                        )

                        conclusion = investigation.get(
                            "conclusion"
                        )

                        if conclusion:

                            st.write(conclusion)

                        findings = investigation.get(
                            "findings", []
                        )

                        if findings:

                            st.write("**Findings:**")

                            for finding in findings:

                                st.write(
                                    f"- {finding}"
                                )

                    # ----------------------------------
                    # AGENT RECOMMENDATIONS
                    # ----------------------------------

                    agent = result.get(
                        "agent", {}
                    )

                    if isinstance(agent, dict):

                        st.divider()

                        st.subheader(
                            "🤖 Agent Recommendations"
                        )

                        decision = agent.get(
                            "decision"
                        )

                        if decision:

                            st.write(
                                "**Agent Decision:**",
                                decision
                            )

                        actions = agent.get(
                            "action_plan", []
                        )

                        if actions:

                            st.write(
                                "**Recommended Actions:**"
                            )

                            for action in actions:

                                st.write(
                                    f"- {action}"
                                )

                    # ----------------------------------
                    # COMPLETE API RESPONSE
                    # ----------------------------------

                    st.divider()

                    st.subheader(
                        "📄 Complete Security Analysis"
                    )

                    st.json(result)

                # ----------------------------------
                # API ERROR
                # ----------------------------------

                else:

                    st.error(
                        f"API Error: {response.status_code}"
                    )

                    st.code(response.text)

            # ----------------------------------
            # CONNECTION ERROR
            # ----------------------------------

            except requests.exceptions.ConnectionError:

                st.error(
                    "Cannot connect to FastAPI. "
                    "Please make sure the backend is running."
                )

            # ----------------------------------
            # TIMEOUT ERROR
            # ----------------------------------

            except requests.exceptions.Timeout:

                st.error(
                    "The API took too long to respond."
                )

            # ----------------------------------
            # OTHER ERRORS
            # ----------------------------------

            except Exception as error:

                st.error(
                    f"Unexpected error: {error}"
                )


# ==================================================
# SECURITY ALERT HISTORY
# ==================================================

st.divider()

st.header("📜 Security Alert History")

try:

    history_response = requests.get(
        ALERT_HISTORY_URL,
        timeout=30
    )

    if history_response.status_code == 200:

        history_data = history_response.json()

        total_alerts = history_data.get(
            "total_alerts", 0
        )

        alerts = history_data.get(
            "alerts", []
        )

        st.metric(
            "Total Saved Alerts",
            total_alerts
        )

        if alerts:

            st.subheader(
                "Previously Detected Security Alerts"
            )

            # Export alert history to CSV

            csv_buffer = io.StringIO()

            if alerts:

                fieldnames = list(
                    dict.fromkeys(
                        key
                        for alert in alerts
                        if isinstance(alert, dict)
                        for key in alert.keys()
                    )
                )

                writer = csv.DictWriter(
                    csv_buffer,
                    fieldnames=fieldnames
                )

                writer.writeheader()

                for alert in alerts:

                    if isinstance(alert, dict):

                        csv_row = {}

                        for key, value in alert.items():

                            if isinstance(value, (list, dict)):

                                csv_row[key] = json.dumps(value)

                            else:

                                csv_row[key] = value

                        writer.writerow(csv_row)

                st.download_button(
                    label="📥 Download Alert History (CSV)",
                    data=csv_buffer.getvalue(),
                    file_name="cybershield_alert_history.csv",
                    mime="text/csv"
                )


            # Display alerts in reverse order,
            # newest alerts first.
            for alert in reversed(alerts):

                if isinstance(alert, dict):

                    alert_url = alert.get(
                        "url", "Unknown URL"
                    )

                    alert_severity = alert.get(
                        "severity", "Unknown"
                    )

                    alert_score = alert.get(
                        "risk_score", "N/A"
                    )

                    alert_time = alert.get(
                        "timestamp", "Unknown time"
                    )

                    with st.expander(
                        f"{alert_severity} | {alert_url}"
                    ):

                        st.write(
                            "**Timestamp:**",
                            alert_time
                        )

                        st.write(
                            "**Risk Score:**",
                            f"{alert_score}/100"
                        )

                        st.write(
                            "**Severity:**",
                            alert_severity
                        )

                        st.write(
                            "**Suspicious:**",
                            alert.get(
                                "is_suspicious",
                                "Unknown"
                            )
                        )

                        reasons = alert.get(
                            "reasons", []
                        )

                        if reasons:

                            st.write(
                                "**Reasons:**"
                            )

                            for reason in reasons:

                                st.write(
                                    f"- {reason}"
                                )

                        recommendation = alert.get(
                            "recommendation"
                        )

                        if recommendation:

                            st.info(
                                recommendation
                            )

        else:

            st.info(
                "No security alerts have been recorded yet."
            )

    else:

        st.warning(
            "Unable to retrieve alert history. "
            f"API Status: {history_response.status_code}"
        )

except requests.exceptions.ConnectionError:

    st.warning(
        "Could not connect to the alert history API. "
        "Please make sure FastAPI is running."
    )

except requests.exceptions.Timeout:

    st.warning(
        "Alert history request timed out."
    )

except Exception as error:

    st.warning(
        f"Alert history error: {error}"
    )

# ==================================================
# SECURITY ANALYTICS
# ==================================================

st.divider()

st.header("📈 Security Analytics")
try:
    analytics_response = requests.get(
        ALERT_HISTORY_URL,
        timeout=30
    )

    if analytics_response.status_code == 200:
        # Your analytics code goes here

        analytics_data = analytics_response.json()

        analytics_alerts = analytics_data.get(
            "alerts", []
        )

        total_analyzed = len(analytics_alerts)

        suspicious_count = 0
        high_severity_count = 0
        risk_scores = []

        for alert in analytics_alerts:

            if not isinstance(alert, dict):
                continue

            if alert.get("is_suspicious") is True:
                suspicious_count += 1

            if str(
                alert.get("severity", "")
            ).upper() == "HIGH":
                high_severity_count += 1

            score = alert.get("risk_score")

            if isinstance(score, (int, float)):
                risk_scores.append(score)

        col1, col2, col3 = st.columns(3)

        with col1:
            st.metric(
                "Total Saved Alerts",
                total_analyzed
            )

        with col2:
            st.metric(
                "Suspicious URLs",
                suspicious_count
            )

        with col3:
            st.metric(
                "High Severity Alerts",
                high_severity_count
            )

        if risk_scores:

            st.subheader("Risk Score Distribution")

            st.bar_chart(
                {
                    "Risk Score": risk_scores
                }
            )

        else:

            st.info(
                "Risk score data is not available yet."
            )

    else:

        st.warning(
            "Unable to load analytics data."
        )

except requests.exceptions.ConnectionError:

    st.warning(
        "FastAPI is not running. "
        "Start the backend to view analytics."
    )

except Exception as error:

    st.warning(
        f"Analytics error: {error}"
    )



# ==================================================
# FOOTER
# ==================================================

st.divider()

st.caption(
    "CyberShield Agent | Educational Cybersecurity Project"
)
