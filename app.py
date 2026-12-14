
import streamlit as st
import pandas as pd

from src.log_processor import process_logs
from src.rule_detector import detect_suspicious_activity
from src.anomaly_detector import detect_anomalies
from src.threat_classifier import classify_threat
from src.report_generator import generate_report

st.set_page_config(
    page_title="AI SOC Threat Detection",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ AI-Powered SOC Threat Detection System")
st.write("Security Log Monitoring and AI-Based Threat Analysis")

uploaded_file = st.file_uploader(
    "Upload Security Log CSV",
    type=["csv"]
)

if uploaded_file is not None:
    try:
        logs = pd.read_csv(uploaded_file)
        logs = process_logs(logs)

        st.success("Security logs loaded successfully!")

        rule_alerts = detect_suspicious_activity(logs)
        anomalies = detect_anomalies(logs)

        st.subheader("Security Overview")

        col1, col2, col3 = st.columns(3)

        col1.metric("Total Log Events", len(logs))
        col2.metric("Suspicious IPs", len(rule_alerts))
        col3.metric(
            "AI Anomalies",
            int((anomalies["anomaly"] == -1).sum())
        )

        st.subheader("Security Log Records")
        st.dataframe(logs, use_container_width=True)

        st.subheader("Rule-Based Detection")
        st.dataframe(rule_alerts, use_container_width=True)

        st.subheader("AI Anomaly Detection")
        st.dataframe(anomalies, use_container_width=True)

        st.subheader("Threat Classification")

        classifications = []

        for _, row in anomalies.iterrows():
            matching = rule_alerts[
                rule_alerts["source_ip"] == row["source_ip"]
            ]

            failed = (
                int(matching.iloc[0]["failed_attempts"])
                if not matching.empty else 0
            )

            level = classify_threat(
                failed,
                row["anomaly"] == -1
            )

            classifications.append({
                "source_ip": row["source_ip"],
                "threat_level": level
            })

        results = pd.DataFrame(classifications)
        st.dataframe(results, use_container_width=True)

        st.subheader("Download Threat Report")

        if not results.empty:
            st.download_button(
                "Download CSV Report",
                data=results.to_csv(index=False),
                file_name="threat_report.csv",
                mime="text/csv"
            )

    except Exception as error:
        st.error(f"Error processing logs: {error}")

else:
    st.info("Upload a security log CSV file to begin analysis.")
