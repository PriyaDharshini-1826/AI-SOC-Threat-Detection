
import pandas as pd

def detect_suspicious_activity(logs):
    """Detect repeated failed login attempts from an IP."""

    alerts = []

    failed_logs = logs[logs["status"] == "failed"]

    # Group failed attempts by source IP
    failed_counts = failed_logs.groupby("source_ip").size()

    for ip, count in failed_counts.items():
        if count >= 5:
            alerts.append({
                "source_ip": ip,
                "failed_attempts": int(count),
                "threat_level": "High",
                "message": "Multiple failed login attempts detected"
            })

    return pd.DataFrame(alerts)


if __name__ == "__main__":
    print("SOC Rule Detector module is ready.")
