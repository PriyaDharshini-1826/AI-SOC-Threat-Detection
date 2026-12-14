
import pandas as pd
from sklearn.ensemble import IsolationForest

def detect_anomalies(logs):
    """Detect unusual login patterns using Isolation Forest."""

    logs = logs.copy()

    # Create numerical features for each IP
    features = logs.groupby("source_ip").agg(
        failed_attempts=("status", lambda x: (x == "failed").sum()),
        successful_attempts=("status", lambda x: (x == "success").sum()),
        unique_users=("username", "nunique"),
        total_attempts=("status", "count")
    )

    # Train the anomaly detection model
    model = IsolationForest(
        contamination="auto",
        random_state=42
    )

    predictions = model.fit_predict(features)

    # -1 means anomaly, 1 means normal
    features["anomaly"] = predictions
    features["result"] = features["anomaly"].map({
        -1: "Suspicious",
        1: "Normal"
    })

    return features.reset_index()


if __name__ == "__main__":
    print("SOC AI Anomaly Detector module is ready.")
