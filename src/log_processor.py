
import pandas as pd

def process_logs(logs):
    """Clean and prepare security logs for analysis."""

    logs = logs.copy()

    # Convert timestamp into datetime format
    logs["timestamp"] = pd.to_datetime(
        logs["timestamp"], errors="coerce"
    )

    # Remove rows with missing important values
    logs = logs.dropna(
        subset=["timestamp", "source_ip", "username", "status"]
    )

    # Standardize text values
    logs["source_ip"] = logs["source_ip"].astype(str).str.strip()
    logs["username"] = logs["username"].astype(str).str.strip()
    logs["status"] = logs["status"].astype(str).str.lower().str.strip()

    # Keep only valid login statuses
    logs = logs[logs["status"].isin(["success", "failed"])]

    # Sort logs by timestamp
    logs = logs.sort_values("timestamp").reset_index(drop=True)

    return logs


if __name__ == "__main__":
    print("SOC Log Processor module is ready.")
