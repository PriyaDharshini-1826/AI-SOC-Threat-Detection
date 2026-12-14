
import pandas as pd
from pathlib import Path

REQUIRED_COLUMNS = [
    "timestamp",
    "source_ip",
    "username",
    "status"
]

def load_logs(file_path):
    """Load and validate security logs from a CSV file."""

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"Log file not found: {file_path}")

    logs = pd.read_csv(path)

    if logs.empty:
        raise ValueError("The log file is empty.")

    missing = [
        column for column in REQUIRED_COLUMNS
        if column not in logs.columns
    ]

    if missing:
        raise ValueError(f"Missing columns: {missing}")

    return logs


if __name__ == "__main__":
    print("SOC Log Collector module is ready.")
