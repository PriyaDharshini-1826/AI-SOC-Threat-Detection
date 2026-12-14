
import pandas as pd
from pathlib import Path

def generate_report(alerts, output_file="reports/threat_report.csv"):
    """Export detected security alerts as a CSV report."""

    if alerts.empty:
        print("No security alerts to report.")
        return

    output_path = Path(output_file)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    alerts.to_csv(output_path, index=False)

    print(f"Security report saved to: {output_path}")


if __name__ == "__main__":
    print("SOC Report Generator module is ready.")
