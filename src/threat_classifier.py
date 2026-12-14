
def classify_threat(failed_attempts, is_anomaly):
    """Classify suspicious login activity by threat level."""

    if failed_attempts >= 10 and is_anomaly:
        return "Critical"

    elif failed_attempts >= 5 or is_anomaly:
        return "High"

    elif failed_attempts >= 3:
        return "Medium"

    else:
        return "Low"


if __name__ == "__main__":
    print("SOC Threat Classifier module is ready.")
