
from datetime import datetime

def generate_alert(source_ip, threat_level, message):
    """Generate a security threat alert."""

    alert = {
        "timestamp": datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        ),
        "source_ip": source_ip,
        "threat_level": threat_level,
        "message": message
    }

    return alert


if __name__ == "__main__":
    sample_alert = generate_alert(
        "192.168.1.11",
        "High",
        "Multiple failed login attempts detected"
    )

    print(sample_alert)
