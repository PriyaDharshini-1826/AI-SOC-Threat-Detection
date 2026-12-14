
import sqlite3

DB_PATH = "database/security_logs.db"

def create_tables():
    """Create database tables for logs and alerts."""

    connection = sqlite3.connect(DB_PATH)
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS security_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            source_ip TEXT,
            username TEXT,
            status TEXT
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            source_ip TEXT,
            threat_level TEXT,
            message TEXT
        )
    """)

    connection.commit()
    connection.close()


def save_alert(alert):
    """Save a security alert into the database."""

    connection = sqlite3.connect(DB_PATH)
    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO alerts
        (timestamp, source_ip, threat_level, message)
        VALUES (?, ?, ?, ?)
    """, (
        alert["timestamp"],
        alert["source_ip"],
        alert["threat_level"],
        alert["message"]
    ))

    connection.commit()
    connection.close()


if __name__ == "__main__":
    create_tables()
    print("SOC database tables are ready.")
