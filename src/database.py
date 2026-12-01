import sqlite3

def initialize_database():
    connection = sqlite3.connect("security_logs.db")
    cursor = connection.cursor()

    #create login events table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS login_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            username TEXT,
            ip_address TEXT,
            status TEXT,
            device TEXT
        )
    """)

    #create security alerts table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS security_alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT,
            failed_attempts INTEGER,
            first_attempt TEXT,
            last_attempt TEXT,
            severity TEXT,
            alert TEXT
        )
    """)

    connection.commit()

    return connection

def save_data(logs, alerts):

    connection = initialize_database()

    cursor = connection.cursor()

    #refresh previous records so rerunning the program does not duplicate the same dataset.
    cursor.execute("DELETE FROM login_events")
    cursor.execute("DELETE FROM security_alerts")

    #insert login records
    for _, row in logs.iterrows():

        cursor.execute("""
            INSERT INTO login_events
            (timestamp, username, ip_address, status, device)
            VALUES (?, ?, ?, ?, ?)
        """, (
            str(row["timestamp"]),
            row["username"],
            row["ip_address"],
            row["status"],
            row["device"]
        ))

    #insert security alerts
    for alert in alerts:

        cursor.execute("""
            INSERT INTO security_alerts
            (ip_address, failed_attempts, first_attempt,
             last_attempt, severity, alert)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            alert["ip_address"],
            alert["failed_attempts"],
            str(alert["first_attempt"]),
            str(alert["last_attempt"]),
            alert["severity"],
            alert["alert"]
        ))

    connection.commit()
    connection.close()

    print("\nDatabase successfully updated!")
