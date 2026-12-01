
import matplotlib.pyplot as plt
import os


def generate_visualizations(logs, alerts):
    os.makedirs("visualizations", exist_ok=True)

    #chart 1: Login Status
    status_counts = logs["status"].value_counts()
    plt.figure(figsize=(8, 5))
    plt.bar(
        status_counts.index,
        status_counts.values
    )
    plt.title("Login Success vs Failure")
    plt.xlabel("Login Status")
    plt.ylabel("Number of Attempts")
    plt.tight_layout()
    plt.savefig("visualizations/login_summary.png")
    plt.close()

    #chart 2: Failed Logins by IP
    failed_logs = logs[logs["status"] == "FAILED"]
    ip_counts = failed_logs["ip_address"].value_counts().head(10)
    plt.figure(figsize=(10, 5))
    plt.bar(
        ip_counts.index,
        ip_counts.values
    )
    plt.title("Top 10 IPs by Failed Login Attempts")
    plt.xlabel("IP Address")
    plt.ylabel("Failed Attempts")
    plt.xticks(rotation=45)
    plt.tight_layout()
    plt.savefig("visualizations/failed_logins.png")
    plt.close()

    #chart 3: Alerts by Type
    alert_types = {}

    for alert in alerts:
        name = alert["alert"]
        alert_types[name] = alert_types.get(name, 0) + 1

    plt.figure(figsize=(10, 5))

    if alert_types:
        plt.bar(
            alert_types.keys(),
            alert_types.values()
        )
        plt.xticks(rotation=20, ha="right")
    else:
        plt.text(0.5, 0.5, "No alerts detected", ha="center")

    plt.title("Security Alerts by Type")
    plt.ylabel("Number of Alerts")
    plt.tight_layout()
    plt.savefig("visualizations/alerts_by_type.png")
    plt.close()

    #chart 4: Alerts by Severity
    severity_order = {"HIGH", "MEDIUM", "LOW"}
    severity_counts = {
        severity: sum(
            1 for alert in alerts
            if alert["severity"] == severity
        )
        for severity in severity_order
    }
    plt.figure(figsize=(8, 5))
    plt.bar(
        severity_counts.keys(),
        severity_counts.values()
    )
    plt.title("Security Alerts by Severity")
    plt.xlabel("Severity")
    plt.ylabel("Number of Alerts")
    plt.tight_layout()
    plt.savefig("visualizations/security_alerts.png")
    plt.close()
    print("\nSOC dashboard visualizations generated!")
