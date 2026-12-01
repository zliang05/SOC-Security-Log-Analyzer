from log_analyzer import (
    detect_brute_force,
    detect_success_after_failures,
    detect_password_spraying
)
from database import save_data
from visualizer import generate_visualizations
from report_generator import generate_report
import pandas as pd

#load the login records
def load_logs():
    file_path = "data/login_logs.csv"
    logs = pd.read_csv(file_path)

    #convert timestamps into daetime objects
    logs["timestamp"] = pd.to_datetime(logs["timestamp"])

    return logs

#analyze login activity 
def analyze_logs(logs):
    total_attempts = len(logs)
    successful_logins = len(logs[logs["status"] == "SUCCESS"])
    failed_logins = len(logs[logs["status"] == "FAILED"])

    #detect suspicious activity
    alerts = detect_brute_force(logs)
    success_alerts = detect_success_after_failures(logs)
    spraying_alerts = detect_password_spraying(logs)
    alerts.extend(success_alerts)
    alerts.extend(spraying_alerts)

    print("\n===== SOC SECURITY LOG ANALYZER =====")

    if alerts:
        for alert in alerts:
            print(f"Alert: {alert['alert']}")
            print(f"IP Address: {alert['ip_address']}")
            print(f"Failed Attempts: {alert['failed_attempts']}")
            print(f"Severity: {alert['severity']}\n")
    else:
        print("No suspicious activity detected.")

    #save login records and alerts to SQL database
    save_data(logs, alerts)

    #create visuals
    generate_visualizations(logs, alerts)

    #create report
    generate_report(logs, alerts)

def main():
    logs = load_logs()
    analyze_logs(logs)

if __name__ == "__main__":
    main()
