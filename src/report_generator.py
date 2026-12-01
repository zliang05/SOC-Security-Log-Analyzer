
from datetime import datetime


def generate_report(logs, alerts):
    total = len(logs)
    successful = len(logs[logs["status"] == "SUCCESS"])
    failed = len(logs[logs["status"] == "FAILED"])
    failed_percentage = (failed / total * 100) if total else 0
    report = []

    report.append("SOC SECURITY INVESTIGATION REPORT")
    report.append("=" * 40)
    report.append(f"Generated: {datetime.now()}")
    report.append(f"Total Login Attempts: {total}")
    report.append(f"Successful Logins: {successful}")
    report.append(f"Failed Logins: {failed}")
    report.append(f"Failed Login Percentage: {failed_percentage:.2f}%")
    report.append("\nSECURITY ALERTS")
    report.append("=" * 40)

    if alerts:
        for alert in alerts:
            report.append(f"Alert: {alert['alert']}")
            report.append(f"IP Address: {alert['ip_address']}")
            report.append(f"Failed Attempts: {alert['failed_attempts']}")
            report.append(f"Severity: {alert['severity']}")
            report.append(
                "Recommendation: Investigate the source IP "
                "and review related authentication activity."
            )
            report.append("-" * 30)
    else:
        report.append("No suspicious activity detected.")

    report.append("\nINVESTIGATION SUMMARY")
    report.append("=" * 40)
    report.append(
        f"{len(alerts)} potential security alert(s) detected."
    )

    with open("reports/security_report.txt", "w") as file:
        file.write("\n".join(report))
        
    print("\nSecurity report successfully generated!")
