
import pandas as pd


def detect_brute_force(logs):
    alerts = []
    failed_logs = logs[logs["status"] == "FAILED"]

    #group by IP address and username
    for (ip, username), group in failed_logs.groupby(
        ["ip_address", "username"]
    ):
        group = group.sort_values("timestamp")
        timestamps = group["timestamp"].tolist()

        #use a sliding five-minute window
        left = 0
        
        for right in range(len(timestamps)):

            while (
                timestamps[right] - timestamps[left]
                > pd.Timedelta(minutes=5)
            ):
                left += 1

            attempts = right - left + 1

            if attempts >= 5:
                alerts.append({
                    "ip_address": ip,
                    "username": username,
                    "failed_attempts": attempts,
                    "first_attempt": timestamps[left],
                    "last_attempt": timestamps[right],
                    "severity": "MEDIUM",
                    "alert": "Potential brute-force attack"
                })

                #only generate one brute-force alert
                #per IP and username in this analysis
                break

    return alerts


def detect_success_after_failures(logs):
    alerts = []

    for (ip, username), group in logs.groupby(
        ["ip_address", "username"]
    ):
        group = group.sort_values("timestamp")
        failed_times = []

        for _, event in group.iterrows():
            timestamp = event["timestamp"]

            if event["status"] == "FAILED":
                failed_times.append(timestamp)
            elif event["status"] == "SUCCESS":
                #remove failures older than five minutes
                failed_times = [
                    failure for failure in failed_times
                    if timestamp - failure <= pd.Timedelta(minutes=5)
                    and timestamp > failure
                ]

                if len(failed_times) >= 5:
                    alerts.append({
                        "ip_address": ip,
                        "username": username,
                        "failed_attempts": len(failed_times),
                        "first_attempt": min(failed_times),
                        "last_attempt": timestamp,
                        "severity": "HIGH",
                        "alert": (
                            "Successful login after repeated failures"
                        )
                    })

                    break

    return alerts

def detect_password_spraying(logs):
    alerts = []
    failed_logs = logs[logs["status"] == "FAILED"]

    for ip, group in failed_logs.groupby("ip_address"):
        group = group.sort_values("timestamp")
        timestamps = group["timestamp"].tolist()
        left = 0

        for right in range(len(group)):

            while (
                timestamps[right] - timestamps[left]
                > pd.Timedelta(minutes=10)
            ):
                left += 1

            window = group.iloc[left:right + 1]
            unique_users = window["username"].nunique()

            if unique_users >= 5:
                alerts.append({
                    "ip_address": ip,
                    "username": "Multiple accounts",
                    "failed_attempts": len(window),
                    "first_attempt": timestamps[left],
                    "last_attempt": timestamps[right],
                    "severity": "LOW",
                    "alert": "Potential password spraying attack"
                })

                break

    return alerts

