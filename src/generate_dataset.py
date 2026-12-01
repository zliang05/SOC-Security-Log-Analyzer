
import pandas as pd
import random
from datetime import datetime, timedelta

def generate_dataset():
    random.seed(42)
    logs = []
    start_time = datetime(2026, 11, 30, 8, 0, 0)
    users = [
        "john", "mary", "bob", "alice", "james",
        "sarah", "michael", "emma", "david", "lisa",
        "alex", "jessica", "daniel", "olivia", "ryan",
        "chris", "amanda", "kevin", "sophia", "jason"
    ]
    devices = ["Windows", "Mac", "Linux"]

    #generate 970 normal login events
    for i in range(970):
        timestamp = start_time + timedelta(
            minutes=random.randint(0, 1439),
            seconds=random.randint(0, 59)
        )

        username = random.choice(users)
        ip_address = (
            f"192.168.{random.randint(1, 5)}."
            f"{random.randint(1, 254)}"
        )
        status = random.choices(
            ["SUCCESS", "FAILED"],
            weights=[90, 10]
        )[0]
        device = random.choice(devices)
        logs.append({
            "timestamp": timestamp,
            "username": username,
            "ip_address": ip_address,
            "status": status,
            "device": device
        })

    #scenario 1: brute-force attack
    for i in range(6):
        logs.append({
            "timestamp": start_time + timedelta(hours=2, minutes=i),
            "username": "target_user",
            "ip_address": "203.0.113.50",
            "status": "FAILED",
            "device": "Linux"
        })

    #scenario 2: successful login after repeated failures
    for i in range(5):
        logs.append({
            "timestamp": start_time + timedelta(hours=4, minutes=i),
            "username": "admin",
            "ip_address": "198.51.100.50",
            "status": "FAILED",
            "device": "Windows"
        })

    logs.append({
        "timestamp": start_time + timedelta(hours=4, minutes=5),
        "username": "admin",
        "ip_address": "198.51.100.50",
        "status": "SUCCESS",
        "device": "Windows"
    })

    #scenario 3: one IP attempting multiple accounts
    for username in ["john", "mary", "bob", "alice", "james"]:
        logs.append({
            "timestamp": start_time + timedelta(hours=6),
            "username": username,
            "ip_address": "203.0.113.75",
            "status": "FAILED",
            "device": "Linux"
        })

    #sort all events by timestamp
    logs.sort(key=lambda x: x["timestamp"])

    #save dataset
    df = pd.DataFrame(logs)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df.to_csv("data/login_logs.csv", index=False)
    print("Dataset successfully generated!")
    print(f"Total login events: {len(df)}")
    print(f"Successful logins: {len(df[df['status'] == 'SUCCESS'])}")
    print(f"Failed logins: {len(df[df['status'] == 'FAILED'])}")

if __name__ == "__main__":
    generate_dataset()
