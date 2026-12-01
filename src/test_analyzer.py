
import pandas as pd
import sys
import os

#allow tests to import files from src
sys.path.insert(
    0,
    os.path.abspath(os.path.join(os.path.dirname(__file__), "../src"))
)

from log_analyzer import (
    detect_brute_force,
    detect_success_after_failures,
    detect_password_spraying
)

def create_logs(statuses):
    return pd.DataFrame({
        "timestamp": pd.date_range(
            start="2026-11-30 09:00:00",
            periods=len(statuses),
            freq="min"
        ),
        "username": ["alice"] * len(statuses),
        "ip_address": ["192.0.2.10"] * len(statuses),
        "status": statuses,
        "device": ["Windows"] * len(statuses)
    })

def test_brute_force_detected():
    logs = create_logs([
        "FAILED", "FAILED", "FAILED",
        "FAILED", "FAILED"
    ])
    alerts = detect_brute_force(logs)

    assert len(alerts) == 1

def test_fewer_than_five_failures():
    logs = create_logs([
        "FAILED", "FAILED", "FAILED"
    ])
    alerts = detect_brute_force(logs)

    assert len(alerts) == 0


def test_success_after_failures():
    logs = create_logs([
        "FAILED", "FAILED", "FAILED",
        "FAILED", "FAILED", "SUCCESS"
    ])
    alerts = detect_success_after_failures(logs)

    assert len(alerts) == 1


def test_normal_login():
    logs = create_logs([
        "SUCCESS", "SUCCESS", "SUCCESS"
    ])
    alerts = detect_success_after_failures(logs)

    assert len(alerts) == 0


def test_failures_outside_five_minute_window():
    logs = pd.DataFrame({
        "timestamp": pd.to_datetime([
            "2026-11-30 09:00:00",
            "2026-11-30 09:02:00",
            "2026-11-30 09:04:00",
            "2026-11-30 09:06:00",
            "2026-11-30 09:08:00"
        ]),
        "username": ["alice"] * 5,
        "ip_address": ["192.0.2.10"] * 5,
        "status": ["FAILED"] * 5,
        "device": ["Windows"] * 5
    })
    alerts = detect_brute_force(logs)

    assert len(alerts) == 0


def test_different_users_are_separated():
    logs = create_logs([
        "FAILED", "FAILED", "FAILED"
    ])
    logs.loc[0, "username"] = "alice"
    logs.loc[1, "username"] = "bob"
    logs.loc[2, "username"] = "charlie"
    alerts = detect_brute_force(logs)

    assert len(alerts) == 0


def test_password_spraying_detected():
    logs = pd.DataFrame({
        "timestamp": pd.date_range(
            start="2026-11-30 09:00:00",
            periods=5,
            freq="min"
        ),
        "username": [
            "john", "mary", "bob", "alice", "james"
        ],
        "ip_address": ["203.0.113.75"] * 5,
        "status": ["FAILED"] * 5,
        "device": ["Linux"] * 5
    })
    alerts = detect_password_spraying(logs)

    assert len(alerts) == 1
    assert alerts[0]["severity"] == "LOW"


def test_password_spraying_not_detected():
    logs = pd.DataFrame({
        "timestamp": pd.date_range(
            start="2026-11-30 09:00:00",
            periods=5,
            freq="min"
        ),
        "username": [
            "john", "mary", "bob", "alice", "james"
        ],
        "ip_address": ["203.0.113.75"] * 5,
        "status": [
            "SUCCESS", "SUCCESS", "FAILED",
            "SUCCESS", "SUCCESS"
        ],
        "device": ["Linux"] * 5
    })
    alerts = detect_password_spraying(logs)

    assert len(alerts) == 0

