from collections import Counter


def detect_brute_force(events, threshold=5):
    failed_attempts = Counter()

    for event in events:
        if event["event_type"] == "failed_login":
            ip = event["source_ip"]
            failed_attempts[ip] += 1

    alerts = []

    for ip, count in failed_attempts.items():
        if count >= threshold:
            alerts.append({
                "alert": "Possible Brute Force Attack",
                "source_ip": ip,
                "failed_attempts": count,
                "severity": "HIGH"
            })

    return alerts


# Sample login events for testing
sample_events = [
    {"event_type": "failed_login", "source_ip": "192.168.1.10"},
    {"event_type": "failed_login", "source_ip": "192.168.1.10"},
    {"event_type": "failed_login", "source_ip": "192.168.1.10"},
    {"event_type": "failed_login", "source_ip": "192.168.1.10"},
    {"event_type": "failed_login", "source_ip": "192.168.1.10"},
    {"event_type": "successful_login", "source_ip": "192.168.1.20"},
]

# Run detection
alerts = detect_brute_force(sample_events)

print("SOC-X Detection Engine")
print("----------------------")

if alerts:
    for alert in alerts:
        print("\nALERT DETECTED")
        for key, value in alert.items():
            print(f"{key}: {value}")
else:
    print("No suspicious activity detected.")