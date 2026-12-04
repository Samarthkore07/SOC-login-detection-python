from datetime import datetime

print("===================================")
print("       SOC LOGIN DETECTOR")
print("===================================")

events = []

# Read authentication logs
with open("auth.log", "r") as file:
    for line in file:

        if "Failed login" not in line:
            continue

        parts = line.strip().split()

        timestamp = datetime.strptime(
            parts[0] + " " + parts[1],
            "%Y-%m-%d %H:%M:%S"
        )

        username = parts[4].split("=")[1]
        ip = parts[5].split("=")[1]

        events.append((timestamp, username, ip))


print("\nSECURITY ANALYSIS")
print("=================")

# Analyze each IP
for ip in set(event[2] for event in events):

    ip_events = [
        event for event in events
        if event[2] == ip
    ]

    attempts = len(ip_events)

    first_time = ip_events[0][0]
    last_time = ip_events[-1][0]

    duration = last_time - first_time

    users = set(
        event[1]
        for event in ip_events
    )

    print("\nSource IP:", ip)
    print("Users:", ", ".join(users))
    print("Attempts:", attempts)
    print("Time Window:", duration)

    # Password spraying detection
    if len(users) >= 3:
        print("Severity: HIGH")
        print("ALERT: Possible password spraying!")

    # Brute-force detection
    elif attempts >= 5 and duration.total_seconds() <= 300:
        print("Severity: HIGH")
        print("ALERT: Possible brute-force attack!")

    elif attempts >= 3:
        print("Severity: MEDIUM")
        print("ALERT: Suspicious login activity")

    else:
        print("Severity: LOW")

print("\nAnalysis completed.")