import re
from datetime import datetime, timedelta
from collections import defaultdict

# Configuration
LOG_FILE = "/var/log/auth.log"
THRESHOLD = 5
WINDOW_MINUTES = 10

def parse_log_line(line):
    """
    Parse a line from auth.log.
    Returns (timestamp, ip) on failed ssh logins.
    """
    if "Failed password" not in line:
        return None, None

    # Extract timestamp
    ts_str = line[:15]
    try:
        timestamp = datetime.strptime(ts_str, "%b %d %H:%M:%S")
    except ValueError:
        return None, None

    # Extract IP
    match = re.search(r"from (\d+\.\d+\.\d+\.\d+)", line)
    if not match:
        return None, None

    return timestamp, match.group(1)

def detect_bruteforce(entries):
    alerts = []
    # Sort by time (required for sliding window)
    entries.sort(key=lambda x: x[0])

    for i in range(len(entries)):
        start_time = entries[i][0]
        ip = entries[i][1]
        count = 1

        for j in range(i+1, len(entries)):
            time_diff = entries[j][0] - start_time
            if time_diff <= timedelta(minutes=WINDOW_MINUTES) and entries[j][1] == ip:
                count += 1
            elif time_diff > timedelta(minutes=WINDOW_MINUTES):
                break

        if count >= THRESHOLD:
            alerts.append((ip, count, start_time))

    return alerts

def main():
    events = []
    with open(LOG_FILE, "r") as f:
        for line in f:
            ts, ip = parse_log_line(line)
            if ts and ip:
                events.append((ts, ip))

    alerts = detect_bruteforce(events)

    print("\nBrute Force Detection Report\n")
    if alerts:
        for ip, count, ts in alerts:
            print(f"[ALERT] {ip} had {count} failed logins near {ts.strftime('%H:%M:%S')}")
    else:
        print("No brute-force patterns detected.")

if __name__ == "__main__":
    main()
