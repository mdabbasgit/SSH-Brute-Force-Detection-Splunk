import re
import time
from collections import Counter
from datetime import datetime

THRESHOLD = 5
LOG_FILE = "ssh_real.log"
alerted = set()

print("SSH SECURITY MONITORING STARTED")
print("Checking logs every 10 seconds...")
print("Press Ctrl+C to stop.\n")

try:
    while True:
        attempts = Counter()

        with open(LOG_FILE, "r", encoding="utf-8") as file:
            for line in file:
                if "sshd[" in line and "Failed password for" in line:
                    ip = re.search(r"from (\S+)", line)

                    if ip:
                        timestamp = datetime.strptime(
                            "2026 " + line[:15],
                            "%Y %b %d %H:%M:%S"
                        )

                        window = timestamp.replace(
                            minute=timestamp.minute // 5 * 5,
                            second=0
                        )

                        attempts[(ip.group(1), window)] += 1

        for (ip, window), count in attempts.items():
            if count >= THRESHOLD and (ip, window) not in alerted:
                message = (
                    f"ALERT: Possible SSH Brute-Force Attack! "
                    f"IP: {ip} | Attempts: {count} | Window: {window}"
                )

                print(message, flush=True)

                with open("alerts.log", "a", encoding="utf-8") as log:
                    log.write(message + "\n")

                alerted.add((ip, window))

        print(f"[{datetime.now():%H:%M:%S}] Log check completed.")
        time.sleep(10)

except KeyboardInterrupt:
    print("\nSecurity monitoring stopped.")
