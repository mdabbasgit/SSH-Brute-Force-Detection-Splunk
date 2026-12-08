# SSH Brute-Force Detection with Splunk

A hands-on SOC lab for detecting SSH authentication failures using Splunk and Python.
![Splunk Dashboard](./splunk-dashboard.png.png)

*SSH authentication monitoring using genuine Linux log data.*

## Overview

I built this project to understand how a SOC analyst investigates repeated authentication failures. I started with sample logs in Splunk before setting up an isolated virtual lab to collect actual SSH authentication events.

## Lab environment

| Machine | IP address | Role |
| --- | --- | --- |
| Kali Linux | 192.168.20.128 | SSH client |
| Metasploitable 2 | 192.168.20.129 | SSH server |
| Windows | 192.168.20.1 | Splunk and Python |

Both virtual machines were connected through a VMware host-only network. Nmap confirmed OpenSSH running on TCP port 22.

![SSH Detection Lab Architecture](./lab-architecture.png)

*Lab architecture showing manual log export, Splunk analysis and Python-based alerting.*

### SSH service identification

![Nmap SSH Service Identification](./nmap-scan.png)

Nmap confirmed OpenSSH 4.7p1 running on TCP port 22 within the isolated virtual lab.

## Detection rule

Five or more failed SSH login attempts from the same source IP within a fixed five-minute interval are flagged as suspicious.

```spl
index=ssh_real "Failed password for"
| rex "from (?<src_ip>\S+)"
| bin _time span=5m
| stats count as failed_attempts by _time src_ip
| where failed_attempts>=5
```

The dashboard contains five panels covering authentication failures, source IP activity, login timelines and detection status.

## Python alerting

Splunk Free did not support scheduled alerting, so I implemented a separate Python monitor.

The script checks the exported authentication log every ten seconds, generates threshold-based alerts and saves them to `alerts.log`. Duplicate alerts are suppressed during each monitoring session.

## Test results

| Test | Failed attempts | Result |
| --- | ---: | --- |
| Genuine authentication logs | 4 | Below threshold |
| Synthetic test logs | 6 | Alert generated |
| Continuous monitoring | Every 10 seconds | Passed |
| Duplicate alert suppression | Repeated checks | Passed |

The following alert was generated during synthetic testing:

```text
ALERT: Possible SSH Brute-Force Attack!
IP: 192.168.20.128
Attempts: 6
Window: 2026-12-08 05:55:00
```
### Positive detection test

![Python Automated Alert](./python-alert.png)

Six synthetic authentication failures triggered an alert. Subsequent monitoring cycles did not generate duplicate alerts during the same session.

### Negative detection test

![Python Negative Detection Test](./python-negative-test.png)

Four genuine SSH authentication failures remained below the configured detection threshold.

## Run locally

Python 3 is required. No additional packages are needed.

```bash
git clone https://github.com/mdabbasgit/SSH-Brute-Force-Detection-Splunk.git
cd SSH-Brute-Force-Detection-Splunk
python ssh_monitor_test.py
```

Press Ctrl+C to stop monitoring.

On Windows, inspect the generated alerts:

```cmd
type alerts.log
```

To monitor genuine authentication logs, provide an exported `ssh_real.log` file and run:

```bash
python ssh_alert.py
```

## Repository contents

| File | Purpose |
| --- | --- |
| ssh_alert.py | Authentication log monitor |
| ssh_monitor_test.py | Synthetic alert testing |
| ssh_test.log | Synthetic authentication events |

## MITRE ATT&CK

[T1110.001 — Password Guessing](https://attack.mitre.org/techniques/T1110/001/)

## Limitations

The Python monitor checks a local exported log rather than receiving live server events. The timestamp parser assumes 2026 syslog timestamps, and the current detection rule uses fixed time buckets.

My next improvement would be automated log forwarding and sliding-window detection.

## License

[MIT](./LICENSE)
