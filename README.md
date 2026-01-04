---
# 🔐 Brute Force Detection Script — Log-Based Detection (Python)

## 📖 Overview

This project demonstrates a **log-based brute-force detection mechanism** built using Python. The script analyses authentication logs to identify patterns of repeated failed login attempts that may indicate a brute-force or password-guessing attack.

The objective of this project is to showcase **detection engineering fundamentals**, including log parsing, pattern recognition, threshold-based alerting, and security-focused reasoning commonly used by SOC and Security Analysts.
---

## 🎯 Objectives

- Analyse authentication logs for failed login attempts
- Identify suspicious patterns indicative of brute-force attacks
- Detect repeated failures from the same source within a defined time window
- Generate clear, human-readable alerts for investigation

---

## 🧠 Detection Logic

The detection logic follows a simple but realistic SOC approach:

1. Read authentication log entries
2. Identify failed login events
3. Extract source IP addresses and timestamps
4. Group failed attempts by IP address
5. Count attempts within a configurable time window
6. Trigger an alert if the defined threshold is exceeded

This logic mirrors how brute-force detections are implemented in SIEM platforms using correlation rules.

---

## 🧪 Data Source

- **Log Type:** Linux authentication logs
- **Example File:** `/var/log/auth.log`
- **Relevant Events:** SSH failed login attempts

Example log entry:

```
Failed password for invalid user admin from 192.168.1.50 port 56214 ssh2
```

---

## 🛠 Tools & Technologies

- **Language:** Python 3
- **Libraries Used:**

  - `re` (log parsing)
  - `datetime` (time-based analysis)
  - `collections` (data grouping)

- **Environment:** Linux (or simulated log file)

---

## ⚙️ How the Script Works

- Failed login entries are parsed from the log file
- Source IP addresses are extracted using pattern matching
- Events are grouped and analysed within a defined time window
- IP addresses exceeding the failure threshold are flagged
- Alerts are printed to the console for analyst review

This approach focuses on **behavioural patterns**, not individual events.

---

## 🚨 Example Alert Output

```
Brute Force Detection Report

[ALERT] 192.168.1.50 had 7 failed login attempts within 10 minutes
[ALERT] 10.0.0.15 had 6 failed login attempts within 10 minutes
```

---

## 📂 Project Structure

```
Brute-Force-Detection/
├── detect_bruteforce.py
└── README.md
```

---

## 🧠 Security Relevance

Brute-force attacks are one of the most common initial access techniques. Detecting repeated failed authentication attempts is a core responsibility of SOC teams and is often implemented as:

- SIEM correlation rules
- EDR behavioural detections
- Custom detection scripts

This project demonstrates an understanding of how such detections are designed and why they matter.

---

## 🔧 Configuration Options

The following parameters can be adjusted in the script:

- **Failure Threshold:** Number of failed attempts before alerting
- **Time Window:** Duration in which attempts are counted
- **Log File Path:** Location of authentication logs

These options allow the detection to be tuned based on environment and risk tolerance.

---

## ⚠️ Limitations

- This script is designed for educational and lab purposes
- It does not actively block attackers
- Logs must be available and readable by the script
- Time zone and log rotation considerations are not handled

---

## 📘 Conclusion

This project highlights fundamental detection engineering concepts by implementing a brute-force detection mechanism using Python. By analysing authentication logs and identifying suspicious patterns, the script demonstrates how early indicators of attack activity can be detected and escalated for further investigation.

The approach reflects real-world SOC workflows and complements SIEM-based detections with hands-on analytical reasoning.

---

## 🔮 Future Improvements (Optional)

- Add alert output to a file or CSV
- Support Windows Event Logs
- Introduce command-line arguments for thresholds
- Integrate with SIEM or alerting systems
- Add automatic IP blocking (fail2ban-style logic)

---
