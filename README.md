🛡️ Keylogger Detection Tool for Linux
Author: Abhishek Pandey
Domain: Cloud Technology & Information Security
🎯 Project Aim

To design and develop a host-based Keylogger Detection Tool for Linux that continuously monitors running system processes, detects suspicious activities accessing keyboard input devices, and alerts the user through real-time notifications and email alerts.

🧠 Purpose

To identify and detect potential keylogger or malicious processes accessing keyboard input data.

To enhance Linux host-level security using process monitoring and behavioral analysis.

To notify users immediately via logs, desktop alerts, and email.

To demonstrate the practical implementation of threat detection and system monitoring.

⚙️ System Workflow

monitor.py (Real-time Monitor):

Watches running Linux processes.

Detects access to /dev/input/*, /tmp/*, or /var/tmp/*.

Logs activity in detector.log.

analyzer.py (Analyzer Engine):

Reads detector.log entries.

Flags suspicious or unusual behaviors.

Writes confirmed alerts to alerts.log.

Sends email + desktop notifications.

systemd Service + Timer:

Automates analyzer execution every 2 minutes.

Ensures continuous background detection.

🧩 Detection Rules
Condition	Meaning
Process running from /tmp, /dev/shm	Suspicious binary execution
Process accessing /dev/input/*	Possible keylogger
Process name contains keylog, kbd, steal, inputdump	Known malicious pattern
Process opens unexpected network sockets	Possible data exfiltration
💡 Example Demo
Step 1 — Start the Monitor
sudo ./monitor.py

Step 2 — Simulate Fake Keylogger
sudo touch /tmp/fake_input_device
bash -c 'exec 3</tmp/fake_input_device; sleep 600' &

Step 3 — Run Analyzer
./analyzer.py

Output:
ALERT: {"pid":13239,"cmd":"bash","path":"/tmp/fake_input_device","reasons":["running-from-tmp"]}
Analysis complete — alerts appended to /home/abhishek/keydetector/alerts.log
[+] Email alert sent to abhishek

Check Logs:
cat alerts.log

Check Mail:
mail


✅ Expected mail:

⚠️ Keylogger Alert Detected!
A suspicious process was found accessing keyboard input.
Check /home/abhishek/keydetector/alerts.log for details.

🧰 Tools & Technologies

Programming Languages: Python, Bash

Platform: Linux (Ubuntu)

Libraries: os, json, re, smtplib, email.mime.text

System Tools: lsof, ss, systemctl

Mail System: Postfix

Automation: systemd service & timer

Notifications: notify-send

📂 Project Folder Structure
keydetector/
├── monitor.py
├── analyzer.py
├── detector.log
├── alerts.log
├── seen.json
├── keyanalyzer.service
├── keyanalyzer.timer
└── README.md

🏁 Final Output

✅ Detects suspicious process
✅ Logs activity and alerts user
✅ Sends local email alert
✅ Runs automatically every 2 minutes

🧠 Conclusion

This project successfully demonstrates a lightweight, host-based intrusion detection system capable of identifying potential keylogger activity through process monitoring and behavior analysis.
It enhances Linux system security and provides real-time alerting and automation.

📬 Author

👤 Abhishek Pandey
📧 abhishek.pandey@adypu.edu.in

🎓 B.Tech — Cloud Technology and Information Security
