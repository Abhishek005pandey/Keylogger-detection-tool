#!/usr/bin/env python3
"""
analyzer.py — Keylogger Detection Analyzer
-------------------------------------------
Reads detector.log created by monitor.py, checks for
suspicious processes, and appends alerts to alerts.log.
Also sends email and desktop notifications on detection.
"""

import json
import os
import re
import smtplib
from email.mime.text import MIMEText
from pathlib import Path

# === CONFIGURATION ===
BASE_DIR = Path(__file__).resolve().parent
DETECTOR_LOG = BASE_DIR / "detector.log"
ALERTS_LOG = BASE_DIR / "alerts.log"
SEEN_FILE = BASE_DIR / "seen.json"

# === Helper Functions ===
def suspicious_path(path: str) -> bool:
    """Detects suspicious file paths (like /tmp or /dev/input)."""
    if not path:
        return False
    suspicious_dirs = ["/tmp", "/dev/shm", "/var/tmp", "/dev/input"]
    return any(path.startswith(p) for p in suspicious_dirs)

def is_whitelisted(cmd: str, path: str) -> bool:
    """Whitelist common legitimate processes."""
    whitelist_cmds = ["Xorg", "gnome-shell", "ibus", "systemd-logind", "pipewire"]
    whitelist_paths = ["/usr/bin", "/usr/lib", "/dev/pts"]
    return any(c in cmd for c in whitelist_cmds) or any(path.startswith(p) for p in whitelist_paths)

def has_network_connections(pid: int) -> bool:
    """Checks if process has open network sockets."""
    try:
        output = os.popen(f"ss -tunap | grep 'pid={pid}'").read()
        return bool(output.strip())
    except Exception:
        return False

# === MAIN ANALYZER LOGIC ===
def analyze():
    if not DETECTOR_LOG.exists():
        print("[!] No detector.log found. Run monitor.py first.")
        return

    # Load previous seen entries to avoid duplicates
    seen = {}
    if SEEN_FILE.exists():
        try:
            seen = json.loads(SEEN_FILE.read_text())
        except Exception:
            seen = {}

    with open(DETECTOR_LOG) as src, open(ALERTS_LOG, "a") as al:
        for line in src:
            try:
                rec = json.loads(line.strip())
            except Exception:
                continue

            pid = rec.get("pid")
            cmd = rec.get("cmd", "")
            path = rec.get("path", "")
            if not pid or str(pid) in seen:
                continue

            reasons = []
            if is_whitelisted(cmd, path):
                continue
            if suspicious_path(path):
                reasons.append("running-from-tmp")
            if has_network_connections(pid):
                reasons.append("has-network-sockets")
            if re.search(r"keylog|key-?logger|steal|kbd|inputdump", cmd, re.I):
                reasons.append("suspicious-name")

            if reasons:
                alert = {
                    "timestamp": rec.get("timestamp"),
                    "pid": pid,
                    "cmd": cmd,
                    "path": path,
                    "user": rec.get("user"),
                    "reasons": reasons,
                }
                al.write(json.dumps(alert) + "\n")
                print("ALERT:", json.dumps(alert))

            seen[str(pid)] = True

    # Save updated seen list
    SEEN_FILE.write_text(json.dumps(seen, indent=2))
    print("Analysis complete — alerts appended to", ALERTS_LOG)

    # === Optional Alert Notification ===
    os.system('notify-send "⚠️ Keylogger Alert" "Suspicious process detected. Check alerts.log for details."')

    # === Email Alert ===
    SEND_EMAIL = True
    TO_EMAIL = "abhishek"  # local mailbox user
    FROM_EMAIL = "root@localhost"

    if SEND_EMAIL:
        msg = MIMEText(
            "⚠️ Keylogger Alert Detected!\n\nA suspicious process was found accessing keyboard input.\n\nCheck /home/abhishek/keydetector/alerts.log for details."
        )
        msg["Subject"] = "⚠️ Keylogger Alert Detected"
        msg["From"] = FROM_EMAIL
        msg["To"] = TO_EMAIL

        try:
            s = smtplib.SMTP("localhost")
            s.send_message(msg)
            s.quit()
            print("[+] Email alert sent to", TO_EMAIL)
        except Exception as e:
            print("[!] Failed to send email:", e)

# === ENTRY POINT ===
if __name__ == "__main__":
    analyze()
