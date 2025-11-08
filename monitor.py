#!/usr/bin/env python3
"""
monitor.py — Python-based keylogger detection monitor
------------------------------------------------------
Scans every few seconds for processes that have opened
keyboard/input device files (/dev/input/*) or fake test
devices (/tmp/fake_input_device). Writes JSON log lines
to detector.log for later analysis by analyzer.py
"""

import os
import time
import json
import subprocess
from datetime import datetime
from pathlib import Path

# === CONFIGURATION ===
OUTPUT_DIR = Path.cwd()
LOG_FILE = OUTPUT_DIR / "detector.log"
SCAN_INTERVAL = 5  # seconds between scans
WATCH_PATHS = ["/dev/input/*", "/tmp/fake_input_device"]  # add more if needed

def get_open_input_files():
    """
    Use 'lsof' to list processes with open handles to input devices.
    Returns a list of dictionaries.
    """
    entries = []
    try:
        # Build the command dynamically to include all watch paths
        cmd = ["lsof", "-nP"] + WATCH_PATHS
        result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        lines = result.stdout.splitlines()

        if len(lines) <= 1:
            return entries  # no results

        for line in lines[1:]:
            parts = line.split()
            if len(parts) < 9:
                continue
            pid, user, cmd, fd, typ, size, node, name = (
                parts[1],
                parts[2],
                parts[0],
                parts[3],
                parts[4],
                parts[6],
                parts[7],
                parts[-1],
            )

            entries.append({
                "timestamp": datetime.now().isoformat(),
                "pid": int(pid),
                "user": user,
                "cmd": cmd,
                "fd": fd,
                "path": name,
            })
    except Exception as e:
        print(f"[!] Error running lsof: {e}")

    return entries


def main():
    print("[+] Starting input device monitor (Ctrl+C to stop)...")
    print(f"[+] Logging to {LOG_FILE}")
    LOG_FILE.touch(exist_ok=True)

    while True:
        try:
            entries = get_open_input_files()
            with LOG_FILE.open("a") as f:
                for e in entries:
                    json.dump(e, f)
                    f.write("\n")

            time.sleep(SCAN_INTERVAL)
        except KeyboardInterrupt:
            print("\n[!] Monitor stopped by user.")
            break
        except Exception as e:
            print(f"[!] Unexpected error: {e}")
            time.sleep(2)


if __name__ == "__main__":
    main()
