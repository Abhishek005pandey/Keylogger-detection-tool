#!/usr/bin/env bash
# monitor.sh - poll lsof for /dev/input usage and log JSON lines

OUT_DIR="$(pwd)"
LOG_FILE="$OUT_DIR/detector.log"
INTERVAL=5   # seconds between polls

# Ensure log exists
mkdir -p "$OUT_DIR"
touch "$LOG_FILE"

while true; do
  ts=$(date -Iseconds)
  # lsof may require sudo; run as root for full visibility
  lsof -nP /dev/input/* 2>/dev/null | awk 'NR>1 {printf "%s|%s|%s|%s|%s|%s|%s\n", $2,$3,$1,$4,$5,$7,$9}' | while IFS='|' read -r pid user cmd fd type size node name; do
    # Build a small JSON record per row
    jq -n --arg ts "$ts" --arg pid "$pid" --arg user "$user" --arg cmd "$cmd" --arg fd "$fd" --arg name "$name" '{timestamp:$ts, pid:$pid|tonumber, user:$user, cmd:$cmd, fd:$fd, path:$name}' >> "$LOG_FILE"
  done

  # Sleep before next poll
  sleep "$INTERVAL"
done
