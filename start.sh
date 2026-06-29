#!/bin/sh
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
LABEL="com.local.mac-traffic-monitor"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
PORT="${PORT:-8765}"
INTERVAL="${INTERVAL:-5}"
DB_PATH="${DB_PATH:-$SCRIPT_DIR/data/traffic.sqlite3}"
UID_VALUE="$(id -u)"
PID_FILE="$SCRIPT_DIR/traffic-monitor.pid"

mkdir -p "$SCRIPT_DIR/data" "$SCRIPT_DIR/logs"

if [ -f "$PLIST" ]; then
  if ! launchctl print "gui/$UID_VALUE/$LABEL" >/dev/null 2>&1; then
    launchctl bootstrap "gui/$UID_VALUE" "$PLIST"
  fi
  launchctl kickstart -k "gui/$UID_VALUE/$LABEL"
  echo "Started $LABEL with launchd"
  echo "Dashboard: http://127.0.0.1:$PORT"
  exit 0
fi

if [ -f "$PID_FILE" ]; then
  PID="$(cat "$PID_FILE" 2>/dev/null || true)"
  if [ -n "$PID" ] && kill -0 "$PID" >/dev/null 2>&1; then
    echo "Already running as PID $PID"
    echo "Dashboard: http://127.0.0.1:$PORT"
    exit 0
  fi
fi

nohup /usr/bin/python3 "$SCRIPT_DIR/traffic_monitor.py" \
  --db "$DB_PATH" \
  run \
  --host 127.0.0.1 \
  --port "$PORT" \
  --interval "$INTERVAL" \
  >> "$SCRIPT_DIR/logs/traffic-monitor.out.log" \
  2>> "$SCRIPT_DIR/logs/traffic-monitor.err.log" &

echo "$!" > "$PID_FILE"
echo "Started background monitor as PID $(cat "$PID_FILE")"
echo "Dashboard: http://127.0.0.1:$PORT"
