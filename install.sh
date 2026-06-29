#!/bin/sh
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
LABEL="com.local.mac-traffic-monitor"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
INSTALL_DIR="${INSTALL_DIR:-$HOME/Library/Application Support/MacTrafficMonitor}"
RUNTIME_SCRIPT="$INSTALL_DIR/traffic_monitor.py"
PORT="${PORT:-8765}"
INTERVAL="${INTERVAL:-5}"
DB_PATH="${DB_PATH:-$INSTALL_DIR/data/traffic.sqlite3}"
UID_VALUE="$(id -u)"

mkdir -p "$INSTALL_DIR/data" "$INSTALL_DIR/logs" "$HOME/Library/LaunchAgents"

launchctl bootout "gui/$UID_VALUE" "$PLIST" >/dev/null 2>&1 || true

cp "$SCRIPT_DIR/traffic_monitor.py" "$RUNTIME_SCRIPT"
chmod 755 "$RUNTIME_SCRIPT" 2>/dev/null || true

if [ ! -f "$DB_PATH" ] && [ -f "$SCRIPT_DIR/data/traffic.sqlite3" ]; then
  cp "$SCRIPT_DIR/data/traffic.sqlite3" "$DB_PATH"
  sqlite3 "$DB_PATH" "DELETE FROM counter_state; DELETE FROM metadata WHERE key='last_sample_ts';" >/dev/null 2>&1 || true
fi

/usr/bin/python3 "$RUNTIME_SCRIPT" \
  --db "$DB_PATH" \
  write-plist \
  --path "$PLIST" \
  --port "$PORT" \
  --interval "$INTERVAL"

launchctl bootstrap "gui/$UID_VALUE" "$PLIST"
launchctl kickstart -k "gui/$UID_VALUE/$LABEL"

echo "Installed $LABEL"
echo "Dashboard: http://127.0.0.1:$PORT"
echo "Database: $DB_PATH"
echo "Runtime: $RUNTIME_SCRIPT"
