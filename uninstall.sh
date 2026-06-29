#!/bin/sh
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
LABEL="com.local.mac-traffic-monitor"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
INSTALL_DIR="${INSTALL_DIR:-$HOME/Library/Application Support/MacTrafficMonitor}"
UID_VALUE="$(id -u)"

launchctl bootout "gui/$UID_VALUE" "$PLIST" >/dev/null 2>&1 || true
rm -f "$PLIST"

PID_FILE="$SCRIPT_DIR/traffic-monitor.pid"
if [ -f "$PID_FILE" ]; then
  PID="$(cat "$PID_FILE" 2>/dev/null || true)"
  if [ -n "$PID" ]; then
    kill "$PID" >/dev/null 2>&1 || true
  fi
  rm -f "$PID_FILE"
fi

if [ "${1:-}" = "--purge" ]; then
  rm -rf "$INSTALL_DIR"
  rm -f "$SCRIPT_DIR/data/traffic.sqlite3" "$SCRIPT_DIR/data/traffic.sqlite3-shm" "$SCRIPT_DIR/data/traffic.sqlite3-wal"
  rm -rf "$SCRIPT_DIR/logs"
  echo "Uninstalled $LABEL and removed local data."
else
  rm -f "$INSTALL_DIR/traffic_monitor.py"
  echo "Uninstalled $LABEL. SQLite data was kept in $INSTALL_DIR/data."
fi
