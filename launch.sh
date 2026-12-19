#!/usr/bin/env bash
# Wiretap app launcher.
#   launch.sh          start the dashboard (asks for your password) and open it in the browser
#                      - if it is already running, just open the browser
#   launch.sh --quit   stop it
# Extra arguments are passed to webdash.py, e.g.  launch.sh -i eth0

DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
PORT=8080
URL="http://127.0.0.1:$PORT/"
LOG="$DIR/captures/last-run.log"

running() { curl -sf --max-time 2 -o /dev/null "${URL}api/state"; }
notify()  { command -v notify-send >/dev/null && notify-send -i "$DIR/icon.svg" "Wiretap" "$1"; echo "$1" >&2; }
open_ui() { xdg-open "$URL" >/dev/null 2>&1 & }

if [ "$1" = "--quit" ]; then
    curl -sf --max-time 5 -X POST -H "Content-Type: application/json" -d '{"action":"quit"}' \
         "${URL}api/capture" >/dev/null && notify "Stopped." || notify "It was not running."
    exit 0
fi

if running; then
    open_ui
    exit 0
fi

if [ ! -x "$DIR/.venv/bin/python" ]; then
    notify "Missing Python environment. In a terminal run: cd \"$DIR\" && python3 -m venv .venv && .venv/bin/pip install -r requirements.txt"
    exit 1
fi

mkdir -p "$DIR/captures"
# setsid: no terminal attached, so pkexec shows the graphical password prompt
setsid pkexec "$DIR/.venv/bin/python" "$DIR/webdash.py" --no-browser --quiet-if-running --port "$PORT" "$@" \
    >"$LOG" 2>&1 < /dev/null &
PID=$!

for _ in $(seq 1 240); do               # up to 2 minutes, typing the password included
    if running; then
        open_ui
        exit 0
    fi
    if ! kill -0 "$PID" 2>/dev/null; then
        wait "$PID"; code=$?
        case $code in
            126|127) notify "Cancelled: your password is needed to capture network traffic." ;;
            *)       notify "Could not start (exit $code). Details in $LOG" ;;
        esac
        exit 1
    fi
    sleep 0.5
done
notify "Still starting… open $URL in a moment."
