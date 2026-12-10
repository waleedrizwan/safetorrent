#!/bin/bash
# Start the safetorrent GUI server (if it isn't running) and open it in an app window.
set -euo pipefail
export PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"
ROOT=$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)
PORT=${SAFETORRENT_PORT:-8765}
TOKEN_FILE="$HOME/.config/safetorrent/gui-token"
LOG="$HOME/Library/Logs/safetorrent-gui.log"

# Whether SafeTorrent's own server is on the port: 0 yes, 1 nothing is listening, 2
# something is, but it can't prove it knows the token. Any local user can listen on the
# port while the server is down, so the token goes only to a server that answers a fresh
# nonce with HMAC(token, nonce). The token is read inside Python, never put in argv.
server_state() {
  /usr/bin/python3 -I - "$TOKEN_FILE" "$PORT" <<'PY'
import hashlib, hmac, secrets, sys, urllib.request
nonce = secrets.token_hex(16)
try:
    with urllib.request.urlopen(f"http://127.0.0.1:{sys.argv[2]}/ping?nonce={nonce}", timeout=1) as r:
        answer = r.read(200).decode("ascii", "replace")
except Exception:
    sys.exit(1)
try:
    token = open(sys.argv[1]).read().strip()
except OSError:
    sys.exit(2)
proof = "safetorrent " + hmac.new(token.encode(), nonce.encode(), hashlib.sha256).hexdigest()
sys.exit(0 if hmac.compare_digest(answer, proof) else 2)
PY
}

start_server() {
  mkdir -p "$(dirname "$LOG")"
  nohup /usr/bin/python3 "$ROOT/gui/server.py" >>"$LOG" 2>&1 &
  for _ in $(seq 1 50); do
    server_state && return 0
    sleep 0.2
  done
  return 1
}

# POST to the API with the token. The token never goes on a command line (any local
# user can read those with ps): the header reaches curl on stdin.
api() {
  printf 'X-Safetorrent-Token: %s\n' "$(<"$TOKEN_FILE")" \
    | curl -fsS -m 5 -X POST -H @- -H 'Content-Type: application/json' --data "$2" "http://127.0.0.1:$PORT$1"
}

# The page gets a one-time code to trade for the token, not the token itself.
launch_code() {
  api /api/launch-code '{}' | /usr/bin/python3 -c 'import json, sys; print(json.load(sys.stdin)["code"])'
}

state=0; server_state || state=$?
if (( state == 2 )); then
  # An older SafeTorrent server of ours (from before this check) can't prove itself:
  # replace it (the VM keeps running). Anything else keeps the token.
  pkill -u "$(id -u)" -f "$ROOT/gui/server.py" 2>/dev/null \
    || { echo "Something else is using port $PORT, so SafeTorrent won't hand it its key. Quit it, or set SAFETORRENT_PORT." >&2; exit 1; }
  for _ in $(seq 1 25); do
    state=0; server_state || state=$?
    (( state == 1 )) && break
    sleep 0.2
  done
fi
if (( state != 0 )); then
  start_server || { echo "SafeTorrent's server didn't start; see $LOG" >&2; exit 1; }
fi
CODE=$(launch_code) || { echo "SafeTorrent's server didn't answer; see $LOG" >&2; exit 1; }
URL="http://127.0.0.1:$PORT/#c=$CODE"
# Windows (WSL forwards 127.0.0.1 to Windows): an Edge app window, else the default
# browser. The URL reaches PowerShell in an environment variable, never in the script.
if [[ "${SAFETORRENT_HOST_OS:-}" == wsl ]] || grep -qi microsoft /proc/sys/kernel/osrelease 2>/dev/null; then
  cd /mnt/c 2>/dev/null || true
  # shellcheck disable=SC2016  # PowerShell expands these
  ST_URL="$URL" WSLENV="ST_URL${WSLENV:+:$WSLENV}" exec powershell.exe -NoProfile -NonInteractive -Command \
    'try { Start-Process msedge -ArgumentList ("--app=" + $env:ST_URL), "--window-size=1280,860" -ErrorAction Stop } catch { Start-Process $env:ST_URL }'
fi
# A Chromium browser can show it as a standalone app window; otherwise use the default browser.
for app in "Google Chrome" "Brave Browser" "Microsoft Edge"; do
  if [[ -d "/Applications/$app.app" ]]; then
    exec open -na "$app" --args --app="$URL" --window-size=1280,860
  fi
done
exec open "$URL"
