#!/usr/bin/env bash
# F9 end-to-end with the REAL client binary: build server + client, run the
# server isolated, then drive two real ./client processes (the live demo).
set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="$HERE/.."
PORT="${PORT:-9000}"

command -v python3 >/dev/null 2>&1 || { echo "SKIP: python3 not found"; exit 3; }

WORK="$(mktemp -d)"
SRV=0
cleanup() { [ "$SRV" -ne 0 ] && kill "$SRV" 2>/dev/null; rm -rf "$WORK"; }
trap cleanup EXIT

cp "$SRC/users.txt" "$WORK/users.txt"

echo "=== compile server + client (gcc -Wall) ==="
gcc -Wall -o "$WORK/server" "$SRC/server.c" "$SRC/crypto.c" || { echo "SERVER BUILD FAIL"; exit 2; }
gcc -Wall -o "$WORK/client" "$SRC/client.c" "$SRC/crypto.c" || { echo "CLIENT BUILD FAIL"; exit 2; }

STALE="$(lsof -nP -tiTCP:"$PORT" -sTCP:LISTEN 2>/dev/null || true)"
if [ -n "$STALE" ]; then
	echo "(killing stale listener(s) on $PORT: $STALE)"
	kill $STALE 2>/dev/null
	sleep 0.4
fi

echo "=== start server (port $PORT) ==="
( cd "$WORK" && exec ./server ) &
SRV=$!
sleep 0.4

echo "=== run real-client e2e ==="
python3 "$HERE/f9_client_e2e.py" "$PORT" "$WORK/client"
RC=$?
echo "=== result: exit code $RC ==="
exit $RC
