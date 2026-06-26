#!/usr/bin/env bash
# Generic TDD harness: build server.c, run it in an isolated temp dir, then
# run the given Python test against it. Reused by every ficha's tests.
#   usage: run_with_server.sh <path/to/test.py>
set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="$HERE/.."
PORT="${PORT:-9000}"
TEST="${1:?usage: run_with_server.sh <python_test.py>}"

command -v python3 >/dev/null 2>&1 || { echo "SKIP: python3 not found"; exit 3; }

WORK="$(mktemp -d)"
SRV=0
cleanup() { [ "$SRV" -ne 0 ] && kill "$SRV" 2>/dev/null; rm -rf "$WORK"; }
trap cleanup EXIT

cp "$SRC/users.txt" "$WORK/users.txt"

echo "=== compile (gcc -Wall) ==="
gcc -Wall -o "$WORK/server" "$SRC/server.c" "$SRC/crypto.c" || { echo "BUILD FAIL"; exit 2; }

# free the port from any stale listener left by a previously crashed run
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

echo "=== run $(basename "$TEST") ==="
python3 "$TEST" "$PORT"
RC=$?
echo "=== result: exit code $RC ==="
exit $RC
