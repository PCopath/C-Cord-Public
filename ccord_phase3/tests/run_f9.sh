#!/usr/bin/env bash
# F9 broadcast TDD harness: build server.c, run it in an isolated temp dir
# (so the test never touches real users.txt / messages.txt), then drive two
# clients from Python and assert the live broadcast arrives.
#
#   RED  : current server.c is the Phase 2 fork build -> no MSG/broadcast -> FAIL
#   GREEN: after the select() refactor -> B receives the push -> PASS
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

echo "=== compile (gcc -Wall) ==="
gcc -Wall -o "$WORK/server" "$SRC/server.c" "$SRC/crypto.c" || { echo "BUILD FAIL"; exit 2; }

# free the port from any stale listener left by a previously crashed run
STALE="$(lsof -nP -tiTCP:"$PORT" -sTCP:LISTEN 2>/dev/null || true)"
if [ -n "$STALE" ]; then
	echo "(killing stale listener(s) on $PORT: $STALE)"
	kill $STALE 2>/dev/null
	sleep 0.4
fi

echo "=== start server (port $PORT, isolated dir $WORK) ==="
( cd "$WORK" && exec ./server ) &
SRV=$!
sleep 0.4

echo "=== run F9 broadcast test ==="
python3 "$HERE/f9_broadcast_test.py" "$PORT"
RC=$?

echo "=== result: exit code $RC ==="
exit $RC
