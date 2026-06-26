#!/usr/bin/env python3
"""F9 end-to-end with the REAL client binaries (the live-demo scenario).

Client B logs in and stays connected; client A logs in and types a plain
line, which the upgraded client turns into a real-time MSG. B's select()
loop must DISPLAY that pushed line without B asking for it.

A background thread drains B's stdout so it can never pipe-stall, and B is
ended by closing its stdin (EOF -> clean exit via the client's EOF guard).
  argv[1] = port, argv[2] = path to compiled client binary
"""
import socket
import subprocess
import sys
import threading
import time

HOST = "127.0.0.1"
PORT = sys.argv[1] if len(sys.argv) > 1 else "9000"
CLIENT = sys.argv[2]
EXPECTED = "[#general] alice: merhaba dunya"


def wait_port(timeout=4.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection((HOST, int(PORT)), timeout=1).close()
            return True
        except OSError:
            time.sleep(0.1)
    return False


def drain(proc, sink):
    for line in proc.stdout:
        sink.append(line)


def main():
    if not wait_port():
        print("[e2e] FAIL: server never came up")
        sys.exit(1)

    # B logs in and stays; a thread keeps its stdout drained.
    b = subprocess.Popen([CLIENT, HOST, PORT], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         text=True, bufsize=1)
    b_out = []
    threading.Thread(target=drain, args=(b, b_out), daemon=True).start()
    b.stdin.write("1\nbob\nbuilder\n")
    b.stdin.flush()
    time.sleep(0.8)                       # let B reach its select() loop

    # A logs in, types a plain line (-> MSG), then quits. Output discarded.
    a = subprocess.Popen([CLIENT, HOST, PORT], stdin=subprocess.PIPE,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         text=True, bufsize=1)
    a.stdin.write("1\nalice\nwonderland\nmerhaba dunya\nquit\n")
    a.stdin.flush()
    try:
        a.wait(timeout=4)
    except subprocess.TimeoutExpired:
        a.kill()

    # poll B's captured output for the pushed chat line
    found = False
    deadline = time.time() + 2.5
    while time.time() < deadline:
        if any(EXPECTED in ln for ln in b_out):
            found = True
            break
        time.sleep(0.1)

    # close B's stdin -> EOF -> the client leaves cleanly (the bug fix)
    try:
        b.stdin.close()
    except OSError:
        pass
    try:
        b.wait(timeout=3)
    except subprocess.TimeoutExpired:
        b.kill()

    if found:
        print(f"[e2e] PASS: real client B displayed the push -> {EXPECTED!r}")
        sys.exit(0)
    print(f"[e2e] FAIL: B never displayed {EXPECTED!r}")
    print("--- B stdout ---")
    print("".join(b_out))
    sys.exit(1)


main()
