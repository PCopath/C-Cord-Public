#!/usr/bin/env python3
"""F13 integrity: a frame with a corrupted byte fails the keyed MAC, so the
server rejects it and never broadcasts the tampered message.
"""
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ccord import CCord

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 9000
fails = []


def check(name, cond, detail=""):
    print(f"  [{'OK' if cond else 'XX'}] {name}" + (f" -- {detail}" if not cond else ""))
    if not cond:
        fails.append(name)


def main():
    a = CCord(port=PORT); a.login("alice", "wonderland")
    b = CCord(port=PORT); b.login("bob", "builder")
    a.recv_all(0.3); b.recv_all(0.3)

    # sanity: a valid message reaches bob
    a.send("MSG legitima")
    got = b.recv_all(0.8)
    check("valid MSG delivered", any("[#general] alice: legitima" in m for m in got), repr(got))

    # tamper: build a frame for "MSG hacked", flip a ciphertext byte, send raw
    frame = bytearray(a.frame(b"MSG hacked"))
    frame[5] ^= 0x01                       # index >=2 is encrypted payload
    a.send_raw(bytes(frame))
    a_reply = a.recv_all(0.8)              # server answers the sender with an error
    b_got = b.recv_all(0.8)               # bob must NOT receive the tampered message

    check("server flags integrity error to sender",
          any("Integrity check failed" in m for m in a_reply), repr(a_reply))
    check("tampered MSG NOT broadcast to bob",
          not any("hacked" in m for m in b_got), repr(b_got))

    a.close(); b.close()
    if fails:
        print(f"\n[integrity] FAIL: {fails}")
        sys.exit(1)
    print("\n[integrity] PASS: corrupted frame rejected, never delivered")
    sys.exit(0)


main()
