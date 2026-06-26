#!/usr/bin/env python3
"""F9 real-time broadcast over the encrypted protocol (via ccord helper).
Two clients in the default channel: A sends MSG, B receives it pushed.
"""
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ccord import CCord

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 9000


def main():
    b = CCord(port=PORT); b.login("bob", "builder")
    a = CCord(port=PORT); a.login("alice", "wonderland")
    b.recv_all(0.3)                      # drop the join notice
    a.send("MSG merhaba")
    got = " || ".join(b.recv_all(1.5))
    a.close(); b.close()

    if "[#general] alice: merhaba" in got:
        print("[test] PASS: B received broadcast -> '[#general] alice: merhaba'")
        sys.exit(0)
    print(f"[test] FAIL: B never received the broadcast. B saw: {got!r}")
    sys.exit(1)


main()
