#!/usr/bin/env python3
"""F10 multi-channel isolation over the encrypted protocol (via ccord helper).

bob stays in #general; carol and alice JOIN #linux. When alice posts to
#linux, carol (same channel) receives it and bob (#general) must NOT.
"""
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ccord import CCord

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 9000


def main():
    bob = CCord(port=PORT); bob.login("bob", "builder")          # stays #general
    carol = CCord(port=PORT); carol.login("ipg", "cybersec2026")  # -> #linux
    alice = CCord(port=PORT); alice.login("alice", "wonderland")  # -> #linux

    carol.send("JOIN #linux")
    alice.send("JOIN #linux")
    bob.recv_all(0.4); carol.recv_all(0.4)                        # drain backlog

    alice.send("MSG secret")
    got_carol = " || ".join(carol.recv_all(1.2))
    got_bob = " || ".join(bob.recv_all(0.8))
    bob.close(); carol.close(); alice.close()

    carol_ok = "[#linux] alice: secret" in got_carol
    bob_leak = "secret" in got_bob
    if carol_ok and not bob_leak:
        print("[test] PASS: #linux message reached carol, isolated from bob")
        sys.exit(0)
    print(f"[test] FAIL: carol_received={carol_ok}, bob_leaked={bob_leak}")
    print(f"  carol saw: {got_carol!r}")
    print(f"  bob saw:   {got_bob!r}")
    sys.exit(1)


main()
