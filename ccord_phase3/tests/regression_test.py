#!/usr/bin/env python3
"""Phase 2 command regression over the ENCRYPTED protocol (via the ccord
helper). Proves every request-response command still works after the F9-F14
refactor and crypto layer. Sessions run sequentially so no broadcast desyncs.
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


def ask(c, cmd, window=0.6):
    c.send(cmd)
    return " || ".join(c.recv_all(window))


def main():
    # 1) pre-auth REGISTER on its own connection
    c1 = CCord(port=PORT)
    check("REGISTER charlie", "OK Registered" in ask(c1, "REGISTER charlie secret"))
    c1.close()

    # 2) admin session: the full command surface
    a = CCord(port=PORT)
    check("LOGIN admin", a.login("admin", "admin123").startswith("OK Welcome, admin"))
    check("ECHO", "ECHO_RESP hello world" in ask(a, "ECHO hello world"))
    check("GET_INFO", 'INFO version="C-Cord v0.3' in ask(a, "GET_INFO"))
    check("APPROVE charlie", "approved" in ask(a, "APPROVE charlie"))
    check("LIST_ALL has charlie", "charlie" in ask(a, "LIST_ALL"))
    check("SEND alice", "Message stored for 'alice'" in ask(a, "SEND alice ola alice"))
    check("HISTORY", "admin -> alice: ola alice" in ask(a, "HISTORY"))
    check("DELETE_USER charlie", "deleted" in ask(a, "DELETE_USER charlie"))
    check("unknown -> ERR", "ERR Unknown command" in ask(a, "FOOBAR"))
    check("QUIT", "BYE" in ask(a, "QUIT"))
    a.close()

    # 3) alice picks up the stored message (deliver-once)
    al = CCord(port=PORT)
    check("LOGIN alice", al.login("alice", "wonderland").startswith("OK Welcome, alice"))
    check("CHECK_INBOX", "From admin: ola alice" in ask(al, "CHECK_INBOX"))
    al.close()

    # 4) auth guard: a command before LOGIN is refused
    g = CCord(port=PORT)
    check("pre-login guard", "FAIL Not authenticated" in ask(g, "GET_INFO"))
    g.close()

    if fails:
        print(f"\n[regression] FAIL: {fails}")
        sys.exit(1)
    print("\n[regression] PASS: all Phase 2 commands work encrypted")
    sys.exit(0)


main()
