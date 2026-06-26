#!/usr/bin/env python3
"""F11+F12 end-to-end over the wire: the server now requires a Diffie-Hellman
handshake and length-prefixed Caesar-encrypted frames. This drives it with the
ccord helper and proves login / info / broadcast / channel isolation all work
ENCRYPTED, and that a plaintext (no-handshake) client is rejected.
"""
import os
import socket
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ccord import CCord

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 9000
fails = []


def check(name, cond, detail=""):
    print(f"  [{'OK' if cond else 'XX'}] {name}" + (f" -- {detail}" if not cond else ""))
    if not cond:
        fails.append(name)


def main():
    # 1. handshake (in CCord.__init__) + encrypted LOGIN
    a = CCord(port=PORT)
    w = a.login("alice", "wonderland")
    check("encrypted LOGIN alice", bool(w) and w.startswith("OK Welcome, alice"), repr(w))

    # 2. a Phase-2 command, encrypted
    a.send("GET_INFO")
    info = a.recv()
    check("encrypted GET_INFO", bool(info) and 'INFO version="C-Cord v0.3' in info, repr(info))

    # 3. real-time broadcast across two encrypted sessions
    b = CCord(port=PORT)
    b.login("bob", "builder")
    a.recv_all(0.3); b.recv_all(0.3)                 # drop join-notice backlog
    a.send("MSG ola encriptada")
    got_b = b.recv_all(1.0)
    check("encrypted broadcast a->b",
          any("[#general] alice: ola encriptada" in m for m in got_b), repr(got_b))

    # 4. channel isolation, still encrypted
    c = CCord(port=PORT)
    c.login("ipg", "cybersec2026")
    c.send("JOIN #linux"); c.recv_all(0.3)
    a.send("JOIN #linux"); a.recv_all(0.3); b.recv_all(0.3)
    a.send("MSG secreto")
    got_c = c.recv_all(1.0)
    got_b = b.recv_all(0.6)
    check("isolation: #linux peer receives", any("[#linux] alice: secreto" in m for m in got_c), repr(got_c))
    check("isolation: #general peer does NOT", not any("secreto" in m for m in got_b), repr(got_b))

    a.close(); b.close(); c.close()

    # 5. negative: a plaintext client that skips the handshake cannot log in
    raw = socket.create_connection(("127.0.0.1", PORT), timeout=3)
    raw.settimeout(1.5)
    try:
        raw.recv(256)                                # consume the DH greeting
        raw.sendall(b"LOGIN alice wonderland\n")     # plaintext, no DH reply
        resp = raw.recv(256)
    except socket.timeout:
        resp = b""
    check("plaintext login rejected (no OK)", b"OK Welcome" not in resp, repr(resp))
    raw.close()

    if fails:
        print(f"\n[crypto-proto] FAIL ({len(fails)}): {fails}")
        sys.exit(1)
    print("\n[crypto-proto] PASS: encrypted login/info/broadcast/isolation; plaintext rejected")
    sys.exit(0)


main()
