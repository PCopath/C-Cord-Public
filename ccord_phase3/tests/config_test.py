#!/usr/bin/env python3
"""F13/F14: CRYPTO_CONFIG (admin view), RSA_DEMO (asymmetric), and SET_CIPHER
switching new sessions from Caesar to XOR -- all over the encrypted wire.
recv_all + substring search tolerates interleaved join broadcasts.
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


def ask(client, cmd, window=0.6):
    client.send(cmd)
    return " || ".join(client.recv_all(window))


def main():
    admin = CCord(port=PORT)
    admin.login("admin", "admin123")

    # CRYPTO_CONFIG (admin) -- one line with every parameter
    cfg = ask(admin, "CRYPTO_CONFIG")
    check("CRYPTO_CONFIG reports all params",
          "active_symmetric=Caesar" in cfg and "DH p=2147483647" in cfg
          and "RSA e=17 n=3233" in cfg and "MAC=FNV-1a-16" in cfg, repr(cfg))

    # RSA_DEMO: 'H' must encrypt to the CORRECT 3000 and round-trip
    rsa = ask(admin, "RSA_DEMO Hi")
    check("RSA_DEMO: H->3000 and round-trips",
          " 3000" in rsa and 'decrypt: "Hi"' in rsa, repr(rsa))

    # non-admin is denied
    bob = CCord(port=PORT)
    bob.login("bob", "builder")
    denied = ask(bob, "CRYPTO_CONFIG")
    check("CRYPTO_CONFIG is admin-only", "Admin privileges required" in denied, repr(denied))

    # SET_CIPHER xor -> a brand-new session negotiates XOR and still works
    sc = ask(admin, "SET_CIPHER xor")
    check("SET_CIPHER xor accepted", "XOR" in sc, repr(sc))

    xclient = CCord(port=PORT)
    check("new session negotiated XOR", xclient.cipher == 1, f"cipher={xclient.cipher}")
    w = xclient.login("alice", "wonderland")
    check("XOR-session login works", bool(w) and w.startswith("OK Welcome, alice"), repr(w))
    info = ask(xclient, "GET_INFO")
    check("XOR-session command works", 'INFO version' in info, repr(info))

    ask(admin, "SET_CIPHER caesar")          # restore default for cleanliness
    admin.close(); bob.close(); xclient.close()

    if fails:
        print(f"\n[config] FAIL: {fails}")
        sys.exit(1)
    print("\n[config] PASS: CRYPTO_CONFIG + RSA_DEMO + SET_CIPHER(xor) all work")
    sys.exit(0)


main()
