"""Test helper that speaks the C-Cord encrypted/framed protocol.

Mirrors crypto.c exactly: Diffie-Hellman handshake, the dh_derive_key byte
fold, the Caesar cipher, and the 2-byte-big-endian length framing. Lets the
Python tests drive the encrypted server the same way the real client does.
"""
import os
import socket
import time


def derive_key(shared):
    """Same fold as crypto.c dh_derive_key()."""
    k = (shared ^ (shared >> 8) ^ (shared >> 16) ^
         (shared >> 24) ^ (shared >> 32)) & 0xFF
    return k if k else 0x2A


def mac16(buf, key):
    """Same keyed FNV-1a as crypto.c mac16()."""
    h = ((2166136261 ^ key) * 16777619) & 0xFFFFFFFF
    for b in buf:
        h = ((h ^ b) * 16777619) & 0xFFFFFFFF
    return (h ^ (h >> 16)) & 0xFFFF


def cipher(block, key, method):
    """Caesar (method 0) or XOR-keystream (method 1). XOR is self-inverse, so
    the same call decrypts; Caesar needs the opposite sign, see decipher()."""
    if method == 1:
        return bytes((b ^ ((key + i) & 0xFF)) & 0xFF for i, b in enumerate(block))
    return bytes((b + key) & 0xFF for b in block)


def decipher(block, key, method):
    if method == 1:
        return bytes((b ^ ((key + i) & 0xFF)) & 0xFF for i, b in enumerate(block))
    return bytes((b - key) & 0xFF for b in block)


class CCord:
    def __init__(self, host="127.0.0.1", port=9000, timeout=3.0, retries=40):
        last = None
        self.s = None
        for _ in range(retries):
            try:
                self.s = socket.create_connection((host, port), timeout=timeout)
                break
            except OSError as exc:
                last = exc
                time.sleep(0.1)
        if self.s is None:
            raise RuntimeError(f"connect failed: {last}")
        self.s.settimeout(timeout)
        self.buf = b""
        self.key = 0
        self.cipher = 0
        self._handshake()

    # ---- handshake (plaintext, before the key exists) ----
    def _read_plain_line(self):
        while b"\n" not in self.buf:
            chunk = self.s.recv(4096)
            if not chunk:
                raise RuntimeError("EOF during handshake")
            self.buf += chunk
        line, self.buf = self.buf.split(b"\n", 1)
        return line.decode(errors="replace")

    def _handshake(self):
        parts = self._read_plain_line().split()       # "DH p g serverPub cipher"
        assert parts and parts[0] == "DH", f"bad greeting: {parts!r}"
        p, g, spub = int(parts[1]), int(parts[2]), int(parts[3])
        self.cipher = int(parts[4]) if len(parts) > 4 else 0
        secret = 2 + (int.from_bytes(os.urandom(8), "big") % (p - 3))
        cpub = pow(g, secret, p)
        self.s.sendall(f"DH {cpub}\n".encode())        # plaintext reply
        self.key = derive_key(pow(spub, secret, p))    # leftover bytes are frames

    # ---- framed + encrypted traffic ----
    def frame(self, payload):
        """Build a wire frame: [len][ cipher(payload || 2-byte MAC) ]."""
        mac = mac16(payload, self.key)
        block = payload + bytes([(mac >> 8) & 0xFF, mac & 0xFF])
        enc = cipher(block, self.key, self.cipher)
        return bytes([(len(enc) >> 8) & 0xFF, len(enc) & 0xFF]) + enc

    def send(self, text):
        self.s.sendall(self.frame(text.encode()))

    def send_raw(self, raw):
        """Send pre-built bytes verbatim (for crafting a tampered frame)."""
        self.s.sendall(raw)

    def _take_frame(self):
        if len(self.buf) < 2:
            return None
        n = (self.buf[0] << 8) | self.buf[1]
        if len(self.buf) < 2 + n:
            return None
        enc, self.buf = self.buf[2:2 + n], self.buf[2 + n:]
        block = decipher(enc, self.key, self.cipher)
        if len(block) < 2:
            return "[MAC-FAIL]"
        payload, got = block[:-2], (block[-2] << 8) | block[-1]
        if got != mac16(payload, self.key):
            return "[MAC-FAIL]"
        return payload.decode(errors="replace")

    def recv(self, timeout=2.0):
        end = time.time() + timeout
        while True:
            m = self._take_frame()
            if m is not None:
                return m
            self.s.settimeout(max(0.05, end - time.time()))
            try:
                chunk = self.s.recv(4096)
            except socket.timeout:
                return None
            if not chunk:
                return None
            self.buf += chunk

    def recv_all(self, window=1.0):
        out, end = [], time.time() + window
        while time.time() < end:
            m = self.recv(timeout=max(0.05, end - time.time()))
            if m is None:
                break
            out.append(m)
        return out

    def login(self, user, pw):
        self.send(f"LOGIN {user} {pw}")
        return self.recv()

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass
