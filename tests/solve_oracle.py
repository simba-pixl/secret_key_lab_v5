#!/usr/bin/env python3
"""Reference solution for Task 6.3 (predictable-IV chosen-plaintext attack).

Usage: solve_oracle.py HOST PORT          -> prints the flag
This file is NOT shipped to the student VM; it lives in the repo for instructors/tests.

Attack: Bob's first ciphertext block is  C = E_k( pad(secret) XOR IV_bob ).
The oracle will encrypt OUR plaintext X under the next IV (IV_next, predictable -- and in
this lab even printed). Send   X = pad(guess) XOR IV_bob XOR IV_next   ->
first block = E_k( pad(guess) XOR IV_bob ). It equals C exactly when guess == secret.
"""
import re
import socket
import sys

PROMPT = "Your plaintext : "


def pad16(msg: bytes) -> bytes:                    # PKCS#7 padding up to one 16-byte block
    n = 16 - len(msg)
    return msg + bytes([n]) * n


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def main(host, port):
    s = socket.create_connection((host, port), timeout=10)
    buf = ""

    def read_prompt():
        """Return everything up to the next prompt, or None once the server closes."""
        nonlocal buf
        while PROMPT not in buf:
            chunk = s.recv(4096)
            if not chunk:
                return None
            buf += chunk.decode()
        head, _, buf = buf.partition(PROMPT)
        return head

    bob_ct = bob_iv = None
    while True:
        text = read_prompt()
        if text is None:
            break                                              # connection closed: flag is in buf
        m = re.search(r"Bob's ciphertex: ([0-9a-f]+)\s+The IV used    : ([0-9a-f]+)", text)
        if m:                                                  # a new round just started
            bob_ct, bob_iv = bytes.fromhex(m.group(1)), bytes.fromhex(m.group(2))
        next_iv = bytes.fromhex(re.search(r"Next IV        : ([0-9a-f]+)", text).group(1))

        s.sendall((xor(xor(pad16(b"Yes"), bob_iv), next_iv).hex() + "\n").encode())
        reply = read_prompt()
        our_ct = bytes.fromhex(re.search(r"Your ciphertext: ([0-9a-f]+)", reply).group(1))
        s.sendall(("answer " + ("Yes" if our_ct[:16] == bob_ct[:16] else "No") + "\n").encode())

    while True:                                                # drain until EOF
        chunk = s.recv(4096)
        if not chunk:
            break
        buf += chunk.decode()
    m = re.search(r"Flag: (.*)", buf)
    print(m.group(1).strip() if m else "NO FLAG; output was: " + buf[-300:])


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]))
