#!/usr/bin/env python3
"""Skeleton client for Task 6.3 (Bob's predictable-IV oracle).

All the networking and parsing is done for you. Your job: implement decide().

    python3 oracle_client.py            # talks to 10.1.26.9:3000
    python3 oracle_client.py HOST PORT

The oracle plays 20 rounds. In each round Bob encrypts a fresh secret ("Yes" or "No") with
AES-128-CBC and tells you the ciphertext and the IV he used. Before every query you are also
told the IV that will be used NEXT. You may ask the oracle to encrypt any plaintext (hex);
then you must answer. A wrong answer ends the session. Only 20 correct answers in a row
print the flag.

Hint: single-block messages are enough, and both strings are shorter than 16 bytes, so
Bob's plaintext got PKCS#7 padded to exactly one block. Mind that the oracle pads yours too.
"""
import re
import socket
import sys

HOST = sys.argv[1] if len(sys.argv) > 1 else "10.1.26.9"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 3000
PROMPT = "Your plaintext : "


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def pad16(msg: bytes) -> bytes:
    """PKCS#7: pad msg (shorter than 16 bytes) to exactly one 16-byte block."""
    n = 16 - len(msg)
    return msg + bytes([n]) * n


def decide(bob_ct: bytes, bob_iv: bytes, next_iv: bytes, ask) -> str:
    """Return "Yes" or "No".

    bob_ct   Bob's ciphertext for this round (bytes)
    bob_iv   the IV Bob used (16 bytes)
    next_iv  the IV the oracle will use for YOUR next query (16 bytes)
    ask(h)   send plaintext h (a hex string) to the oracle; returns (ciphertext_bytes, new_next_iv).
             Every call consumes next_iv and gives you the following one.

    TODO: build a plaintext so that comparing the oracle's ciphertext with bob_ct tells you
          whether Bob's secret was "Yes". Compare only the first 16 bytes.
    """
    raise NotImplementedError("implement the attack here")


# ---------------------------------------------------------------- plumbing (no need to edit)
class Oracle:
    def __init__(self, host, port):
        self.sock = socket.create_connection((host, port), timeout=15)
        self.buf = ""

    def read_prompt(self):
        """Read up to the next prompt; None if the server closed the connection."""
        while PROMPT not in self.buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                return None
            self.buf += chunk.decode()
        head, _, self.buf = self.buf.partition(PROMPT)
        return head

    def send(self, line):
        self.sock.sendall((line + "\n").encode())

    def drain(self):
        while True:
            chunk = self.sock.recv(4096)
            if not chunk:
                return self.buf
            self.buf += chunk.decode()


def main():
    o = Oracle(HOST, PORT)
    state = {"bob_ct": None, "bob_iv": None, "next_iv": None}

    def parse(text):
        m = re.search(r"Bob's ciphertex: ([0-9a-f]+)\s+The IV used    : ([0-9a-f]+)", text)
        if m:
            state["bob_ct"], state["bob_iv"] = bytes.fromhex(m.group(1)), bytes.fromhex(m.group(2))
        state["next_iv"] = bytes.fromhex(re.search(r"Next IV        : ([0-9a-f]+)", text).group(1))

    def ask(hex_plaintext):
        o.send(hex_plaintext)
        reply = o.read_prompt()
        ct = bytes.fromhex(re.search(r"Your ciphertext: ([0-9a-f]+)", reply).group(1))
        state["next_iv"] = bytes.fromhex(re.search(r"Next IV        : ([0-9a-f]+)", reply).group(1))
        return ct, state["next_iv"]

    rounds = 0
    while True:
        text = o.read_prompt()
        if text is None:
            break
        parse(text)
        answer = decide(state["bob_ct"], state["bob_iv"], state["next_iv"], ask)
        o.send("answer " + answer)
        rounds += 1
        print("round %2d: answered %s" % (rounds, answer))
        # The server now replies "Correct." followed by the next round's header; the next
        # read_prompt() at the top of the loop picks that up. After round 20 (or a wrong
        # answer) the server closes the connection and the final text is printed below.

    print(o.drain())


if __name__ == "__main__":
    main()
