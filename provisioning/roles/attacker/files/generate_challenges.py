#!/usr/bin/env python3
"""Per-student challenge generator for the CyberRangeCZ "Secret-Key Encryption" training.

Runs ONCE at provisioning time on the attacker VM (as root). The APG-injected flags are read
from a root-only JSON file (never from the command line, never echoed). Every artifact the
student receives is derived from the flag of its level, so each student gets different files
and a flag that cannot be copied from a classmate.

Design rule (see README, "Flags & character sets"): the platform's `password` APG type only
promises "random characters", so no level assumes anything about the flag's alphabet. Flags
are carried inside binary-safe containers (plaintext of a cipher, a vault file), never through
a letter-only cipher, a shell command line or a picture the student has to read.

Standard library + the `openssl` CLI only (the SEED VM ships Python 3.8 / OpenSSL 1.1.1).
"""
import argparse
import hashlib
import hmac
import json
import os
import pwd
import shutil
import subprocess
import sys

ALPHA = "abcdefghijklmnopqrstuvwxyz"

# Key of the SEED ciphertext (plain letter -> cipher letter), recovered by frequency analysis.
# Only the key is stored here, not the article text it protects.
SEED_KEY = "vgapnbrtmosicuxejhqyzflkdw"

TASK2_CIPHERS = ["aes-128-cbc", "aes-128-cfb", "aes-128-ofb", "aes-128-ctr", "aes-128-ecb"]


# --------------------------------------------------------------------------- helpers
class Stream:
    """Deterministic byte stream: HMAC-SHA256(flag, label || counter). Without the flag the
    output is unpredictable; with the same flag a re-provision regenerates identical files."""

    def __init__(self, secret, label):
        self.key = secret.encode("utf-8")
        self.label = label.encode("ascii")
        self.ctr = 0
        self.buf = b""

    def bytes(self, n):
        while len(self.buf) < n:
            msg = self.label + b"|" + self.ctr.to_bytes(8, "big")
            self.buf += hmac.new(self.key, msg, hashlib.sha256).digest()
            self.ctr += 1
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def below(self, n):
        limit = (1 << 32) - ((1 << 32) % n)
        while True:
            x = int.from_bytes(self.bytes(4), "big")
            if x < limit:
                return x % n

    def choice(self, seq):
        return seq[self.below(len(seq))]

    def shuffled(self, seq):
        items = list(seq)
        for i in range(len(items) - 1, 0, -1):
            j = self.below(i + 1)
            items[i], items[j] = items[j], items[i]
        return items


def openssl_enc(args, data, env_pass=None):
    env = dict(os.environ)
    if env_pass is not None:
        env["VAULT_PW"] = env_pass
    proc = subprocess.run(["openssl", "enc"] + args, input=data, env=env,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if proc.returncode != 0:
        raise RuntimeError("openssl enc failed: " + proc.stderr.decode(errors="replace").strip())
    return proc.stdout


def make_vault(path, passphrase, flag, salt):
    """Flag locked under a passphrase. The student uses the exact command from the level text:
    openssl enc -d -aes-256-cbc -pbkdf2 -md sha256 -in vault.enc -pass pass:<passphrase>
    The salt is derived, not random, so provisioning the same sandbox twice yields
    byte-identical files. NB: with -S, `openssl enc` omits the "Salted__<salt>" header that a
    plain `openssl enc -d` expects, so it is prepended here by hand."""
    blob = openssl_enc(["-e", "-aes-256-cbc", "-pbkdf2", "-md", "sha256", "-S", salt.hex(),
                        "-pass", "env:VAULT_PW"], (flag + "\n").encode(), env_pass=passphrase)
    blob = b"Salted__" + salt + blob
    write(path, blob)


def write(path, data, mode=0o644):
    if isinstance(data, str):
        data = data.encode()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)
    os.chmod(path, mode)


def install(src, dst, mode=0o644):
    """Copy a shipped file with an explicit mode (do not inherit the staging mode)."""
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    shutil.copyfile(src, dst)
    os.chmod(dst, mode)


def aes(mode, key, iv, data, nopad=False, decrypt=False):
    args = ["-d" if decrypt else "-e", "-" + mode, "-K", key.hex()]
    if not mode.endswith("ecb"):
        args += ["-iv", iv.hex()]
    if nopad:
        args.append("-nopad")
    return openssl_enc(args, data)


# --------------------------------------------------------------------------- Task 1
def task1(flag, assets, out):
    """Frequency analysis. The SEED ciphertext is re-keyed with a per-student letter
    permutation (a substitution of a substitution is still a monoalphabetic substitution of
    the same article, so the difficulty is unchanged but every student's letters differ).
    A final line, encrypted with the new key, carries a per-student passphrase that unlocks
    vault.enc. Passphrase letters are limited to letters frequent enough in the article for
    frequency analysis to pin down reliably."""
    rnd = Stream(flag, "task1")
    orig = open(os.path.join(assets, "ciphertext_seed.txt"), encoding="ascii").read()

    perm = rnd.shuffled(ALPHA)                       # old cipher letter -> new cipher letter
    new_of_old = dict(zip(ALPHA, perm))
    new_key = {p: new_of_old[SEED_KEY[ord(p) - 97]] for p in ALPHA}   # plain -> new cipher

    counts = {c: orig.count(c) for c in ALPHA}
    usable = [p for p in ALPHA if counts[SEED_KEY[ord(p) - 97]] >= 100]   # only the ~14 most frequent letters
    passphrase = "".join(rnd.choice(usable) for _ in range(12))

    body = "".join(new_of_old[c] if c in new_of_old else c for c in orig)
    line = "".join(new_key[c] if c in new_key else c for c in "the vault passphrase is " + passphrase)
    write(os.path.join(out, "task1", "ciphertext.txt"), body.rstrip("\n") + "\n\n" + line + "\n")
    make_vault(os.path.join(out, "task1", "vault.enc"), passphrase, flag, rnd.bytes(8))
    install(os.path.join(assets, "freq.py"), os.path.join(out, "task1", "freq.py"), 0o755)


# --------------------------------------------------------------------------- Task 2
def task2(flag, assets, out):
    """Unknown AES-128 mode. Key and IV are leaked in notes.txt, the mode is not."""
    rnd = Stream(flag, "task2")
    cipher = rnd.choice(TASK2_CIPHERS)
    key, iv = rnd.bytes(16), rnd.bytes(16)
    # flag starts at byte 38: stream modes decrypt only block 0 correctly under a wrong
    # stream mode (CFB/OFB/CTR share E(IV)), so a wrong guess never leaks the flag.
    plain = "MEMO - EYES ONLY - the vault code is: " + flag + "\n"
    write(os.path.join(out, "task2", "message.enc"), aes(cipher, key, iv, plain.encode()))
    write(os.path.join(out, "task2", "notes.txt"),
          "Intercepted from the mail relay: message.enc\n"
          "It was produced with   openssl enc -e -<cipher> -K <key> -iv <iv>\n"
          "The sender's script leaked the key and IV but not the cipher name.\n\n"
          "key (hex): %s\n"
          "iv  (hex): %s\n\n"
          "<cipher> is one of: aes-128-cbc  aes-128-cfb  aes-128-ofb  aes-128-ctr  aes-128-ecb\n"
          % (key.hex(), iv.hex()))


# --------------------------------------------------------------------------- Task 3
GLYPHS = {
    "0": ["01110", "10001", "10011", "10101", "11001", "10001", "01110"],
    "1": ["00100", "01100", "00100", "00100", "00100", "00100", "01110"],
    "2": ["01110", "10001", "00001", "00010", "00100", "01000", "11111"],
    "3": ["11110", "00001", "00001", "01110", "00001", "00001", "11110"],
    "4": ["00010", "00110", "01010", "10010", "11111", "00010", "00010"],
    "5": ["11111", "10000", "11110", "00001", "00001", "10001", "01110"],
    "6": ["00110", "01000", "10000", "11110", "10001", "10001", "01110"],
    "7": ["11111", "00001", "00010", "00100", "01000", "01000", "01000"],
    "8": ["01110", "10001", "10001", "01110", "10001", "10001", "01110"],
    "9": ["01110", "10001", "10001", "01111", "00001", "00010", "01100"],
    "A": ["01110", "10001", "10001", "11111", "10001", "10001", "10001"],
    "B": ["11110", "10001", "10001", "11110", "10001", "10001", "11110"],
    "C": ["01110", "10001", "10000", "10000", "10000", "10001", "01110"],
    "D": ["11100", "10010", "10001", "10001", "10001", "10010", "11100"],
    "E": ["11111", "10000", "10000", "11110", "10000", "10000", "11111"],
    "F": ["11111", "10000", "10000", "11110", "10000", "10000", "10000"],
}
HEXCHARS = "0123456789ABCDEF"
DOT = 16                     # pixels per glyph dot
IMG_W, IMG_H = 1040, 176     # glyph grid is aligned to DOT; IMG_W*3 is a multiple of 4 (no BMP row padding)


def bmp(rows_top_down):
    """24-bit uncompressed BMP, 54-byte header (14 file header + 40 BITMAPINFOHEADER)."""
    h, w = len(rows_top_down), len(rows_top_down[0]) // 3
    pixels = b"".join(reversed(rows_top_down))          # BMP rows are stored bottom-up
    size = 54 + len(pixels)
    le = lambda v, n: v.to_bytes(n, "little", signed=False)
    header = (b"BM" + le(size, 4) + le(0, 4) + le(54, 4) +
              le(40, 4) + le(w, 4) + le(h, 4) + le(1, 2) + le(24, 2) + le(0, 4) +
              le(len(pixels), 4) + le(2835, 4) + le(2835, 4) + le(0, 4) + le(0, 4))
    assert len(header) == 54
    return header + pixels


def render_code(code):
    bg, fg = bytes([255, 255, 255]), bytes([0, 0, 0])
    canvas = [[0] * IMG_W for _ in range(IMG_H)]
    text_w = len(code) * 6 * DOT - DOT                  # 5 columns + 1 gap per glyph
    x0 = (IMG_W - text_w) // 2
    y0 = (IMG_H - 7 * DOT) // 2
    for i, ch in enumerate(code):
        for gy, row in enumerate(GLYPHS[ch]):
            for gx, bit in enumerate(row):
                if bit == "1":
                    for dy in range(DOT):
                        for dx in range(DOT):
                            canvas[y0 + gy * DOT + dy][x0 + (i * 6 + gx) * DOT + dx] = 1
    return bmp([b"".join(fg if v else bg for v in r) for r in canvas]), bmp([bg * IMG_W] * IMG_H)


def task3(flag, assets, out):
    """ECB leaks structure. A 10-digit hex code is drawn into a bitmap and encrypted in ECB
    mode with a key the student never sees; the picture is readable after repairing the BMP
    header. The code is the passphrase of vault.enc, which holds the flag."""
    rnd = Stream(flag, "task3")
    code = "".join(rnd.choice(HEXCHARS) for _ in range(10))
    key = rnd.bytes(16)
    secret_bmp, blank_bmp = render_code(code)
    write(os.path.join(out, "task3", "intercepted.bmp.enc"), aes("aes-128-ecb", key, b"", secret_bmp))
    write(os.path.join(out, "task3", "template.bmp"), blank_bmp)
    install(os.path.join(assets, "pic_original.bmp"), os.path.join(out, "task3", "pic_original.bmp"))
    make_vault(os.path.join(out, "task3", "vault.enc"), code, flag, rnd.bytes(8))


# --------------------------------------------------------------------------- Task 4
def task4(flag, assets, out):
    """PKCS#5 padding. The archive was encrypted with -nopad, so an ordinary `openssl enc -d`
    rejects it ("bad decrypt") and withholds the last block, which holds the flag."""
    rnd = Stream(flag, "task4")
    key, iv = rnd.bytes(16), rnd.bytes(16)
    prefix = "Archive record 4471. The access token follows: "
    prefix = prefix.ljust((len(prefix) + 15) // 16 * 16)
    plain = (prefix + flag).encode()
    plain += b" " * (-len(plain) % 16)                  # block-align; trailing 0x20 is not valid padding
    write(os.path.join(out, "task4", "report.enc"), aes("aes-128-cbc", key, iv, plain, nopad=True))
    write(os.path.join(out, "task4", "notes.txt"),
          "report.enc  (archive export, encrypted by the legacy exporter)\n"
          "cipher : aes-128-cbc\n"
          "key (hex): %s\n"
          "iv  (hex): %s\n" % (key.hex(), iv.hex()))


# --------------------------------------------------------------------------- Task 5
def task5(flag, assets, out):
    """Error propagation in CBC. One bit (LSB of the 55th byte) of the ciphertext was flipped
    in transit. Block 3 decrypts to garbage and the SAME bit flips in block 4, where the flag
    sits at offset 64..: flag[6] comes out wrong. Understanding CBC propagation lets the
    student repair the flag (or the ciphertext)."""
    rnd = Stream(flag, "task5")
    key, iv = rnd.bytes(16), rnd.bytes(16)
    head = "INVOICE 2024-0717 | ACME Logistics Ltd | Net 30 | Ref: sigma-9\n"
    head = head[:63].ljust(63) + "\n"                    # exactly 64 bytes
    assert len(head) == 64
    filler = "".join("line %03d: consignment %04d cleared customs, pallet count verified.\n"
                     % (i, 1000 + 7 * i) for i in range(1, 17))
    plain = (head + flag + "\n" + filler).encode()
    assert len(plain) >= 1000, len(plain)
    ct = bytearray(aes("aes-128-cbc", key, iv, plain))
    ct[54] ^= 0x01                                      # 55th byte, bit 0
    write(os.path.join(out, "task5", "invoice.enc"), bytes(ct))
    write(os.path.join(out, "task5", "notes.txt"),
          "invoice.enc was encrypted with   openssl enc -e -aes-128-cbc -K <key> -iv <iv>\n"
          "key (hex): %s\n"
          "iv  (hex): %s\n\n"
          "The transfer was noisy: bit 0 (the least significant bit) of the 55th byte of the\n"
          "file got flipped. Nothing else was changed.\n" % (key.hex(), iv.hex()))


# --------------------------------------------------------------------------- Task 6.2
P1 = ("This is a known message! It is public, boring, and deliberately long "
      "enough to cover the secret one.")


def task62(flag, assets, out):
    """Same key + same IV in OFB mode = the same keystream for every message."""
    rnd = Stream(flag, "task62")
    key, iv = rnd.bytes(16), rnd.bytes(16)
    p2 = "Bob says: the flag is " + flag
    assert len(p2) <= len(P1), "flag too long for the known plaintext"
    c1 = aes("aes-128-ofb", key, iv, P1.encode())
    c2 = aes("aes-128-ofb", key, iv, p2.encode())
    d = os.path.join(out, "task6")
    write(os.path.join(d, "p1.txt"), P1.encode())          # exact bytes, no trailing newline
    write(os.path.join(d, "c1.hex"), c1.hex() + "\n")
    write(os.path.join(d, "c2.hex"), c2.hex() + "\n")
    install(os.path.join(assets, "sample_code.py"), os.path.join(d, "sample_code.py"), 0o755)


# --------------------------------------------------------------------------- Task 7
def task7(flag, assets, out):
    """Key = dictionary word padded with '#' to 16 bytes. The first plaintext block is known;
    the rest holds the flag, readable once the key is found."""
    rnd = Stream(flag, "task7")
    words = [w.strip() for w in open(os.path.join(assets, "words.txt"), errors="ignore")]
    words = [w for w in words if 4 <= len(w) <= 11 and w.isascii() and w.isalpha() and w.islower()]
    word = rnd.choice(words)
    key = word.encode().ljust(16, b"#")
    iv = rnd.bytes(16)
    plain = ("This is a top secret. The flag is: " + flag).encode()
    ct = aes("aes-128-cbc", key, iv, plain)
    d = os.path.join(out, "task7")
    write(os.path.join(d, "words.txt"), open(os.path.join(assets, "words.txt"), "rb").read())
    write(os.path.join(d, "ciphertext.hex"), ct.hex() + "\n")
    write(os.path.join(d, "iv.hex"), iv.hex() + "\n")
    write(os.path.join(d, "notes.txt"),
          "Cipher     : aes-128-cbc (PKCS#5 padding)\n"
          "Key        : an English word shorter than 16 characters, padded at the end with '#'\n"
          "             (0x23) up to 16 bytes. The word is somewhere in words.txt.\n"
          "IV (hex)   : see iv.hex\n"
          "Ciphertext : see ciphertext.hex\n"
          "Known plaintext start: \"This is a top secret.\"  (the first 21 bytes)\n")


# --------------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--flags", required=True, help="root-only JSON file: {task1: ..., task7: ...}")
    ap.add_argument("--assets", required=True, help="directory with the shipped static files")
    ap.add_argument("--out", required=True, help="student workspace, e.g. /home/seed/crypto-lab")
    ap.add_argument("--owner", help="user that should own the generated tree")
    a = ap.parse_args()

    flags = json.load(open(a.flags))
    needed = ["task1", "task2", "task3", "task4", "task5", "task62", "task7"]
    for k in needed:
        v = flags.get(k)
        if not isinstance(v, str) or not v.strip() or "\n" in v or "\r" in v:
            sys.exit("flag for %s is missing or not a single line" % k)

    for name, fn in (("task1", task1), ("task2", task2), ("task3", task3), ("task4", task4),
                     ("task5", task5), ("task62", task62), ("task7", task7)):
        fn(flags[name].strip(), a.assets, a.out)

    d6 = os.path.join(a.out, "task6")
    install(os.path.join(a.assets, "oracle_client.py"), os.path.join(d6, "oracle_client.py"), 0o755)

    if a.owner:
        pw = pwd.getpwnam(a.owner)
        for root, dirs, files in os.walk(a.out):
            for n in dirs + files:
                os.chown(os.path.join(root, n), pw.pw_uid, pw.pw_gid)
        os.chown(a.out, pw.pw_uid, pw.pw_gid)
    print("challenges generated in %s" % a.out)


if __name__ == "__main__":
    main()
