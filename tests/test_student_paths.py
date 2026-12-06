#!/usr/bin/env python3
"""End-to-end check of the per-student challenges: run the generator with fake flags, then
solve every level the way a student would (openssl CLI + a little Python) and confirm the
recovered flag equals the injected one. Also checks per-student uniqueness, determinism and
that wrong-mode / no-padding-fix attempts do NOT leak the flag.

    python3 tests/test_student_paths.py            (needs: openssl, python3; no root)
Task 6.3 (the network oracle) is covered by tests/test_oracle.sh.
"""
import collections
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
ASSETS = os.path.join(REPO, "provisioning/roles/attacker/files/static")
GEN = os.path.join(REPO, "provisioning/roles/attacker/files/generate_challenges.py")

# Deliberately nasty flag alphabets: punctuation, shell metacharacters, '#', '$', quotes, '%'.
FLAGS_A = {"task1": "Qw3$rT!y9#kLm@pX", "task2": "a'b\"c$d`e;f&g|h<i", "task3": "P%a-ss_w0rd.Flag!",
           "task4": "~!@#$%^&*()_+{}|:", "task5": "AbCdEfGhIjKlMnOp", "task62": "zz9\\n/'x\"{{y}}",
           "task7": "Tr!cky#Fl@g=16ch"}
FLAGS_B = {k: v[::-1] + "Z" for k, v in FLAGS_A.items()}
ALPHA = "abcdefghijklmnopqrstuvwxyz"

fails = []


def check(name, cond, extra=""):
    print(("PASS " if cond else "FAIL ") + name + (("  " + extra) if extra and not cond else ""))
    if not cond:
        fails.append(name)


def run(cmd, **kw):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kw)


def generate(flags, out):
    fj = os.path.join(os.path.dirname(out), "flags.json")
    json.dump(flags, open(fj, "w"))
    p = run([sys.executable, "-I", GEN, "--flags", fj, "--assets", ASSETS, "--out", out])
    assert p.returncode == 0, p.stderr.decode()
    for flag in flags.values():                           # generator must never echo flags
        assert flag.encode() not in p.stdout + p.stderr
    return p


def tree_hash(root):
    h = hashlib.sha256()
    for d, _, fs in sorted(os.walk(root)):
        for f in sorted(fs):
            h.update(f.encode() + open(os.path.join(d, f), "rb").read())
    return h.hexdigest()


# ---------------------------------------------------------------- Task 1: frequency analysis
def load_words():
    return {w.strip().lower() for w in open(os.path.join(ASSETS, "words.txt"), errors="ignore")
            if re.fullmatch(r"[A-Za-z]+", w.strip())} | {"a", "i"}


def solve_task1(d, expect_flag, max_restarts=60):
    """Automated stand-in for the student: hill-climb letter swaps, scored by how many
    ciphertext words become dictionary words, with random restarts until the score reaches
    the (student-independent) score of the true key."""
    import random
    sys.path.insert(0, os.path.join(REPO, "provisioning/roles/attacker/files"))
    import generate_challenges as g
    ct = open(os.path.join(d, "ciphertext.txt")).read()
    words = load_words()
    toks = collections.Counter(ct.split()[:-5])             # exclude the passphrase line
    cf = collections.Counter(c for c in ct if c.isalpha())
    order = [c for c, _ in cf.most_common()] + [c for c in ALPHA if c not in cf]

    def score(m):
        return sum(n * len(w) ** 1.5 for w, n in toks.items() if "".join(m[c] for c in w) in words)
    seed_tokens = collections.Counter(open(os.path.join(ASSETS, "ciphertext_seed.txt")).read().split())
    c2p = {g.SEED_KEY[i]: ALPHA[i] for i in range(26)}
    target = sum(n * len(w) ** 1.5 for w, n in seed_tokens.items() if "".join(c2p[c] for c in w) in words)
    rng, best, used = random.Random(7), None, 0
    for r in range(max_restarts):
        used = r + 1
        mp = dict(zip(order, "etaoinshrdlcumwfgypbvkjxqz"))
        for _ in range(r % 5 + (0 if r == 0 else 2)):
            a, b = rng.sample(ALPHA, 2)
            mp[a], mp[b] = mp[b], mp[a]
        cur, improved = score(mp), True
        while improved:
            improved = False
            for a in ALPHA:
                for b in ALPHA:
                    if a < b:
                        mp[a], mp[b] = mp[b], mp[a]
                        s_ = score(mp)
                        if s_ > cur:
                            cur, improved = s_, True
                        else:
                            mp[a], mp[b] = mp[b], mp[a]
        if best is None or cur > best[0]:
            best = (cur, dict(mp))
        if best[0] >= target * 0.999:
            break
    mp = best[1]
    last = [l for l in ct.strip().split("\n") if l][-1]
    dec = "".join(mp[c] if c.isalpha() else c for c in last)
    m = re.fullmatch(r"the vault passphrase is ([a-z]{12})", dec)
    if not m:
        return None, dec + " (restarts used: %d)" % used
    p = run(["openssl", "enc", "-d", "-aes-256-cbc", "-pbkdf2", "-md", "sha256",
             "-in", os.path.join(d, "vault.enc"), "-pass", "pass:" + m.group(1)])
    return p.stdout.decode(errors="replace").strip(), "solver restarts used: %d" % used


def check_task1_structure(d_student, flag):
    """Generator invariants, independent of any solver: the student's text is a consistent
    letter-for-letter relabelling of the SEED ciphertext, and the SEED key decrypts the SEED
    text to (almost entirely) dictionary words."""
    sys.path.insert(0, os.path.join(REPO, "provisioning/roles/attacker/files"))
    import generate_challenges as g
    seed = open(os.path.join(ASSETS, "ciphertext_seed.txt")).read()
    stu = open(os.path.join(d_student, "ciphertext.txt")).read()
    body = stu[:stu.rindex("\n\n")]
    pi = {}
    for a, b in zip(seed.rstrip("\n"), body):
        if a.isalpha():
            pi.setdefault(a, b)
            if pi[a] != b:
                return False, "inconsistent relabelling"
        elif a != b:
            return False, "non-letters changed"
    if len(set(pi.values())) != len(pi) or len(seed.rstrip("\n")) != len(body):
        return False, "not a bijection / length differs"
    # student's new key = relabel(SEED key); the last line must decode to the passphrase sentence
    inv = {pi.get(g.SEED_KEY[i], g.SEED_KEY[i]): ALPHA[i] for i in range(26)}
    last = [l for l in stu.strip().split("\n") if l][-1]
    dec = "".join(inv.get(c, c) for c in last)
    if not re.fullmatch(r"the vault passphrase is [a-z]{12}", dec):
        return False, dec
    # SEED key sanity: decrypts the original article into mostly dictionary words
    c2p = {g.SEED_KEY[i]: ALPHA[i] for i in range(26)}
    plain = "".join(c2p.get(c, c) for c in seed).split()
    words = load_words()
    cover = sum(w in words for w in plain) / len(plain)
    return cover > 0.7, "dictionary coverage of decrypted SEED text: %.2f" % cover


# ---------------------------------------------------------------- Task 3: read the picture
def read_picture(d):
    enc = open(os.path.join(d, "intercepted.bmp.enc"), "rb").read()
    tpl = open(os.path.join(d, "template.bmp"), "rb").read()
    view = tpl[:54] + enc[54:len(tpl)]                      # head -c 54 template; tail -c +55 enc
    open(os.path.join(os.path.dirname(d), "task3_view.bmp"), "wb").write(view)
    return view, tpl


def decode_picture_code(view):
    """Read the picture the way a viewer-with-eyes does: in ECB every uniform region encrypts to
    ONE repeated 16-byte block, so the two most common blocks are 'background' and 'ink'.
    A dot is ink if the ink block appears inside it."""
    sys.path.insert(0, os.path.join(REPO, "provisioning/roles/attacker/files"))
    import generate_challenges as g
    W, H, DOT = g.IMG_W, g.IMG_H, g.DOT
    blocks = collections.Counter(view[i:i + 16] for i in range(64, len(view) - 16, 16))
    (bg_block, _), (ink_block, _) = blocks.most_common(2)

    def is_ink(col, row):
        for dy in range(2, DOT - 2):
            y = H - 1 - (row * DOT + dy)                    # BMP rows are stored bottom-up
            start = 54 + y * W * 3 + col * DOT * 3
            for a in range(start, start + DOT * 3 - 16 + 1):
                if a % 16 == 0 and view[a:a + 16] == ink_block:
                    return True
        return False
    text_w = 10 * 6 * DOT - DOT
    x0, y0 = (W - text_w) // 2, (H - 7 * DOT) // 2
    out = ""
    for i in range(10):
        bits = ["".join("1" if is_ink((x0 + (i * 6 + gx) * DOT) // DOT, (y0 + gy * DOT) // DOT) else "0"
                        for gx in range(5)) for gy in range(7)]
        match = [k for k, v in g.GLYPHS.items() if v == bits]
        out += match[0] if match else "?"
    return out


def main():
    with tempfile.TemporaryDirectory() as tmp:
        outA, outA2, outB = (os.path.join(tmp, n, "crypto-lab") for n in ("a", "a2", "b"))
        for o, f in ((outA, FLAGS_A), (outA2, FLAGS_A), (outB, FLAGS_B)):
            os.makedirs(os.path.dirname(o))
            generate(f, o)
        check("deterministic: same flags -> identical files", tree_hash(outA) == tree_hash(outA2))
        check("per-student: different flags -> different files", tree_hash(outA) != tree_hash(outB))

        for lab, flags, out in (("A", FLAGS_A, outA), ("B", FLAGS_B, outB)):
            print("--- student %s" % lab)
            # Task 1
            ok, why = check_task1_structure(os.path.join(out, "task1"), flags["task1"])
            check("T1 generator: valid relabelling of the SEED ciphertext + passphrase line (%s)" % why, ok, why)
            if lab == "A":
                got, dec = solve_task1(os.path.join(out, "task1"), flags["task1"])
                check("T1 solver (frequency analysis w/ restarts) -> passphrase -> vault -> flag (%s)" % dec, got == flags["task1"], dec)
            # Task 2
            d = os.path.join(out, "task2")
            notes = open(os.path.join(d, "notes.txt")).read()
            key, iv = re.search(r"key \(hex\): (\w+)", notes).group(1), re.search(r"iv  \(hex\): (\w+)", notes).group(1)
            found, leaked = None, []
            for c in ["aes-128-cbc", "aes-128-cfb", "aes-128-ofb", "aes-128-ctr", "aes-128-ecb"]:
                args = ["openssl", "enc", "-d", "-" + c, "-in", os.path.join(d, "message.enc"), "-K", key]
                if c != "aes-128-ecb":
                    args += ["-iv", iv]
                p = run(args)
                txt = p.stdout.decode("latin1")
                if flags["task2"] in txt and txt.startswith("MEMO - EYES ONLY"):
                    found = (c, txt)
                elif flags["task2"] in txt:
                    leaked.append(c)
            check("T2 right mode reveals flag", found is not None and flags["task2"] in found[1])
            check("T2 wrong modes never leak the flag", not leaked, str(leaked))
            # Task 3
            d = os.path.join(out, "task3")
            view, tpl = read_picture(d)
            code = decode_picture_code(view)
            sys.path.insert(0, os.path.join(REPO, "provisioning/roles/attacker/files"))
            import generate_challenges as g3
            r3 = g3.Stream(flags["task3"], "task3")
            real_code = "".join(r3.choice(g3.HEXCHARS) for _ in range(10))
            check("T3 code read from the ECB picture matches the drawn code", code == real_code, "read=%r real=%r" % (code, real_code))
            p = run(["openssl", "enc", "-d", "-aes-256-cbc", "-pbkdf2", "-md", "sha256",
                     "-in", os.path.join(d, "vault.enc"), "-pass", "pass:" + code])
            check("T3 code -> vault -> flag", p.stdout.decode(errors="replace").strip() == flags["task3"])
            check("T3 CBC of the same picture shows nothing (no repeated blocks)",
                  len(set(subprocess.run(["openssl", "enc", "-aes-128-cbc", "-K", "00" * 16, "-iv", "00" * 16],
                                         input=tpl, stdout=subprocess.PIPE).stdout[64:][i:i + 16]
                          for i in range(0, 4000, 16))) == 250)
            # Task 4
            d = os.path.join(out, "task4")
            notes = open(os.path.join(d, "notes.txt")).read()
            key, iv = re.search(r"key \(hex\): (\w+)", notes).group(1), re.search(r"iv  \(hex\): (\w+)", notes).group(1)
            base = ["openssl", "enc", "-d", "-aes-128-cbc", "-in", os.path.join(d, "report.enc"), "-K", key, "-iv", iv]
            p1 = run(base)
            check("T4 plain decrypt fails with bad decrypt and withholds the flag",
                  p1.returncode != 0 and b"bad decrypt" in p1.stderr and flags["task4"].encode() not in p1.stdout)
            p2 = run(base + ["-nopad"])
            check("T4 -nopad reveals the flag", flags["task4"].encode() in p2.stdout)
            # Task 5
            d = os.path.join(out, "task5")
            notes = open(os.path.join(d, "notes.txt")).read()
            key, iv = re.search(r"key \(hex\): (\w+)", notes).group(1), re.search(r"iv  \(hex\): (\w+)", notes).group(1)
            ct = bytearray(open(os.path.join(d, "invoice.enc"), "rb").read())
            raw = run(["openssl", "enc", "-d", "-aes-128-cbc", "-K", key, "-iv", iv], input=bytes(ct)).stdout
            check("T5 naive decrypt: flag NOT intact (one char wrong), block 3 garbled",
                  flags["task5"].encode() not in raw and len(raw) > 0)
            wrong = raw[64:80]
            diff = [i for i in range(16) if wrong[i] != flags["task5"].encode()[i]]
            check("T5 CBC propagation: exactly flag[6] differs, by one bit (LSB)",
                  diff == [6] and wrong[6] ^ flags["task5"].encode()[6] == 1, str(diff))
            ct[54] ^= 0x01
            fixed = run(["openssl", "enc", "-d", "-aes-128-cbc", "-K", key, "-iv", iv], input=bytes(ct)).stdout
            check("T5 repairing the ciphertext bit restores everything", flags["task5"].encode() in fixed and b"INVOICE" in fixed)
            check("T5 file is >= 1000 bytes", len(ct) >= 1000)
            # Task 6.2
            d = os.path.join(out, "task6")
            p1 = open(os.path.join(d, "p1.txt"), "rb").read()
            c1 = bytes.fromhex(open(os.path.join(d, "c1.hex")).read().strip())
            c2 = bytes.fromhex(open(os.path.join(d, "c2.hex")).read().strip())
            p2 = bytes(a ^ b ^ c for a, b, c in zip(c1, p1, c2))
            check("T6.2 OFB keystream reuse: P2 = C2^C1^P1 contains the flag", flags["task62"].encode() in p2, repr(p2))
            # Task 7
            d = os.path.join(out, "task7")
            ct = bytes.fromhex(open(os.path.join(d, "ciphertext.hex")).read().strip())
            iv = open(os.path.join(d, "iv.hex")).read().strip()
            hit = None
            for w in open(os.path.join(d, "words.txt"), errors="ignore"):
                w = w.strip()
                if not w or len(w) >= 16:
                    continue
                k = w.encode().ljust(16, b"#").hex()
                p = run(["openssl", "enc", "-d", "-aes-128-cbc", "-K", k, "-iv", iv, "-nopad"], input=ct[:16])
                if p.stdout == b"This is a top se":
                    hit = k
                    break
            full = run(["openssl", "enc", "-d", "-aes-128-cbc", "-K", hit, "-iv", iv], input=ct).stdout if hit else b""
            check("T7 dictionary attack on first block -> key -> flag", flags["task7"].encode() in full)
        # shipped files exist
        for f in ("task1/freq.py", "task3/pic_original.bmp", "task6/sample_code.py", "task6/oracle_client.py", "task7/words.txt"):
            check("shipped: " + f, os.path.exists(os.path.join(outA, f)))
        # bad input handling
        bad = dict(FLAGS_A, task4="")
        json.dump(bad, open(os.path.join(tmp, "bad.json"), "w"))
        p = run([sys.executable, "-I", GEN, "--flags", os.path.join(tmp, "bad.json"), "--assets", ASSETS, "--out", os.path.join(tmp, "bad")])
        check("empty flag is rejected loudly", p.returncode != 0)
    print("\n%d failure(s)" % len(fails))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
