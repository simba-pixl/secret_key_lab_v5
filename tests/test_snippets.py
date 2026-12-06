#!/usr/bin/env python3
"""Run every code snippet that training.json hands to students (hints / reference solutions)
against freshly generated challenge files, from the directory the student would be in.
tools/build_training.py embeds these very files, so what is tested is what is shipped.

    python3 tests/test_snippets.py        (needs: openssl, gcc + libssl-dev, python3)
"""
import json
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
SNIP = os.path.join(REPO, "tools/snippets")
ASSETS = os.path.join(REPO, "provisioning/roles/attacker/files/static")
GEN = os.path.join(REPO, "provisioning/roles/attacker/files/generate_challenges.py")
FLAGS = {"task1": "Qw3$rT!y9#kLm@pX", "task2": "a'b\"c$d`e;f&g|h<i", "task3": "P%a-ss_w0rd.Flag!",
         "task4": "~!@#$%^&*()_+{}|:", "task5": "AbCdEfGhIjKlMnOp", "task62": "zz9\\n/'x\"{{y}}",
         "task7": "Tr!cky#Fl@g=16ch"}
fails = []


def check(name, cond, extra=""):
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else "  " + extra))
    if not cond:
        fails.append(name)


def sh(cmd, cwd, **kw):
    return subprocess.run(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kw)


def kv(path):
    t = open(path).read()
    return re.search(r"key \(hex\): (\w+)", t).group(1), re.search(r"iv  \(hex\): (\w+)", t).group(1)


with tempfile.TemporaryDirectory() as tmp:
    out = os.path.join(tmp, "crypto-lab")
    json.dump(FLAGS, open(os.path.join(tmp, "f.json"), "w"))
    assert sh([sys.executable, "-I", GEN, "--flags", os.path.join(tmp, "f.json"), "--assets", ASSETS, "--out", out], tmp).returncode == 0

    # --- Task 2 loop: exactly one cipher heading is followed by the full flag
    d = os.path.join(out, "task2")
    r = sh(["bash", "-c", open(os.path.join(SNIP, "t2_loop.sh")).read()], d)
    sections = re.split(r"=== (aes-128-\w+)\n", r.stdout.decode())
    hits = [sections[i] for i in range(1, len(sections), 2) if FLAGS["task2"] in sections[i + 1].replace("M-", "")
            or "vault code is: " + FLAGS["task2"] in sections[i + 1]]
    check("T2 hint loop prints the flag under exactly one cipher", len(hits) == 1, str(hits) + r.stdout.decode()[:300])

    # --- Task 3: header repair (as written in the level text) + ASCII-art fallback hint
    d = os.path.join(out, "task3")
    r = sh(["bash", "-c", "head -c 54 template.bmp > header && tail -c +55 intercepted.bmp.enc > body && cat header body > view.bmp"], d)
    check("T3 header-repair commands from the level text work", r.returncode == 0 and os.path.getsize(os.path.join(d, "view.bmp")) >= 540000)
    r = sh([sys.executable, os.path.join(SNIP, "t3_ascii_picture.py")], d)
    art = r.stdout.decode().splitlines()
    sys.path.insert(0, os.path.dirname(GEN))
    import generate_challenges as g
    rnd = g.Stream(FLAGS["task3"], "task3")
    code = "".join(rnd.choice(g.HEXCHARS) for _ in range(10))
    # expected art: 11 rows x 65 columns; glyph rows start at row 2, columns at 3 (x0=48 px), glyph pitch 6
    exp = [["."] * (g.IMG_W // g.DOT) for _ in range(g.IMG_H // g.DOT)]
    x0c, y0c = (g.IMG_W - (10 * 6 * g.DOT - g.DOT)) // 2 // g.DOT, (g.IMG_H - 7 * g.DOT) // 2 // g.DOT
    for i, ch in enumerate(code):
        for gy, row in enumerate(g.GLYPHS[ch]):
            for gx, bit in enumerate(row):
                if bit == "1":
                    exp[y0c + gy][x0c + i * 6 + gx] = "#"
    check("T3 ASCII-art hint reproduces the drawn glyphs exactly", art == ["".join(r_) for r_ in exp], "\n".join(art))
    print("     (code in this run: %s)\n     " % code + "\n     ".join(art[2:9]))

    # --- Task 5: fix the bit, decrypt with the documented command
    d = os.path.join(out, "task5")
    key, iv = kv(os.path.join(d, "notes.txt"))
    r = sh([sys.executable, os.path.join(SNIP, "t5_fix_bit.py")], d)
    r2 = sh(["openssl", "enc", "-d", "-aes-128-cbc", "-in", "fixed.enc", "-K", key, "-iv", iv], d)
    check("T5 fix_bit snippet + openssl decrypt restores the flag", r.returncode == 0 and FLAGS["task5"].encode() in r2.stdout)

    # --- Task 6.2
    d = os.path.join(out, "task6")
    r = sh([sys.executable, os.path.join(SNIP, "t6_xor.py")], d)
    check("T6.2 xor snippet prints P2 with the flag", FLAGS["task62"] in r.stdout.decode(), r.stderr.decode())
    r = sh([sys.executable, "sample_code.py"], d)
    check("T6.2 shipped sample_code.py runs", r.returncode == 0 and len(r.stdout.split()) == 3)

    # --- Task 7: compile + run the reference C program exactly as documented
    d = os.path.join(out, "task7")
    r = sh(["gcc", "-Wall", "-o", "findkey", os.path.join(SNIP, "t7_findkey.c"), "-lcrypto"], d)
    check("T7 findkey.c compiles with -lcrypto without warnings", r.returncode == 0 and not r.stderr.strip(), r.stderr.decode())
    r = sh(["./findkey"], d)
    check("T7 findkey finds the key and prints the flag", FLAGS["task7"] in r.stdout.decode(), r.stdout.decode()[:200])
    # all words shorter than 16 chars: the key length guard
    check("T7 words.txt contains the key word (sanity)", "key word:" in r.stdout.decode())

print("\n%d failure(s)" % len(fails))
sys.exit(1 if fails else 0)
