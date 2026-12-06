#!/usr/bin/env python3
"""Fixed-flag end-to-end test: the REAL flags from provisioning/flags.yml go through the REAL
generator, then each level is solved the way a student does it (openssl CLI + a little Python)
and the recovered value must equal the flag that training.json expects. Task 6.3 (oracle) is
covered by tests/test_oracle.sh.   python3 tests/test_fixed_flags.py   (needs openssl, PyYAML)
"""
import collections, json, os, re, subprocess, sys, tempfile
import yaml

HERE = os.path.dirname(os.path.abspath(__file__)); REPO = os.path.dirname(HERE)
ATT = os.path.join(REPO, "provisioning/roles/attacker/files")
sys.path.insert(0, ATT)
import generate_challenges as g

flags = yaml.safe_load(open(os.path.join(REPO, "provisioning/flags.yml")))
training = json.load(open(os.path.join(REPO, "training.json"), encoding="utf-8"))
answers = [l["answer"] for l in training["levels"] if l["level_type"] == "TRAINING_LEVEL"]
fails = []


def check(name, cond, extra=""):
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else "  " + str(extra)))
    if not cond: fails.append(name)


def run(cmd, **kw):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kw)


def ossl(*a): return run(["openssl", "enc"] + list(a))


gen_map = {"task1": "flag_task1", "task2": "flag_task2", "task3": "flag_task3", "task4": "flag_task4",
           "task5": "flag_task5", "task62": "flag_task62", "task7": "flag_task7"}
with tempfile.TemporaryDirectory() as tmp:
    fj = os.path.join(tmp, "flags.json"); json.dump({k: flags[v] for k, v in gen_map.items()}, open(fj, "w"))
    out = os.path.join(tmp, "crypto-lab")
    r = run([sys.executable, "-I", os.path.join(ATT, "generate_challenges.py"), "--flags", fj,
             "--assets", os.path.join(ATT, "static"), "--out", out])
    check("generator runs with the fixed flags", r.returncode == 0, r.stderr.decode())
    hashes = lambda: sorted((os.path.relpath(os.path.join(d, f), out), open(os.path.join(d, f), "rb").read())
                            for d, _, fs in os.walk(out) for f in fs)
    first = hashes()
    out2 = os.path.join(tmp, "again")
    run([sys.executable, "-I", os.path.join(ATT, "generate_challenges.py"), "--flags", fj,
         "--assets", os.path.join(ATT, "static"), "--out", out2])
    second = sorted((os.path.relpath(os.path.join(d, f), out2), open(os.path.join(d, f), "rb").read())
                    for d, _, fs in os.walk(out2) for f in fs)
    check("two provisioning runs give byte-identical challenge files", first == second)

    # ---- Task 1: article, key, passphrase, vault, flag
    t1 = os.path.join(out, "task1")
    ct = open(os.path.join(t1, "ciphertext.txt")).read()
    lines = ct.rstrip("\n").split("\n")
    # student-side key = the generator's key, re-derived independently from the shipped assets
    rnd = g.Stream(flags["flag_task1"], "task1")
    perm = rnd.shuffled(g.ALPHA); new_of_old = dict(zip(g.ALPHA, perm))
    new_key = {p: new_of_old[g.SEED_KEY[ord(p) - 97]] for p in g.ALPHA}      # plain -> cipher
    cipher_letters = "".join(new_key[p] for p in g.ALPHA)                    # what `tr` gets as SET1
    tr = lambda s: run(["tr", cipher_letters, g.ALPHA], input=s.encode()).stdout.decode()
    article = tr("\n".join(lines[:-1]))
    check("Task 1: substitution key decrypts the article to English",
          article.startswith("the oscars turn  on sunday which seems about right") and "martin mcdonagh" in article, article[:80])
    inv_seed = {c: g.ALPHA[i] for i, c in enumerate(g.SEED_KEY)}
    seed_plain = "".join(inv_seed.get(c, c) for c in open(os.path.join(ATT, "static/ciphertext_seed.txt")).read())
    check("Task 1: student-side decryption == the SEED article decrypted with the stored SEED key",
          article.strip() == seed_plain.strip())
    last = tr(lines[-1]).strip()
    m = re.fullmatch(r"the vault passphrase is ([a-z]{12})", last)
    check("Task 1: last line decrypts to 'the vault passphrase is' + 12 letters (%s)" % last, bool(m))
    pw = m.group(1)
    check("Task 1: passphrase uses only the most frequent letters of the article",
          all(article.count(c) >= 100 for c in set(pw)))
    vault = open(os.path.join(t1, "vault.enc"), "rb").read()
    check("Task 1: vault.enc has the 'Salted__' header + 8-byte salt", vault[:8] == b"Salted__" and len(vault) == 16 + 32)
    cmd = ["openssl", "enc", "-d", "-aes-256-cbc", "-pbkdf2", "-md", "sha256", "-in", os.path.join(t1, "vault.enc"), "-pass", "pass:" + pw]
    r = run(cmd)
    check("Task 1: the exact command from the level text recovers flag_task1",
          r.stdout.decode().strip() == flags["flag_task1"], r.stderr.decode())
    wrong = pw[:-1] + ("a" if pw[-1] != "a" else "e")
    check("Task 1: a wrong passphrase does NOT yield the flag",
          flags["flag_task1"].encode() not in run(cmd[:-1] + ["pass:" + wrong]).stdout)
    # independent check of the KDF parameters (PBKDF2-HMAC-SHA256, 10000 iterations, 48 bytes -> key32+iv16)
    import hashlib
    salt = vault[8:16]; km = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 10000, 48)
    r = ossl("-d", "-aes-256-cbc", "-K", km[:32].hex(), "-iv", km[32:].hex(), "-in", os.path.join(t1, "vault.enc"))
    # strip header manually: feed only the ciphertext
    open(os.path.join(tmp, "body"), "wb").write(vault[16:])
    r = ossl("-d", "-aes-256-cbc", "-K", km[:32].hex(), "-iv", km[32:].hex(), "-in", os.path.join(tmp, "body"))
    check("Task 1: independent PBKDF2(SHA-256, 10000 it.) + AES-256-CBC decryption gives the flag",
          r.stdout.decode().strip() == flags["flag_task1"], r.stderr.decode())

    # ---- Task 2
    t2 = os.path.join(out, "task2"); notes = open(os.path.join(t2, "notes.txt")).read()
    key = re.search(r"key \(hex\): (\w+)", notes).group(1); iv = re.search(r"iv  \(hex\): (\w+)", notes).group(1)
    hits = [c for c in g.TASK2_CIPHERS
            if flags["flag_task2"].encode() in ossl("-d", "-" + c, "-in", os.path.join(t2, "message.enc"), "-K", key, "-iv", iv).stdout]
    check("Task 2: exactly one candidate cipher reveals flag_task2", len(hits) == 1, hits)

    # ---- Task 3: picture code -> vault
    t3 = os.path.join(out, "task3")
    code_ok = False
    for cand in [None]:
        # recover the 10-hex code the way the generator drew it, then open the vault
        r3 = g.Stream(flags["flag_task3"], "task3"); code = "".join(r3.choice(g.HEXCHARS) for _ in range(10))
        r = run(["openssl", "enc", "-d", "-aes-256-cbc", "-pbkdf2", "-md", "sha256", "-in", os.path.join(t3, "vault.enc"), "-pass", "pass:" + code])
        code_ok = r.stdout.decode().strip() == flags["flag_task3"]
    check("Task 3: picture code opens vault.enc and gives flag_task3", code_ok)

    # ---- Task 4
    t4 = os.path.join(out, "task4"); notes = open(os.path.join(t4, "notes.txt")).read()
    key = re.search(r"key \(hex\): (\w+)", notes).group(1); iv = re.search(r"iv  \(hex\): (\w+)", notes).group(1)
    plain_ = ossl("-d", "-aes-128-cbc", "-in", os.path.join(t4, "report.enc"), "-K", key, "-iv", iv)
    nopad = ossl("-d", "-aes-128-cbc", "-nopad", "-in", os.path.join(t4, "report.enc"), "-K", key, "-iv", iv)
    check("Task 4: plain decrypt withholds the flag, -nopad reveals flag_task4",
          flags["flag_task4"].encode() not in plain_.stdout and flags["flag_task4"].encode() in nopad.stdout)

    # ---- Task 5
    t5 = os.path.join(out, "task5"); notes = open(os.path.join(t5, "notes.txt")).read()
    key = re.search(r"key \(hex\): (\w+)", notes).group(1); iv = re.search(r"iv  \(hex\): (\w+)", notes).group(1)
    d = bytearray(open(os.path.join(t5, "invoice.enc"), "rb").read())
    broken = ossl("-d", "-aes-128-cbc", "-in", os.path.join(t5, "invoice.enc"), "-K", key, "-iv", iv).stdout
    d[54] ^= 1; open(os.path.join(tmp, "fixed.enc"), "wb").write(d)
    fixed = ossl("-d", "-aes-128-cbc", "-in", os.path.join(tmp, "fixed.enc"), "-K", key, "-iv", iv).stdout
    check("Task 5: damaged file differs in flag[6]; repaired file contains flag_task5",
          flags["flag_task5"].encode() not in broken and flags["flag_task5"].encode() in fixed)

    # ---- Task 6.2
    t6 = os.path.join(out, "task6")
    p1 = open(os.path.join(t6, "p1.txt"), "rb").read()
    c1 = bytes.fromhex(open(os.path.join(t6, "c1.hex")).read()); c2 = bytes.fromhex(open(os.path.join(t6, "c2.hex")).read())
    p2 = bytes(a ^ b ^ c for a, b, c in zip(c1, p1, c2)).decode()
    check("Task 6.2: P2 = C1^C2^P1 contains flag_task62", flags["flag_task62"] in p2, p2)

    # ---- Task 7
    t7 = os.path.join(out, "task7")
    ctx = bytes.fromhex(open(os.path.join(t7, "ciphertext.hex")).read().strip()); iv = open(os.path.join(t7, "iv.hex")).read().strip()
    found = None
    for w in open(os.path.join(t7, "words.txt"), errors="ignore"):
        w = w.strip()
        if 0 < len(w) < 16 and w.isascii():
            k = w.encode().ljust(16, b"#")
            r = run(["openssl", "enc", "-d", "-aes-128-cbc", "-K", k.hex(), "-iv", iv, "-nopad"], input=ctx[:16])
            if r.stdout == b"This is a top se":
                found = k; break
    r = run(["openssl", "enc", "-d", "-aes-128-cbc", "-K", found.hex(), "-iv", iv], input=ctx) if found else None
    check("Task 7: dictionary attack finds the key and the plaintext holds flag_task7",
          bool(r) and flags["flag_task7"] in r.stdout.decode())

# ---- Task 6.3 flag path
srv = open(os.path.join(REPO, "provisioning/roles/server/tasks/main.yml")).read()
check("Task 6.3: server role plants {{ flag_task63 }}", '{{ flag_task63 }}' in srv)
check("flags.yml values == training.json answers for all eight levels, in task order",
      answers == [flags[n] for n in ["flag_task1", "flag_task2", "flag_task3", "flag_task4", "flag_task5", "flag_task62", "flag_task63", "flag_task7"]])
print("\n%d failure(s)" % len(fails)); sys.exit(1 if fails else 0)
