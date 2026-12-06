#!/usr/bin/env bash
# Build Bob's oracle from the repo sources, run it, attack it with the reference solution and
# the student skeleton, and exercise the failure paths.   Needs: g++, libssl-dev, python3.
set -u
REPO="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$REPO/provisioning/roles/server/files/oracle"
PORT=3000
WORK="$(mktemp -d)"; trap 'kill $SRV 2>/dev/null; rm -rf "$WORK"' EXIT
fail=0; ok(){ echo "PASS $1"; }; bad(){ echo "FAIL $1"; fail=1; }

cp -r "$SRC" "$WORK/src" && make -C "$WORK/src" >"$WORK/make.log" 2>&1 && ok "oracle compiles (-Wall, no warnings: $(grep -c warning "$WORK/make.log") warnings)" || { bad "oracle compiles"; cat "$WORK/make.log"; exit 1; }
[ "$(grep -c warning "$WORK/make.log")" = 0 ] || bad "no compiler warnings"

mkdir "$WORK/run" && cp "$WORK/src/build/"* "$WORK/run/" && printf 'FLAG-ORACLE-%s\n' "$$" > "$WORK/run/flag"
(cd "$WORK/run" && ORACLE_FLAG_FILE="$WORK/run/flag" ./server >"$WORK/server.log" 2>&1) & SRV=$!
for i in $(seq 1 30); do python3 -c "import socket;socket.create_connection(('127.0.0.1',$PORT),1)" 2>/dev/null && break; sleep 0.2; done

want="FLAG-ORACLE-$$"
for i in 1 2 3; do
  got=$(python3 "$REPO/tests/solve_oracle.py" 127.0.0.1 $PORT)
  [ "$got" = "$want" ] && ok "reference attack #$i returns the flag after 20 rounds" || bad "reference attack #$i (got: $got)"
done

python3 - "$REPO" "$PORT" <<'PY' && ok "student skeleton: raises until implemented; works once decide() is filled in" || bad "student skeleton"
import sys, io, contextlib
repo, port = sys.argv[1], sys.argv[2]
sys.argv = ["oracle_client.py", "127.0.0.1", port]
sys.path.insert(0, repo + "/provisioning/roles/attacker/files/static")
import oracle_client as oc
try: oc.decide(b"", b"", b"", None); raise SystemExit("skeleton did not raise")
except NotImplementedError: pass
ns = {"xor": oc.xor, "pad16": oc.pad16}
exec(open(repo + "/tools/snippets/t63_decide.py").read(), ns)        # the exact snippet shipped as reference
oc.decide = ns["decide"]
buf = io.StringIO()
with contextlib.redirect_stdout(buf): oc.main()
out = buf.getvalue().strip().splitlines()
assert sum(l.startswith("round") for l in out) == 20 and "Flag: FLAG-ORACLE-" in out[-1], out[-3:]
PY

python3 - "$PORT" <<'PY'
import socket, sys, re, time
port = int(sys.argv[1]); results = []
def conn():
    s = socket.create_connection(("127.0.0.1", port), 5); s.settimeout(5); return s
def until(s, m=b"Your plaintext : "):
    b = b""
    while m not in b:
        c = s.recv(4096)
        if not c: break
        b += c
    return b
# 1. invalid hex / odd length / empty-ish / huge input are rejected without dying
s = conn(); until(s)
for junk in (b"zz", b"abc", b"0" * 9000, b"%s%s"):
    s.sendall(junk + b"\n"); r = until(s)
    results.append(("invalid input %r handled" % junk[:6], b"Invalid hex string" in r))
s.sendall(b"00\n"); r = until(s)
results.append(("valid 1-byte hex still works afterwards", b"Your ciphertext: " in r))
# 2. no flag without 20 correct answers: a wrong answer must close the session
dead = False
for _ in range(60):
    s.sendall(b"answer Yes\n")
    r = until(s)
    if b"Wrong answer" in r: dead = True; break
results.append(("random answering gets thrown out quickly (no flag)", dead and b"Flag" not in r))
# 3. client vanishing mid-session leaves no spinning process
s = conn(); until(s); s.close(); time.sleep(0.5)
import subprocess
n = subprocess.run("ps -eo pid,pcpu,comm | awk '$3==\"known_iv\" && $2>20'", shell=True, stdout=subprocess.PIPE).stdout.strip()
results.append(("abrupt disconnect: no busy-looping known_iv left behind", n == b""))
# 4. concurrent sessions are independent
a, b2 = conn(), conn(); ra, rb = until(a), until(b2)
results.append(("two concurrent sessions get different keys/IVs", re.search(rb"IV used    : (\w+)", ra).group(1) != re.search(rb"IV used    : (\w+)", rb).group(1)))
for name, ok_ in results: print(("PASS " if ok_ else "FAIL ") + name)
sys.exit(0 if all(o for _, o in results) else 1)
PY
[ $? -eq 0 ] || fail=1
echo; [ $fail -eq 0 ] && echo "0 failure(s)" || echo "FAILURES"; exit $fail
