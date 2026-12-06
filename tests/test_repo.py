#!/usr/bin/env python3
"""Repository consistency checks: the things that break silently on the real platform.

    python3 tests/test_repo.py        (needs: PyYAML)
"""
import ast
import glob
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
ROLES = os.path.join(REPO, "provisioning/roles")
ASSETS = os.path.join(ROLES, "attacker/files/static")
GEN = os.path.join(ROLES, "attacker/files/generate_challenges.py")
fails = []


def check(name, cond, extra=""):
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else "  " + str(extra)))
    if not cond:
        fails.append(name)


def read(*p):
    return open(os.path.join(REPO, *p), encoding="utf-8").read()


training = json.load(open(os.path.join(REPO, "training.json"), encoding="utf-8"))
flags = yaml.safe_load(read("provisioning/flags.yml"))
NAMES = ["flag_task1", "flag_task2", "flag_task3", "flag_task4", "flag_task5", "flag_task62", "flag_task63", "flag_task7"]
topology = yaml.safe_load(read("topology.yml"))
levels = training["levels"]
tlevels = [l for l in levels if l["level_type"] == "TRAINING_LEVEL"]

# ------------------------------------------------------------ training.json <-> variables.yml
check("every YAML/JSON file parses",
      all(yaml.safe_load(open(f)) is not None for f in glob.glob(REPO + "/**/*.yml", recursive=True)
          if "/node_modules/" not in f))
check("no variables.yml (APG would inject random values that override the fixed flags)",
      not os.path.exists(os.path.join(REPO, "variables.yml")))
check("variant_sandboxes is false (fixed flags, no APG)", training["variant_sandboxes"] is False)
check("flags.yml declares exactly the eight expected variables", set(flags) == set(NAMES), sorted(flags))
check("all flags are 16 chars of [A-Z0-9] and unique",
      all(isinstance(v, str) and re.fullmatch(r"[A-Z0-9]{16}", v) for v in flags.values()) and len(set(flags.values())) == 8)
check("no confusing characters (0 O 1 I L S 5 B 2 Z) in any flag", not any(c in "01OILS5B2Z" for v in flags.values() for c in v))
check("training levels, in order, expect the variables flag_task1..7 mapping (answer == fixed flag)",
      [l["answer"] for l in tlevels] == [flags[n] for n in NAMES])
check("every training level: static answer, no variable name, variant_answers false",
      all(l["answer"] and l["answer_variable_name"] is None and l["variant_answers"] is False for l in tlevels))
check("levels have consecutive order numbers from 0", [l["order"] for l in levels] == list(range(len(levels))))
check("INFO first, ACCESS second, then training levels",
      [l["level_type"] for l in levels][:2] == ["INFO_LEVEL", "ACCESS_LEVEL"] and all(l["level_type"] == "TRAINING_LEVEL" for l in levels[2:]))
check("ACCESS level has a static passkey", levels[1]["passkey"] == "start" and levels[1]["cloud_content"] and levels[1]["local_content"])
check("hint penalties never exceed the level's max score and hints are ordered 0..n",
      all(sum(h["hint_penalty"] for h in l["hints"]) <= l["max_score"] and [h["order"] for h in l["hints"]] == list(range(len(l["hints"]))) for l in tlevels))
check("every training level has solution, reference_solution and >=2 hints",
      all(l["solution"] and l["reference_solution"] and len(l["hints"]) >= 2 for l in tlevels))
check("top-level estimated_duration == sum of levels", training["estimated_duration"] == sum(l["estimated_duration"] for l in levels))

# ------------------------------------------------------------ flags: declared <-> planted
used = set()
for f in glob.glob(ROLES + "/*/tasks/*.yml") + glob.glob(ROLES + "/*/templates/*"):
    used |= set(re.findall(r"\bflag_[a-z0-9]+\b", open(f).read()))
check("every flag variable used by a role is defined in flags.yml", used <= set(flags), used - set(flags))
check("every flag in flags.yml is consumed by provisioning", set(flags) <= used, set(flags) - used)
pb_text = read("provisioning/playbook.yml")
check("both plays load flags.yml via vars_files", pb_text.count("- flags.yml") == 2, pb_text.count("- flags.yml"))
check("no other place defines flag_* values (no competing mechanism)",
      not [f for f in glob.glob(REPO + "/provisioning/**/*.yml", recursive=True)
           if not f.endswith("/flags.yml") and re.search(r"^\s*flag_task\w+\s*:", open(f).read(), re.M)])
gen_src = open(GEN).read()
flag_keys = {"task1", "task2", "task3", "task4", "task5", "task62", "task7"}
check("attacker role passes exactly the generator's keys",
      set(re.findall(r"'(task\w+)':", open(os.path.join(ROLES, "attacker/tasks/main.yml")).read())) == flag_keys)
check("the one flag not handled by the generator (task63) goes to the server role",
      "flag_task63" in open(os.path.join(ROLES, "server/tasks/main.yml")).read() and "flag_task63" not in open(os.path.join(ROLES, "attacker/tasks/main.yml")).read())
check("no flag value is ever passed on a command line or to a shell",
      not re.search(r"(shell|command):[^\n]*flag_", "\n".join(open(f).read() for f in glob.glob(ROLES + "/*/tasks/*.yml"))))
def walk_tasks(tasks):
    for t in tasks or []:
        yield t
        for k in ("block", "rescue", "always"):
            yield from walk_tasks(t.get(k))


carriers = []
for f in glob.glob(ROLES + "/*/tasks/*.yml"):
    for t in walk_tasks(yaml.safe_load(open(f))):
        if re.search(r"\bflag_task\w+", json.dumps({k: v for k, v in t.items() if k not in ("block", "rescue", "always")})):
            carriers.append((os.path.relpath(f, REPO), t["name"], t.get("no_log")))
check("found the tasks that handle flags (2: flags.json and the oracle flag file)", len(carriers) == 2, carriers)
check("every task that handles a flag has no_log: true", all(c[2] is True for c in carriers), carriers)

# ------------------------------------------------------------ topology <-> docs <-> code
hosts = {h["name"] for h in topology["hosts"]}
nets = {n["name"]: ipaddress.ip_network(n["cidr"]) for n in topology["networks"]}
check("every host has exactly one net_mapping inside its network's CIDR",
      all(sum(m["host"] == h for m in topology["net_mappings"]) == 1 for h in hosts)
      and all(ipaddress.ip_address(m["ip"]) in nets[m["network"]] for m in topology["net_mappings"]))
ip = {m["host"]: m["ip"] for m in topology["net_mappings"]}
check("router gateway is in the lab network", ipaddress.ip_address(topology["router_mappings"][0]["ip"]) in nets["seed-switch"])
check("at least one user-accessible network", any(n.get("accessible_by_user") for n in topology["networks"]))
check("server VM is hidden; attacker is not", next(h for h in topology["hosts"] if h["name"] == "server").get("hidden") is True
      and not next(h for h in topology["hosts"] if h["name"] == "attacker").get("hidden"))
pb = yaml.safe_load(read("provisioning/playbook.yml"))
check("playbook targets exactly the topology hosts", {p["hosts"] for p in pb} == hosts)
attacker_roles = next(p for p in pb if p["hosts"] == "attacker")["roles"]
user_access_role = next(r for r in attacker_roles if isinstance(r, dict) and r.get("role") == "user-access")
check("student login is seed with the configured password",
      user_access_role.get("vars", {}).get("user_access_username") == "seed"
      and user_access_role.get("vars", {}).get("user_access_password") == "dees")
check("server play has no user-access role (students get no shell there)",
      all((r.get("role") if isinstance(r, dict) else r) != "user-access"
          for r in next(p for p in pb if p["hosts"] == "server")["roles"]))
text_all = json.dumps(training)
port = re.search(r"static const int PORT = (\d+);", open(os.path.join(ROLES, "server/files/oracle/server.cpp")).read()).group(1)
client = open(os.path.join(ASSETS, "oracle_client.py")).read()
check("oracle address in level text == topology (%s:%s)" % (ip["server"], port),
      "%s`, port `%s" % (ip["server"], port) in text_all.replace("\\n", "") or ("%s" % ip["server"] in text_all and port in text_all))
check("oracle_client.py defaults == topology server IP and port",
      ('"%s"' % ip["server"]) in client and ("else %s" % port) in client)
check("attacker IP in level text == topology", ip["attacker"] in text_all)
check("systemd unit/flag path agree with the C++ default flag path",
      "/opt/crypto-oracle/flag_task63" in open(os.path.join(ROLES, "server/files/oracle/known_iv.cpp")).read()
      and "/opt/crypto-oracle/flag_task63" in open(os.path.join(ROLES, "server/tasks/main.yml")).read())
check("oracle round count in level text == known_iv.cpp ROUNDS",
      re.search(r"ROUNDS = (\d+)", open(os.path.join(ROLES, "server/files/oracle/known_iv.cpp")).read()).group(1) in text_all
      and "20 correct answers in a row" in text_all)

# ------------------------------------------------------------ Python 3.8 compatibility (SEED VM)
for f in [GEN, os.path.join(ASSETS, "oracle_client.py"), os.path.join(ASSETS, "freq.py"), os.path.join(ASSETS, "sample_code.py")]:
    try:
        ast.parse(open(f).read(), feature_version=(3, 8))
        ok = True
    except SyntaxError as e:
        ok = False
    check("Python 3.8 syntax: " + os.path.relpath(f, REPO), ok)
imports = {n.names[0].name.split(".")[0] if isinstance(n, ast.Import) else n.module.split(".")[0]
           for n in ast.walk(ast.parse(gen_src)) if isinstance(n, (ast.Import, ast.ImportFrom))}
check("generator uses only stdlib imports (SEED VM has no pip packages)",
      imports <= {"argparse", "hashlib", "hmac", "json", "os", "pwd", "shutil", "subprocess", "sys"}, imports)

# ------------------------------------------------------------ nothing but the intended files reach the student
with tempfile.TemporaryDirectory() as tmp:
    json.dump({k: "Flag-%s-0123456789" % k for k in flag_keys}, open(os.path.join(tmp, "f.json"), "w"))
    out = os.path.join(tmp, "crypto-lab")
    r = subprocess.run([sys.executable, "-I", GEN, "--flags", os.path.join(tmp, "f.json"), "--assets", ASSETS, "--out", out],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    check("generator runs", r.returncode == 0, r.stderr.decode())
    got = sorted(os.path.relpath(os.path.join(d, f), out) for d, _, fs in os.walk(out) for f in fs)
    want = sorted(["task1/ciphertext.txt", "task1/freq.py", "task1/vault.enc",
                   "task2/message.enc", "task2/notes.txt",
                   "task3/pic_original.bmp", "task3/intercepted.bmp.enc", "task3/template.bmp", "task3/vault.enc",
                   "task4/report.enc", "task4/notes.txt",
                   "task5/invoice.enc", "task5/notes.txt",
                   "task6/p1.txt", "task6/c1.hex", "task6/c2.hex", "task6/sample_code.py", "task6/oracle_client.py",
                   "task7/words.txt", "task7/ciphertext.hex", "task7/iv.hex", "task7/notes.txt"])
    check("student workspace contains exactly the files the level texts name (no stray plaintext)", got == want, (set(got) ^ set(want)))
    blob = b"".join(open(os.path.join(out, f), "rb").read() for f in got)
    check("no flag appears in clear anywhere in the workspace (except those that are plaintext of nothing)",
          not any(("Flag-%s-0123456789" % k).encode() in blob for k in flag_keys))
    named = set()
    for l in tlevels[:6] + tlevels[6:]:
        named |= set(re.findall(r"`([\w.]+\.(?:txt|enc|hex|bmp|py))`", l["content"]))
    shipped = {os.path.basename(g) for g in got}
    created_by_student = {"f5.txt", "f10.txt", "f16.txt", "f5.enc", "f10.enc", "f16.enc", "p_ecb.bmp", "p_cbc.bmp",
                          "view_ecb.bmp", "view_cbc.bmp", "view.bmp", "m.txt", "a1.enc", "a2.enc", "a3.enc", "fixed.enc",
                          "work.txt", "in.txt", "out.txt", "fix_bit.py", "ascii.py", "findkey.c"}
    check("every file named in a level text is either shipped or created by the student's own commands",
          named <= shipped | created_by_student, named - shipped - created_by_student)

print("\n%d failure(s)" % len(fails))
sys.exit(1 if fails else 0)
