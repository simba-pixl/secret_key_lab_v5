# Change report (fixed-flag version)

* **Cause of the instance error:** training.json referenced APG variables (`answer_variable_name`) that the Sandbox Definition
  you deployed did not provide. The platform only accepts variables from `variables.yml`, which can only generate RANDOM values.
* **Fix:** APG removed. Eight fixed flags in `provisioning/flags.yml` (loaded via `vars_files` in both plays);
  `training.json` uses the same values as static answers (`variant_answers: false`, `variant_sandboxes: false`).
  `variables.yml` deleted (APG extra-vars would override the fixed flags).
* **Task 1:** generator round-trip verified; passphrase letters now restricted to the ~14 most frequent letters (count >= 100) and the
  level text explains `bad decrypt`. Files are now identical on every deployment.
* **Modified:** provisioning/flags.yml (new), provisioning/playbook.yml (vars_files), generate_challenges.py (1 threshold),
  training.json, README.md, game_design.md, tests/test_repo.py, tests/test_fixed_flags.py (new), tests/run_all.sh.
* **Removed:** variables.yml; tools/build_training.py (it was a truncated copy of training.json, not a script); stale __pycache__.
* **Unchanged:** topology.yml (byte-identical), seed/dees, roles, challenge logic, oracle sources.
