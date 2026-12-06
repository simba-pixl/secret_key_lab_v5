# Game design: Eve's Evidence Locker

## Narrative

**Acme Logistics** hired the student, "Eve", as a cryptography auditor. Acme's engineers trust AES but have used
it (and some older tools) in the classic wrong ways. The audit team intercepted eight pieces of evidence, one per
mistake, and each hides a vault code. The vault codes are the flags. SEED's cast carries over: Bob is the engineer
whose predictable IVs Eve exploits in the last network level.

Difficulty curve: a pen-and-paper warm-up (1), tool fluency (2-3), reasoning about modes (4-6), then the two
levels that require writing a program (7-8). Every level changes **what the student has to understand** rather than
adding more of the same.

## Design principles

* **Break the mistake, not the cipher.** Every level uses AES (or a monoalphabetic cipher) correctly in the
  `openssl` sense and fails on use: mode, IV, padding, key choice.
* **Every flag is fixed** (`provisioning/flags.yml`, same static answer in `training.json`) and reaches the student through the *artifact of the attack*
  (a cipher's plaintext, a vault opened by something the student recovers, or the oracle's final reply). No flag
  is stored in clear on a student-accessible disk; nothing in the design depends on the flag's alphabet.
* **A wrong guess must not leak the answer.** Wrong modes (L4) decrypt flag-free garbage; a plain decrypt (L6)
  withholds the flag block; one wrong oracle answer (L9) ends the session.
* **The practice part and the scored part are separate.** Levels 5, 6 and 8 have an unscored Part A that repeats
  the SEED experiment (see ECB, see padding, see IV reuse) and a scored Part B that applies it.

## Level notes

| # | Level | Concept | Flag mechanism / what the student must do | Typical time | Common stumbling blocks |
|--:|-------|---------|-------------------------------------------|-------------:|-------------------------|
| 3 | Frequency analysis | monoalphabetic ciphers are statistically transparent | Re-keyed SEED ciphertext + last line `the vault passphrase is <12 letters>`; passphrase letters limited to letters frequent in the article (cipher count >= 40) so each is determinable; vault = `openssl enc -pbkdf2` | 20-30 min | Mixing plain and cipher letters (hint 3: capitals via `tr`). Rare letters stay unknown on purpose. |
| 4 | Ciphers and modes | `openssl enc`, `-K`/`-iv`, mode families | Key/IV leaked, mode hidden among `aes-128-{cbc,cfb,ofb,ctr,ecb}`; the flag starts at plaintext byte 38 so a wrong CFB/OFB/CTR guess reveals only the harmless first block | 5-10 min | Forgetting that ECB takes no IV. |
| 5 | ECB vs CBC | ECB leaks structure | Part B: code drawn with 16-px dots in a 24-bit BMP, ECB-encrypted; repair the 54-byte header from `template.bmp`; read the 10 hex digits; they unlock `vault.enc`. Fallback hint 3 draws it as ASCII (tested to reproduce the glyphs exactly) | 10-20 min | The header; seeing ink vs background in the noisy texture. |
| 6 | Padding | PKCS#5 | Part A shows 5/10/16-byte files padded to 16/16/32 with `0b`/`06`/`10`; Part B: `report.enc` encrypted with `-nopad`; the last plaintext byte is a space (not valid padding), so `openssl enc -d` fails with `bad decrypt` and withholds the final (flag) block | 10-15 min | Not reading the error message. |
| 7 | Error propagation | how a flipped bit travels in CBC | Bit 0 of byte 55 is flipped in CBC ciphertext: block 3 garbage, flag block (4) has bit 0 of its 7th byte wrong. Fix the plaintext *or* the ciphertext. The unscored "think about it" asks for predictions for ECB/CBC/CFB/OFB (solution, measured: 16 bytes / 16 bytes + 1 bit / 1 bit + 16 bytes / 1 bit) | 10-20 min | Fixing the wrong block; thinking the flag is lost. |
| 8 | Reused IV | keystream reuse in OFB | `P2 = C2 XOR C1 XOR P1`; `p1.txt` is longer than P2 so the whole flag is recoverable | 5-15 min | Trailing newlines in `p1.txt` (it has none) and hex vs bytes. |
| 9 | Predictable IV | chosen-plaintext attack on CBC | `server` oracle: 20 rounds, random `Yes`/`No`; send `pad("Yes") XOR IV_bob XOR IV_next`, compare the first 16 bytes; the flag after 20 correct in a row (2^-20 by guessing). `oracle_client.py` provides all I/O; the student writes `decide()` | 20-40 min | Hex input, padding the guess, comparing only block 1. |
| 10 | Weak key | tiny key space | Per-student dictionary word + `#` padding; known prefix `This is a top secret.`; hint 1: test only the first block; the student writes a C (EVP) or Python program | 20-40 min | Newline in the word list, forgetting `-lcrypto`, trying to decrypt whole ciphertext with padding on. |

## Scoring

| Level | Max | Hint penalties | Minimal solve time (anti-cheat marker) |
|------|----:|----------------|---------------------------------------:|
| 3 Frequency analysis | 100 | 10 / 15 / 20 | 10 min |
| 4 Ciphers and modes | 60 | 10 / 10 | 3 min |
| 5 ECB vs CBC | 100 | 10 / 15 / 30 | 8 min |
| 6 Padding | 60 | 10 / 15 | 5 min |
| 7 Error propagation | 80 | 10 / 15 / 20 | 6 min |
| 8 Reused IV | 100 | 10 / 10 / 20 | 5 min |
| 9 Predictable IV | 150 | 15 / 20 / 25 | 10 min |
| 10 Weak key | 150 | 15 / 15 / 20 | 10 min |

10 wrong answers per level; the full solution costs all points of the level. Levels 9 and 10 carry the most points
because they are the only ones that require writing code.

## Things that could go wrong (and what the design does about it)

* **A student shares their solution.** Nothing transfers: keys, permutations, words, images, IV streams and flags are
  all derived from their own flag. (A re-provision of the *same* sandbox regenerates identical files.)
* **A student reads the flag file on a VM.** The oracle's flag lives on a hidden VM with no student account
  (`flag_task63` is `root:oracle 0440`); the attacker VM holds no clear-text flag, only the locked artifacts, and
  the generator deletes its scratch directory (`/root/.crypto-lab-provision`) even when provisioning fails.
* **Brute-forcing the vaults.** The passphrases are 12 random letters (Level 3) and 10 hex digits (Level 5), and the vault KDF is PBKDF2.
* **Brute-forcing the oracle.** 1 bit per round, but a wrong answer ends the session and 20 are needed: 2^-20.
* **The student has no GUI.** Level 5 has an ASCII-art hint; Level 9 needs only a terminal.
* **Flag with odd characters.** Tested with quotes, `$`, backticks, `#`, braces, `%`, `\`, `|`, `&`.

## Not in scope

The SEED lab's Task 7 asks that students use the crypto library (no `openssl` command) and write a lab report.
The platform cannot enforce either, so Level 10 *recommends* writing a program (and gives the reason) while a shell loop around
`openssl enc` is accepted. The report/screenshot part of the SEED submission is replaced by the per-level flags.
