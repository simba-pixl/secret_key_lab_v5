// Predictable-IV encryption oracle ("Bob").
//
// Adapted from the SEED Labs "Secret-Key Encryption Lab" (c) Wenliang Du, CC BY-NC-SA 4.0
// (original: encryption_oracle/known_iv.cpp). Changes made for the CyberRangeCZ training:
//
//   * Bob's secret is "Yes" or "No" chosen at random for EVERY round (the original always
//     used "Yes", so the lab could be "solved" without attacking anything).
//   * The session has ROUNDS rounds. The student submits `answer Yes` / `answer No` after
//     each one. A wrong answer ends the session. Only after ROUNDS correct answers in a row
//     does the oracle print the per-student flag (read from a root-owned file), so guessing
//     is hopeless (2^-ROUNDS) and a script that really performs the chosen-plaintext attack
//     is required.
//   * Robustness: EOF on stdin ends the session (the original spun forever), invalid hex is
//     rejected cleanly, idle sessions are killed after SESSION_TIMEOUT seconds.
//
// The cryptographic flaw is unchanged: the IV sequence is predictable (and, as in the
// original lab, the next IV is printed to keep the exercise about the attack, not about
// reverse-engineering the PRNG).

#include <array>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <string>

#include <strings.h>
#include <unistd.h>

#include <openssl/rand.h>

#include "evp-encrypt.hpp"
#include "utils.hpp"

using namespace std;

static const int ROUNDS = 20;
static const unsigned SESSION_TIMEOUT = 900;   // seconds
static const char *DEFAULT_FLAG_FILE = "/opt/crypto-oracle/flag_task63";

static string read_flag()
{
    const char *path = getenv("ORACLE_FLAG_FILE");
    ifstream f(path ? path : DEFAULT_FLAG_FILE);
    string flag;
    getline(f, flag);
    return flag.empty() ? string("(flag file missing - tell your instructor)") : flag;
}

static void advance_iv(array<Byte, BLOCK_SIZE> &iv)
{
    uint64_t lo;
    memcpy(&lo, &iv[0], sizeof lo);
    lo += (uint64_t)rand();            // predictable: the "random" sequence is a plain PRNG
    memcpy(&iv[0], &lo, sizeof lo);
}

int main()
{
    alarm(SESSION_TIMEOUT);

    array<Byte, KEY_SIZE> key;
    array<Byte, BLOCK_SIZE> iv;
    if (RAND_bytes(key.data(), KEY_SIZE) != 1 || RAND_bytes(iv.data(), BLOCK_SIZE) != 1)
    {
        cout << "internal error: no entropy" << endl;
        return 1;
    }

    unsigned seed;
    memcpy(&seed, &iv[8], sizeof seed);
    srand(seed);

    cout << "Bob encrypts his secret with AES-128-CBC and a predictable IV." << endl
         << "Ask Bob to encrypt plaintexts of your choice (hex), then decide what his secret was." << endl
         << "To submit your decision type:  answer Yes   or   answer No" << endl
         << "You need " << ROUNDS << " correct answers in a row; a wrong answer ends the session." << endl;

    for (int round = 1; round <= ROUNDS; round++)
    {
        Byte coin = 0;
        RAND_bytes(&coin, 1);
        Bytes secret = (coin & 1) ? Bytes{'Y', 'e', 's'} : Bytes{'N', 'o'};
        const char *truth = (coin & 1) ? "yes" : "no";

        Bytes bob_ct = aes_encrypt(key.data(), iv.data(), secret);

        cout << endl
             << "=== Round " << round << "/" << ROUNDS << " ===" << endl
             << "Bob's secret message is either \"Yes\" or \"No\", without quotations." << endl
             << "Bob's ciphertex: " << hexlify(bob_ct) << endl
             << "The IV used    : " << hexlify(iv) << endl;

        bool solved = false;
        while (!solved)
        {
            advance_iv(iv);

            cout << endl
                 << "Next IV        : " << hexlify(iv) << endl
                 << "Your plaintext : ";

            string buf;
            if (!(cin >> buf))
                return 0;                       // client went away

            if (strcasecmp(buf.c_str(), "answer") == 0)
            {
                string ans;
                if (!(cin >> ans))
                    return 0;
                if (strcasecmp(ans.c_str(), truth) == 0)
                {
                    cout << "Correct." << endl;
                    solved = true;
                }
                else
                {
                    cout << "Wrong answer. Session closed." << endl;
                    return 0;
                }
                continue;
            }

            try
            {
                Bytes ptext = unhexlify(buf);
                Bytes ctext = aes_encrypt(key.data(), iv.data(), ptext);
                cout << "Your ciphertext: " << hexlify(ctext) << endl;
            }
            catch (const exception &)
            {
                cout << "Invalid hex string" << endl;   // nothing encrypted; the IV still advanced
            }
        }
    }

    cout << endl << "All " << ROUNDS << " rounds correct. Flag: " << read_flag() << endl;
    return 0;
}
