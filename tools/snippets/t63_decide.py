def decide(bob_ct, bob_iv, next_iv, ask):
    # Bob's first block is E(pad("secret") ^ bob_iv). Ask the oracle to encrypt a block that
    # cancels both IVs for the guess "Yes": its input to AES is then identical to Bob's iff
    # the secret really was "Yes".
    guess = xor(xor(pad16(b"Yes"), bob_iv), next_iv)
    ct, _ = ask(guess.hex())
    return "Yes" if ct[:16] == bob_ct[:16] else "No"
