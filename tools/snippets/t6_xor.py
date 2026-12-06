#!/usr/bin/env python3
# OFB with a reused key+IV: C1 = P1 ^ K and C2 = P2 ^ K  =>  P2 = C1 ^ C2 ^ P1
p1 = open('p1.txt', 'rb').read()
c1 = bytes.fromhex(open('c1.hex').read().strip())
c2 = bytes.fromhex(open('c2.hex').read().strip())
print(bytes(a ^ b ^ c for a, b, c in zip(c1, p1, c2)).decode())
