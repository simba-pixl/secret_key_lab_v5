#!/usr/bin/env python3
# Undo the transmission error: flip bit 0 of the 55th byte (index 54) back.
d = bytearray(open('invoice.enc', 'rb').read())
d[54] ^= 0x01
open('fixed.enc', 'wb').write(d)
