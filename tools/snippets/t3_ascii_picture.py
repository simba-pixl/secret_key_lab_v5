#!/usr/bin/env python3
# No GUI? Draw the repaired ECB picture as ASCII art. Run it in the folder that holds view.bmp.
import collections

d = open('view.bmp', 'rb').read()
W = int.from_bytes(d[18:22], 'little')          # width and height from the BMP header
H = int.from_bytes(d[22:26], 'little')
DOT = 16                                        # every dot of a glyph is 16 x 16 pixels

# ECB: identical plaintext blocks give identical ciphertext blocks. The two most common
# 16-byte blocks are therefore "background" and "ink".
blocks = collections.Counter(d[i:i + 16] for i in range(64, len(d) - 16, 16))
(bg, _), (ink, _) = blocks.most_common(2)

for row in range(H // DOT):
    line = ''
    for col in range(W // DOT):
        hit = False
        for dy in range(2, DOT - 2):
            y = H - 1 - (row * DOT + dy)         # BMP rows are stored bottom-up
            start = 54 + (y * W + col * DOT) * 3
            for a in range(start, start + DOT * 3 - 15):
                if a % 16 == 0 and d[a:a + 16] == ink:   # blocks are aligned to the FILE start
                    hit = True
        line += '#' if hit else '.'
    print(line)
