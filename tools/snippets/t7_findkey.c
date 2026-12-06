/* gcc -o findkey findkey.c -lcrypto && ./findkey
 * Dictionary attack on AES-128-CBC. The key is a word from words.txt padded with '#' to 16
 * bytes; the plaintext is known to start with "This is a top secret.", so decrypting the
 * FIRST block with a candidate key and comparing it with "This is a top se" is enough. */
#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>

static int read_hex(const char *path, unsigned char *out, int max)
{
    char hex[1024];
    FILE *f = fopen(path, "r");
    if (!f || !fgets(hex, sizeof hex, f)) { perror(path); return -1; }
    fclose(f);
    int n = 0;
    for (char *p = hex; p[0] && p[1] && n < max && p[0] != '\n'; p += 2, n++) {
        unsigned v;
        sscanf(p, "%2x", &v);
        out[n] = (unsigned char)v;
    }
    return n;
}

static int decrypt(const unsigned char *key, const unsigned char *iv, const unsigned char *ct,
                   int ct_len, unsigned char *out, int padding)
{
    int n1 = 0, n2 = 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_DecryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv);
    EVP_CIPHER_CTX_set_padding(ctx, padding);
    EVP_DecryptUpdate(ctx, out, &n1, ct, ct_len);
    if (padding && !EVP_DecryptFinal_ex(ctx, out + n1, &n2)) n2 = 0;
    EVP_CIPHER_CTX_free(ctx);
    return n1 + n2;
}

int main(void)
{
    unsigned char iv[16], ct[256], key[16], pt[272];
    int iv_len = read_hex("iv.hex", iv, sizeof iv);
    int ct_len = read_hex("ciphertext.hex", ct, sizeof ct);
    if (iv_len != 16 || ct_len < 16) return 1;

    FILE *words = fopen("words.txt", "r");
    char word[256];
    while (fgets(word, sizeof word, words)) {
        size_t len = strcspn(word, "\r\n");
        word[len] = 0;
        if (len == 0 || len >= 16) continue;
        memset(key, '#', 16);
        memcpy(key, word, len);
        if (decrypt(key, iv, ct, 16, pt, 0) == 16 && memcmp(pt, "This is a top se", 16) == 0) {
            int n = decrypt(key, iv, ct, ct_len, pt, 1);
            printf("key word: %s\nplaintext: %.*s\n", word, n, pt);
            return 0;
        }
    }
    puts("no key found");
    return 1;
}
