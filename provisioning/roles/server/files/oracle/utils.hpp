#pragma once
// Adapted from the SEED Labs "Secret-Key Encryption Lab" (c) Wenliang Du, CC BY-NC-SA 4.0.
// Change: unhexlify() is now a strict, self-contained parser. The original called
// OPENSSL_hexstr2buf() and dereferenced its result even when the input was not valid hex.

#include <iomanip>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

template <class T>
std::string hexlify(const T &buf)
{
    std::stringstream hexstr;
    hexstr << std::hex << std::setfill('0');

    for (auto b : buf)
    {
        hexstr << std::setw(2) << (unsigned)b;
    }

    return hexstr.str();
}

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// Throws std::invalid_argument on odd length, non-hex characters, empty or oversized input.
std::vector<unsigned char> unhexlify(const std::string &hexstr)
{
    static const size_t MAX_HEX_CHARS = 8192;   // 4 KiB of plaintext per query is plenty
    if (hexstr.empty() || hexstr.size() % 2 != 0 || hexstr.size() > MAX_HEX_CHARS)
        throw std::invalid_argument("bad length");

    std::vector<unsigned char> buf;
    buf.reserve(hexstr.size() / 2);
    for (size_t i = 0; i < hexstr.size(); i += 2)
    {
        int hi = hexval(hexstr[i]), lo = hexval(hexstr[i + 1]);
        if (hi < 0 || lo < 0)
            throw std::invalid_argument("bad character");
        buf.push_back((unsigned char)((hi << 4) | lo));
    }
    return buf;
}
