#pragma once
#include <cstdint>
#include <cstddef>
#include <cstring>

namespace fg {

inline void secure_wipe(void* ptr, size_t len) {
    if (!ptr || len == 0) return;
    volatile uint8_t* p = reinterpret_cast<volatile uint8_t*>(ptr);
    while (len--) {
        *p++ = 0;
    }
}

namespace detail {

static const uint8_t SBOX[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static const uint8_t RCON[11] = {0x00,0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36};

inline uint8_t xtime(uint8_t x) { return static_cast<uint8_t>((x << 1) ^ (((x >> 7) & 1) * 0x1b)); }

inline void aes256_expand_key(const uint8_t key[32], uint8_t rk[240]) {
    std::memcpy(rk, key, 32);
    uint8_t temp[4];
    int bytes = 32;
    int rcon_i = 1;
    while (bytes < 240) {
        std::memcpy(temp, rk + bytes - 4, 4);
        if (bytes % 32 == 0) {
            uint8_t t = temp[0];
            temp[0] = SBOX[temp[1]] ^ RCON[rcon_i++];
            temp[1] = SBOX[temp[2]];
            temp[2] = SBOX[temp[3]];
            temp[3] = SBOX[t];
        } else if (bytes % 32 == 16) {
            for (int i = 0; i < 4; ++i) temp[i] = SBOX[temp[i]];
        }
        for (int i = 0; i < 4; ++i) {
            rk[bytes + i] = rk[bytes - 32 + i] ^ temp[i];
        }
        bytes += 4;
    }
    secure_wipe(temp, sizeof(temp));
}

inline void aes256_encrypt_block(const uint8_t rk[240], const uint8_t in[16], uint8_t out[16]) {
    uint8_t s[16];
    for (int i = 0; i < 16; ++i) s[i] = in[i] ^ rk[i];

    for (int round = 1; round <= 14; ++round) {
        for (int i = 0; i < 16; ++i) s[i] = SBOX[s[i]];
        // ShiftRows
        uint8_t t;
        t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
        t = s[2]; s[2] = s[10]; s[10] = t; t = s[6]; s[6] = s[14]; s[14] = t;
        t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;

        if (round < 14) {
            for (int c = 0; c < 4; ++c) {
                int i = c * 4;
                uint8_t a0 = s[i], a1 = s[i+1], a2 = s[i+2], a3 = s[i+3];
                uint8_t tm = a0 ^ a1 ^ a2 ^ a3;
                s[i]   = a0 ^ tm ^ xtime(a0 ^ a1);
                s[i+1] = a1 ^ tm ^ xtime(a1 ^ a2);
                s[i+2] = a2 ^ tm ^ xtime(a2 ^ a3);
                s[i+3] = a3 ^ tm ^ xtime(a3 ^ a0);
            }
        }
        const uint8_t* r = rk + round * 16;
        for (int i = 0; i < 16; ++i) s[i] ^= r[i];
    }
    std::memcpy(out, s, 16);
    secure_wipe(s, sizeof(s));
}

inline void gf_mul(const uint8_t X[16], const uint8_t Y[16], uint8_t Z[16]) {
    uint8_t V[16];
    std::memset(Z, 0, 16);
    std::memcpy(V, Y, 16);
    for (int i = 0; i < 128; ++i) {
        uint8_t bit = (X[i >> 3] >> (7 - (i & 7))) & 1;
        uint8_t mask = static_cast<uint8_t>(-static_cast<int8_t>(bit));
        for (int j = 0; j < 16; ++j) Z[j] ^= (V[j] & mask);

        uint8_t lsb = V[15] & 1;
        for (int j = 15; j > 0; --j) V[j] = static_cast<uint8_t>((V[j] >> 1) | (V[j-1] << 7));
        V[0] >>= 1;
        if (lsb) V[0] ^= 0xe1;
    }
    secure_wipe(V, sizeof(V));
}

inline void ghash_update(const uint8_t H[16], uint8_t Y[16], const uint8_t* data, size_t len) {
    uint8_t block[16], tmp[16];
    while (len > 0) {
        size_t n = len >= 16 ? 16 : len;
        std::memset(block, 0, 16);
        std::memcpy(block, data, n);
        for (int i = 0; i < 16; ++i) tmp[i] = Y[i] ^ block[i];
        gf_mul(tmp, H, Y);
        data += n;
        len -= n;
    }
    secure_wipe(block, sizeof(block));
    secure_wipe(tmp, sizeof(tmp));
}

inline void inc32(uint8_t ctr[16]) {
    for (int i = 15; i >= 12; --i) {
        if (++ctr[i] != 0) break;
    }
}

} // namespace detail

inline bool aes256_gcm_decrypt(
    const uint8_t key[32],
    const uint8_t iv[12],
    const uint8_t* aad, size_t aad_len,
    const uint8_t* ct, size_t ct_len,
    const uint8_t tag[16],
    uint8_t* pt_out
) {
    uint8_t rk[240];
    detail::aes256_expand_key(key, rk);

    uint8_t H[16] = {0};
    detail::aes256_encrypt_block(rk, H, H);

    uint8_t j0[16] = {0};
    std::memcpy(j0, iv, 12);
    j0[15] = 1;

    uint8_t Y[16] = {0};
    if (aad && aad_len > 0) detail::ghash_update(H, Y, aad, aad_len);
    if (ct && ct_len > 0) detail::ghash_update(H, Y, ct, ct_len);

    uint8_t len_block[16] = {0};
    uint64_t aad_bits = static_cast<uint64_t>(aad_len) * 8;
    uint64_t ct_bits = static_cast<uint64_t>(ct_len) * 8;
    for (int i = 0; i < 8; ++i) {
        len_block[i] = static_cast<uint8_t>(aad_bits >> (56 - i * 8));
        len_block[8 + i] = static_cast<uint8_t>(ct_bits >> (56 - i * 8));
    }
    detail::ghash_update(H, Y, len_block, 16);

    uint8_t enc_j0[16];
    detail::aes256_encrypt_block(rk, j0, enc_j0);
    uint8_t diff = 0;
    for (int i = 0; i < 16; ++i) {
        diff |= static_cast<uint8_t>((Y[i] ^ enc_j0[i]) ^ tag[i]);
    }
    if (diff != 0) {
        secure_wipe(rk, sizeof(rk));
        secure_wipe(H, sizeof(H));
        secure_wipe(enc_j0, sizeof(enc_j0));
        return false;
    }

    uint8_t ctr[16];
    std::memcpy(ctr, j0, 16);
    uint8_t keystream[16];
    size_t off = 0;
    while (off < ct_len) {
        detail::inc32(ctr);
        detail::aes256_encrypt_block(rk, ctr, keystream);
        size_t n = (ct_len - off) >= 16 ? 16 : (ct_len - off);
        for (size_t i = 0; i < n; ++i) pt_out[off + i] = ct[off + i] ^ keystream[i];
        off += n;
    }

    secure_wipe(rk, sizeof(rk));
    secure_wipe(H, sizeof(H));
    secure_wipe(enc_j0, sizeof(enc_j0));
    secure_wipe(keystream, sizeof(keystream));
    return true;
}

} // namespace fg
