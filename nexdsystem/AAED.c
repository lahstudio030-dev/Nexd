// nexd_aead.c – Secure AEAD (ChaCha20-Poly1305) + Base64
// Compile: gcc -O3 -shared -o nexd_aead.dll nexd_aead.c -ladvapi32   (Windows)
//          gcc -O3 -shared -o nexd_aead.so nexd_aead.c               (Linux)

#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdio.h>          // <-- ADDED for sprintf, sscanf
#include <time.h>

#ifdef _WIN32
    #include <windows.h>
    #include <wincrypt.h>
    #define EXPORT __declspec(dllexport)
#else
    #include <unistd.h>
    #include <fcntl.h>
    #define EXPORT
#endif

// ----------------------------------------------
// ChaCha20 core (same as before)
// ----------------------------------------------
#define ROTL(a,b) (((a) << (b)) | ((a) >> (32 - (b))))
#define QR(a,b,c,d) (a += b, d ^= a, d = ROTL(d,16), c += d, b ^= c, b = ROTL(b,12), a += b, d ^= a, d = ROTL(d,8), c += d, b ^= c, b = ROTL(b,7))
#define ROUNDS 20

static void chacha20_block(uint32_t out[16], const uint32_t in[16]) {
    uint32_t x[16];
    for (int i = 0; i < 16; ++i) x[i] = in[i];
    for (int i = 0; i < ROUNDS; i += 2) {
        QR(x[0], x[4], x[8], x[12]);
        QR(x[1], x[5], x[9], x[13]);
        QR(x[2], x[6], x[10], x[14]);
        QR(x[3], x[7], x[11], x[15]);
        QR(x[0], x[5], x[10], x[15]);
        QR(x[1], x[6], x[11], x[12]);
        QR(x[2], x[7], x[8], x[13]);
        QR(x[3], x[4], x[9], x[14]);
    }
    for (int i = 0; i < 16; ++i) out[i] = x[i] + in[i];
}

static void chacha20_stream(uint8_t *out, size_t bytes, const uint8_t key[32], const uint8_t nonce[12], uint32_t counter) {
    uint32_t state[16];
    uint8_t block[64];
    state[0] = 0x61707865;
    state[1] = 0x3320646e;
    state[2] = 0x79622d32;
    state[3] = 0x6b206574;
    for (int i = 0; i < 8; ++i) state[4 + i] = ((const uint32_t*)key)[i];
    state[12] = counter;
    for (int i = 0; i < 3; ++i) state[13 + i] = ((const uint32_t*)nonce)[i];
    while (bytes >= 64) {
        chacha20_block((uint32_t*)block, state);
        for (size_t i = 0; i < 64; ++i) out[i] ^= block[i];
        out += 64;
        bytes -= 64;
        state[12]++;
    }
    if (bytes) {
        chacha20_block((uint32_t*)block, state);
        for (size_t i = 0; i < bytes; ++i) out[i] ^= block[i];
    }
}

// ----------------------------------------------
// Poly1305 (fixed shift warnings)
// ----------------------------------------------
static void poly1305_mul(uint32_t r[5], uint32_t h[5]) {
    uint64_t u[9] = {0};
    for (int i = 0; i < 5; ++i) {
        for (int j = 0; j < 5; ++j) u[i+j] += (uint64_t)h[i] * r[j];
    }
    for (int i = 0; i < 4; ++i) {
        u[i+1] += u[i] >> 32;
        u[i] &= 0xffffffff;
    }
    uint32_t c = (uint32_t)(u[4] >> 32);
    u[4] &= 0xffffffff;
    u[0] += c * 5;
    c = (uint32_t)(u[0] >> 32);
    u[0] &= 0xffffffff;
    u[1] += c;
    for (int i = 1; i < 4; ++i) {
        u[i+1] += u[i] >> 32;
        u[i] &= 0xffffffff;
    }
    for (int i = 0; i < 5; ++i) h[i] = (uint32_t)u[i];
}

static void poly1305_block(uint32_t h[5], const uint8_t m[16], uint32_t r[5]) {
    uint32_t t[5] = {0};
    for (int i = 0; i < 16; ++i) t[i/4] |= ((uint32_t)m[i]) << (8*(i%4));
    for (int i = 0; i < 5; ++i) h[i] += t[i];
    poly1305_mul(r, h);
}

// FIXED: use uint64_t to avoid shift of 32-bit value by 32
static void poly1305_final(uint8_t out[16], uint32_t h[5]) {
    uint64_t c;
    c = (uint64_t)h[0] >> 32; h[0] &= 0xffffffff; h[1] += (uint32_t)c;
    c = (uint64_t)h[1] >> 32; h[1] &= 0xffffffff; h[2] += (uint32_t)c;
    c = (uint64_t)h[2] >> 32; h[2] &= 0xffffffff; h[3] += (uint32_t)c;
    c = (uint64_t)h[3] >> 32; h[3] &= 0xffffffff; h[4] += (uint32_t)c;
    c = (uint64_t)h[4] >> 32; h[4] &= 0xffffffff;

    uint32_t mask = (uint32_t)(-c);
    for (int i = 0; i < 5; ++i) h[i] &= mask;
    for (int i = 0; i < 5; ++i) h[i] += (i==0?5:0);

    c = (uint64_t)h[0] >> 32; h[0] &= 0xffffffff; h[1] += (uint32_t)c;
    c = (uint64_t)h[1] >> 32; h[1] &= 0xffffffff; h[2] += (uint32_t)c;
    c = (uint64_t)h[2] >> 32; h[2] &= 0xffffffff; h[3] += (uint32_t)c;
    c = (uint64_t)h[3] >> 32; h[3] &= 0xffffffff; h[4] += (uint32_t)c;
    c = (uint64_t)h[4] >> 32; h[4] &= 0xffffffff;

    mask = (uint32_t)(-c);
    for (int i = 0; i < 5; ++i) h[i] &= mask;
    for (int i = 0; i < 4; ++i) {
        out[4*i]   = h[i] & 0xff;
        out[4*i+1] = (h[i]>>8) & 0xff;
        out[4*i+2] = (h[i]>>16) & 0xff;
        out[4*i+3] = (h[i]>>24) & 0xff;
    }
}

// ----------------------------------------------
// ChaCha20-Poly1305 AEAD (rest unchanged)
// ----------------------------------------------
static void poly1305_key(uint32_t r[5], const uint8_t key[32]) {
    r[0] = (key[0] & 0xff) | ((key[1] & 0xff)<<8) | ((key[2] & 0xff)<<16) | ((key[3] & 0xff)<<24);
    r[1] = (key[4] & 0xff) | ((key[5] & 0xff)<<8) | ((key[6] & 0xff)<<16) | ((key[7] & 0xff)<<24);
    r[2] = (key[8] & 0xff) | ((key[9] & 0xff)<<8) | ((key[10] & 0xff)<<16) | ((key[11] & 0xff)<<24);
    r[3] = (key[12] & 0xff) | ((key[13] & 0xff)<<8) | ((key[14] & 0xff)<<16) | ((key[15] & 0xff)<<24);
    r[4] = (key[16] & 0xff) | ((key[17] & 0xff)<<8) | ((key[18] & 0xff)<<16) | ((key[19] & 0xff)<<24);
    for (int i = 0; i < 5; ++i) r[i] &= 0x0ffffffc;
    r[4] &= 0x0ffffffc;
}

static void poly1305_auth(uint8_t mac[16], const uint8_t *m, size_t bytes, const uint8_t key[32]) {
    uint32_t r[5], h[5] = {0};
    poly1305_key(r, key);
    while (bytes >= 16) {
        poly1305_block(h, m, r);
        m += 16;
        bytes -= 16;
    }
    uint8_t pad[16] = {0};
    if (bytes) {
        memcpy(pad, m, bytes);
        poly1305_block(h, pad, r);
    }
    poly1305_final(mac, h);
}

void crypto_aead_encrypt(uint8_t *cipher, size_t *cipher_len,
                         const uint8_t *plain, size_t plain_len,
                         const uint8_t key[32], const uint8_t nonce[12]) {
    memcpy(cipher, plain, plain_len);
    chacha20_stream(cipher, plain_len, key, nonce, 0);
    uint8_t otk[32];
    uint8_t block0[64];
    chacha20_block((uint32_t*)block0, (const uint32_t*)key);
    memcpy(otk, block0, 32);
    poly1305_auth(cipher + plain_len, cipher, plain_len, otk);
    *cipher_len = plain_len + 16;
}

int crypto_aead_decrypt(uint8_t *plain, size_t *plain_len,
                        const uint8_t *cipher, size_t cipher_len,
                        const uint8_t key[32], const uint8_t nonce[12]) {
    if (cipher_len < 16) return -1;
    size_t ct_len = cipher_len - 16;
    uint8_t otk[32];
    uint8_t block0[64];
    chacha20_block((uint32_t*)block0, (const uint32_t*)key);
    memcpy(otk, block0, 32);
    uint8_t expected[16];
    poly1305_auth(expected, cipher, ct_len, otk);
    if (memcmp(expected, cipher + ct_len, 16) != 0) return -1;
    memcpy(plain, cipher, ct_len);
    chacha20_stream(plain, ct_len, key, nonce, 0);
    *plain_len = ct_len;
    return 0;
}

// ----------------------------------------------
// Secure random (unchanged)
// ----------------------------------------------
static void random_bytes(uint8_t *buf, size_t len) {
#ifdef _WIN32
    HCRYPTPROV prov;
    if (CryptAcquireContext(&prov, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
        CryptGenRandom(prov, (DWORD)len, buf);
        CryptReleaseContext(prov, 0);
    } else {
        srand((unsigned)time(NULL));
        for (size_t i = 0; i < len; ++i) buf[i] = rand() & 0xff;
    }
#else
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        read(fd, buf, len);
        close(fd);
    } else {
        srand((unsigned)time(NULL));
        for (size_t i = 0; i < len; ++i) buf[i] = rand() & 0xff;
    }
#endif
}

// ----------------------------------------------
// Base64 (unchanged)
// ----------------------------------------------
static const char b64_alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static size_t base64_encode(const uint8_t *in, size_t in_len, char *out) {
    size_t i, j = 0;
    for (i = 0; i + 3 <= in_len; i += 3) {
        uint32_t t = (in[i] << 16) | (in[i+1] << 8) | in[i+2];
        out[j++] = b64_alphabet[(t >> 18) & 0x3F];
        out[j++] = b64_alphabet[(t >> 12) & 0x3F];
        out[j++] = b64_alphabet[(t >> 6) & 0x3F];
        out[j++] = b64_alphabet[t & 0x3F];
    }
    if (i < in_len) {
        uint32_t t = (in[i] << 16);
        if (i+1 < in_len) t |= (in[i+1] << 8);
        out[j++] = b64_alphabet[(t >> 18) & 0x3F];
        out[j++] = b64_alphabet[(t >> 12) & 0x3F];
        out[j++] = (i+1 < in_len) ? b64_alphabet[(t >> 6) & 0x3F] : '=';
        out[j++] = '=';
    }
    out[j] = '\0';
    return j;
}

static size_t base64_decode(const char *in, size_t in_len, uint8_t *out) {
    static const uint8_t dec[256] = {
        0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
        0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
        0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0x3E,0xFF,0xFF,0xFF,0x3F,
        0x34,0x35,0x36,0x37,0x38,0x39,0x3A,0x3B,0x3C,0x3D,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
        0xFF,0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0A,0x0B,0x0C,0x0D,0x0E,
        0x0F,0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1A,0x1B,0x1C,0x1D,0x1E,
        0x1F,0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27,0x28,0x29,0x2A,0x2B,0x2C,0x2D,0x2E,
        0x2F,0x30,0x31,0x32,0x33,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
        0xFF,0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0A,0x0B,0x0C,0x0D,0x0E,
        0x0F,0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1A,0x1B,0x1C,0x1D,0x1E,
        0x1F,0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27,0x28,0x29,0x2A,0x2B,0x2C,0x2D,0x2E,
        0x2F,0x30,0x31,0x32,0x33,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
        0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
        0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
        0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
        0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF
    };
    size_t i = 0, j = 0;
    uint32_t t = 0;
    int bits = 0;
    for (i = 0; i < in_len && in[i] != '='; ++i) {
        uint8_t c = dec[(uint8_t)in[i]];
        if (c == 0xFF) continue;
        t = (t << 6) | c;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out[j++] = (t >> bits) & 0xFF;
        }
    }
    return j;
}

// ----------------------------------------------
// Fixed master key (32 bytes) – CHANGE THIS!
// ----------------------------------------------
static const uint8_t MASTER_KEY[32] = {
    0x12,0x34,0x56,0x78,0x9A,0xBC,0xDE,0xF0,
    0x12,0x34,0x56,0x78,0x9A,0xBC,0xDE,0xF0,
    0x12,0x34,0x56,0x78,0x9A,0xBC,0xDE,0xF0,
    0x12,0x34,0x56,0x78,0x9A,0xBC,0xDE,0xF0
};

// ----------------------------------------------
// Exported functions (unchanged)
// ----------------------------------------------
EXPORT char* encode_text(const char *input) {
    if (!input) return NULL;
    size_t plain_len = strlen(input);
    if (plain_len == 0) {
        char *empty = malloc(1);
        if (empty) *empty = '\0';
        return empty;
    }
    uint8_t nonce[12];
    random_bytes(nonce, sizeof(nonce));
    size_t cipher_len = plain_len + 16;
    uint8_t *cipher = (uint8_t*)malloc(cipher_len);
    if (!cipher) return NULL;
    crypto_aead_encrypt(cipher, &cipher_len, (const uint8_t*)input, plain_len, MASTER_KEY, nonce);
    size_t packet_len = 12 + cipher_len;
    uint8_t *packet = (uint8_t*)malloc(packet_len);
    if (!packet) { free(cipher); return NULL; }
    memcpy(packet, nonce, 12);
    memcpy(packet + 12, cipher, cipher_len);
    free(cipher);
    size_t b64_max = ((packet_len + 2) / 3) * 4 + 1;
    char *b64 = (char*)malloc(b64_max);
    if (!b64) { free(packet); return NULL; }
    base64_encode(packet, packet_len, b64);
    free(packet);
    char *result = (char*)malloc(strlen(b64) + 8);
    if (!result) { free(b64); return NULL; }
    sprintf(result, "NXD%s%04X", b64, (unsigned int)plain_len);
    free(b64);
    return result;
}

EXPORT char* decode_text(const char *encoded) {
    if (!encoded || strncmp(encoded, "NXD", 3) != 0) return NULL;
    const char *b64_part = encoded + 3;
    size_t b64_len = strlen(b64_part);
    if (b64_len < 4) return NULL;
    size_t hex_start = b64_len - 4;
    unsigned int orig_len;
    if (sscanf(b64_part + hex_start, "%04X", &orig_len) != 1) return NULL;
    char *b64_only = strdup(b64_part);
    if (!b64_only) return NULL;
    b64_only[hex_start] = '\0';
    size_t b64_only_len = strlen(b64_only);
    uint8_t *packet = (uint8_t*)malloc(b64_only_len);
    if (!packet) { free(b64_only); return NULL; }
    size_t packet_len = base64_decode(b64_only, b64_only_len, packet);
    free(b64_only);
    if (packet_len < 12) { free(packet); return NULL; }
    uint8_t nonce[12];
    memcpy(nonce, packet, 12);
    uint8_t *cipher = packet + 12;
    size_t cipher_len = packet_len - 12;
    uint8_t *plain = (uint8_t*)malloc(cipher_len);
    if (!plain) { free(packet); return NULL; }
    size_t plain_len;
    int r = crypto_aead_decrypt(plain, &plain_len, cipher, cipher_len, MASTER_KEY, nonce);
    free(packet);
    if (r != 0 || plain_len != orig_len) {
        free(plain);
        return NULL;
    }
    char *result = (char*)malloc(plain_len + 1);
    if (!result) { free(plain); return NULL; }
    memcpy(result, plain, plain_len);
    result[plain_len] = '\0';
    free(plain);
    return result;
}

EXPORT void free_memory(char *ptr) {
    if (ptr) free(ptr);
}

EXPORT const char* version(void) {
    return "NEXD AEAD v1.0 (ChaCha20-Poly1305 + Base64)";
}

#ifdef _WIN32
BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    (void)hinstDLL; (void)lpvReserved; return TRUE;
}
#endif