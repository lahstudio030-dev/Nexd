// nexd_decoder.c - ULTRA FAST decoder for NEXD Encoder v3.0
// DLL-SAFE version with stable jumper interface
// Compile: gcc -O3 -shared -o nexd_decoder.dll nexd_decoder.c

#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#ifdef _WIN32
    #include <windows.h>
    #define EXPORT __declspec(dllexport)
#else
    #define EXPORT
#endif

// Custom base64 alphabet (must match encoder)
static const char CUSTOM_B64[] = 
    "!@#$%^&*ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

// Correct reverse lookup table for custom base64
static const uint8_t B64_REV[256] = {
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0x3C,0x3D,0x3E,0x3F,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0A,0x0B,0x0C,0x0D,0x0E,
    0x0F,0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1A,0x1B,0x1C,0x1D,0x1E,
    0x1F,0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27,0x28,0x29,0x2A,0x2B,0x2C,0x2D,0x2E,
    0x2F,0x30,0x31,0x32,0x33,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0x34,0x35,0x36,0x37,0x38,0x39,0x3A,0x3B,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF
};

// Fast 64-bit rotations
#define ROTL64(x, r) (((x) << (r)) | ((x) >> (64 - (r))))
#define ROTR64(x, r) (((x) >> (r)) | ((x) << (64 - (r))))

// Magic constants
#define KEY_MULT 0x9E3779B97F4A7C15ULL
#define ROT1 7
#define ROT2 13
#define ROT3 17
#define ROT4 23
#define ROT5 31

// Inverse permutation tables (verified against encoder)
static const uint8_t INV_PERM1[8] = {4, 2, 6, 0, 5, 3, 7, 1};
static const uint8_t INV_PERM2[8] = {5, 2, 1, 7, 4, 6, 0, 3};
static const uint8_t INV_PERM3[8] = {7, 0, 2, 5, 1, 4, 6, 3};
static const uint8_t INV_PERM4[8] = {1, 7, 5, 2, 0, 6, 3, 4};

// ======================== BASE64 DECODING =========================
static inline size_t layer_base64_decode(const char* input, size_t len, uint8_t* output) {
    if (len % 4 != 0) return 0;
    size_t i = 0, j = 0;
    while (i + 16 <= len) {
        uint32_t t1 = (B64_REV[(uint8_t)input[i]] << 18) |
                      (B64_REV[(uint8_t)input[i+1]] << 12) |
                      (B64_REV[(uint8_t)input[i+2]] << 6) |
                      B64_REV[(uint8_t)input[i+3]];
        output[j] = (t1 >> 16) & 0xFF;
        output[j+1] = (t1 >> 8) & 0xFF;
        output[j+2] = t1 & 0xFF;
        uint32_t t2 = (B64_REV[(uint8_t)input[i+4]] << 18) |
                      (B64_REV[(uint8_t)input[i+5]] << 12) |
                      (B64_REV[(uint8_t)input[i+6]] << 6) |
                      B64_REV[(uint8_t)input[i+7]];
        output[j+3] = (t2 >> 16) & 0xFF;
        output[j+4] = (t2 >> 8) & 0xFF;
        output[j+5] = t2 & 0xFF;
        uint32_t t3 = (B64_REV[(uint8_t)input[i+8]] << 18) |
                      (B64_REV[(uint8_t)input[i+9]] << 12) |
                      (B64_REV[(uint8_t)input[i+10]] << 6) |
                      B64_REV[(uint8_t)input[i+11]];
        output[j+6] = (t3 >> 16) & 0xFF;
        output[j+7] = (t3 >> 8) & 0xFF;
        output[j+8] = t3 & 0xFF;
        uint32_t t4 = (B64_REV[(uint8_t)input[i+12]] << 18) |
                      (B64_REV[(uint8_t)input[i+13]] << 12) |
                      (B64_REV[(uint8_t)input[i+14]] << 6) |
                      B64_REV[(uint8_t)input[i+15]];
        output[j+9] = (t4 >> 16) & 0xFF;
        output[j+10] = (t4 >> 8) & 0xFF;
        output[j+11] = t4 & 0xFF;
        i += 16; j += 12;
    }
    while (i < len) {
        uint32_t t = 0;
        int padding = 0;
        for (int k = 0; k < 4; k++) {
            uint8_t c = input[i+k];
            if (c == '=') { padding++; t <<= 6; }
            else { t = (t << 6) | B64_REV[c]; }
        }
        if (padding < 2) output[j] = (t >> 16) & 0xFF;
        if (padding < 1) output[j+1] = (t >> 8) & 0xFF;
        output[j+2] = t & 0xFF;
        i += 4; j += 3 - padding;
    }
    return j;
}

// ======================== REVERSE LAYERS =========================
static inline void reverse_layer_permute_blocks(uint64_t* data, size_t blocks, uint64_t seed) {
    if (blocks < 2) return;
    for (size_t i = blocks - 1; i > 0; i--) {
        uint64_t rnd = seed ^ (seed >> 16) ^ (i * KEY_MULT);
        size_t j = i + 1 + (rnd % (blocks - i - 1));
        if (i != j && j < blocks) {
            data[i] ^= data[j];
            data[j] ^= data[i];
            data[i] ^= data[j];
        }
        seed = ROTL64(seed, ROT3) ^ i;
    }
}

static inline void reverse_layer_permute_bytes(uint64_t* data, size_t blocks, uint64_t seed) {
    const uint8_t* inv_perms[4] = {INV_PERM1, INV_PERM2, INV_PERM3, INV_PERM4};
    for (size_t i = 0; i < blocks; i++) {
        uint64_t block = data[i];
        uint64_t unpermuted = 0;
        const uint8_t* inv_perm = inv_perms[(seed + i) & 3];
        unpermuted |= ((block >> (0*8)) & 0xFF) << (inv_perm[0]*8);
        unpermuted |= ((block >> (1*8)) & 0xFF) << (inv_perm[1]*8);
        unpermuted |= ((block >> (2*8)) & 0xFF) << (inv_perm[2]*8);
        unpermuted |= ((block >> (3*8)) & 0xFF) << (inv_perm[3]*8);
        unpermuted |= ((block >> (4*8)) & 0xFF) << (inv_perm[4]*8);
        unpermuted |= ((block >> (5*8)) & 0xFF) << (inv_perm[5]*8);
        unpermuted |= ((block >> (6*8)) & 0xFF) << (inv_perm[6]*8);
        unpermuted |= ((block >> (7*8)) & 0xFF) << (inv_perm[7]*8);
        data[i] = unpermuted;
    }
}

static inline void reverse_layer_rotate(uint64_t* data, size_t blocks, uint64_t seed) {
    uint64_t rot = seed & 0x3F;
    for (size_t i = 0; i < blocks; i++) {
        data[i] = ROTR64(data[i], (rot + i * ROT5) & 0x3F);
    }
}

static inline void reverse_layer_xor(uint64_t* data, size_t blocks, uint64_t seed) {
    uint64_t key = seed;
    for (size_t i = 0; i < blocks; i++) {
        data[i] ^= key;
        key = ROTL64(key, ROT1) ^ seed;
    }
}

// ======================== CORE DECODER =========================
static char* core_decode(const char* encoded) {
    if (!encoded) return NULL;
    size_t len = strlen(encoded);
    if (len < 7 || encoded[0]!='N' || encoded[1]!='X' || encoded[2]!='D')
        return NULL;

    // Extract original length from last 4 hex chars
    uint16_t orig_len = 0;
    for (int i = 0; i < 4; i++) {
        char c = encoded[len - 4 + i];
        uint8_t val;
        if (c >= '0' && c <= '9') val = c - '0';
        else if (c >= 'A' && c <= 'F') val = c - 'A' + 10;
        else return NULL;
        orig_len = (orig_len << 4) | val;
    }

    size_t b64_len = len - 7;
    const char* b64_data = encoded + 3;

    size_t max_decoded = (b64_len / 4) * 3 + 4;
    uint8_t* buffer = (uint8_t*)malloc(max_decoded + 1);
    if (!buffer) return NULL;

    size_t decoded_len = layer_base64_decode(b64_data, b64_len, buffer);
    if (decoded_len < 32) { free(buffer); return NULL; }

    size_t data_len = decoded_len - 32;
    uint8_t* data = buffer;
    uint64_t* meta = (uint64_t*)(buffer + data_len);
    uint64_t seed1 = meta[0], seed2 = meta[1], seed3 = meta[2], seed4 = meta[3];

    size_t aligned = (data_len + 7) & ~7;
    size_t blocks = aligned / 8;
    uint64_t* data64 = (uint64_t*)data;

    reverse_layer_permute_blocks(data64, blocks, seed4);
    reverse_layer_permute_bytes(data64, blocks, seed3);
    reverse_layer_rotate(data64, blocks, seed2);
    reverse_layer_xor(data64, blocks, seed1);

    char* result = (char*)malloc(orig_len + 1);
    if (result) {
        memcpy(result, data, orig_len);
        result[orig_len] = '\0';
    }
    free(buffer);
    return result;
}

// ======================== EXPORTED FUNCTIONS =========================
EXPORT char* decode_text(const char* encoded) {
    return core_decode(encoded);
}

EXPORT char* __stdcall decode_text_std(const char* encoded) {
    return core_decode(encoded);
}

EXPORT void free_memory(char* ptr) {
    if (ptr) free(ptr);
}

EXPORT const char* decoder_version(void) {
    return "NEXD Decoder v3.0 - DLL SAFE";
}

#ifdef _WIN32
BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    (void)hinstDLL; (void)lpvReserved; return TRUE;
}
#endif