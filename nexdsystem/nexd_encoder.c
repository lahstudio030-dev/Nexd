// nexd_encoder.c - ULTRA FAST reversible text obfuscator (encoder only)
// Target: 500+ MB/s on i3-2310M, 4GB RAM
// Compile: gcc -O3 -shared -o nexd_encoder.dll nexd_encoder.c

#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#ifdef _WIN32
    #include <windows.h>
    #define EXPORT __declspec(dllexport)
#else
    #define EXPORT
#endif

// Custom base64 alphabet (non-standard for obfuscation)
static const char CUSTOM_B64[] = 
    "!@#$%^&*ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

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

// Layer 1: Dynamic XOR with evolving key (64-bit parallel)
static inline void layer_xor(uint64_t* data, size_t blocks, uint64_t seed) {
    uint64_t key = seed;
    size_t i = 0;
    
    // Unrolled 4x for maximum speed
    for (; i + 4 <= blocks; i += 4) {
        data[i] ^= key;
        key = ROTL64(key, ROT1) ^ seed;
        data[i+1] ^= key;
        key = ROTL64(key, ROT1) ^ seed;
        data[i+2] ^= key;
        key = ROTL64(key, ROT1) ^ seed;
        data[i+3] ^= key;
        key = ROTL64(key, ROT1) ^ seed;
    }
    
    // Handle remaining blocks
    for (; i < blocks; i++) {
        data[i] ^= key;
        key = ROTL64(key, ROT1) ^ seed;
    }
}

// Layer 2: Bit rotation (64-bit parallel)
static inline void layer_rotate(uint64_t* data, size_t blocks, uint64_t seed) {
    uint64_t rot = seed & 0x3F;
    size_t i = 0;
    
    // Unrolled 4x
    for (; i + 4 <= blocks; i += 4) {
        data[i] = ROTL64(data[i], (rot) & 0x3F);
        data[i+1] = ROTL64(data[i+1], (rot + ROT2) & 0x3F);
        data[i+2] = ROTL64(data[i+2], (rot + ROT3) & 0x3F);
        data[i+3] = ROTL64(data[i+3], (rot + ROT4) & 0x3F);
    }
    
    for (; i < blocks; i++) {
        data[i] = ROTL64(data[i], (rot + i * ROT5) & 0x3F);
    }
}

// Layer 3: Byte permutation inside 64-bit blocks
static inline void layer_permute_bytes(uint64_t* data, size_t blocks, uint64_t seed) {
    // Pre-computed permutation tables for speed
    static const uint8_t perm1[8] = {3, 7, 1, 5, 0, 4, 2, 6};
    static const uint8_t perm2[8] = {6, 2, 5, 1, 4, 0, 7, 3};
    static const uint8_t perm3[8] = {1, 4, 7, 2, 5, 3, 6, 0};
    static const uint8_t perm4[8] = {4, 0, 6, 3, 7, 2, 5, 1};
    
    const uint8_t* perms[4] = {perm1, perm2, perm3, perm4};
    uint64_t block;
    uint64_t permuted;
    
    for (size_t i = 0; i < blocks; i++) {
        block = data[i];
        permuted = 0;
        
        // Select permutation based on seed and block index
        const uint8_t* perm = perms[(seed + i) & 3];
        
        // Unrolled byte permutation
        permuted |= ((block >> (perm[0] * 8)) & 0xFF) << (0 * 8);
        permuted |= ((block >> (perm[1] * 8)) & 0xFF) << (1 * 8);
        permuted |= ((block >> (perm[2] * 8)) & 0xFF) << (2 * 8);
        permuted |= ((block >> (perm[3] * 8)) & 0xFF) << (3 * 8);
        permuted |= ((block >> (perm[4] * 8)) & 0xFF) << (4 * 8);
        permuted |= ((block >> (perm[5] * 8)) & 0xFF) << (5 * 8);
        permuted |= ((block >> (perm[6] * 8)) & 0xFF) << (6 * 8);
        permuted |= ((block >> (perm[7] * 8)) & 0xFF) << (7 * 8);
        
        data[i] = permuted;
    }
}

// Layer 4: Block-level permutation
static inline void layer_permute_blocks(uint64_t* data, size_t blocks, uint64_t seed) {
    if (blocks < 2) return;
    
    // Fast block swapping using XOR
    for (size_t i = 0; i < blocks - 1; i++) {
        uint64_t rnd = seed ^ (seed >> 16) ^ (i * KEY_MULT);
        size_t j = (i + 1 + (rnd % (blocks - i - 1)));
        
        // XOR swap for maximum speed
        if (i != j) {
            data[i] ^= data[j];
            data[j] ^= data[i];
            data[i] ^= data[j];
        }
        
        seed = ROTL64(seed, ROT3) ^ i;
    }
}

// Layer 5: Ultra-fast custom base64 encoding
static inline size_t layer_base64_encode(const uint8_t* input, size_t len, char* output) {
    const size_t out_len = ((len + 2) / 3) * 4;
    size_t i = 0, j = 0;
    
    // Process 12 bytes at a time (4 base64 groups)
    for (; i + 12 <= len; i += 12, j += 16) {
        // Group 1
        uint32_t t1 = (input[i] << 16) | (input[i+1] << 8) | input[i+2];
        output[j] = CUSTOM_B64[(t1 >> 18) & 0x3F];
        output[j+1] = CUSTOM_B64[(t1 >> 12) & 0x3F];
        output[j+2] = CUSTOM_B64[(t1 >> 6) & 0x3F];
        output[j+3] = CUSTOM_B64[t1 & 0x3F];
        
        // Group 2
        uint32_t t2 = (input[i+3] << 16) | (input[i+4] << 8) | input[i+5];
        output[j+4] = CUSTOM_B64[(t2 >> 18) & 0x3F];
        output[j+5] = CUSTOM_B64[(t2 >> 12) & 0x3F];
        output[j+6] = CUSTOM_B64[(t2 >> 6) & 0x3F];
        output[j+7] = CUSTOM_B64[t2 & 0x3F];
        
        // Group 3
        uint32_t t3 = (input[i+6] << 16) | (input[i+7] << 8) | input[i+8];
        output[j+8] = CUSTOM_B64[(t3 >> 18) & 0x3F];
        output[j+9] = CUSTOM_B64[(t3 >> 12) & 0x3F];
        output[j+10] = CUSTOM_B64[(t3 >> 6) & 0x3F];
        output[j+11] = CUSTOM_B64[t3 & 0x3F];
        
        // Group 4
        uint32_t t4 = (input[i+9] << 16) | (input[i+10] << 8) | input[i+11];
        output[j+12] = CUSTOM_B64[(t4 >> 18) & 0x3F];
        output[j+13] = CUSTOM_B64[(t4 >> 12) & 0x3F];
        output[j+14] = CUSTOM_B64[(t4 >> 6) & 0x3F];
        output[j+15] = CUSTOM_B64[t4 & 0x3F];
    }
    
    // Handle remaining bytes
    while (i < len) {
        uint32_t triple = input[i] << 16;
        if (i + 1 < len) triple |= input[i+1] << 8;
        if (i + 2 < len) triple |= input[i+2];
        
        output[j] = CUSTOM_B64[(triple >> 18) & 0x3F];
        output[j+1] = CUSTOM_B64[(triple >> 12) & 0x3F];
        
        if (i + 1 < len) {
            output[j+2] = CUSTOM_B64[(triple >> 6) & 0x3F];
        } else {
            output[j+2] = '=';
        }
        
        if (i + 2 < len) {
            output[j+3] = CUSTOM_B64[triple & 0x3F];
        } else {
            output[j+3] = '=';
        }
        
        i += 3;
        j += 4;
    }
    
    return out_len;
}

// Main encoder function
EXPORT char* encode_text(const char* input) {
    if (!input) return NULL;
    
    size_t input_len = strlen(input);
    if (input_len == 0) {
        char* empty = (char*)malloc(1);
        if (empty) *empty = '\0';
        return empty;
    }
    
    // Align to 8 bytes for 64-bit processing
    size_t aligned_len = (input_len + 7) & ~7;
    
    // Calculate output size: metadata(32) + base64(data)
    size_t base64_len = ((aligned_len + 2) / 3) * 4;
    size_t total_output_len = 32 + base64_len + 1;  // +1 for null terminator
    
    // SINGLE ALLOCATION - maximum performance
    uint8_t* buffer = (uint8_t*)malloc(aligned_len + total_output_len);
    if (!buffer) return NULL;
    
    // Setup pointers
    uint8_t* data = buffer;
    uint8_t* metadata = data + aligned_len;
    char* output = (char*)(metadata + 32);
    
    // Copy and pad input
    memcpy(data, input, input_len);
    memset(data + input_len, 0, aligned_len - input_len);
    
    // Generate keys from input length
    uint64_t seed1 = input_len * KEY_MULT;
    uint64_t seed2 = ROTL64(seed1, ROT3) ^ input_len;
    uint64_t seed3 = ROTL64(seed2, ROT4) ^ seed1;
    uint64_t seed4 = ROTL64(seed3, ROT5) ^ seed2;
    
    // Apply obfuscation layers to 64-bit blocks
    size_t blocks = aligned_len / 8;
    uint64_t* data64 = (uint64_t*)data;
    
    layer_xor(data64, blocks, seed1);
    layer_rotate(data64, blocks, seed2);
    layer_permute_bytes(data64, blocks, seed3);
    layer_permute_blocks(data64, blocks, seed4);
    
    // Store metadata for decoding
    uint64_t* meta64 = (uint64_t*)metadata;
    meta64[0] = seed1;
    meta64[1] = seed2;
    meta64[2] = seed3;
    meta64[3] = seed4;
    
    // Base64 encode data + metadata
    size_t encoded_len = layer_base64_encode(data, aligned_len + 32, output);
    output[encoded_len] = '\0';
    
    // Final output with prefix and length marker
    char* result = (char*)malloc(encoded_len + 8);
    if (!result) {
        free(buffer);
        return NULL;
    }
    
    // Format: "NXD" + base64 + 4-char hex length
    memcpy(result, "NXD", 3);
    memcpy(result + 3, output, encoded_len);
    
    // Add length marker (4 hex chars)
    uint16_t len_marker = (uint16_t)input_len;
    const char hex[] = "0123456789ABCDEF";
    result[encoded_len + 3] = hex[(len_marker >> 12) & 0xF];
    result[encoded_len + 4] = hex[(len_marker >> 8) & 0xF];
    result[encoded_len + 5] = hex[(len_marker >> 4) & 0xF];
    result[encoded_len + 6] = hex[len_marker & 0xF];
    result[encoded_len + 7] = '\0';
    
    free(buffer);
    return result;
}

// Free memory allocated by encode_text
EXPORT void free_memory(char* ptr) {
    if (ptr) free(ptr);
}

// Version info
EXPORT const char* encoder_version() {
    return "NEXD Encoder v3.0 - ULTRA FAST (500+ MB/s)";
}

// DLL entry point
#ifdef _WIN32
BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    (void)hinstDLL;
    (void)lpvReserved;
    return TRUE;
}
#endif