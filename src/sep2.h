// sep2.h
// SEP2: the strong SEP container. Byte-exact C++ port of reference/sep2-crypto.js.
// See that file's header comment for the full format specification.
#pragma once

#include "sep_crypto.h"

namespace sep {

enum class Sep2Suite : uint8_t {
    ChaCha20Poly1305 = 1, // RFC 8439
    HmacCtr = 2,          // HMAC-SHA256 CTR keystream + HMAC-SHA256 tag (encrypt-then-MAC)
    Aes256Gcm = 3,
};

constexpr uint32_t SEP2_DEFAULT_ITERATIONS = 600000;
constexpr int SEP2_DEFAULT_CHUNK_LOG2 = 16;

struct Sep2Credentials {
    std::string password; // UTF-8, may be empty if a key file is given
    Bytes keyBytes;       // raw key file bytes, may be empty if a password is given
};

struct Sep2Options {
    Sep2Suite suite = Sep2Suite::ChaCha20Poly1305;
    uint32_t iterations = SEP2_DEFAULT_ITERATIONS;
    int chunkLog2 = SEP2_DEFAULT_CHUNK_LOG2;
    bool compress = true;
};

struct Sep2Result {
    Bytes data;
    std::string ext;
    Sep2Suite suite = Sep2Suite::ChaCha20Poly1305;
};

bool isSep2(const Bytes& bytes);

Bytes encryptSep2(const Bytes& data, const std::string& ext, const Sep2Credentials& creds,
                  const Sep2Options& opts = {});
Sep2Result decryptSep2(const Bytes& encrypted, const Sep2Credentials& creds);

const char* sep2SuiteId(Sep2Suite s);                 // "chacha", "hmac", "aes"
const char* sep2SuiteLabel(Sep2Suite s);              // human readable
bool sep2SuiteFromId(const std::string& id, Sep2Suite& out);

} // namespace sep
