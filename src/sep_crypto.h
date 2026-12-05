// sep_crypto.h
// Byte-exact C++ port of Projects/SEP/sep-crypto.js (v5).
// Every function here mirrors one JS export 1:1 so the two implementations
// can be diffed side by side. Do not "improve" the algorithm here without
// also changing the web app - the whole point is cross-compatibility.
#pragma once

#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

namespace sep {

using Bytes = std::vector<uint8_t>;

constexpr int REQUIRED_KEY_LENGTH = 1024;
constexpr int CRYPTO_VERSION = 5;

// Thrown for anything that would have been `throw new Error(...)` in the JS.
struct SepError : std::runtime_error {
    explicit SepError(const std::string& msg) : std::runtime_error(msg) {}
};

// Mirrors the JS { data, ext, version } result object.
// version == -1 means "no SEP1 magic header found" (JS: version === null).
struct UnpackResult {
    Bytes data;
    std::string ext;
    int version = -1;
};
using DecryptResult = UnpackResult;

// ---- low level primitives (each maps to one exported JS function) --------

Bytes randomBytes(size_t n); // crypto.getRandomValues(new Uint8Array(n))

Bytes gzipCompress(const Bytes& in);   // compressData()
Bytes gzipDecompress(const Bytes& in); // decompressData()

// createKeyFromPassword(passwordString, keyLength, salt)
// `password` MUST already be UTF-8 bytes (i.e. what TextEncoder().encode() would produce).
Bytes createKeyFromPassword(const std::string& password, int keyLength, const Bytes& salt);

Bytes processXOR(const Bytes& data, const Bytes& key);

Bytes packSEP1(const Bytes& data, const std::string& ext);
UnpackResult unpackSEP1(const Bytes& payload);

// ---- base64 (matches btoa()/atob() on a raw byte string) ------------------
std::string base64Encode(const Bytes& data);
Bytes base64Decode(const std::string& b64);

// ---- key-file (.sep) UTF-16LE+BOM container, matches encodeKeyUTF16/decodeKeyUTF16 --
Bytes encodeKeyFile(const Bytes& keyBytes);   // raw key bytes -> .sep file bytes
Bytes decodeKeyFile(const Bytes& fileBytes);  // .sep file bytes -> REQUIRED_KEY_LENGTH raw bytes

// ---- SEP layer (XOR) -------------------------------------------------------
Bytes encryptSEP(const Bytes& data, const std::string& ext, const std::string& password,
                  int keyLength = REQUIRED_KEY_LENGTH);
DecryptResult decryptSEP(const Bytes& encrypted, const std::string& password,
                         int keyLength = REQUIRED_KEY_LENGTH);

// ---- AES-256-GCM layer ------------------------------------------------------
Bytes encryptAES(const Bytes& data, const std::string& password);
Bytes decryptAES(const Bytes& encrypted, const std::string& password);

// ---- combined SEP+AES (encryptFile/decryptFile in the JS) -------------------
Bytes encryptFile(const Bytes& data, const std::string& ext, const std::string& password,
                   int keyLength = REQUIRED_KEY_LENGTH);
DecryptResult decryptFile(const Bytes& encrypted, const std::string& password,
                          int keyLength = REQUIRED_KEY_LENGTH);

} // namespace sep
