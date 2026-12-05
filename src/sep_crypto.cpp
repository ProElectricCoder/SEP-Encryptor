// sep_crypto.cpp
#include "sep_crypto.h"

#include <zlib.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/err.h>

#include <cstring>

namespace sep {

// ===========================================================================
// Random bytes
// ===========================================================================
Bytes randomBytes(size_t n) {
    Bytes out(n);
    if (n > 0) {
        if (RAND_bytes(out.data(), static_cast<int>(n)) != 1) {
            throw SepError("Failed to generate random bytes");
        }
    }
    return out;
}

// ===========================================================================
// gzip via zlib (windowBits = 15+16 => write/expect a real RFC1952 gzip
// stream, i.e. the same container CompressionStream('gzip')/
// DecompressionStream('gzip') use in the browser/Node).
// ===========================================================================
Bytes gzipCompress(const Bytes& in) {
    z_stream zs{};
    if (deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
        throw SepError("gzip: deflateInit2 failed");
    }
    zs.next_in = const_cast<Bytef*>(in.empty() ? nullptr : in.data());
    zs.avail_in = static_cast<uInt>(in.size());

    Bytes out(deflateBound(&zs, static_cast<uLong>(in.size())) + 32);
    zs.next_out = out.data();
    zs.avail_out = static_cast<uInt>(out.size());

    int ret = deflate(&zs, Z_FINISH);
    if (ret != Z_STREAM_END) {
        deflateEnd(&zs);
        throw SepError("gzip: deflate failed");
    }
    out.resize(zs.total_out);
    deflateEnd(&zs);
    return out;
}

Bytes gzipDecompress(const Bytes& in) {
    z_stream zs{};
    if (inflateInit2(&zs, 15 + 16) != Z_OK) {
        throw SepError("gzip: inflateInit2 failed");
    }
    zs.next_in = const_cast<Bytef*>(in.empty() ? nullptr : in.data());
    zs.avail_in = static_cast<uInt>(in.size());

    Bytes out;
    out.resize(std::max<size_t>(in.size() * 4, 1024));
    size_t produced = 0;

    int ret;
    do {
        if (produced == out.size()) out.resize(out.size() * 2);
        zs.next_out = out.data() + produced;
        zs.avail_out = static_cast<uInt>(out.size() - produced);
        ret = inflate(&zs, Z_NO_FLUSH);
        if (ret != Z_OK && ret != Z_STREAM_END) {
            inflateEnd(&zs);
            throw SepError("gzip: corrupt stream (inflate failed)");
        }
        produced = out.size() - zs.avail_out;
    } while (ret != Z_STREAM_END);

    out.resize(produced);
    inflateEnd(&zs);
    return out;
}

// ===========================================================================
// Key stretching / XOR (pure logic, no external deps - must match JS exactly)
// ===========================================================================
Bytes createKeyFromPassword(const std::string& password, int keyLength, const Bytes& salt) {
    // `password` is expected to already be UTF-8 bytes (TextEncoder semantics).
    if (password.empty()) throw SepError("Password cannot be empty.");

    Bytes combined;
    combined.reserve(password.size() + salt.size());
    combined.insert(combined.end(), password.begin(), password.end());
    combined.insert(combined.end(), salt.begin(), salt.end());

    Bytes keyBytes(static_cast<size_t>(keyLength));
    const size_t clen = combined.size();
    for (int i = 0; i < keyLength; ++i) {
        keyBytes[static_cast<size_t>(i)] = combined[static_cast<size_t>(i) % clen];
    }
    return keyBytes;
}

Bytes processXOR(const Bytes& data, const Bytes& key) {
    if (key.empty()) throw SepError("Key cannot be empty.");
    Bytes out(data.size());
    const size_t klen = key.size();
    for (size_t i = 0; i < data.size(); ++i) {
        out[i] = static_cast<uint8_t>(data[i] ^ key[i % klen]);
    }
    return out;
}

// ===========================================================================
// SEP1 container: [ "SEP1" ][ver][extLen][ext bytes][data]
// ===========================================================================
Bytes packSEP1(const Bytes& data, const std::string& ext) {
    if (ext.size() > 255) throw SepError("Extension too long for SEP1 container");
    const uint8_t extLen = static_cast<uint8_t>(ext.size());

    Bytes payload;
    payload.reserve(6 + ext.size() + data.size());
    payload.push_back('S'); payload.push_back('E'); payload.push_back('P'); payload.push_back('1');
    payload.push_back(static_cast<uint8_t>(CRYPTO_VERSION));
    payload.push_back(extLen);
    payload.insert(payload.end(), ext.begin(), ext.end());
    payload.insert(payload.end(), data.begin(), data.end());
    return payload;
}

UnpackResult unpackSEP1(const Bytes& payload) {
    const bool hasMagic = payload.size() > 5 &&
        payload[0] == 'S' && payload[1] == 'E' && payload[2] == 'P' && payload[3] == '1';

    if (hasMagic) {
        UnpackResult r;
        r.version = payload[4];
        const uint8_t extLen = payload[5];
        r.ext.assign(payload.begin() + 6, payload.begin() + 6 + extLen);
        r.data.assign(payload.begin() + 6 + extLen, payload.end());
        return r;
    }
    UnpackResult r;
    r.data = payload;
    r.ext = "";
    r.version = -1; // JS: version === null
    return r;
}

// ===========================================================================
// base64 (standard alphabet, matches btoa()/atob() on a raw byte string)
// ===========================================================================
namespace {
constexpr char kB64Alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

inline int b64DecodeChar(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1; // whitespace, '=', or invalid
}
} // namespace

std::string base64Encode(const Bytes& data) {
    std::string out;
    out.reserve(((data.size() + 2) / 3) * 4);
    size_t i = 0;
    const size_t n = data.size();
    while (i + 3 <= n) {
        uint32_t v = (data[i] << 16) | (data[i + 1] << 8) | data[i + 2];
        out.push_back(kB64Alphabet[(v >> 18) & 0x3F]);
        out.push_back(kB64Alphabet[(v >> 12) & 0x3F]);
        out.push_back(kB64Alphabet[(v >> 6) & 0x3F]);
        out.push_back(kB64Alphabet[v & 0x3F]);
        i += 3;
    }
    const size_t rem = n - i;
    if (rem == 1) {
        uint32_t v = data[i] << 16;
        out.push_back(kB64Alphabet[(v >> 18) & 0x3F]);
        out.push_back(kB64Alphabet[(v >> 12) & 0x3F]);
        out.push_back('=');
        out.push_back('=');
    } else if (rem == 2) {
        uint32_t v = (data[i] << 16) | (data[i + 1] << 8);
        out.push_back(kB64Alphabet[(v >> 18) & 0x3F]);
        out.push_back(kB64Alphabet[(v >> 12) & 0x3F]);
        out.push_back(kB64Alphabet[(v >> 6) & 0x3F]);
        out.push_back('=');
    }
    return out;
}

Bytes base64Decode(const std::string& b64) {
    Bytes out;
    out.reserve((b64.size() / 4) * 3 + 3);
    int vals[4];
    int n = 0;
    for (unsigned char c : b64) {
        int v = b64DecodeChar(c);
        if (v < 0) continue; // skip '=', whitespace, newlines
        vals[n++] = v;
        if (n == 4) {
            uint32_t triple = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3];
            out.push_back(static_cast<uint8_t>((triple >> 16) & 0xFF));
            out.push_back(static_cast<uint8_t>((triple >> 8) & 0xFF));
            out.push_back(static_cast<uint8_t>(triple & 0xFF));
            n = 0;
        }
    }
    if (n == 2) {
        uint32_t triple = (vals[0] << 18) | (vals[1] << 12);
        out.push_back(static_cast<uint8_t>((triple >> 16) & 0xFF));
    } else if (n == 3) {
        uint32_t triple = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6);
        out.push_back(static_cast<uint8_t>((triple >> 16) & 0xFF));
        out.push_back(static_cast<uint8_t>((triple >> 8) & 0xFF));
    }
    return out;
}

// ===========================================================================
// Key file (.sep): UTF-16LE text file with a BOM, 2 key-bytes packed per
// UTF-16 code unit. Matches encodeKeyUTF16()/decodeKeyUTF16() exactly,
// replicated via the same DataView-style 16-bit LE read/write so the byte
// order is provably identical rather than hand-derived.
// ===========================================================================
namespace {
inline void writeU16LE(Bytes& out, uint16_t v) {
    out.push_back(static_cast<uint8_t>(v & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
}
inline uint16_t readU16LE(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (p[1] << 8));
}
} // namespace

Bytes encodeKeyFile(const Bytes& keyBytes) {
    Bytes out;
    out.reserve(2 + keyBytes.size() + 1);
    writeU16LE(out, 0xFEFF);
    for (size_t i = 0; i < keyBytes.size(); i += 2) {
        uint8_t b0 = keyBytes[i];
        uint8_t b1 = (i + 1 < keyBytes.size()) ? keyBytes[i + 1] : 0;
        uint16_t v = static_cast<uint16_t>((b0 << 8) | b1);
        writeU16LE(out, v);
    }
    return out;
}

Bytes decodeKeyFile(const Bytes& fileBytes) {
    size_t s = 0;
    if (fileBytes.size() >= 2 && readU16LE(fileBytes.data()) == 0xFEFF) s = 2;

    Bytes out(static_cast<size_t>(REQUIRED_KEY_LENGTH), 0);
    size_t idx = 0;
    for (size_t i = s; i + 1 < fileBytes.size() && idx < static_cast<size_t>(REQUIRED_KEY_LENGTH); i += 2) {
        uint16_t code = readU16LE(&fileBytes[i]);
        out[idx++] = static_cast<uint8_t>((code >> 8) & 0xFF);
        if (idx < static_cast<size_t>(REQUIRED_KEY_LENGTH)) {
            out[idx++] = static_cast<uint8_t>(code & 0xFF);
        }
    }
    return out;
}

// ===========================================================================
// SEP layer (XOR)
// ===========================================================================
Bytes encryptSEP(const Bytes& data, const std::string& ext, const std::string& password, int keyLength) {
    Bytes compressed = gzipCompress(data);
    Bytes salt = randomBytes(16);
    Bytes packed = packSEP1(compressed, ext);
    Bytes xorKey = createKeyFromPassword(password, keyLength, salt);
    Bytes encrypted = processXOR(packed, xorKey);

    Bytes result;
    result.reserve(16 + encrypted.size());
    result.insert(result.end(), salt.begin(), salt.end());
    result.insert(result.end(), encrypted.begin(), encrypted.end());
    return result;
}

DecryptResult decryptSEP(const Bytes& encryptedBytes, const std::string& password, int keyLength) {
    if (encryptedBytes.size() < 16) throw SepError("SEP Decryption failed! Corrupted data or missing salt.");
    Bytes salt(encryptedBytes.begin(), encryptedBytes.begin() + 16);
    Bytes cipherData(encryptedBytes.begin() + 16, encryptedBytes.end());

    Bytes xorKey = createKeyFromPassword(password, keyLength, salt);
    Bytes unpacked = processXOR(cipherData, xorKey);
    UnpackResult r = unpackSEP1(unpacked);

    DecryptResult out;
    out.data = gzipDecompress(r.data);
    out.ext = r.ext;
    out.version = r.version;
    return out;
}

// ===========================================================================
// AES-256-GCM layer (PBKDF2-HMAC-SHA256, 100000 iters, matches WebCrypto)
// ===========================================================================
namespace {
Bytes pbkdf2Sha256(const std::string& password, const Bytes& salt, int iterations, int keyLen) {
    Bytes out(static_cast<size_t>(keyLen));
    int ok = PKCS5_PBKDF2_HMAC(password.data(), static_cast<int>(password.size()),
                                salt.data(), static_cast<int>(salt.size()),
                                iterations, EVP_sha256(),
                                keyLen, out.data());
    if (ok != 1) throw SepError("PBKDF2 key derivation failed");
    return out;
}

struct EvpCtxGuard {
    EVP_CIPHER_CTX* ctx;
    EvpCtxGuard() : ctx(EVP_CIPHER_CTX_new()) {
        if (!ctx) throw SepError("Failed to allocate cipher context");
    }
    ~EvpCtxGuard() { if (ctx) EVP_CIPHER_CTX_free(ctx); }
};
} // namespace

Bytes encryptAES(const Bytes& data, const std::string& password) {
    if (password.empty()) throw SepError("Password cannot be empty.");

    Bytes compressed = gzipCompress(data);
    Bytes salt = randomBytes(16);
    Bytes iv = randomBytes(12);
    Bytes key = pbkdf2Sha256(password, salt, 100000, 32);

    EvpCtxGuard g;
    if (EVP_EncryptInit_ex(g.ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1)
        throw SepError("AES-GCM init failed");
    if (EVP_CIPHER_CTX_ctrl(g.ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(iv.size()), nullptr) != 1)
        throw SepError("AES-GCM set IV length failed");
    if (EVP_EncryptInit_ex(g.ctx, nullptr, nullptr, key.data(), iv.data()) != 1)
        throw SepError("AES-GCM set key/iv failed");

    Bytes ciphertext(compressed.size() + 16);
    int outLen = 0;
    if (EVP_EncryptUpdate(g.ctx, ciphertext.data(), &outLen,
                           compressed.empty() ? nullptr : compressed.data(),
                           static_cast<int>(compressed.size())) != 1)
        throw SepError("AES-GCM encrypt failed");
    int ciphertextLen = outLen;

    int finalLen = 0;
    if (EVP_EncryptFinal_ex(g.ctx, ciphertext.data() + ciphertextLen, &finalLen) != 1)
        throw SepError("AES-GCM finalize failed");
    ciphertextLen += finalLen;
    ciphertext.resize(static_cast<size_t>(ciphertextLen));

    Bytes tag(16);
    if (EVP_CIPHER_CTX_ctrl(g.ctx, EVP_CTRL_GCM_GET_TAG, 16, tag.data()) != 1)
        throw SepError("AES-GCM get tag failed");

    // Layout matches WebCrypto's convention: [salt 16B][iv 12B][ciphertext][tag 16B]
    Bytes result;
    result.reserve(16 + 12 + ciphertext.size() + 16);
    result.insert(result.end(), salt.begin(), salt.end());
    result.insert(result.end(), iv.begin(), iv.end());
    result.insert(result.end(), ciphertext.begin(), ciphertext.end());
    result.insert(result.end(), tag.begin(), tag.end());
    return result;
}

Bytes decryptAES(const Bytes& encryptedBytes, const std::string& password) {
    if (password.empty()) throw SepError("Password cannot be empty.");
    if (encryptedBytes.size() < 28) throw SepError("File is corrupted or too small.");

    Bytes salt(encryptedBytes.begin(), encryptedBytes.begin() + 16);
    Bytes iv(encryptedBytes.begin() + 16, encryptedBytes.begin() + 28);
    Bytes rest(encryptedBytes.begin() + 28, encryptedBytes.end());

    if (rest.size() < 16) throw SepError("AES Decryption failed! Incorrect password or corrupted data.");
    Bytes tag(rest.end() - 16, rest.end());
    Bytes ciphertext(rest.begin(), rest.end() - 16);

    try {
        Bytes key = pbkdf2Sha256(password, salt, 100000, 32);

        EvpCtxGuard g;
        if (EVP_DecryptInit_ex(g.ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1)
            throw SepError("init failed");
        if (EVP_CIPHER_CTX_ctrl(g.ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(iv.size()), nullptr) != 1)
            throw SepError("set ivlen failed");
        if (EVP_DecryptInit_ex(g.ctx, nullptr, nullptr, key.data(), iv.data()) != 1)
            throw SepError("set key/iv failed");

        Bytes plaintext(ciphertext.size() + 16);
        int outLen = 0;
        if (EVP_DecryptUpdate(g.ctx, plaintext.data(), &outLen,
                               ciphertext.empty() ? nullptr : ciphertext.data(),
                               static_cast<int>(ciphertext.size())) != 1)
            throw SepError("decrypt update failed");
        int plainLen = outLen;

        if (EVP_CIPHER_CTX_ctrl(g.ctx, EVP_CTRL_GCM_SET_TAG, 16,
                                 const_cast<uint8_t*>(tag.data())) != 1)
            throw SepError("set tag failed");

        int finalLen = 0;
        int verified = EVP_DecryptFinal_ex(g.ctx, plaintext.data() + plainLen, &finalLen);
        if (verified <= 0) throw SepError("tag verification failed");
        plainLen += finalLen;
        plaintext.resize(static_cast<size_t>(plainLen));

        return gzipDecompress(plaintext);
    } catch (...) {
        throw SepError("AES Decryption failed! Incorrect password or corrupted data.");
    }
}

// ===========================================================================
// Combined SEP+AES
// ===========================================================================
Bytes encryptFile(const Bytes& data, const std::string& ext, const std::string& password, int keyLength) {
    Bytes sepEncrypted = encryptSEP(data, ext, password, keyLength);
    return encryptAES(sepEncrypted, password);
}

DecryptResult decryptFile(const Bytes& encryptedBytes, const std::string& password, int keyLength) {
    Bytes aesDecrypted = decryptAES(encryptedBytes, password);
    return decryptSEP(aesDecrypted, password, keyLength);
}

} // namespace sep
