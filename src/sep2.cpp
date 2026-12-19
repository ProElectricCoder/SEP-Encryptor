// sep2.cpp - see sep2.h and reference/sep2-crypto.js for the format.
#include "sep2.h"

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/crypto.h>

#include <algorithm>
#include <cstring>

namespace sep {

namespace {

constexpr size_t HEADER_LEN = 36;
constexpr size_t TAG_LEN = 16;
constexpr uint8_t SEP2_VERSION = 1;
constexpr uint8_t FLAG_PASSWORD = 1;
constexpr uint8_t FLAG_KEYFILE = 2;
constexpr uint8_t FLAG_GZIP = 4;

void putU32be(Bytes& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>(v >> 24));
    out.push_back(static_cast<uint8_t>(v >> 16));
    out.push_back(static_cast<uint8_t>(v >> 8));
    out.push_back(static_cast<uint8_t>(v));
}

uint32_t readU32be(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

void append(Bytes& dst, const uint8_t* p, size_t n) {
    dst.insert(dst.end(), p, p + n);
}

Bytes hmacSha256(const Bytes& key, const Bytes& data) {
    Bytes out(32);
    unsigned int len = 0;
    if (!HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()),
              data.data(), data.size(), out.data(), &len) || len != 32) {
        throw SepError("HMAC failed");
    }
    return out;
}

Bytes chunkNonce(const uint8_t* prefix7, uint32_t index, bool isFinal) {
    Bytes n(12);
    std::memcpy(n.data(), prefix7, 7);
    n[7] = static_cast<uint8_t>(index >> 24);
    n[8] = static_cast<uint8_t>(index >> 16);
    n[9] = static_cast<uint8_t>(index >> 8);
    n[10] = static_cast<uint8_t>(index);
    n[11] = isFinal ? 1 : 0;
    return n;
}

struct Keys {
    Bytes enc;
    Bytes mac;
};

Keys deriveKeys(const Sep2Credentials& c, bool usePw, bool useKf, const uint8_t* salt,
                uint32_t iterations, Sep2Suite suite) {
    Bytes ikm;
    const std::string pw = usePw ? c.password : std::string();
    const Bytes kf = useKf ? c.keyBytes : Bytes();
    putU32be(ikm, static_cast<uint32_t>(pw.size()));
    append(ikm, reinterpret_cast<const uint8_t*>(pw.data()), pw.size());
    putU32be(ikm, static_cast<uint32_t>(kf.size()));
    append(ikm, kf.data(), kf.size());

    Bytes master(32);
    if (PKCS5_PBKDF2_HMAC(reinterpret_cast<const char*>(ikm.data()), static_cast<int>(ikm.size()),
                          salt, 16, static_cast<int>(iterations), EVP_sha256(), 32,
                          master.data()) != 1) {
        OPENSSL_cleanse(ikm.data(), ikm.size());
        throw SepError("Key derivation failed");
    }
    OPENSSL_cleanse(ikm.data(), ikm.size());

    auto expand = [&](const char* label) {
        Bytes info(label, label + std::strlen(label));
        info.push_back(static_cast<uint8_t>(suite));
        info.push_back(1);
        return hmacSha256(master, info);
    };
    Keys k;
    k.enc = expand("SEP2 enc");
    if (suite == Sep2Suite::HmacCtr) k.mac = expand("SEP2 mac");
    OPENSSL_cleanse(master.data(), master.size());
    return k;
}

struct CipherCtx {
    EVP_CIPHER_CTX* ctx;
    CipherCtx() : ctx(EVP_CIPHER_CTX_new()) {
        if (!ctx) throw SepError("Failed to allocate cipher context");
    }
    ~CipherCtx() { if (ctx) EVP_CIPHER_CTX_free(ctx); }
};

// AEAD seal for the two OpenSSL AEAD suites. Output: ciphertext || tag.
Bytes aeadSeal(const EVP_CIPHER* cipher, const Bytes& key, const Bytes& nonce, const Bytes& aad,
               const uint8_t* pt, size_t ptLen) {
    CipherCtx g;
    int len = 0;
    if (EVP_EncryptInit_ex(g.ctx, cipher, nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(g.ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) != 1 ||
        EVP_EncryptInit_ex(g.ctx, nullptr, nullptr, key.data(), nonce.data()) != 1 ||
        EVP_EncryptUpdate(g.ctx, nullptr, &len, aad.data(), static_cast<int>(aad.size())) != 1)
        throw SepError("AEAD init failed");
    Bytes out(ptLen + TAG_LEN);
    int n = 0;
    if (EVP_EncryptUpdate(g.ctx, out.data(), &n, pt ? pt : out.data(), static_cast<int>(ptLen)) != 1)
        throw SepError("AEAD encrypt failed");
    int total = n;
    if (EVP_EncryptFinal_ex(g.ctx, out.data() + total, &n) != 1) throw SepError("AEAD finalize failed");
    total += n;
    if (EVP_CIPHER_CTX_ctrl(g.ctx, EVP_CTRL_AEAD_GET_TAG, TAG_LEN, out.data() + total) != 1)
        throw SepError("AEAD get tag failed");
    out.resize(static_cast<size_t>(total) + TAG_LEN);
    return out;
}

bool aeadOpen(const EVP_CIPHER* cipher, const Bytes& key, const Bytes& nonce, const Bytes& aad,
              const uint8_t* sealed, size_t sealedLen, Bytes& plain) {
    if (sealedLen < TAG_LEN) return false;
    const size_t ctLen = sealedLen - TAG_LEN;
    CipherCtx g;
    int len = 0;
    if (EVP_DecryptInit_ex(g.ctx, cipher, nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(g.ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) != 1 ||
        EVP_DecryptInit_ex(g.ctx, nullptr, nullptr, key.data(), nonce.data()) != 1 ||
        EVP_DecryptUpdate(g.ctx, nullptr, &len, aad.data(), static_cast<int>(aad.size())) != 1)
        return false;
    plain.assign(ctLen + TAG_LEN, 0);
    int n = 0;
    if (ctLen > 0 &&
        EVP_DecryptUpdate(g.ctx, plain.data(), &n, sealed, static_cast<int>(ctLen)) != 1)
        return false;
    int total = n;
    uint8_t tag[TAG_LEN];
    std::memcpy(tag, sealed + ctLen, TAG_LEN);
    if (EVP_CIPHER_CTX_ctrl(g.ctx, EVP_CTRL_AEAD_SET_TAG, TAG_LEN, tag) != 1) return false;
    if (EVP_DecryptFinal_ex(g.ctx, plain.data() + total, &n) <= 0) return false;
    total += n;
    plain.resize(static_cast<size_t>(total));
    return true;
}

Bytes hmacCtrXor(const Bytes& encKey, const Bytes& nonce, const uint8_t* data, size_t len) {
    Bytes out(len);
    const size_t blocks = (len + 31) / 32;
    for (size_t b = 0; b < blocks; ++b) {
        Bytes msg = nonce;
        putU32be(msg, static_cast<uint32_t>(b));
        Bytes ks = hmacSha256(encKey, msg);
        const size_t off = b * 32;
        const size_t n = std::min<size_t>(32, len - off);
        for (size_t i = 0; i < n; ++i) out[off + i] = static_cast<uint8_t>(data[off + i] ^ ks[i]);
    }
    return out;
}

Bytes hmacCtrTag(const Bytes& macKey, const Bytes& aad, const Bytes& nonce, const uint8_t* ct,
                 size_t ctLen) {
    Bytes msg;
    putU32be(msg, static_cast<uint32_t>(aad.size()));
    msg.insert(msg.end(), aad.begin(), aad.end());
    msg.insert(msg.end(), nonce.begin(), nonce.end());
    append(msg, ct, ctLen);
    Bytes full = hmacSha256(macKey, msg);
    full.resize(TAG_LEN);
    return full;
}

Bytes sealChunk(Sep2Suite suite, const Keys& k, const Bytes& nonce, const Bytes& aad,
                const uint8_t* pt, size_t len) {
    switch (suite) {
        case Sep2Suite::ChaCha20Poly1305:
            return aeadSeal(EVP_chacha20_poly1305(), k.enc, nonce, aad, pt, len);
        case Sep2Suite::Aes256Gcm:
            return aeadSeal(EVP_aes_256_gcm(), k.enc, nonce, aad, pt, len);
        case Sep2Suite::HmacCtr: {
            Bytes ct = hmacCtrXor(k.enc, nonce, pt, len);
            Bytes tag = hmacCtrTag(k.mac, aad, nonce, ct.data(), ct.size());
            ct.insert(ct.end(), tag.begin(), tag.end());
            return ct;
        }
    }
    throw SepError("Unknown SEP2 suite.");
}

bool openChunk(Sep2Suite suite, const Keys& k, const Bytes& nonce, const Bytes& aad,
               const uint8_t* sealed, size_t len, Bytes& plain) {
    switch (suite) {
        case Sep2Suite::ChaCha20Poly1305:
            return aeadOpen(EVP_chacha20_poly1305(), k.enc, nonce, aad, sealed, len, plain);
        case Sep2Suite::Aes256Gcm:
            return aeadOpen(EVP_aes_256_gcm(), k.enc, nonce, aad, sealed, len, plain);
        case Sep2Suite::HmacCtr: {
            if (len < TAG_LEN) return false;
            const size_t ctLen = len - TAG_LEN;
            Bytes expect = hmacCtrTag(k.mac, aad, nonce, sealed, ctLen);
            if (CRYPTO_memcmp(expect.data(), sealed + ctLen, TAG_LEN) != 0) return false;
            plain = hmacCtrXor(k.enc, nonce, sealed, ctLen);
            return true;
        }
    }
    return false;
}

bool validSuite(uint8_t s) { return s >= 1 && s <= 3; }

} // namespace

bool isSep2(const Bytes& b) {
    return b.size() >= HEADER_LEN + TAG_LEN && b[0] == 'S' && b[1] == 'E' && b[2] == 'P' && b[3] == '2';
}

const char* sep2SuiteId(Sep2Suite s) {
    switch (s) {
        case Sep2Suite::ChaCha20Poly1305: return "chacha";
        case Sep2Suite::HmacCtr: return "hmac";
        case Sep2Suite::Aes256Gcm: return "aes";
    }
    return "?";
}

const char* sep2SuiteLabel(Sep2Suite s) {
    switch (s) {
        case Sep2Suite::ChaCha20Poly1305: return "SEP2 ChaCha20-Poly1305";
        case Sep2Suite::HmacCtr: return "SEP2 HMAC-SHA256 CTR + HMAC";
        case Sep2Suite::Aes256Gcm: return "SEP2 AES-256-GCM";
    }
    return "?";
}

bool sep2SuiteFromId(const std::string& idIn, Sep2Suite& out) {
    std::string id = idIn;
    std::transform(id.begin(), id.end(), id.begin(), [](unsigned char c) { return std::tolower(c); });
    if (id == "chacha" || id == "chacha20" || id == "chacha20poly1305") { out = Sep2Suite::ChaCha20Poly1305; return true; }
    if (id == "hmac" || id == "hmacctr" || id == "hmac-ctr") { out = Sep2Suite::HmacCtr; return true; }
    if (id == "aes" || id == "aes256" || id == "aes-gcm") { out = Sep2Suite::Aes256Gcm; return true; }
    return false;
}

Bytes encryptSep2(const Bytes& data, const std::string& ext, const Sep2Credentials& creds,
                  const Sep2Options& opts) {
    const bool hasPw = !creds.password.empty();
    const bool hasKf = !creds.keyBytes.empty();
    if (!hasPw && !hasKf) throw SepError("A password or key file is required.");
    if (!validSuite(static_cast<uint8_t>(opts.suite))) throw SepError("Unknown SEP2 suite.");
    if (opts.chunkLog2 < 10 || opts.chunkLog2 > 24) throw SepError("Bad chunk size.");
    if (ext.size() > 255) throw SepError("Extension too long.");

    Bytes payload;
    payload.reserve(1 + ext.size() + data.size());
    payload.push_back(static_cast<uint8_t>(ext.size()));
    payload.insert(payload.end(), ext.begin(), ext.end());
    payload.insert(payload.end(), data.begin(), data.end());
    if (opts.compress) payload = gzipCompress(payload);

    Bytes salt = randomBytes(16);
    Bytes noncePrefix = randomBytes(7);
    const uint8_t flags = static_cast<uint8_t>((hasPw ? FLAG_PASSWORD : 0) | (hasKf ? FLAG_KEYFILE : 0) |
                                               (opts.compress ? FLAG_GZIP : 0));

    Bytes header;
    header.reserve(HEADER_LEN);
    header.push_back('S'); header.push_back('E'); header.push_back('P'); header.push_back('2');
    header.push_back(SEP2_VERSION);
    header.push_back(static_cast<uint8_t>(opts.suite));
    header.push_back(flags);
    header.push_back(1); // KDF: PBKDF2-HMAC-SHA256
    putU32be(header, opts.iterations);
    header.insert(header.end(), salt.begin(), salt.end());
    header.insert(header.end(), noncePrefix.begin(), noncePrefix.end());
    header.push_back(static_cast<uint8_t>(opts.chunkLog2));

    Keys keys = deriveKeys(creds, hasPw, hasKf, salt.data(), opts.iterations, opts.suite);

    const size_t chunkSize = static_cast<size_t>(1) << opts.chunkLog2;
    const size_t count = std::max<size_t>(1, (payload.size() + chunkSize - 1) / chunkSize);
    Bytes out = header;
    for (size_t i = 0; i < count; ++i) {
        const size_t off = i * chunkSize;
        const size_t n = std::min(chunkSize, payload.size() - std::min(payload.size(), off));
        Bytes nonce = chunkNonce(noncePrefix.data(), static_cast<uint32_t>(i), i == count - 1);
        Bytes sealed = sealChunk(opts.suite, keys, nonce, header, payload.data() + off, n);
        out.insert(out.end(), sealed.begin(), sealed.end());
    }
    OPENSSL_cleanse(keys.enc.data(), keys.enc.size());
    if (!keys.mac.empty()) OPENSSL_cleanse(keys.mac.data(), keys.mac.size());
    return out;
}

Sep2Result decryptSep2(const Bytes& enc, const Sep2Credentials& creds) {
    if (!isSep2(enc)) throw SepError("Not a SEP2 file.");
    if (enc[4] != SEP2_VERSION) throw SepError("Unsupported SEP2 version.");
    const uint8_t suiteId = enc[5];
    const uint8_t flags = enc[6];
    if (!validSuite(suiteId) || enc[7] != 1) throw SepError("Unsupported SEP2 parameters.");
    const uint32_t iterations = readU32be(&enc[8]);
    if (iterations < 1 || iterations > 100000000u) throw SepError("Unsupported SEP2 parameters.");
    const int chunkLog2 = enc[35];
    if (chunkLog2 < 10 || chunkLog2 > 24) throw SepError("Unsupported SEP2 parameters.");

    const bool needPw = (flags & FLAG_PASSWORD) != 0;
    const bool needKf = (flags & FLAG_KEYFILE) != 0;
    if (needPw && creds.password.empty()) throw SepError("This file needs a password.");
    if (needKf && creds.keyBytes.empty()) throw SepError("This file needs a key file.");

    const Sep2Suite suite = static_cast<Sep2Suite>(suiteId);
    Bytes header(enc.begin(), enc.begin() + HEADER_LEN);
    Keys keys = deriveKeys(creds, needPw, needKf, &enc[12], iterations, suite);
    const uint8_t* noncePrefix = &enc[28];

    const SepError fail("Decryption failed! Wrong password or key file, or the file is corrupted.");
    const size_t chunkSize = static_cast<size_t>(1) << chunkLog2;
    const uint8_t* body = enc.data() + HEADER_LEN;
    const size_t bodyLen = enc.size() - HEADER_LEN;

    Bytes payload;
    size_t pos = 0;
    for (uint64_t i = 0;; ++i) {
        if (i > 0xFFFFFFFFull) throw fail;
        const size_t remaining = bodyLen - pos;
        const bool isFinal = remaining <= chunkSize + TAG_LEN;
        const size_t len = isFinal ? remaining : chunkSize + TAG_LEN;
        if (len < TAG_LEN) throw fail;
        Bytes nonce = chunkNonce(noncePrefix, static_cast<uint32_t>(i), isFinal);
        Bytes plain;
        if (!openChunk(suite, keys, nonce, header, body + pos, len, plain)) throw fail;
        payload.insert(payload.end(), plain.begin(), plain.end());
        pos += len;
        if (isFinal) break;
    }
    OPENSSL_cleanse(keys.enc.data(), keys.enc.size());
    if (!keys.mac.empty()) OPENSSL_cleanse(keys.mac.data(), keys.mac.size());

    if (flags & FLAG_GZIP) payload = gzipDecompress(payload);
    if (payload.empty() || payload.size() < 1u + payload[0]) throw fail;
    const size_t extLen = payload[0];
    Sep2Result r;
    r.ext.assign(payload.begin() + 1, payload.begin() + 1 + extLen);
    r.data.assign(payload.begin() + 1 + extLen, payload.end());
    r.suite = suite;
    return r;
}

} // namespace sep
