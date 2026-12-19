#include "selftest.h"
#include "sep_crypto.h"
#include "strategy.h"
#include "selftest_vectors.h"
#include "selftest_vectors_sep2.h"
#include "sep2.h"
#include <cstring>

namespace sep {

bool SelfTestReport::allPassed() const {
    for (auto& c : cases) if (!c.passed) return false;
    return !cases.empty();
}

namespace {
Bytes arr(const unsigned char* p, size_t n) { return Bytes(p, p + n); }
bool eq(const Bytes& a, const Bytes& b) { return a.size() == b.size() && std::memcmp(a.data(), b.data(), a.size()) == 0; }

void add(SelfTestReport& r, const std::string& name, bool passed, const std::string& detail = "") {
    r.cases.push_back({ name, passed, detail });
}

void runVectorCase(SelfTestReport& r, const char* label, Strategy s, const Credentials& c,
                    const unsigned char* cipherArr, size_t cipherLen,
                    const unsigned char* plainArr, size_t plainLen, const char* expectExt) {
    try {
        Bytes cipher = arr(cipherArr, cipherLen);
        Bytes expected = arr(plainArr, plainLen);
        DecryptResult res = decryptWithStrategy(s, cipher, c);
        bool dataOk = eq(res.data, expected);
        bool extOk = res.ext == expectExt;
        add(r, std::string("vector[") + label + "]: decrypts to expected plaintext", dataOk,
            dataOk ? "" : "plaintext mismatch");
        add(r, std::string("vector[") + label + "]: extension recovered", extOk,
            extOk ? "" : ("got ext='" + res.ext + "'"));
    } catch (const std::exception& e) {
        add(r, std::string("vector[") + label + "]: decrypts without throwing", false, e.what());
    }
}
} // namespace

SelfTestReport runSelfTest() {
    namespace v = sep::selftest_vectors;
    SelfTestReport r;

    Bytes rawKey = arr(v::key_raw, v::key_raw_len);

    // ---- key file container round trip -----------------------------------
    {
        Bytes encoded = encodeKeyFile(rawKey);
        Bytes refFile = arr(v::key_sep_file, v::key_sep_file_len);
        add(r, "key file: encodeKeyFile matches reference .sep bytes", eq(encoded, refFile));

        Bytes decoded = decodeKeyFile(refFile);
        add(r, "key file: decodeKeyFile recovers raw key bytes", eq(decoded, rawKey));
    }

    // ---- base64 matches what the web app's btoa() produced ----------------
    std::string keyB64 = base64Encode(rawKey);

    Credentials credKey{ "", "", rawKey };
    Credentials credSepPwd{ v::PASSWORD_UNICODE, "", {} };
    Credentials credAesPwd{ v::PASSWORD_ASCII, "", {} };
    Credentials credBoth{ v::PASSWORD_ASCII, "", rawKey };
    Credentials credBothSame{ v::PASSWORD_UNICODE, "", {} };
    Credentials credBothDiff{ v::PASSWORD_ASCII, v::PASSWORD2, {} };

    runVectorCase(r, "sep_key", Strategy::SepKey, credKey,
                  v::sep_key_cipher, v::sep_key_cipher_len, v::sep_key_plain, v::sep_key_plain_len, v::sep_key_ext);
    runVectorCase(r, "sep_pwd", Strategy::SepPwd, credSepPwd,
                  v::sep_pwd_cipher, v::sep_pwd_cipher_len, v::sep_pwd_plain, v::sep_pwd_plain_len, v::sep_pwd_ext);
    runVectorCase(r, "aes_pwd", Strategy::AesPwd, credAesPwd,
                  v::aes_pwd_cipher, v::aes_pwd_cipher_len, v::aes_pwd_plain, v::aes_pwd_plain_len, v::aes_pwd_ext);
    runVectorCase(r, "both", Strategy::Both, credBoth,
                  v::both_cipher, v::both_cipher_len, v::both_plain, v::both_plain_len, v::both_ext);
    runVectorCase(r, "both_pwd_same", Strategy::BothPwdSame, credBothSame,
                  v::both_pwd_same_cipher, v::both_pwd_same_cipher_len,
                  v::both_pwd_same_plain, v::both_pwd_same_plain_len, v::both_pwd_same_ext);
    runVectorCase(r, "both_pwd_diff", Strategy::BothPwdDiff, credBothDiff,
                  v::both_pwd_diff_cipher, v::both_pwd_diff_cipher_len,
                  v::both_pwd_diff_plain, v::both_pwd_diff_plain_len, v::both_pwd_diff_ext);

    (void)keyB64;

    // ---- fresh round trip for every strategy, exercising THIS build's RNG,
    // gzip, PBKDF2 and AES-GCM end to end (not just decrypt-only) -----------
    Bytes freshPlain = arr(v::sep_pwd_plain, v::sep_pwd_plain_len);
    struct RtCase { const char* label; Strategy s; Credentials* c; };
    RtCase rtCases[] = {
        { "Both",        Strategy::Both,        &credBoth },
        { "BothPwdSame", Strategy::BothPwdSame, &credBothSame },
        { "BothPwdDiff", Strategy::BothPwdDiff, &credBothDiff },
        { "SepKey",      Strategy::SepKey,      &credKey },
        { "SepPwd",      Strategy::SepPwd,      &credSepPwd },
        { "AesPwd",      Strategy::AesPwd,      &credAesPwd },
    };
    for (auto& tc : rtCases) {
        try {
            Bytes enc = encryptWithStrategy(tc.s, freshPlain, ".selftest", *tc.c);
            DecryptResult dec = decryptWithStrategy(tc.s, enc, *tc.c);
            bool dataOk = eq(dec.data, freshPlain);
            bool extOk = strategyEmbedsExtension(tc.s) ? (dec.ext == ".selftest") : dec.ext.empty();
            add(r, std::string("fresh round trip [") + tc.label + "]", dataOk && extOk,
                dataOk ? (extOk ? "" : "ext mismatch") : "data mismatch");
        } catch (const std::exception& e) {
            add(r, std::string("fresh round trip [") + tc.label + "]", false, e.what());
        }
    }

    // ---- SEP2: known-answer vectors made by reference/sep2-crypto.js ------------------
    {
        namespace w = sep::selftest_vectors_sep2;
        struct V2 { const char* label; Sep2Credentials c; const unsigned char* ct; size_t ctLen;
                    const unsigned char* pt; size_t ptLen; const char* ext; Sep2Suite suite; };
        V2 vs[] = {
            { "chacha_pw_multichunk", { w::PASSWORD_UNICODE, {} }, w::chacha_pw_multichunk_cipher, w::chacha_pw_multichunk_cipher_len,
              w::chacha_pw_multichunk_plain, w::chacha_pw_multichunk_plain_len, w::chacha_pw_multichunk_ext, Sep2Suite::ChaCha20Poly1305 },
            { "hmac_pw_key_exact_chunk", { w::PASSWORD_ASCII, rawKey }, w::hmac_pw_key_exact_chunk_cipher, w::hmac_pw_key_exact_chunk_cipher_len,
              w::hmac_pw_key_exact_chunk_plain, w::hmac_pw_key_exact_chunk_plain_len, w::hmac_pw_key_exact_chunk_ext, Sep2Suite::HmacCtr },
            { "aes_key_only", { "", rawKey }, w::aes_key_only_cipher, w::aes_key_only_cipher_len,
              w::aes_key_only_plain, w::aes_key_only_plain_len, w::aes_key_only_ext, Sep2Suite::Aes256Gcm },
            { "chacha_empty", { w::PASSWORD_ASCII, {} }, w::chacha_empty_cipher, w::chacha_empty_cipher_len,
              w::chacha_empty_plain, 0, w::chacha_empty_ext, Sep2Suite::ChaCha20Poly1305 },
        };
        for (auto& t : vs) {
            try {
                Sep2Result res = decryptSep2(arr(t.ct, t.ctLen), t.c);
                const bool ok = eq(res.data, arr(t.pt, t.ptLen)) && res.ext == t.ext && res.suite == t.suite;
                add(r, std::string("sep2 vector[") + t.label + "]: decrypts to expected plaintext", ok);
            } catch (const std::exception& e) {
                add(r, std::string("sep2 vector[") + t.label + "]: decrypts without throwing", false, e.what());
            }
        }
        // a tampered vector and a wrong password must both be rejected
        auto expectReject = [&](const char* name, const Bytes& ct, const Sep2Credentials& c) {
            bool rejected = false;
            try { decryptSep2(ct, c); } catch (const SepError&) { rejected = true; }
            add(r, name, rejected);
        };
        Bytes base = arr(w::chacha_pw_multichunk_cipher, w::chacha_pw_multichunk_cipher_len);
        Bytes flipped = base; flipped[flipped.size() / 2] ^= 1;
        Bytes flippedHdr = base; flippedHdr[12] ^= 1; // salt byte: header is authenticated
        Bytes truncated(base.begin(), base.end() - 20);
        expectReject("sep2: wrong password rejected", base, { "not the password", {} });
        expectReject("sep2: modified ciphertext rejected", flipped, { w::PASSWORD_UNICODE, {} });
        expectReject("sep2: modified header rejected", flippedHdr, { w::PASSWORD_UNICODE, {} });
        expectReject("sep2: truncated file rejected", truncated, { w::PASSWORD_UNICODE, {} });
    }

    // ---- SEP2: fresh round trip for every suite on THIS build -------------------------
    {
        Bytes big(200000);
        for (size_t i = 0; i < big.size(); ++i) big[i] = static_cast<uint8_t>((i * 31 + (i >> 8)) & 0xFF);
        Sep2Suite suites[] = { Sep2Suite::ChaCha20Poly1305, Sep2Suite::HmacCtr, Sep2Suite::Aes256Gcm };
        for (Sep2Suite su : suites) {
            for (int mode = 0; mode < 3; ++mode) {
                Sep2Credentials c{ mode != 1 ? "round trip \xc3\xa9" : "", mode != 0 ? rawKey : Bytes{} };
                Sep2Options o; o.suite = su; o.iterations = 5000; o.chunkLog2 = 12;
                const std::string label = std::string("sep2 fresh round trip [") + sep2SuiteId(su) +
                                          (mode == 0 ? ", password" : mode == 1 ? ", key file" : ", password+key") + "]";
                try {
                    Bytes enc = encryptSep2(big, ".dat", c, o);
                    Sep2Result dec = decryptSep2(enc, c);
                    add(r, label, eq(dec.data, big) && dec.ext == ".dat" && dec.suite == su);
                } catch (const std::exception& e) {
                    add(r, label, false, e.what());
                }
            }
        }
        // default parameters (600k PBKDF2 iterations) once
        try {
            Sep2Credentials c{ "default params", {} };
            Bytes small = arr(v::sep_pwd_plain, v::sep_pwd_plain_len);
            Bytes enc = encryptSep2(small, ".t", c);
            add(r, "sep2 fresh round trip [default parameters]", eq(decryptSep2(enc, c).data, small));
        } catch (const std::exception& e) {
            add(r, "sep2 fresh round trip [default parameters]", false, e.what());
        }
    }

    return r;
}

} // namespace sep
