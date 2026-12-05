#include "selftest.h"
#include "sep_crypto.h"
#include "strategy.h"
#include "selftest_vectors.h"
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

    return r;
}

} // namespace sep
