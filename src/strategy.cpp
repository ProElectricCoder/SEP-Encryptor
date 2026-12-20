#include "strategy.h"
#include <algorithm>
#include <cctype>

namespace sep {

const char* strategyId(Strategy s) {
    switch (s) {
        case Strategy::Both:        return "both";
        case Strategy::BothPwdSame: return "both_pwd";
        case Strategy::BothPwdDiff: return "both_pwd";
        case Strategy::SepKey:      return "sep_key";
        case Strategy::SepPwd:      return "sep_pwd";
        case Strategy::AesPwd:      return "aes_pwd";
        case Strategy::Sep2:        return "sep2";
    }
    return "?";
}

const char* strategyLabel(Strategy s) {
    switch (s) {
        case Strategy::Both:        return "Double Layer: SEP + AES (Key + Password)";
        case Strategy::BothPwdSame: return "Double Layer: SEP + AES (Password Only, same)";
        case Strategy::BothPwdDiff: return "Double Layer: SEP + AES (Password Only, different)";
        case Strategy::SepKey:      return "SEP Only (Key File)";
        case Strategy::SepPwd:      return "SEP Only (Password)";
        case Strategy::AesPwd:      return "AES-256-GCM Only (Password)";
        case Strategy::Sep2:        return "SEP2 Strong (Password and/or Key File)";
    }
    return "?";
}

std::optional<Strategy> strategyFromId(const std::string& idIn, bool hasPassword2) {
    std::string id = idIn;
    std::transform(id.begin(), id.end(), id.begin(), [](unsigned char c) { return std::tolower(c); });
    if (id == "both") return Strategy::Both;
    if (id == "both_pwd" || id == "bothpwd" || id == "both-pwd")
        return hasPassword2 ? Strategy::BothPwdDiff : Strategy::BothPwdSame;
    if (id == "sep_key" || id == "sepkey" || id == "sep-key") return Strategy::SepKey;
    if (id == "sep_pwd" || id == "seppwd" || id == "sep-pwd") return Strategy::SepPwd;
    if (id == "aes_pwd" || id == "aespwd" || id == "aes-pwd") return Strategy::AesPwd;
    if (id == "sep2") return Strategy::Sep2;
    return std::nullopt;
}

bool strategyNeedsKey(Strategy s) { return s == Strategy::Both || s == Strategy::SepKey || s == Strategy::Sep2; }
bool strategyNeedsPassword(Strategy s) { return s != Strategy::SepKey; }
bool strategyNeedsPassword2(Strategy s) { return s == Strategy::BothPwdDiff; }
bool strategyEmbedsExtension(Strategy s) { return s != Strategy::AesPwd; }

std::string keyToken(const Bytes& keyBytes) { return base64Encode(keyBytes); }

void validateCredentials(Strategy s, const Credentials& c) {
    const bool hasKey = !c.keyBytes.empty();
    const bool hasPwd = !c.password.empty();
    const bool hasPwd2 = !c.password2.empty();

    switch (s) {
        case Strategy::SepKey:
            if (!hasKey) throw SepError("Key file required");
            break;
        case Strategy::SepPwd:
        case Strategy::AesPwd:
            if (!hasPwd) throw SepError("Password required");
            break;
        case Strategy::Both:
            if (!hasPwd || !hasKey) throw SepError("Key file and password required");
            break;
        case Strategy::BothPwdSame:
            if (!hasPwd) throw SepError("Password required");
            break;
        case Strategy::BothPwdDiff:
            if (!hasPwd || !hasPwd2) throw SepError("Both passwords required");
            break;
        case Strategy::Sep2:
            if (!hasPwd && !hasKey) throw SepError("Password or key file required");
            if (hasKey && static_cast<int>(c.keyBytes.size()) != REQUIRED_KEY_LENGTH)
                throw SepError("Invalid key file (must be 1024 bytes)");
            break;
    }
}

Bytes encryptWithStrategy(Strategy s, const Bytes& data, const std::string& ext, const Credentials& c) {
    validateCredentials(s, c);
    switch (s) {
        case Strategy::SepKey:
            return encryptSEP(data, ext, keyToken(c.keyBytes));
        case Strategy::SepPwd:
            return encryptSEP(data, ext, c.password);
        case Strategy::AesPwd:
            return encryptAES(data, c.password);
        case Strategy::Both:
            return encryptFile(data, ext, c.password + keyToken(c.keyBytes));
        case Strategy::BothPwdSame:
            return encryptFile(data, ext, c.password);
        case Strategy::BothPwdDiff: {
            Bytes inner = encryptSEP(data, ext, c.password);
            return encryptAES(inner, c.password2);
        }
        case Strategy::Sep2: {
            Sep2Options o;
            o.suite = c.sep2Suite;
            return encryptSep2(data, ext, Sep2Credentials{ c.password, c.keyBytes }, o);
        }
    }
    throw SepError("Unknown strategy");
}

DecryptResult decryptWithStrategy(Strategy s, const Bytes& data, const Credentials& c) {
    // SEP2 files are recognised by their magic bytes whatever strategy was selected.
    if (isSep2(data)) {
        Sep2Result r = decryptSep2(data, Sep2Credentials{ c.password, c.keyBytes });
        DecryptResult out;
        out.data = std::move(r.data);
        out.ext = std::move(r.ext);
        out.version = 2;
        return out;
    }
    if (s == Strategy::Sep2) throw SepError("This is not a SEP2 file.");
    validateCredentials(s, c);
    switch (s) {
        case Strategy::SepKey:
            return decryptSEP(data, keyToken(c.keyBytes));
        case Strategy::SepPwd:
            return decryptSEP(data, c.password);
        case Strategy::AesPwd: {
            DecryptResult r;
            r.data = decryptAES(data, c.password);
            r.ext = "";
            r.version = -1;
            return r;
        }
        case Strategy::Both:
            return decryptFile(data, c.password + keyToken(c.keyBytes));
        case Strategy::BothPwdSame:
            return decryptFile(data, c.password);
        case Strategy::BothPwdDiff: {
            Bytes inner = decryptAES(data, c.password2);
            return decryptSEP(inner, c.password);
        }
        case Strategy::Sep2:
            break; // handled above
    }
    throw SepError("Unknown strategy");
}

ParsedName parseFileName(const std::string& filenameOnly) {
    auto dot = filenameOnly.find_last_of('.');
    if (dot != std::string::npos && dot > 0) {
        return { filenameOnly.substr(0, dot), filenameOnly.substr(dot) };
    }
    return { filenameOnly, "" };
}

std::string encryptedFileName(Strategy s, const std::string& base, const std::string& ext) {
    if (s == Strategy::AesPwd) return base + ext + ".enc";
    return base + ".enc";
}

std::string decryptedFileName(Strategy s, const std::string& encFileNameNoDir, const std::string& recoveredExt) {
    std::string name = encFileNameNoDir;
    if (name.size() >= 4) {
        std::string tail = name.substr(name.size() - 4);
        std::transform(tail.begin(), tail.end(), tail.begin(), [](unsigned char c) { return std::tolower(c); });
        if (tail == ".enc") name.resize(name.size() - 4);
    }
    if (s != Strategy::AesPwd) name += recoveredExt;
    return name;
}

} // namespace sep
