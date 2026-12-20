// strategy.h
// Mirrors index.html's doEncrypt()/doDecrypt()/updateCredUI() switch statements
// exactly, so CLI and GUI share one implementation of "what does each of the
// 5 strategy dropdown options actually do".
#pragma once
#include "sep_crypto.h"
#include "sep2.h"
#include <optional>
#include <string>

namespace sep {

enum class Strategy {
    Both,        // "both"          Double Layer: SEP + AES (Key + Password)
    BothPwdSame, // "both_pwd" same  Double Layer: SEP + AES (Password Only)
    BothPwdDiff, // "both_pwd" diff  Double Layer: SEP + AES (Password Only, different per layer)
    SepKey,      // "sep_key"       SEP Only (Key File)
    SepPwd,      // "sep_pwd"       SEP Only (Password)
    AesPwd,      // "aes_pwd"       AES-256-GCM Only (Password)
    Sep2,        // "sep2"          SEP2 strong format (password and/or key file, selectable suite)
};

// Short machine id, e.g. for --strategy on the CLI. "both_pwd" covers both
// BothPwdSame/BothPwdDiff - which one you get depends on whether password2 is set.
const char* strategyId(Strategy s);
const char* strategyLabel(Strategy s); // human-readable, matches the web UI dropdown text
std::optional<Strategy> strategyFromId(const std::string& id, bool hasPassword2);

bool strategyNeedsKey(Strategy s);
bool strategyNeedsPassword(Strategy s);
bool strategyNeedsPassword2(Strategy s);
bool strategyEmbedsExtension(Strategy s); // false only for AesPwd

struct Credentials {
    std::string password;  // primary / SEP-layer password
    std::string password2; // AES-layer password, BothPwdDiff only
    Bytes keyBytes;        // raw REQUIRED_KEY_LENGTH bytes, Both / SepKey only
    Sep2Suite sep2Suite = Sep2Suite::ChaCha20Poly1305; // Sep2 only
};

// base64(keyBytes) - equivalent to the web app's `btoa(ks)`.
std::string keyToken(const Bytes& keyBytes);

// Throws SepError (with the same message text as the web app) if required
// credentials for `s` are missing from `c`.
void validateCredentials(Strategy s, const Credentials& c);

Bytes encryptWithStrategy(Strategy s, const Bytes& data, const std::string& ext, const Credentials& c);
// ext is only meaningful for non-AesPwd strategies; returned ext is always
// whatever decrypt actually recovered (empty string for AesPwd).
DecryptResult decryptWithStrategy(Strategy s, const Bytes& data, const Credentials& c);

// ---- filename handling, matches the web app's naming scheme byte-for-byte ----
struct ParsedName {
    std::string base; // without leading dirs, without extension
    std::string ext;  // includes the leading '.', or empty
};
// Mirrors: dot = name.lastIndexOf('.'); ext = dot>0 ? name.slice(dot) : '';
// (a leading dot, as in ".gitignore", is NOT treated as an extension marker)
ParsedName parseFileName(const std::string& filenameOnly);

// matches: strategy === 'aes_pwd' ? `${base}${ext}.enc` : `${base}.enc`
std::string encryptedFileName(Strategy s, const std::string& base, const std::string& ext);

// matches: base = filename.replace(/\.enc$/i,''); if (strategy!=='aes_pwd') base += recoveredExt;
// `encFileNameNoDir` is the *.enc filename (just the final path component).
std::string decryptedFileName(Strategy s, const std::string& encFileNameNoDir, const std::string& recoveredExt);

// GUI dropdown layout shared by the Win32, GTK and Cocoa front-ends:
// entries 0-4 are the legacy SEP1 strategies, 5-7 are SEP2 with the cipher in the name.
constexpr int kGuiSep2FirstIndex = 5;
inline bool guiIndexIsSep2(int sel) { return sel >= kGuiSep2FirstIndex; }
inline Sep2Suite guiSep2SuiteForIndex(int sel) {
    switch (sel) {
        case kGuiSep2FirstIndex + 1: return Sep2Suite::HmacCtr;
        case kGuiSep2FirstIndex + 2: return Sep2Suite::Aes256Gcm;
        default: return Sep2Suite::ChaCha20Poly1305;
    }
}

} // namespace sep
