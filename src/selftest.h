// selftest.h
#pragma once
#include <string>
#include <vector>

namespace sep {

struct SelfTestCase {
    std::string name;
    bool passed = false;
    std::string detail;
};

struct SelfTestReport {
    std::vector<SelfTestCase> cases;
    bool allPassed() const;
};

// Runs the embedded known-answer vectors (produced by the real sep-crypto.js)
// through decryptWithStrategy, plus a couple of fresh C++ encrypt->decrypt
// round trips. Does not touch the filesystem or network - fully self-contained,
// safe to run as `sep selftest` right after building.
SelfTestReport runSelfTest();

} // namespace sep
