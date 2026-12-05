# Verification harness (not needed to build the app)

This folder isn't part of the Windows project - `CMakeLists.txt` doesn't
reference anything here. It's the Node.js side of how `src/sep_crypto.cpp`
was checked for byte-for-byte compatibility with the real web app:

- `sep-crypto.js` - an exact copy of `Projects/SEP/sep-crypto.js`, run
  unmodified (Node 22+ has `crypto.subtle` and `CompressionStream` built in,
  so no polyfills were needed).
- `genvectors.mjs` - encrypts fixed plaintexts (including a unicode
  password) with all five strategies using the real code, writing the
  ciphertexts into `../vectors/`.
- `selfcheck.mjs` - sanity check that those vectors decrypt correctly
  within Node itself.
- `verify_cpp.mjs` - decrypts ciphertexts that the *C++ build* produced
  (`cpp_*.enc.bin` in `../vectors/`) and checks the plaintext matches,
  proving the C++ -> JS direction. The JS -> C++ direction is checked by
  `sep selftest` in the shipped app itself, via `src/selftest_vectors.h`
  (generated from these same vectors by `gen_header.mjs`).

If you change the crypto scheme in the web app, regenerate everything with:

```
node genvectors.mjs && node selfcheck.mjs && node gen_header.mjs
```

then rebuild the C++ vector generator referenced in `gen_header.mjs`'s
comments and re-run `verify_cpp.mjs` before trusting the new vectors.
