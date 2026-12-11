# Vendored: QR-UOV (round 3)

Upstream: https://github.com/qruov/round3-liboqs
Commit:   fb4a574c8340a95e88923404143d9364a15b7501 (2026-11-05)
License:  Zero-Clause BSD, except PQCgenKAT_sign.c, rng.c, rng.h and api.h (NIST); see LICENSE

Copied from upstream, unchanged: LICENSE, README.md, NOTES.md, src/ (except the two files below) and
test/KAT_SHA256SUMS.txt. The rest of the upstream tree (tools, tests, liboqs metadata) is not needed to build.

Local changes and additions, not part of upstream:

- src/prim.h, src/prim.c: replaced. Upstream binds SHAKE128/SHAKE256 and AES-128-CTR to OpenSSL (or liboqs);
  these versions use the portable Keccak in port/, so the libraries need no OpenSSL. Only the SHAKE public-seed
  expansion (PRG_IS_AES=0) is supported.
- port/fips202.c, port/fips202.h: Keccak/SHAKE, copied unchanged from ../the-sqisign/src/common/generic
  (public domain / Apache-2.0, from PQClean).
- QRUOV.cmakeproj: MSBuild project (CMake project type, ../../eng/CMake) that builds the native libraries used by
  PqcCrypto.QRUOV and the TLS shim, from ../../Crypto/PqcCrypto.QRUOV/native.
- VENDORED.md (this file)

What is built: parameter sets 1q127L10, 3q127L10 and 5q127L10 (q = 127, L = 10; NIST levels I, III, V) with the
SHAKE public-seed expansion and the portable `opt` implementation. With the replacement Keccak, upstream's
PQCgenKAT_sign output matches test/KAT_SHA256SUMS.txt for all three (checked when vendoring).

To update: replace the upstream files with a newer checkout, keep the local changes, update the commit above,
regenerate the KATs for the three parameter sets (PQCgenKAT_sign.c, sign.c and rng.c with OpenSSL for NIST's DRBG,
everything else as built here) against the new KAT_SHA256SUMS.txt, and rebuild/run the tests.
