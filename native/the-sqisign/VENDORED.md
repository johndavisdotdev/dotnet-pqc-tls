# Vendored: the-sqisign

Upstream: https://github.com/SQIsign/the-sqisign
Commit:   f417ebd4c2c336ad6a9feb6f9255f95fc03acc41 (nist-v3-2-gf417ebd)
License:  Apache-2.0 (see LICENSE in this directory)

This directory is a verbatim copy of the upstream tree at that commit (its .git
pointer removed). Local additions, not part of upstream:

- VENDORED.md (this file)
- TheSQISign.cmakeproj: MSBuild project (CMake project type, ../../eng/CMake) that builds
  the native libraries used by PqcCrypto.SQISign

To update: replace the upstream files with a newer checkout, keep the local
additions, update the commit above, and rebuild/run the tests.
