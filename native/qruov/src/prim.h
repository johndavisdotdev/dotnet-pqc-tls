// LOCAL MODIFICATION (see ../VENDORED.md): replaces upstream prim.h, which binds these primitives to OpenSSL
// (or liboqs). Here SHAKE128/SHAKE256 come from the portable Keccak in ../port/fips202.c, so the QR-UOV libraries
// have no external dependency. Only the SHAKE public-seed expansion (PRG_IS_AES == 0) is supported: AES-128-CTR is
// not provided.
#ifndef PRIM_H
#define PRIM_H

#include <stddef.h>
#include <stdint.h>

#include "qruov_param.h"

#if PRG_IS_AES
#error "This build provides SHAKE only: compile with -DPRG_IS_AES=0"
#endif

// Kept for test.c, which prints it.
#define PRIM_NO_EVP_DIGEST_SQUEEZE 0

// Same layout as fips202.h's shake{128,256}incctx: 25 words of Keccak state plus one byte counter.
typedef struct shake256 {
    uint64_t st[26];
    // The incremental Keccak API needs an explicit finalize before the first squeeze; this API has none, so the
    // first squeeze does it.
    int finalized;
} shake256;

typedef struct shake128 {
    uint64_t st[26];
} shake128;

// Requires:
//   - message := update* -> digestfinal | update* -> squeeze*
//   - call order: init -> message -> (reset -> message)* -> free
void shake256_init(shake256 *ctx);
void shake256_reset(shake256 *ctx);
void shake256_update(shake256 *ctx, const uint8_t *data, size_t size);
void shake256_digestfinal(shake256 *ctx, uint8_t *dst, size_t size);
void shake256_squeeze(shake256 *ctx, uint8_t *dst, size_t size);
void shake256_free(shake256 *ctx);

// Requires: call order is init -> update* -> digestfinal -> free
void shake128_init(shake128 *ctx);
void shake128_update(shake128 *ctx, const uint8_t *data, size_t size);
void shake128_digestfinal(shake128 *ctx, uint8_t *dst, size_t size);
void shake128_free(shake128 *ctx);

#endif // PRIM_H
