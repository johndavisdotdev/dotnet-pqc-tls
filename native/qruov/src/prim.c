// LOCAL MODIFICATION (see ../VENDORED.md): replaces upstream prim.c (OpenSSL / liboqs backends) with SHAKE from
// the portable Keccak in ../port/fips202.c.
#include <string.h>

// fips202.h declares functions named shake128() and shake256(), which clash with the context typedefs of the same
// names in prim.h; rename those (unused) declarations while including it.
#define shake128 qruov_fips202_shake128
#define shake256 qruov_fips202_shake256
#include "fips202.h"
#undef shake128
#undef shake256

#include "prim.h"
#include "util.h"

_Static_assert(sizeof(((shake256 *)0)->st) == sizeof(shake256incctx), "SHAKE256 state layout");
_Static_assert(sizeof(((shake128 *)0)->st) == sizeof(shake128incctx), "SHAKE128 state layout");

#define ST256(ctx) ((shake256incctx *)(void *)(ctx)->st)
#define ST128(ctx) ((shake128incctx *)(void *)(ctx)->st)

void shake256_init(shake256 *ctx)
{
    shake256_reset(ctx);
}

void shake256_reset(shake256 *ctx)
{
    shake256_inc_init(ST256(ctx));
    ctx->finalized = 0;
}

void shake256_update(shake256 *ctx, const uint8_t *data, size_t size)
{
    shake256_inc_absorb(ST256(ctx), data, size);
}

void shake256_digestfinal(shake256 *ctx, uint8_t *dst, size_t size)
{
    shake256_squeeze(ctx, dst, size);
}

// The incremental squeeze continues the output stream across calls.
void shake256_squeeze(shake256 *ctx, uint8_t *dst, size_t size)
{
    if (!ctx->finalized) {
        shake256_inc_finalize(ST256(ctx));
        ctx->finalized = 1;
    }
    shake256_inc_squeeze(dst, size, ST256(ctx));
}

void shake256_free(shake256 *ctx)
{
    secure_zero(ctx, sizeof(*ctx));
}

void shake128_init(shake128 *ctx)
{
    shake128_inc_init(ST128(ctx));
}

void shake128_update(shake128 *ctx, const uint8_t *data, size_t size)
{
    shake128_inc_absorb(ST128(ctx), data, size);
}

void shake128_digestfinal(shake128 *ctx, uint8_t *dst, size_t size)
{
    shake128_inc_finalize(ST128(ctx));
    shake128_inc_squeeze(dst, size, ST128(ctx));
}

void shake128_free(shake128 *ctx)
{
    secure_zero(ctx, sizeof(*ctx));
}
