// SPDX-License-Identifier: Apache-2.0
//
// Thin, per-parameter-set shim over the SQIsign NIST API.
//
// The SQIsign sources namespace every symbol by variant (e.g. sqisign_p324_3_ref_crypto_sign_keypair), and parts of
// the "generic" code are compiled per level, so each level is built into its own shared library from this one file
// (compiled with a different SQISIGN_VARIANT). Every library exports the same un-namespaced pqc_sqisign_* entry points;
// the managed side picks the library by level.
//
// Randomness: this file defines randombytes()/randombytes_select(), so the linker never pulls randombytes_system.o out
// of the static common library. All entropy is supplied by a caller-provided callback, installed per call in
// thread-local storage. With no callback installed the RNG fails closed (returns -1), and the library reports an error
// instead of producing a key or signature from bad randomness.

#include <api.h>
#include <encoded_sizes.h>
#include <rng.h>
#include <stddef.h>

#if defined(_WIN32)
#define PQC_EXPORT __declspec(dllexport)
#else
#define PQC_EXPORT __attribute__((visibility("default")))
#endif

// MSVC only: GCC and Clang targeting MinGW ignore __declspec(thread) (with a warning), which would make the
// callback state below one process-wide global.
#if defined(_MSC_VER)
#define PQC_THREAD_LOCAL __declspec(thread)
#else
#define PQC_THREAD_LOCAL _Thread_local
#endif

/** Fill buf with len random bytes. Return 0 on success, non-zero on failure. */
typedef int (*pqc_rng_callback)(void *ctx, unsigned char *buf, unsigned long long len);

static PQC_THREAD_LOCAL pqc_rng_callback tls_rng = NULL;
static PQC_THREAD_LOCAL void *tls_rng_ctx = NULL;

int
randombytes_select(unsigned char *x, unsigned long long xlen)
{
    if (tls_rng == NULL) {
        return -1;
    }
    return tls_rng(tls_rng_ctx, x, xlen) == 0 ? 0 : -1;
}

int
randombytes(unsigned char *x, unsigned long long xlen)
{
    return randombytes_select(x, xlen);
}

void
randombytes_init(unsigned char *entropy_input, unsigned char *personalization_string, int security_strength)
{
    (void)entropy_input;
    (void)personalization_string;
    (void)security_strength;
}

PQC_EXPORT int
pqc_sqisign_public_key_bytes(void)
{
    return CRYPTO_PUBLICKEYBYTES;
}

PQC_EXPORT int
pqc_sqisign_secret_key_bytes(void)
{
    return CRYPTO_SECRETKEYBYTES;
}

PQC_EXPORT int
pqc_sqisign_signature_bytes(void)
{
    return CRYPTO_BYTES;
}

PQC_EXPORT const char *
pqc_sqisign_algorithm_name(void)
{
    return CRYPTO_ALGNAME;
}

PQC_EXPORT int
pqc_sqisign_keypair(unsigned char *pk, unsigned char *sk, pqc_rng_callback rng, void *rng_ctx)
{
    if (pk == NULL || sk == NULL || rng == NULL) {
        return -1;
    }
    tls_rng = rng;
    tls_rng_ctx = rng_ctx;
    int ret = crypto_sign_keypair(pk, sk);
    tls_rng = NULL;
    tls_rng_ctx = NULL;
    return ret;
}

PQC_EXPORT int
pqc_sqisign_sign(unsigned char *sig,
                 unsigned long long *siglen,
                 const unsigned char *m,
                 unsigned long long mlen,
                 const unsigned char *sk,
                 pqc_rng_callback rng,
                 void *rng_ctx)
{
    if (sig == NULL || siglen == NULL || (m == NULL && mlen != 0) || sk == NULL || rng == NULL) {
        return -1;
    }
    tls_rng = rng;
    tls_rng_ctx = rng_ctx;
    int ret = crypto_sign_signature(sig, siglen, m, mlen, sk);
    tls_rng = NULL;
    tls_rng_ctx = NULL;
    return ret;
}

/** Returns 0 if the signature is valid, non-zero otherwise. */
PQC_EXPORT int
pqc_sqisign_verify(const unsigned char *sig,
                   unsigned long long siglen,
                   const unsigned char *m,
                   unsigned long long mlen,
                   const unsigned char *pk)
{
    if (sig == NULL || (m == NULL && mlen != 0) || pk == NULL) {
        return -1;
    }
    if (siglen != CRYPTO_BYTES) {
        return -1;
    }
    return crypto_sign_verify(sig, siglen, m, mlen, pk);
}
