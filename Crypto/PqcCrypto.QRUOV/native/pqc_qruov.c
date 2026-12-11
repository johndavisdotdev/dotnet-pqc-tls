// SPDX-License-Identifier: Apache-2.0
//
// Thin, per-parameter-set shim over the QR-UOV round 3 reference code (native/qruov), in the shape of pqc_sqisign.c.
//
// QR-UOV selects its parameter set at compile time (QRUOV_PARAM_*), so each set is built into its own shared library
// from this one file. Every library exports the same un-namespaced pqc_qruov_* entry points; the managed side and the
// TLS shim pick the library by level.
//
// Encodings are those of the QR-UOV specification (and liboqs): the secret key is the 32-byte seed seed_sk, the public
// key is seed_pk || P3, and the signature is salt || s. Unlike SQIsign, the secret key does not contain the public
// key: pqc_qruov_public_key() recomputes it from the seed (a deterministic key generation).
//
// Randomness: the seeds for key generation and signing are drawn from a caller-provided callback. If it fails, the
// operation fails; nothing is produced from bad randomness.

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "qrop.h"
#include "qruov.h"
#include "util.h"

#if defined(_WIN32)
#define PQC_EXPORT __declspec(dllexport)
#else
#define PQC_EXPORT __attribute__((visibility("default")))
#endif

/** Fill buf with len random bytes. Return 0 on success, non-zero on failure. */
typedef int (*pqc_rng_callback)(void *ctx, unsigned char *buf, unsigned long long len);

// Signing fails (with probability about q^-(delta+1)) when the oil system has too low a rank for the chosen vinegar
// values; it is then retried with fresh randomness.
#define PQC_QRUOV_SIGN_ATTEMPTS 16

PQC_EXPORT int
pqc_qruov_public_key_bytes(void)
{
    return QRUOV_PK_LEN;
}

PQC_EXPORT int
pqc_qruov_secret_key_bytes(void)
{
    return QRUOV_SK_LEN;
}

PQC_EXPORT int
pqc_qruov_signature_bytes(void)
{
    return QRUOV_SIG_LEN;
}

PQC_EXPORT const char *
pqc_qruov_algorithm_name(void)
{
    return QRUOV_ALGNAME;
}

/** Computes the public key of the secret key (seed) sk. Returns 0 on success. */
PQC_EXPORT int
pqc_qruov_public_key(unsigned char *pk, const unsigned char *sk)
{
    if (pk == NULL || sk == NULL) {
        return -1;
    }
    SEED_PK seed_pk;
    SEED_SK seed_sk;
    memcpy(seed_sk, sk, SEED_SK_LEN);
    prepare_seed_pk_from_seed(seed_pk, seed_sk);
    qruov_init();
    memcpy(pk, seed_pk, SEED_PK_LEN);
    qruov_keygen(seed_pk, seed_sk, pk + SEED_PK_LEN);
    secure_zero(seed_sk, sizeof(seed_sk));
    return 0;
}

PQC_EXPORT int
pqc_qruov_keypair(unsigned char *pk, unsigned char *sk, pqc_rng_callback rng, void *rng_ctx)
{
    if (pk == NULL || sk == NULL || rng == NULL) {
        return -1;
    }
    SEED_SK seed_sk;
    if (rng(rng_ctx, seed_sk, SEED_SK_LEN) != 0) {
        secure_zero(seed_sk, sizeof(seed_sk));
        return -1;
    }
    int ret = pqc_qruov_public_key(pk, seed_sk);
    if (ret == 0) {
        memcpy(sk, seed_sk, SEED_SK_LEN);
    }
    secure_zero(seed_sk, sizeof(seed_sk));
    return ret;
}

PQC_EXPORT int
pqc_qruov_sign(unsigned char *sig,
               unsigned long long *siglen,
               const unsigned char *m,
               unsigned long long mlen,
               const unsigned char *sk,
               pqc_rng_callback rng,
               void *rng_ctx)
{
    if (sig == NULL || siglen == NULL || (m == NULL && mlen != 0) || sk == NULL || rng == NULL || mlen > SIZE_MAX) {
        return -1;
    }
    static const uint8_t empty = 0;
    if (m == NULL) {
        m = &empty;
    }
    *siglen = 0;

    int ret = -1;
    SEED_PK seed_pk;
    SEED_SK seed_sk;
    SEED_SK seeds[3]; // seed_y (vinegar), seed_r (salt), seed_sol (free oil variables)
    SALT sig_r;
    SIG_S sig_s;
    memcpy(seed_sk, sk, SEED_SK_LEN);
    prepare_seed_pk_from_seed(seed_pk, seed_sk);
    qruov_init();
    for (int attempt = 0; attempt < PQC_QRUOV_SIGN_ATTEMPTS; attempt++) {
        if (rng(rng_ctx, (unsigned char *)seeds, sizeof(seeds)) != 0) {
            break;
        }
        if (qruov_sign(seed_pk, seed_sk, seeds[0], seeds[1], seeds[2], m, (size_t)mlen, sig_r, sig_s) == 0) {
            memcpy(sig, sig_r, SALT_LEN);
            store_fq(sig + SALT_LEN, sig_s, SIG_S_COEFF_LEN);
            *siglen = QRUOV_SIG_LEN;
            ret = 0;
            break;
        }
    }
    secure_zero(seed_sk, sizeof(seed_sk));
    secure_zero(seeds, sizeof(seeds));
    secure_zero(sig_s, sizeof(sig_s));
    return ret;
}

/** Returns 0 if the signature is valid, non-zero otherwise. */
PQC_EXPORT int
pqc_qruov_verify(const unsigned char *sig,
                 unsigned long long siglen,
                 const unsigned char *m,
                 unsigned long long mlen,
                 const unsigned char *pk)
{
    if (sig == NULL || (m == NULL && mlen != 0) || pk == NULL || mlen > SIZE_MAX) {
        return -1;
    }
    if (siglen != QRUOV_SIG_LEN) {
        return -1;
    }
    static const uint8_t empty = 0;
    if (m == NULL) {
        m = &empty;
    }
    SEED_PK seed_pk;
    SALT sig_r;
    SIG_S sig_s;
    memcpy(seed_pk, pk, SEED_PK_LEN);
    memcpy(sig_r, sig, SALT_LEN);
    if (!load_fq_checked(sig_s, sig + SALT_LEN, SIG_S_COEFF_LEN)) {
        return -1;
    }
    qruov_init();
    return qruov_verify(seed_pk, pk + SEED_PK_LEN, m, (size_t)mlen, sig_r, sig_s) ? 0 : -1;
}
