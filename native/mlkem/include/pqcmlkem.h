/*
 * libpqcmlkem: ML-KEM (FIPS 203). Stateless; every buffer is owned by the caller and its length follows from the
 * parameter set (512, 768 or 1024; see pqc_mlkem_sizes). The caller supplies all randomness.
 *
 * Every function returns PQC_MLKEM_OK, PQC_MLKEM_E_ARGUMENT (unknown parameter set or null pointer) or
 * PQC_MLKEM_E_INVALID_KEY (the key failed the FIPS 203 input checks).
 */
#ifndef PQCMLKEM_H
#define PQCMLKEM_H

#include <stddef.h>
#include <stdint.h>

#define PQC_MLKEM_OK 0
#define PQC_MLKEM_E_ARGUMENT (-1)
#define PQC_MLKEM_E_INVALID_KEY (-2)

#define PQC_MLKEM_SEED_BYTES 64          /* d || z */
#define PQC_MLKEM_MESSAGE_BYTES 32       /* encapsulation randomness m */
#define PQC_MLKEM_SHARED_SECRET_BYTES 32

#ifdef __cplusplus
extern "C" {
#endif

/* Encapsulation key, expanded decapsulation key and ciphertext lengths. Any output may be NULL. */
int32_t pqc_mlkem_sizes(uint32_t parameter_set, size_t *encapsulation_key_bytes, size_t *decapsulation_key_bytes,
                        size_t *ciphertext_bytes);

/* ML-KEM.KeyGen_internal(d, z) from the 64-byte seed d || z. */
int32_t pqc_mlkem_keypair_from_seed(uint32_t parameter_set, const uint8_t *seed, uint8_t *encapsulation_key,
                                    uint8_t *decapsulation_key);

/* FIPS 203 section 7.3 check of an expanded decapsulation key; writes the encapsulation key it embeds. */
int32_t pqc_mlkem_check_decapsulation_key(uint32_t parameter_set, const uint8_t *decapsulation_key,
                                          uint8_t *encapsulation_key);

/* FIPS 203 section 7.2 check (modulus check) of an encapsulation key. */
int32_t pqc_mlkem_check_encapsulation_key(uint32_t parameter_set, const uint8_t *encapsulation_key);

/* ML-KEM.Encaps_internal(ek, m). m must be 32 fresh uniformly random bytes, never reused. */
int32_t pqc_mlkem_encapsulate(uint32_t parameter_set, const uint8_t *encapsulation_key, const uint8_t *message,
                              uint8_t *ciphertext, uint8_t *shared_secret);

/* ML-KEM.Decaps(dk, c) with an expanded decapsulation key. A tampered ciphertext yields an unrelated secret. */
int32_t pqc_mlkem_decapsulate(uint32_t parameter_set, const uint8_t *decapsulation_key, const uint8_t *ciphertext,
                              uint8_t *shared_secret);

#ifdef __cplusplus
}
#endif

#endif /* PQCMLKEM_H */
